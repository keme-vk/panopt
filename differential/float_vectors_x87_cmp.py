#!/usr/bin/env python3
"""PANOPT x87 比较/条件码 + FILD/FIST/FISTTP 期望值表生成器（0.60.0 起，PANOPT-FVECT6）。

定位与红线（与 float_vectors*.py 一致）：
- 离线工具，不进 Cargo workspace，不被 cargo test 依赖；产物是纯数据 JSON。
- 零外部依赖：仅标准库 + 同目录 float_vectors_x87.py 的位模式工具。
- 期望值由**独立 Python 模型**复算；真机探针（`--host-probe`：临时 gcc 编译内联 asm
  的 C 程序，逐行在真 x87 上执行）逐行比对「结果 + 状态字标志 + EFLAGS」，不一致即失败。

语义口径（0.60.0 真机探针确认，2026-12-23，gcc 13.3.0 / x86-64）：
- 比较类（FCOM/FCOMP/FUCOM/FUCOMP）：写 C3/C2/C0（C1=0），不改 TOP/粘滞位。
  - 小于 C0=1；等于 C3=1；大于全 0；无序 C3=C2=C0=1。
  - FCOM 对任意 NaN（QNaN/SNaN）置 IE；FUCOM 仅对 SNaN 置 IE（QNaN 静默）。
  - exp=7FFF 且 j=0（不支持格式）与 exp≠0 且 j=0（unnormal）→ 无序 + IE。
  - 次正规/伪次正规参与比较 → DE（无论结果）。
  - ±0 互比 → 相等。
- FTST（D9 E4）：ST0 与 +0.0 的 FCOM 语义比较（QNaN 也置 IE）；重写 C0..C3，C1=0。
- FXAM（D9 E5）：重写 C0..C3，C1=符号位（空栈 C1=0）。
  编码 0010 正规 / 0001 NaN（QNaN 与 SNaN 同）/ 0011 无穷 / 0100 零 / 0110 次正规
  （伪次正规同）/ 0000 不支持的编码（unnormal 与 7FFF j=0）/ 0101 空栈。
  FXAM 不置 IE/DE。
- FCOMI/FCOMIP/FUCOMI/FUCOMIP：写 EFLAGS 的 ZF/PF/CF（AF=SF=OF=0）：大于全 0、
  小于 CF=1、等于 ZF=1、无序 ZF=PF=CF=1；不改 x87 的 C 位。
  - FCOMI/FCOMIP 对任意 NaN 置 IE；FUCOMI/FUCOMIP 仅对 SNaN 置 IE。
  - 次正规参与 → DE；unnormal/7FFF j=0 → 无序 + IE。
  - 带 I 的 FCOMIP/FUCOMIP 弹栈（1 个）。
- FCMOVcc（FCMOVB/E/BE/U/NB/NE/NBE/NU）：条件为真时 ST0 ← ST(i)；条件基于 EFLAGS
  的 CF/PF/ZF；不改状态字（C1 保留）；空 ST(i) 无论条件真伪都置 IE|SF（模型 fail-closed）。
- FILD m16/m32/m64（DF /0、DB /0、DF /5）：有符号整数 → 80 位精确；只清 C1。
- FIST/FISTP（DF /2、DB /2、DF /3、DB /3、DF /7）：按 RC 舍入到整数；
  C1 = 本次舍入是否使 |结果| 增大；重写 C1（清或置），其它 C 位保留；只置 PE（不精确）。
  **越界在舍入后判定**：越界 → 整数 indefinite（0x8000 / 0x80000000 / 0x8000000000000000）
  + IE（**不置 PE、C1=0**）；NaN/inf/unnormal/7FFF j=0 同样 indefinite + IE。
  次正规/伪次正规按有限值参与（不置 DE）。±0 → 0 无标志。
  FIST 不弹栈；FISTP 弹栈。
- FISTTP（DF /1、DB /1、DD /1）：恒向零截断（忽略 RC）；不精确 → PE；C1=0；
  越界按截断后值判定 → indefinite + IE；弹栈。

行格式（7 字段）：
  `op|a|b|cw|expect|flags|extra`
- a/b/expect 为十六进制位模式：80 位值 20 hex；fild 的 a 与 fist 的 expect 按宽度
  （16→4 hex、32→8 hex、64→16 hex）。
- flags = 状态字 `x87_sw & 0x47FF`（含 C3/C2/C1/C0 与粘滞位，屏蔽 TOP 0x3800）。
- extra：FCMOV 行为 EFLAGS 十六进制（其余行 `-`）。
- compare 类 op（fcom/fucom/fcomi/fucomi/fcomip/fucomip/ftst/fxam）的 expect：
  fcomi 系 = EFLAGS & 0x8D5（CF|PF|AF|ZF|SF|OF）；其余 `-`。

用法：
  python3 differential/float_vectors_x87_cmp.py --gen differential/float_vectors_x87_cmp.json
  python3 differential/float_vectors_x87_cmp.py --verify differential/float_vectors_x87_cmp.json
  python3 differential/float_vectors_x87_cmp.py --host-probe differential/float_vectors_x87_cmp.json
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
import tempfile
from fractions import Fraction
from pathlib import Path

# 同目录的 0.59.0 位模式工具（生成器从 differential/ 运行）。
sys.path.insert(0, str(Path(__file__).resolve().parent))
from float_vectors_x87 import (  # noqa: E402
    C1,
    DEFAULT_CW,
    DE,
    IE,
    MANT_J,
    PE,
    POOL,
    VAL,
    classify,
    fnv1a,
    magnitude,
    pack80,
    parts,
)

SCHEMA = "PANOPT-FVECT6"
VERSION = "0.60.0"

C0 = 0x100
C2 = 0x400
C3 = 0x4000

REL_LT = C0
REL_EQ = C3
REL_GT = 0
UNORD = C3 | C2 | C0

# EFLAGS 位（与 x86.rs 一致）
CF = 0x1
PF = 0x4
AF = 0x10
ZF = 0x40
SF = 0x80
OF = 0x800
COMIF_MASK = CF | PF | AF | ZF | SF | OF

INDEF_INT = {16: 0x8000, 32: 0x80000000, 64: 0x8000000000000000}


def enc80(v: Fraction) -> int:
    """有理数 → 80 位（就近偶数；仅用于本表的有限构造值）。"""
    if v == 0:
        return pack80(0, 0, 0)
    s = 0
    if v < 0:
        s = 1
        v = -v
    e = v.numerator.bit_length() - v.denominator.bit_length()
    if e >= 0:
        if v < (1 << e):
            e -= 1
    else:
        if (v.numerator << (-e)) < v.denominator:
            e -= 1
    m = v * (Fraction(2) ** (63 - e))
    mi = int(m)
    rem = m - mi
    if rem > Fraction(1, 2) or (rem == Fraction(1, 2) and (mi & 1)):
        mi += 1
    if mi >= (1 << 64):
        mi >>= 1
        e += 1
    assert e >= -16382
    return pack80(s, e + 16383, mi)


def compare(a: int, b: int, kind: str) -> int:
    """状态字 C 位 + IE/DE（kind: 'fcom' | 'fucom'）。"""
    ca, cb = classify(a), classify(b)
    if ca in ("unnormal", "invalid") or cb in ("unnormal", "invalid"):
        return UNORD | IE
    if ca in ("qnan", "snan") or cb in ("qnan", "snan"):
        ie = IE if (kind == "fcom" or ca == "snan" or cb == "snan") else 0
        return UNORD | ie
    de = DE if (ca == "denorm" or cb == "denorm") else 0
    sa, ea, ma = parts(a)
    sb, eb, mb = parts(b)
    # 效指数：次正规/伪次正规按 exp=1 的量级（值 = mant × 2^-16383）参与比较。
    ka = ((ea if ea != 0 else 1) << 64) | ma
    kb = ((eb if eb != 0 else 1) << 64) | mb
    if ca == "zero" and cb == "zero":
        rel = REL_EQ
    elif ka == kb and sa == sb:
        rel = REL_EQ
    elif sa != sb:
        rel = REL_LT if sa == 1 else REL_GT
    else:
        less = ka < kb
        rel = REL_LT if (less != (sa == 1)) else REL_GT
    return rel | de


def ftst(a: int) -> int:
    return compare(a, pack80(0, 0, 0), "fcom")


FXAM_EMPTY = C3 | C0


def fxam(a: int) -> int:
    s, _, _ = parts(a)
    code = {
        "zero": C3,
        "denorm": C3 | C2,
        "normal": C2,
        "inf": C2 | C0,
        "qnan": C0,
        "snan": C0,
        "unnormal": 0,
        "invalid": 0,
    }[classify(a)]
    return code | (C1 if s else 0)


def comi(a: int, b: int, kind: str) -> tuple[int, int]:
    """(EFLAGS&0x8D5, 状态字 IE/DE)。kind: 'fcomi' | 'fucomi'。"""
    ca, cb = classify(a), classify(b)
    bad = ca in ("unnormal", "invalid") or cb in ("unnormal", "invalid")
    nan = ca in ("qnan", "snan") or cb in ("qnan", "snan")
    if bad or nan:
        ie = IE if (bad or kind == "fcomi" or ca == "snan" or cb == "snan") else 0
        return CF | PF | ZF, ie
    de = DE if (ca == "denorm" or cb == "denorm") else 0
    r = compare(a, b, "fucom")
    if r & C0:
        return CF, de
    if r & C3:
        return ZF, de
    return 0, de


def fild(v: int) -> int:
    if v == 0:
        return pack80(0, 0, 0)
    s = 1 if v < 0 else 0
    m = -v if v < 0 else v
    k = m.bit_length() - 1
    return pack80(s, 16383 + k, m << (63 - k))


def fist(a: int, bits: int, cw: int, trunc: bool = False) -> tuple[int, int]:
    """(整数位模式, 状态字 flags)。trunc=True 为 FISTTP（向零、忽略 RC）。"""
    c = classify(a)
    ind = INDEF_INT[bits]
    if c in ("qnan", "snan", "inf", "unnormal", "invalid"):
        return ind, IE
    if c == "zero":
        return 0, 0
    s, _, _ = parts(a)
    val = magnitude(a)
    q0, rem = divmod(val.numerator, val.denominator)
    inexact = rem != 0
    rc = (cw >> 10) & 3
    if trunc or not inexact:
        q = q0
    elif rc == 0:
        twice = 2 * rem
        if twice > val.denominator or (twice == val.denominator and (q0 & 1)):
            q = q0 + 1
        else:
            q = q0
    elif (rc == 1 and s == 1) or (rc == 2 and s == 0):
        q = q0 + 1
    else:
        q = q0
    sv = -q if s else q
    lo = -(1 << (bits - 1))
    hi = (1 << (bits - 1)) - 1
    if sv < lo or sv > hi:
        return ind, IE
    fl = 0
    if inexact:
        fl |= PE
        if (not trunc) and q > q0:
            fl |= C1
    return sv & ((1 << bits) - 1), fl


FCMOV_COND = {
    "fcmovb": lambda f: bool((f >> 0) & 1),
    "fcmove": lambda f: bool((f >> 6) & 1),
    "fcmovbe": lambda f: bool((f >> 0) & 1) or bool((f >> 6) & 1),
    "fcmovu": lambda f: bool((f >> 2) & 1),
    "fcmovnb": lambda f: not ((f >> 0) & 1),
    "fcmovne": lambda f: not ((f >> 6) & 1),
    "fcmovnbe": lambda f: not ((f >> 0) & 1) and not ((f >> 6) & 1),
    "fcmovnu": lambda f: not ((f >> 2) & 1),
}

# ---------------------------------------------------------------- 值池

POOL_VALS = [VAL[n] for n, _ in POOL]

EXTRA_VALS = [VAL["ten"], VAL["nunnorm"], VAL["nj0nan"]]

# FIST/FISTP/FISTTP 用值池（含各宽度边界与分数）
FIST_VALS = POOL_VALS + [
    enc80(Fraction(x))
    for x in (
        "2.5", "3.5", "-2.5", "-3.5", "0.5", "-0.5", "1.5", "-1.5",
        "32767", "32767.4", "32767.5", "32767.6", "32768",
        "-32768", "-32768.4", "-32768.5", "-32768.6", "-32769",
        "2147483647", "2147483648", "-2147483648", "-2147483649", "2147483647.5",
        "4611686018427387904", "9223372036854775807", "9223372036854775808",
        "-9223372036854775808", "-9223372036854775809", "10000000000000000000",
        "-10000000000000000000",
    )
]

FILD_VALS = {
    16: [0, 1, -1, 2, -2, 32767, -32768, 256, -256, 12345, -12345, 0x7FFF],
    32: [0, 1, -1, 2147483647, -2147483648, 1000000, -1000000, 0x12345678, -2, 65536],
    64: [
        0, 1, -1, 9223372036854775807, -9223372036854775808, 1000000000000,
        -999999999999, 4611686018427387904, -4611686018427387904, 0x123456789ABCDEF,
    ],
}

FCMOV_EF = [0x00, 0x01, 0x40, 0x41, 0x04, 0x44, 0x45, 0x05]
FCMOV_PAIRS = [("one", "two"), ("two", "one"), ("nz", "pz")]


def rows_compare():
    rows = []
    for op in ("fcom", "fucom"):
        for a in POOL_VALS:
            for b in POOL_VALS:
                fl = compare(a, b, op)
                rows.append((op, f"{a:020x}", f"{b:020x}", f"{DEFAULT_CW:04x}", "-", f"{fl:04x}", "-"))
    for op, kind in (("fcomi", "fcomi"), ("fucomi", "fucomi"), ("fcomip", "fcomi"), ("fucomip", "fucomi")):
        for a in POOL_VALS:
            for b in POOL_VALS:
                ef, fl = comi(a, b, kind)
                rows.append((op, f"{a:020x}", f"{b:020x}", f"{DEFAULT_CW:04x}", f"{ef:03x}", f"{fl:04x}", "-"))
    return rows


def rows_unary():
    rows = []
    vals = POOL_VALS + EXTRA_VALS
    for a in vals:
        fl = ftst(a)
        rows.append(("ftst", f"{a:020x}", "-", f"{DEFAULT_CW:04x}", "-", f"{fl:04x}", "-"))
        fl = fxam(a)
        rows.append(("fxam", f"{a:020x}", "-", f"{DEFAULT_CW:04x}", "-", f"{fl:04x}", "-"))
    rows.append(("fxam", "-", "-", f"{DEFAULT_CW:04x}", "-", f"{FXAM_EMPTY:04x}", "-"))
    return rows


def rows_fild():
    rows = []
    for bits in (16, 32, 64):
        for v in FILD_VALS[bits]:
            a = f"{v & ((1 << bits) - 1):0{bits // 4}x}"
            out = fild(v)
            rows.append((f"fild{bits}", a, "-", f"{DEFAULT_CW:04x}", f"{out:020x}", "0000", "-"))
    return rows


def rows_fist():
    rows = []
    for bits in (16, 32, 64):
        for fam in ("fist", "fistp", "fisttp"):
            if fam == "fist" and bits == 64:
                continue  # FIST m64 不存在（只有 FISTP m64）
            for rc in range(4):
                cw = DEFAULT_CW | (rc << 10)
                for v in FIST_VALS:
                    out, fl = fist(v, bits, cw, trunc=(fam == "fisttp"))
                    rows.append((
                        f"{fam}{bits}",
                        f"{v:020x}",
                        "-",
                        f"{cw:04x}",
                        f"{out:0{bits // 4}x}",
                        f"{fl:04x}",
                        "-",
                    ))
    return rows


def rows_fcmov():
    rows = []
    for op, cond in FCMOV_COND.items():
        for ef in FCMOV_EF:
            for na, nb in FCMOV_PAIRS:
                a, b = VAL[na], VAL[nb]
                out = b if cond(ef) else a
                rows.append((op, f"{a:020x}", f"{b:020x}", f"{DEFAULT_CW:04x}", f"{out:020x}", "0000", f"{ef:03x}"))
    return rows


def build_rows():
    return rows_compare() + rows_unary() + rows_fild() + rows_fist() + rows_fcmov()


def canonical(rows) -> str:
    return "".join(f"{'|'.join(r)}\n" for r in rows)


def table_digest(rows) -> str:
    return f"0x{fnv1a(canonical(rows).encode()):016x}"


def gen(out_path: Path) -> int:
    rows = build_rows()
    doc = {
        "schema": SCHEMA,
        "version": VERSION,
        "count": len(rows),
        "digest": table_digest(rows),
        "format": "op|a|b|cw|expect|flags|extra（a/b/expect 十六进制位模式；flags=状态字 x87_sw&0x47FF；"
        "extra=fcmov 的 EFLAGS 十六进制，其余 '-'；fcomi 系 expect=EFLAGS&0x8D5）",
        "rows": [
            {"op": op, "a": a, "b": b, "cw": cw, "expect": e, "flags": f, "extra": x}
            for (op, a, b, cw, e, f, x) in rows
        ],
    }
    out_path.write_text(json.dumps(doc, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")
    print(f"wrote {out_path}: {len(rows)} rows digest {doc['digest']}")
    return 0


def load_rows(path: Path):
    doc = json.loads(path.read_text(encoding="utf-8"))
    rows = [
        (r["op"], r["a"], r["b"], r["cw"], r["expect"], r["flags"], r["extra"])
        for r in doc["rows"]
    ]
    return doc, rows


def verify(path: Path) -> int:
    doc, rows = load_rows(path)
    assert doc.get("schema") == SCHEMA, "schema mismatch"
    assert len(rows) == doc["count"], "count mismatch"
    assert table_digest(rows) == doc["digest"], "digest mismatch"

    one, two, three = VAL["one"], VAL["two"], VAL["three"]
    qnan, snan, unnorm = VAL["qnan"], VAL["snan"], VAL["unnorm"]
    den = VAL["den"]
    # ---- 比较锚点 ----
    assert compare(two, one, "fcom") == REL_GT                 # 2 > 1 → 全 0
    assert compare(one, two, "fcom") == REL_LT                 # 1 < 2 → C0
    assert compare(one, one, "fcom") == REL_EQ                 # 1 == 1 → C3
    assert compare(qnan, one, "fcom") == UNORD | IE            # FCOM QNaN → IE
    assert compare(qnan, one, "fucom") == UNORD                # FUCOM QNaN 静默
    assert compare(snan, one, "fucom") == UNORD | IE           # FUCOM SNaN → IE
    assert compare(unnorm, one, "fucom") == UNORD | IE         # unnormal → 无序 + IE
    assert compare(den, one, "fcom") == REL_LT | DE            # 次正规 → DE
    assert compare(VAL["pz"], VAL["nz"], "fcom") == REL_EQ     # ±0 相等
    # ---- FTST / FXAM 锚点 ----
    assert ftst(VAL["pz"]) == REL_EQ                           # +0 == +0
    assert ftst(VAL["nz"]) == REL_EQ                           # -0 == +0
    assert ftst(one) == REL_GT
    assert ftst(qnan) == UNORD | IE
    assert fxam(one) == C2                                     # 正规（正）
    assert fxam(VAL["none"]) == C2 | C1                        # 正规（负）
    assert fxam(den) == C3 | C2                                # 次正规 0110
    assert fxam(VAL["pz"]) == C3                               # 零 0100
    assert fxam(VAL["pinf"]) == C2 | C0                        # 无穷 0011
    assert fxam(qnan) == C0                                    # NaN 0001
    assert fxam(unnorm) == 0                                   # 不支持 0000
    assert fxam(VAL["nunnorm"]) == C1                          # 负的不支持仅 C1
    assert FXAM_EMPTY == C3 | C0                               # 空栈 0101
    # ---- FCOMI 锚点 ----
    assert comi(one, two, "fcomi") == (CF, 0)                  # 小于 CF
    assert comi(one, one, "fcomi") == (ZF, 0)                  # 等于 ZF
    assert comi(two, one, "fcomi") == (0, 0)                   # 大于全 0
    assert comi(qnan, one, "fcomi") == (CF | PF | ZF, IE)      # FCOMI QNaN → IE
    assert comi(qnan, one, "fucomi") == (CF | PF | ZF, 0)      # FUCOMI QNaN 静默
    assert comi(den, one, "fcomi") == (CF, DE)                 # 次正规 → DE
    # ---- FILD / FIST / FISTTP 锚点 ----
    assert fild(0) == pack80(0, 0, 0)
    assert fild(-1) == 0xBFFF8000000000000000                  # -1.0
    assert fild(1) == 0x3FFF8000000000000000                   # +1.0
    assert fild(-32768) == 0xC00E8000000000000000              # -2^15
    assert fild(9223372036854775807) == 0x403DFFFFFFFFFFFFFFFE  # 2^63-1
    assert fist(enc80(Fraction("2.5")), 32, DEFAULT_CW) == (2, PE)
    assert fist(enc80(Fraction("3.5")), 32, DEFAULT_CW) == (4, PE | C1)
    assert fist(enc80(Fraction("2.5")), 32, DEFAULT_CW | (2 << 10)) == (3, PE | C1)
    assert fist(enc80(Fraction("2.5")), 32, DEFAULT_CW | (1 << 10)) == (2, PE)
    assert fist(enc80(Fraction("-2.5")), 32, DEFAULT_CW | (1 << 10)) == (0xFFFFFFFD, PE | C1)
    assert fist(encode327676(), 16, DEFAULT_CW) == (0x8000, IE)  # 32767.6 RNE → 越界 IE
    assert fist(encode327676(), 16, DEFAULT_CW | (1 << 10)) == (32767, PE)
    assert fist(qnan, 32, DEFAULT_CW) == (0x80000000, IE)
    assert fist(den, 32, DEFAULT_CW) == (0, PE)
    assert fist(enc80(Fraction("2.5")), 32, DEFAULT_CW, trunc=True) == (2, PE)
    assert fist(VAL["three"], 32, DEFAULT_CW | (2 << 10)) == (3, 0)  # FISTTP 忽略 RC 但 3 精确
    assert fist(VAL["third"], 32, DEFAULT_CW, trunc=True) == (0, PE)
    print(f"verify ok: {len(rows)} rows digest {doc['digest']}")
    return 0


def encode327676() -> int:
    return enc80(Fraction("32767.6"))


# ---------------------------------------------------------------- 真机探针

PROBE_C = r"""
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <stdlib.h>

static uint8_t A[16] __attribute__((aligned(16)));
static uint8_t B[16] __attribute__((aligned(16)));
static uint8_t OUT[16] __attribute__((aligned(16)));
static uint8_t MEM[16] __attribute__((aligned(16)));
static uint16_t SW, CW;

static void put(uint8_t *d, const char *hex, int n) {
  memset(d, 0, 16);
  for (int i = 0; i < n * 2; i++) { unsigned v; sscanf(hex + i * 2, "%2x", &v); d[n - 1 - i] = (uint8_t)v; }
}
static void show80(const void *p) { const uint8_t *s = p; for (int i = 9; i >= 0; i--) printf("%02x", s[i]); }
static void start(uint16_t cw) {
  memset(A, 0, 16); memset(B, 0, 16); memset(OUT, 0, 16); memset(MEM, 0, 16);
  CW = cw;
  __asm__ volatile("fninit");
  __asm__ volatile("fldcw %0" :: "m"(CW));
}
int main(void) {
  char op[16], sa[40], sb[40], sx[16];
  unsigned cw;
  while (scanf("%15s %39s %39s %x %15s", op, sa, sb, &cw, sx) == 5) {
    start((uint16_t)cw);
    if (!strcmp(op, "fcom") || !strcmp(op, "fucom") ||
        !strcmp(op, "fcomi") || !strcmp(op, "fucomi") ||
        !strcmp(op, "fcomip") || !strcmp(op, "fucomip")) {
      put(B, sb, 10);
      __asm__ volatile("fldt %0" :: "m"(*(long double *)B));
      put(A, sa, 10);
      __asm__ volatile("fldt %0" :: "m"(*(long double *)A));
      uint64_t fl = 0;
      if (!strcmp(op, "fcom")) __asm__ volatile(".byte 0xD8,0xD1");
      else if (!strcmp(op, "fucom")) __asm__ volatile(".byte 0xDD,0xE1");
      else if (!strcmp(op, "fcomi")) __asm__ volatile(".byte 0xDB,0xF1\npushfq\npopq %0" : "=r"(fl));
      else if (!strcmp(op, "fucomi")) __asm__ volatile(".byte 0xDB,0xE9\npushfq\npopq %0" : "=r"(fl));
      else if (!strcmp(op, "fcomip")) __asm__ volatile(".byte 0xDF,0xF1\npushfq\npopq %0" : "=r"(fl));
      else __asm__ volatile(".byte 0xDF,0xE9\npushfq\npopq %0" : "=r"(fl));
      __asm__ volatile("fnstsw %0" : "=m"(SW));
      if (!strcmp(op, "fcom") || !strcmp(op, "fucom"))
        printf("- %04x -\n", (unsigned)(SW & 0x47FF));
      else
        printf("%03x %04x -\n", (unsigned)(fl & 0x8D5), (unsigned)(SW & 0x47FF));
    } else if (!strcmp(op, "ftst") || !strcmp(op, "fxam")) {
      if (strcmp(sa, "-")) {
        put(A, sa, 10);
        __asm__ volatile("fldt %0" :: "m"(*(long double *)A));
      }
      if (!strcmp(op, "ftst")) __asm__ volatile(".byte 0xD9,0xE4");
      else __asm__ volatile(".byte 0xD9,0xE5");
      __asm__ volatile("fnstsw %0" : "=m"(SW));
      printf("- %04x -\n", (unsigned)(SW & 0x47FF));
    } else if (!strncmp(op, "fild", 4)) {
      int bits = atoi(op + 4);
      if (bits == 16) {
        put(MEM, sa, 2);
        __asm__ volatile("filds %0" :: "m"(*(int16_t *)MEM));
      } else if (bits == 32) {
        put(MEM, sa, 4);
        __asm__ volatile("fildl %0" :: "m"(*(int32_t *)MEM));
      } else {
        put(MEM, sa, 8);
        __asm__ volatile("fildll %0" :: "m"(*(int64_t *)MEM));
      }
      __asm__ volatile("fnstsw %0" : "=m"(SW));
      __asm__ volatile("fstpt %0" : "=m"(*(long double *)OUT));
      printf("%04x%016llx %04x -\n", (unsigned)(((uint16_t *)OUT)[4]),
             (unsigned long long)(*(uint64_t *)OUT), (unsigned)(SW & 0x47FF));
    } else if (!strncmp(op, "fist", 4)) {
      put(A, sa, 10);
      __asm__ volatile("fldt %0" :: "m"(*(long double *)A));
      int bits = 0, is_tp = 0, is_p = 0;
      const char *p = op + 4;
      if (!strncmp(p, "tp", 2)) { is_tp = 1; p += 2; }
      else if (*p == 'p') { is_p = 1; p += 1; }
      bits = atoi(p);
      if (bits == 16) {
        int16_t o = 0;
        if (is_tp) __asm__ volatile("fisttps %0" : "=m"(o));
        else if (is_p) __asm__ volatile("fistps %0" : "=m"(o));
        else __asm__ volatile("fists %0" : "=m"(o));
        __asm__ volatile("fnstsw %0" : "=m"(SW));
        printf("%04x %04x -\n", (unsigned)(uint16_t)o, (unsigned)(SW & 0x47FF));
      } else if (bits == 32) {
        int32_t o = 0;
        if (is_tp) __asm__ volatile("fisttpl %0" : "=m"(o));
        else if (is_p) __asm__ volatile("fistpl %0" : "=m"(o));
        else __asm__ volatile("fistl %0" : "=m"(o));
        __asm__ volatile("fnstsw %0" : "=m"(SW));
        printf("%08x %04x -\n", (unsigned)(uint32_t)o, (unsigned)(SW & 0x47FF));
      } else {
        int64_t o = 0;
        if (is_tp) __asm__ volatile("fisttpll %0" : "=m"(o));
        else __asm__ volatile("fistpll %0" : "=m"(o));
        __asm__ volatile("fnstsw %0" : "=m"(SW));
        printf("%016llx %04x -\n", (unsigned long long)(uint64_t)o, (unsigned)(SW & 0x47FF));
      }
    } else if (!strncmp(op, "fcmov", 5)) {
      put(B, sb, 10);
      __asm__ volatile("fldt %0" :: "m"(*(long double *)B));
      put(A, sa, 10);
      __asm__ volatile("fldt %0" :: "m"(*(long double *)A));
      unsigned long long ef = strtoull(sx, NULL, 16);
      if (!strcmp(op, "fcmovb")) { __asm__ volatile("pushq %0\npopfq\n.byte 0xDA,0xC1" :: "r"((uint64_t)ef)); }
      else if (!strcmp(op, "fcmove")) { __asm__ volatile("pushq %0\npopfq\n.byte 0xDA,0xC9" :: "r"((uint64_t)ef)); }
      else if (!strcmp(op, "fcmovbe")) { __asm__ volatile("pushq %0\npopfq\n.byte 0xDA,0xD1" :: "r"((uint64_t)ef)); }
      else if (!strcmp(op, "fcmovu")) { __asm__ volatile("pushq %0\npopfq\n.byte 0xDA,0xD9" :: "r"((uint64_t)ef)); }
      else if (!strcmp(op, "fcmovnb")) { __asm__ volatile("pushq %0\npopfq\n.byte 0xDB,0xC1" :: "r"((uint64_t)ef)); }
      else if (!strcmp(op, "fcmovne")) { __asm__ volatile("pushq %0\npopfq\n.byte 0xDB,0xC9" :: "r"((uint64_t)ef)); }
      else if (!strcmp(op, "fcmovnbe")) { __asm__ volatile("pushq %0\npopfq\n.byte 0xDB,0xD1" :: "r"((uint64_t)ef)); }
      else { __asm__ volatile("pushq %0\npopfq\n.byte 0xDB,0xD9" :: "r"((uint64_t)ef)); }
      __asm__ volatile("fnstsw %0" : "=m"(SW));
      __asm__ volatile("fstpt %0" : "=m"(*(long double *)OUT));
      printf("%04x%016llx %04x %s\n", (unsigned)(((uint16_t *)OUT)[4]),
             (unsigned long long)(*(uint64_t *)OUT), (unsigned)(SW & 0x47FF), sx);
    } else {
      printf("BADOP %s\n", op);
      return 2;
    }
  }
  return 0;
}
"""


def _u80_from_out(p) -> int:
    lo = int.from_bytes(bytes(p[:8]), "little")
    hi = int.from_bytes(bytes(p[8:10]), "little")
    return lo | (hi << 64)


def host_probe(path: Path) -> int:
    doc, rows = load_rows(path)
    with tempfile.TemporaryDirectory() as td:
        src = Path(td) / "probe.c"
        exe = Path(td) / "probe"
        src.write_text(PROBE_C, encoding="utf-8")
        r = subprocess.run(["gcc", "-O0", "-o", str(exe), str(src)], capture_output=True, text=True)
        if r.returncode != 0:
            print(r.stderr[:3000])
            return 1
        inp = "".join(f"{op} {a} {b} {cw} {x}\n" for (op, a, b, cw, _, _, x) in rows)
        r = subprocess.run([str(exe)], input=inp, capture_output=True, text=True)
        if r.returncode != 0:
            print("probe crashed:", r.returncode, r.stderr[:800])
            return 1
        out = r.stdout.splitlines()
    assert len(out) == len(rows), (len(out), len(rows))
    bad = 0
    for (op, a, b, cw, exp, fl, x), line in zip(rows, out):
        f = line.split()
        got_e, got_f, got_x = f[0], f[1], f[2]
        if got_e != exp or got_f != fl or got_x != x:
            bad += 1
            if bad <= 25:
                print(f"MISMATCH {op} a={a} b={b} cw={cw} x={x}: expect {exp}/{fl}/{x} got {got_e}/{got_f}/{got_x}")
    if bad:
        print(f"host probe: {bad}/{len(rows)} mismatches")
        return 1
    print(f"host probe ok: {len(rows)}/{len(rows)} rows match real x87")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--gen", metavar="OUT")
    ap.add_argument("--verify", metavar="JSON")
    ap.add_argument("--host-probe", metavar="JSON")
    args = ap.parse_args()
    if args.gen:
        return gen(Path(args.gen))
    if args.verify:
        return verify(Path(args.verify))
    if args.host_probe:
        return host_probe(Path(args.host_probe))
    ap.print_help()
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
