#!/usr/bin/env python3
"""PANOPT FMA3 期望值表生成器（0.57.0 起，PANOPT-FVECT3）。

定位与红线（与 float_vectors.py / float_vectors_ext.py 一致）：
- 离线工具，不进 Cargo workspace，不被 cargo test 依赖；产物是纯数据 JSON。
- 零外部 Python 依赖（只用标准库 fractions/json/struct/hashlib/argparse）。

为什么需要 FVECT3：
- 0.57.0 落地 FMA3（128 位 XMM 形态：VFMADD/VFMSUB/VFNMADD/VFNMSUB 的 132/213/231
  × SS/SD/PS/PD）。**Unicorn 2.1.4 不支持 VEX FMA（UC_ERR_INSN_INVALID）**，不能当
  差分真后端（ADR 0056 / 0057 已登记）。
- 所以期望值来自**双源独立复算**：
  - 源 1：本脚本的 Python 精确有理数实现（fractions.Fraction，按 IEEE-754 单舍入 RNE
    + Intel SDM 的 FMA NaN 传播规则逐位计算，输出位模式）；
  - 源 2：宿主 libm 的 `fma`/`fmaf`（glibc，x86-64 上由硬件 FMA 或 IEEE 实现）交叉验证，
    只做验证，不作为期望值来源（libm 的 NaN 选择与 Intel 不同）。

语义口径（0.57.0 真机/汇编器确认，见 ADR 0057）：
- 132：dst ← dst × rm + vvvv；213：dst ← vvvv × dst + rm；231：dst ← vvvv × rm + dst；
  其中「大操作数顺序」是 (a, b, c) 满足 a×b + c（VFNMADD = -(a×b)+c；VFNMSUB = -(a×b)-c）。
- NaN 传播（0.58.0 REG-015 修正）：按语义操作数 (a,b,c) 顺序取第一个 NaN 并 quiet 化
  （132 = dst→rm→vvvv、213 = vvvv→dst→rm、231 = vvvv→rm→dst）；Rust 端先把
  (dst,rm,vvvv) 映射进 (a,b,c) 再调用本脚本的 ref_fma，本表行也按 (a,b,c) 给出位模式。
- 0.58.0 REG-016 修正：0×inf、inf−inf 等无效运算返回 x86 indefinite（负 QNaN：
  f32 0xffc00000 / f64 0xfff8000000000000），不再返回正 QNaN。

用法：
  python3 differential/float_vectors_fma.py --gen differential/float_vectors_fma.json
  python3 differential/float_vectors_fma.py --verify differential/float_vectors_fma.json
  python3 differential/float_vectors_fma.py --host-probe differential/float_vectors_fma.json
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import struct
import sys
from fractions import Fraction
from pathlib import Path

SCHEMA = "PANOPT-FVECT3"
VERSION = "0.58.0"

# 边界输入（覆盖 ±0 / ±1 / 2 / 3 / 0.5 / ±inf / QNaN / SNaN / 极值 / 次正规）
F32 = {
    "+0": 0x00000000,
    "-0": 0x80000000,
    "1": 0x3F800000,
    "-1": 0xBF800000,
    "2": 0x40000000,
    "3": 0x40400000,
    "0.5": 0x3F000000,
    "inf": 0x7F800000,
    "-inf": 0xFF800000,
    "qnan1": 0x7FC00001,
    "qnan2": 0x7FC00002,
    "snan1": 0x7F800001,
    "snan2": 0x7F800002,
    "max": 0x7F7FFFFF,
    "-max": 0xFF7FFFFF,
    "min_sub": 0x00000001,
    "min_norm": 0x00800000,
}
F64 = {
    "+0": 0x0000000000000000,
    "-0": 0x8000000000000000,
    "1": 0x3FF0000000000000,
    "-1": 0xBFF0000000000000,
    "2": 0x4000000000000000,
    "3": 0x4008000000000000,
    "0.5": 0x3FE0000000000000,
    "inf": 0x7FF0000000000000,
    "-inf": 0xFFF0000000000000,
    "qnan1": 0x7FF8000000000001,
    "qnan2": 0x7FF8000000000002,
    "snan1": 0x7FF0000000000001,
    "snan2": 0x7FF0000000000002,
    "max": 0x7FEFFFFFFFFFFFFF,
    "-max": 0xFFEFFFFFFFFFFFFF,
    "min_sub": 0x0000000000000001,
    "min_norm": 0x0010000000000000,
}


def fnv1a(data: bytes) -> int:
    h = 0xCBF29CE484222325
    for b in data:
        h ^= b
        h = (h * 0x100000001B3) & 0xFFFFFFFFFFFFFFFF
    return h


def _decode(bits: int, ebits: int, mbits: int):
    sign = (bits >> (ebits + mbits)) & 1
    exp = (bits >> mbits) & ((1 << ebits) - 1)
    man = bits & ((1 << mbits) - 1)
    return sign, exp, man


def _is_nan(e: int, m: int, ebits: int) -> bool:
    return e == (1 << ebits) - 1 and m != 0


def _is_inf(e: int, ebits: int) -> bool:
    return e == (1 << ebits) - 1


def _is_zero(e: int, m: int) -> bool:
    return e == 0 and m == 0


def _round_frac_to_bits(fr: Fraction, neg: bool, ebits: int, mbits: int) -> int:
    """把精确有理数 fr ≥ 0 按 RNE 舍入为 ebits/mbits 格式的位模式。"""
    maxexp = (1 << ebits) - 1
    bias = (1 << (ebits - 1)) - 1
    if fr == 0:
        return (neg << (ebits + mbits))
    # 找最高位位置 e 使 2^e <= fr < 2^(e+1)
    num, den = fr.numerator, fr.denominator
    e = num.bit_length() - den.bit_length()
    if e >= 0:
        if Fraction(1 << e) > fr:
            e -= 1
        if Fraction(1 << (e + 1)) <= fr:
            e += 1
    else:
        if Fraction(1, 1 << (-e)) > fr:
            e -= 1
        if Fraction(1, 1 << (-(e + 1))) <= fr:
            e += 1
    if e < 1 - bias:
        # 次正规：量化到 2^(1-bias-mbits)
        q = fr / (Fraction(1, 1 << (bias + mbits - 1)))
        m = _round_half_even(q)
        if m >= (1 << mbits):
            # 进位成最小正规
            return (neg << (ebits + mbits)) | (1 << mbits)
        return (neg << (ebits + mbits)) | m
    # 正规：保留 mbits+1 位有效数字
    shift = e - mbits
    if shift >= 0:
        q = fr / (Fraction(1 << shift))
    else:
        q = fr / Fraction(1, 1 << (-shift))
    m = _round_half_even(q)
    if m >= (1 << (mbits + 1)):
        m >>= 1
        e += 1
    if e > bias:
        return (neg << (ebits + mbits)) | (maxexp << mbits)
    return (neg << (ebits + mbits)) | ((e + bias) << mbits) | (m & ((1 << mbits) - 1))


def _round_half_even(q: Fraction) -> int:
    n, d = q.numerator, q.denominator
    a, r = divmod(n, d)
    twice = 2 * r
    if twice > d:
        return a + 1
    if twice < d:
        return a
    return a if (a & 1) == 0 else a + 1


def ref_fma(abits: int, bbits: int, cbits: int, ebits: int, mbits: int) -> int:
    """独立复算：a×b + c，单舍入（RNE），NaN 传播按「源1→源2→源3」的第一个 NaN → quiet。

    这里源顺序约定为 (a, b, c)，测试驱动 Rust 时把 (dst, vvvv, rm) 按该顺序传入。
    """
    sa, ea, ma = _decode(abits, ebits, mbits)
    sb, eb, mb = _decode(bbits, ebits, mbits)
    sc, ec, mc = _decode(cbits, ebits, mbits)
    maxexp = (1 << ebits) - 1
    sbit = 1 << (ebits + mbits)
    qbit = 1 << (mbits - 1)
    bias = (1 << (ebits - 1)) - 1
    # NaN: 按 a→b→c 第一个，quiet 化（保留 payload）
    for s, e, m in ((sa, ea, ma), (sb, eb, mb), (sc, ec, mc)):
        if _is_nan(e, m, ebits):
            return (s << (ebits + mbits)) | (maxexp << mbits) | qbit | (m & (qbit - 1)) | (m & (qbit) if False else 0)
    az = _is_zero(ea, ma)
    ai = _is_inf(ea, ebits)
    bz = _is_zero(eb, mb)
    bi = _is_inf(eb, ebits)
    cz = _is_zero(ec, mc)
    ci = _is_inf(ec, ebits)
    psign = sa ^ sb
    # 0 × inf / inf - inf → invalid → x86 indefinite（负 QNaN，0.58.0 REG-016 修正）
    neg_indef = (1 << (ebits + mbits)) | (maxexp << mbits) | qbit
    if (az and bi) or (ai and bz):
        return neg_indef
    if ai or bi:
        if ci and sc != psign:
            return neg_indef  # inf - inf
        return (psign << (ebits + mbits)) | (maxexp << mbits)
    if ci:
        return (sc << (ebits + mbits)) | (maxexp << mbits)
    if az or bz:
        if cz:
            return (psign & sc) << (ebits + mbits)
        return cbits
    # 有限非零
    def eff(e: int, m: int):
        if e == 0:
            return Fraction(m), 1 - bias - mbits
        return Fraction(m | (1 << mbits)), e - bias - mbits

    fa, pa = eff(ea, ma)
    fb, pb = eff(eb, mb)
    fc, pc = eff(ec, mc)
    # 乘积：fa*fb 以 2^(pa+pb) 为因子；c 以 2^pc 为因子
    # 用 Fraction 精确表示：fa*2^pa * fb*2^pb
    prod = fa * fb
    pe = pa + pb
    vp = prod * Fraction(2) ** pe
    vc = fc * Fraction(2) ** pc
    if psign:
        vp = -vp
    if sc:
        vc = -vc
    total = vp + vc
    if total == 0:
        return 0  # RNE 精确抵消 → +0
    neg = total < 0
    return _round_frac_to_bits(abs(total), neg, ebits, mbits)


def build_rows():
    rows = []

    def add(op, a, b, c):
        ebits, mbits = (11, 52) if op.startswith("f64") else (8, 23)
        e = ref_fma(a, b, c, ebits, mbits)
        w = 16 if ebits == 11 else 8
        rows.append(
            {
                "op": op,
                "a": f"{a:0{w}x}",
                "b": f"{b:0{w}x}",
                "c": f"{c:0{w}x}",
                "expect": f"{e:0{w}x}",
            }
        )

    # f64 全组合（17^3 = 4913 条）× f32（17^3 = 4913 条）→ 9826 条
    # 为控制体积，取精选子集：
    # - 全边界三元组里只取「a,b ∈ 16 个边界, c ∈ 8 个精选边界」→ 17*17*8 = 2312（每精度）
    c_sel64 = ["+0", "-0", "1", "-1", "2", "0.5", "max", "min_sub"]
    c_sel32 = ["+0", "-0", "1", "-1", "2", "0.5", "max", "min_sub"]
    for (name, A), (bname, B), (cname, C) in [
        (("f64", F64), ("f64b", F64), ("f64c", F64))
    ]:
        pass
    for k1, v1 in F64.items():
        for k2, v2 in F64.items():
            for k3 in c_sel64:
                add("f64_fma", v1, v2, F64[k3])
    for k1, v1 in F32.items():
        for k2, v2 in F32.items():
            for k3 in c_sel32:
                add("f32_fma", v1, v2, F32[k3])
    return rows


def build_probe_rows():
    """--host-probe 子集：只取 a,b 有限、c 有限、非 NaN 的行（libm 一致）。"""
    rows = []
    for k1, v1 in F64.items():
        if k1.startswith(("q", "s")):
            continue
        for k2, v2 in F64.items():
            if k2.startswith(("q", "s")):
                continue
            for k3 in ["+0", "1", "-1", "2", "0.5", "max", "min_sub", "-0"]:
                rows.append(("f64", v1, v2, F64[k3]))
    for k1, v1 in F32.items():
        if k1.startswith(("q", "s")):
            continue
        for k2, v2 in F32.items():
            if k2.startswith(("q", "s")):
                continue
            for k3 in ["+0", "1", "-1", "2", "0.5", "max", "min_sub", "-0"]:
                rows.append(("f32", v1, v2, F32[k3]))
    return rows


def canonical(rows) -> str:
    out = []
    for r in rows:
        out.append(f"{r['op']}|{r['a']}|{r['b']}|{r['c']}|{r['expect']}\n")
    return "".join(out)


def table_digest(rows) -> str:
    return f"0x{fnv1a(canonical(rows).encode()) :016x}"


def gen(out_path: Path) -> int:
    rows = build_rows()
    doc = {
        "schema": SCHEMA,
        "version": VERSION,
        "count": len(rows),
        "digest": table_digest(rows),
        "format": "op|a|b|c|expect (RNE, 单舍入; NaN: 源1→源2→源3 第一个 → quiet)",
        "rows": rows,
    }
    out_path.write_text(json.dumps(doc, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")
    print(f"wrote {out_path}: {len(rows)} rows digest {doc['digest']}")
    return 0


def load(path: Path):
    doc = json.loads(path.read_text(encoding="utf-8"))
    rows = doc["rows"]
    return doc, rows


def verify(path: Path) -> int:
    doc, rows = load(path)
    assert doc.get("schema") == SCHEMA, "schema mismatch"
    assert len(rows) == doc["count"], "count mismatch"
    assert table_digest(rows) == doc["digest"], "digest mismatch"
    # 自检：边界规则在册
    canon = canonical(rows)
    for needle in [
        "f64_fma|3ff0000000000000|3ff0000000000000|3ff0000000000000|4000000000000000",  # 1*1+1=2
        "f32_fma|3f800000|3f800000|00000000|3f800000",  # 1*1+0=1
    ]:
        assert needle in canon, f"missing {needle}"
    print(f"verify ok: {len(rows)} rows digest {doc['digest']}")
    return 0


def host_probe(path: Path) -> int:
    """用宿主 libm 的 fma/fmaf 交叉验证（只覆盖非 NaN 子集）。"""
    import ctypes

    libm = ctypes.CDLL("libm.so.6")
    libm.fma.restype = ctypes.c_double
    libm.fma.argtypes = [ctypes.c_double] * 3
    libm.fmaf.restype = ctypes.c_float
    libm.fmaf.argtypes = [ctypes.c_float] * 3
    doc, rows = load(path)
    bad = 0
    checked = 0
    for r in rows:
        w = 16 if r["op"].startswith("f64") else 8
        a = int(r["a"], 16)
        b = int(r["b"], 16)
        c = int(r["c"], 16)
        exp = int(r["expect"], 16)

        def isnan_bits(x, ebits, mbits):
            e = (x >> mbits) & ((1 << ebits) - 1)
            m = x & ((1 << mbits) - 1)
            return e == (1 << ebits) - 1 and m != 0

        if r["op"].startswith("f64"):
            fa = struct.unpack("<d", struct.pack("<Q", a))[0]
            fb = struct.unpack("<d", struct.pack("<Q", b))[0]
            fc = struct.unpack("<d", struct.pack("<Q", c))[0]
            if any(map(math.isnan, (fa, fb, fc))):
                continue
            got = libm.fma(fa, fb, fc)
            if math.isnan(got):
                continue
            gb = struct.unpack("<Q", struct.pack("<d", got))[0]
        else:
            fa = struct.unpack("<f", struct.pack("<I", a))[0]
            fb = struct.unpack("<f", struct.pack("<I", b))[0]
            fc = struct.unpack("<f", struct.pack("<I", c))[0]
            if any(map(math.isnan, (fa, fb, fc))):
                continue
            got = libm.fmaf(fa, fb, fc)
            if math.isnan(got):
                continue
            gb = struct.unpack("<I", struct.pack("<f", got))[0]
        checked += 1
        if gb != exp:
            bad += 1
            if bad < 10:
                print(f"MISMATCH {r['op']} a={r['a']} b={r['b']} c={r['c']} expect={r['expect']} libm={gb:0{w}x}")
    print(f"host-probe: checked {checked} bad {bad}")
    return 0 if bad == 0 else 1


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--gen", metavar="PATH")
    ap.add_argument("--verify", metavar="PATH")
    ap.add_argument("--host-probe", metavar="PATH")
    a = ap.parse_args()
    if a.gen:
        return gen(Path(a.gen))
    if a.verify:
        return verify(Path(a.verify))
    if a.host_probe:
        return host_probe(Path(a.host_probe))
    ap.print_help()
    return 0


if __name__ == "__main__":
    sys.exit(main())
