#!/usr/bin/env python3
"""PANOPT EVEX/AVX-512 128/256 位打包浮点算术期望值表（0.72.0 起，PANOPT-FVECT17）。

定位与红线（与 float_vectors_avx2_minmax.py 一致）：
- 离线工具，不进 Cargo workspace，不被 cargo test 依赖；产物是纯数据 JSON。
- 零外部 Python 依赖（仅标准库）。
- 期望值由**独立 Python 精确有理数语义模型**（Fraction + IEEE-754 RNE 收口）产生，
  再由 `--host-probe` 在真 CPU 上以**精确 EVEX 编码字节**（独立 .s 编写的 mmap
  执行器，逐行传 reg/src 与 64 字节内存源）逐行比对 256 位目的/源向量、64 字节
  内存与 EFLAGS。
- 编码表由 GNU as 反汇编核对，语义按真机黑盒标定（见 ADR 0072）：
  * EVEX.128/256，map=0F（P0=0xF1）、无寄存器扩展、V'=1、z=0、b=0、aaa=0；
  * P1=(W<<7)|((vvvv^0xF)<<3)|(1<<2)|pp；PS: pp=0,W=0；PD: pp=1,W=1；
  * P2=(L'L<<5)|(1<<3)；L'L=00（128 位）/01（256 位）；
  * 双源 6 个 opcode（EVEX.vvvv=1 选 ymm1 为第一源，ModRM.rm 为第二源）：
    58 VADDPS/PD、5C VSUBPS/PD、59 VMULPS/PD、5E VDIVPS/PD、
    5D VMINPS/PD、5F VMAXPS/PD；共 12 形态 × L=0/1 = 24 个形态；
  * L=0 写 XMM 并清零 YMM 高半；源向量与内存源均不修改，所有形态均不写 EFLAGS；
  * pp/W 错配、z=1 且 aaa=0、P1 bit2=0、L'L=11 在真机 #UD；
    L'L=10（512 位）、aaa≠0（写掩码）、b=1（广播）、pp=2/3（标量）为真机合法但
    超出本阶段子集，解释器显式 Fault + unsupported_opcodes 留痕。

行格式：`op|l|kind|reg|src|mem|expect|flags`
- `reg`/`src`/`expect` 为 256 位十六进制；`mem` 为 64 字节内存源（128 hex，小端整数）；
  `kind` 为 `reg`（寄存器源）/ `mem`（内存源）；`flags` 恒为 `-`。
- `reg` 既是目的初值也是 EVEX.vvvv 第一源（ymm1），`src`/`mem` 为第二源。

用法：
  python3 differential/float_vectors_avx512_fp_arith.py --gen differential/float_vectors_avx512_fp_arith.json
  python3 differential/float_vectors_avx512_fp_arith.py --verify differential/float_vectors_avx512_fp_arith.json
  python3 differential/float_vectors_avx512_fp_arith.py --host-probe differential/float_vectors_avx512_fp_arith.json
"""

from __future__ import annotations

import argparse
import json
import random
import subprocess
import sys
import tempfile
from fractions import Fraction
from pathlib import Path

SCHEMA = "PANOPT-FVECT17"
VERSION = "0.72.0"

FNV_BASIS = 0xCBF29CE484222325
FNV_PRIME = 0x100000001B3
MEM_BYTES = 64

# 变体名 -> (opcode, L, lane_bits, kind)  kind: 0=ADD 1=SUB 2=MUL 3=DIV 4=MIN 5=MAX
VARIANT_INFO = {
    "vaddps_l0":  (0x58, 0, 32, 0),
    "vaddps_l1":  (0x58, 1, 32, 0),
    "vaddpd_l0":  (0x58, 0, 64, 0),
    "vaddpd_l1":  (0x58, 1, 64, 0),
    "vsubps_l0":  (0x5C, 0, 32, 1),
    "vsubps_l1":  (0x5C, 1, 32, 1),
    "vsubpd_l0":  (0x5C, 0, 64, 1),
    "vsubpd_l1":  (0x5C, 1, 64, 1),
    "vmulps_l0":  (0x59, 0, 32, 2),
    "vmulps_l1":  (0x59, 1, 32, 2),
    "vmulpd_l0":  (0x59, 0, 64, 2),
    "vmulpd_l1":  (0x59, 1, 64, 2),
    "vdivps_l0":  (0x5E, 0, 32, 3),
    "vdivps_l1":  (0x5E, 1, 32, 3),
    "vdivpd_l0":  (0x5E, 0, 64, 3),
    "vdivpd_l1":  (0x5E, 1, 64, 3),
    "vminps_l0":  (0x5D, 0, 32, 4),
    "vminps_l1":  (0x5D, 1, 32, 4),
    "vminpd_l0":  (0x5D, 0, 64, 4),
    "vminpd_l1":  (0x5D, 1, 64, 4),
    "vmaxps_l0":  (0x5F, 0, 32, 5),
    "vmaxps_l1":  (0x5F, 1, 32, 5),
    "vmaxpd_l0":  (0x5F, 0, 64, 5),
    "vmaxpd_l1":  (0x5F, 1, 64, 5),
}

VARIANTS = list(VARIANT_INFO)
ROWS_PER_VARIANT = 24


def fnv1a(data: bytes) -> int:
    h = FNV_BASIS
    for b in data:
        h ^= b
        h = (h * FNV_PRIME) & 0xFFFFFFFFFFFFFFFF
    return h


def canonical(rows: list[dict[str, str]]) -> str:
    return "".join(
        "|".join(r[k] for k in ("op", "l", "kind", "reg", "src", "mem", "expect", "flags")) + "\n"
        for r in rows
    )


# ---------------------------------------------------------------- 编码（GNU as 核对）

def encode_row(op: str, kind: str) -> bytes:
    """精确 EVEX 编码：dst=xmm0/ymm0；双源 vvvv=1（ymm1）；modrm=3 rm=2 或 [rsi]。"""
    code, l, bits, _ = VARIANT_INFO[op]
    p0 = 0xF1
    w = 0 if bits == 32 else 1
    pp = 0 if bits == 32 else 1
    p1 = (w << 7) | ((1 ^ 0xF) << 3) | (1 << 2) | pp
    p2 = (l << 5) | (1 << 3)
    modrm = 0xC2 if kind == "reg" else 0x06
    return bytes([0x62, p0, p1, p2, code, modrm])


# ---------------------------------------------------------------- 独立精确语义模型

def _params(bits: int) -> tuple[int, int, int, int, int]:
    mant = 23 if bits == 32 else 52
    exp_bits = 8 if bits == 32 else 11
    bias = 127 if bits == 32 else 1023
    return mant, exp_bits, bias, (1 << exp_bits) - 1, bias


def _is_nan(bits: int, v: int) -> bool:
    mant, _, _, emax, _ = _params(bits)
    return ((v >> mant) & (1 << (bits - mant - 1)) - 1) == ((1 << (bits - mant - 1)) - 1) and (v & ((1 << mant) - 1)) != 0


def _is_inf(bits: int, v: int) -> bool:
    mant, _, _, emax, _ = _params(bits)
    return ((v >> mant) & emax) == emax and (v & ((1 << mant) - 1)) == 0


def _quiet(bits: int, v: int) -> int:
    return v | (1 << (22 if bits == 32 else 51))


def _decode(bits: int, v: int) -> Fraction | None:
    """把有限的 IEEE-754 位模式精确解码为 Fraction（NaN/Inf 返回 None）。"""
    mant, _, _, emax, bias = _params(bits)
    exp = (v >> mant) & emax
    frac = v & ((1 << mant) - 1)
    if exp == emax:
        return None
    sign = -1 if (v >> (bits - 1)) & 1 else 1
    if exp == 0:
        m, e = frac, 1 - bias - mant
    else:
        m, e = (1 << mant) | frac, exp - bias - mant
    return sign * Fraction(m) * (Fraction(2) ** e)


def _round_nearest_even(x: Fraction) -> int:
    """把非负 Fraction 舍入到整数（RNE，0.5 向偶数）。"""
    n, d = x.numerator, x.denominator
    q, r = divmod(n, d)
    if r * 2 > d or (r * 2 == d and q & 1):
        q += 1
    return q


def _encode(bits: int, sign: int, v: Fraction) -> int:
    """把非负 Fraction 精确舍入到 IEEE-754 RNE 位模式（含次正规、溢出到无穷）。"""
    mant, exp_bits, bias, emax, _ = _params(bits)
    sign_bit = (1 if sign < 0 else 0) << (bits - 1)
    inf_bits = emax << mant
    if v == 0:
        return sign_bit
    p = mant + 1
    emin = 1 - bias
    e = v.numerator.bit_length() - v.denominator.bit_length()
    while Fraction(2) ** e > v:
        e -= 1
    while Fraction(2) ** (e + 1) <= v:
        e += 1
    if e < emin:
        q_exp = emin - mant
        m = _round_nearest_even(v / (Fraction(2) ** q_exp))
        if m >= (1 << mant):
            return sign_bit | (1 << mant)
        return sign_bit | m
    q_exp = e - mant
    m = _round_nearest_even(v / (Fraction(2) ** q_exp))
    if m == (1 << p):
        m >>= 1
        e += 1
    if e > bias:
        return sign_bit | inf_bits
    return sign_bit | ((e + bias) << mant) | (m - (1 << (p - 1)))


def ref_lane(bits: int, kind: int, a: int, b: int) -> int:
    """单 lane 精确 IEEE-754 语义（含 NaN 传播、±0 符号与 x86 indefinite）。"""
    indefinite = 0xFFC0_0000 if bits == 32 else 0xFFF8_0000_0000_0000
    quiet_bit = 1 << (23 if bits == 32 else 51)
    if kind in (4, 5):
        if _is_nan(bits, a) or _is_nan(bits, b):
            return b
        sign_mask = 0x7FFF_FFFF if bits == 32 else 0x7FFF_FFFF_FFFF_FFFF
        if (a & sign_mask) == 0 and (b & sign_mask) == 0:
            return b
        fa, fb = _decode(bits, a), _decode(bits, b)
        if fa is None or fb is None:
            return b
        pick_a = (fa < fb) if kind == 4 else (fa > fb)
        return a if pick_a else b
    if _is_nan(bits, a):
        return _quiet(bits, a)
    if _is_nan(bits, b):
        return _quiet(bits, b)
    sa = -1 if (a >> (bits - 1)) & 1 else 1
    sb = -1 if (b >> (bits - 1)) & 1 else 1
    fa, fb = _decode(bits, a), _decode(bits, b)
    if kind == 0:  # ADD
        if fa == 0 and fb == 0:
            return (0 if sa != sb else (1 << (bits - 1))) if sa == -1 else 0
        if fa is None or fb is None:
            return indefinite
        return _encode(bits, -1 if fa + fb < 0 else 1, abs(fa + fb))
    if kind == 1:  # SUB
        if fa == 0 and fb == 0:
            # x - y = x + (-y)：仅 (-0) - (+0) 得 -0，其余得 +0
            return (1 << (bits - 1)) if (sa == -1 and sb == 1) else 0
        if fa is None or fb is None:
            return indefinite
        r = fa - fb
        return _encode(bits, -1 if r < 0 else 1, abs(r))
    mant, _, _, emax, _ = _params(bits)
    inf_bits = emax << mant
    if kind == 2:  # MUL
        sign = -1 if sa * sb < 0 else 1
        if (fa == 0 and fb is None) or (fb == 0 and fa is None):
            return indefinite
        if fa is None or fb is None:
            return sign_bit_zero(bits, sign) | inf_bits
        return _encode(bits, sign, abs(fa * fb))
    # DIV
    sign = -1 if sa * sb < 0 else 1
    if (fa == 0 and fb == 0) or (fa is None and fb is None):
        return indefinite
    if fb == 0:
        return indefinite if fa == 0 else sign_bit_zero(bits, sign) | inf_bits
    if fa is None or fb is None:
        return sign_bit_zero(bits, sign) | inf_bits
    return _encode(bits, sign, abs(fa / fb))


def sign_bit_zero(bits: int, sign: int) -> int:
    return (1 << (bits - 1)) if sign < 0 else 0


def ref_eval(op: str, reg: int, src: int, mem: int, kind: str) -> int:
    """独立 Python 语义模型；reg=第一源(vvvv)，rm 源=src(kind=reg) 或 mem 低 dst_bits(kind=mem)。"""
    code, l, bits, op_kind = VARIANT_INFO[op]
    dst_bits = 128 if l == 0 else 256
    a = reg
    b = src.to_bytes(MEM_BYTES, "little")[:dst_bits // 8] if kind == "reg" else mem.to_bytes(MEM_BYTES, "little")[:dst_bits // 8]
    b = int.from_bytes(b, "little")
    mask = (1 << bits) - 1
    out = 0
    for i in range(dst_bits // bits):
        out |= ref_lane(bits, op_kind, (a >> (i * bits)) & mask, (b >> (i * bits)) & mask) << (i * bits)
    return out


def pattern(idx: int, nbytes: int, bits: int, rng: random.Random) -> bytes:
    """定向 IEEE-754 输入模式：±0、次正规、±1、±max finite、±inf、qNaN/SNaN、随机。"""
    off = 0 if bits == 32 else 51
    inf = 0x7FF << off
    qnan = inf | (1 << (22 if bits == 32 else 51))
    snan = inf | 1
    specials = [
        0x00000000, 0x80000000, 0x00000001, 0x80000001,
        0x000FFFFF if bits == 32 else 0x000FFFFFFFFFFFFF,
        0x00100000 if bits == 32 else 0x0010000000000000,
        0x3F800000 if bits == 32 else 0x3FF0000000000000,
        0xBF800000 if bits == 32 else 0xBFF0000000000000,
        0x7F7FFFFF if bits == 32 else 0x7FEFFFFFFFFFFFFF,
        0xFF7FFFFF if bits == 32 else 0xFFEFFFFFFFFFFFFF,
        inf, inf | (1 << (bits - 1)), qnan, qnan | (1 << (bits - 1)), snan, snan | (1 << (bits - 1)),
        0x40000000 if bits == 32 else 0x4000000000000000,
    ] if bits == 32 else [
        0x0000000000000000, 0x8000000000000000, 0x0000000000000001, 0x8000000000000001,
        0x000FFFFFFFFFFFFF, 0x0010000000000000,
        0x3FF0000000000000, 0xBFF0000000000000,
        0x7FEFFFFFFFFFFFFF, 0xFFEFFFFFFFFFFFFF,
        inf, inf | (1 << (bits - 1)), qnan, qnan | (1 << (bits - 1)), snan, snan | (1 << (bits - 1)),
        0x4000000000000000,
    ]
    lane_bytes = bits // 8
    lanes = nbytes // lane_bytes
    if idx % 12 == 0:
        words = [specials[0]] * lanes
    elif idx % 12 == 1:
        words = [specials[1]] * lanes
    elif idx % 12 == 2:
        words = [specials[10]] * lanes     # +inf
    elif idx % 12 == 3:
        words = [specials[11]] * lanes     # -inf
    elif idx % 12 == 4:
        words = [specials[(j * 3) % len(specials)] for j in range(lanes)]
    elif idx % 12 == 5:
        words = [specials[(j * 7 + 2) % len(specials)] for j in range(lanes)]
    elif idx % 12 == 6:
        words = [specials[2 if j % 2 == 0 else 3] for j in range(lanes)]
    elif idx % 12 == 7:
        words = [specials[6 if j % 2 == 0 else 7] for j in range(lanes)]
    else:
        words = [rng.getrandbits(bits) for _ in range(lanes)]
    return b"".join(w.to_bytes(lane_bytes, "little") for w in words)


def build_rows() -> list[dict[str, str]]:
    rng = random.Random(0x7200_0000_72)
    rows: list[dict[str, str]] = []
    for op in VARIANTS:
        _, l, bits, _ = VARIANT_INFO[op]
        src_bytes = 16 if l == 0 else 32
        for i in range(ROWS_PER_VARIANT):
            kind = "reg" if i < 12 else "mem"
            reg = rng.getrandbits(256)
            src = rng.getrandbits(256)
            mem = rng.getrandbits(MEM_BYTES * 8)
            pa = pattern(i, src_bytes, bits, rng)
            pb = pattern((i + 5) % 12, src_bytes, bits, rng)
            reg = int.from_bytes(pa + reg.to_bytes(MEM_BYTES, "little")[src_bytes:], "little")
            if kind == "reg":
                src = int.from_bytes(pb + src.to_bytes(MEM_BYTES, "little")[src_bytes:], "little")
            else:
                mem = int.from_bytes(pb + mem.to_bytes(MEM_BYTES, "little")[src_bytes:], "little")
            expect = ref_eval(op, reg, src, mem, kind)
            rows.append({
                "op": op,
                "l": str(l),
                "kind": kind,
                "reg": f"{reg:064x}",
                "src": f"{src:064x}",
                "mem": f"{mem:0128x}",
                "expect": f"{expect:064x}",
                "flags": "-",
            })
    return rows


# ---------------------------------------------------------------- 真机精确编码探针

RUNNER_S = r"""
.text
.globl run_code
.type run_code, @function
run_code:
    pushq %rbx
    pushq %r12
    movq %rsi, %r12
    movq %rdx, %rsi
    vzeroupper
    vmovdqu 0(%r12), %ymm0
    vmovdqu 32(%r12), %ymm1
    vmovdqu 64(%r12), %ymm2
    vmovdqu 96(%r12), %ymm3
    pushq 128(%r12)
    popfq
    callq *%rdi
    pushfq
    popq 128(%r12)
    vmovdqu %ymm0, 0(%r12)
    vmovdqu %ymm1, 32(%r12)
    vmovdqu %ymm2, 64(%r12)
    vmovdqu %ymm3, 96(%r12)
    vzeroupper
    popq %r12
    popq %rbx
    ret
.size run_code, .-run_code
"""

PROBE_C = r"""
#include <stdio.h>
#include <stdint.h>
#include <signal.h>
#include <setjmp.h>
#include <sys/mman.h>
extern void run_code(void *code, uint8_t *state, uint8_t *mem);
static sigjmp_buf jb;
static void onill(int s) { (void)s; siglongjmp(jb, 1); }
static void onsegv(int s) { (void)s; siglongjmp(jb, 2); }
int main(void) {
    signal(SIGILL, onill);
    signal(SIGSEGV, onsegv);
    unsigned char *mem = mmap(NULL, 4096, PROT_READ|PROT_WRITE|PROT_EXEC,
                              MAP_PRIVATE|MAP_ANONYMOUS, -1, 0);
    if (mem == MAP_FAILED) return 2;
    /* 数据紧邻 PROT_NONE 守卫页：源读越界即 SIGSEGV */
    uint8_t *arena = mmap(NULL, 8192, PROT_READ|PROT_WRITE,
                          MAP_PRIVATE|MAP_ANONYMOUS, -1, 0);
    if (arena == MAP_FAILED) return 3;
    if (mprotect(arena + 4096, 4096, PROT_NONE) != 0) return 3;
    uint8_t *data = arena + 4096 - 64;
    char line[1024];
    while (fgets(line, sizeof(line), stdin)) {
        size_t n = 0;
        for (char *p = line; *p && *p != '\n'; p += 2) {
            unsigned v;
            if (sscanf(p, "%2x", &v) != 1) return 4;
            mem[n++] = (unsigned char)v;
        }
        mem[n] = 0xC3;
        uint8_t state[136];
        for (int i = 0; i < 136; i++) {
            unsigned v;
            if (scanf("%2x", &v) != 1) return 5;
            state[i] = (uint8_t)v;
        }
        for (int i = 0; i < 64; i++) {
            unsigned v;
            if (scanf("%2x", &v) != 1) return 6;
            data[i] = (uint8_t)v;
        }
        int ch;
        while ((ch = getchar()) != '\n' && ch != EOF) {}
        int sj = sigsetjmp(jb, 1);
        if (sj == 0) {
            run_code(mem, state, data);
            printf("OK ");
        } else if (sj == 1) {
            printf("ILL ");
        } else {
            printf("SEGV ");
        }
        for (int i = 0; i < 136; i++) printf("%02x", state[i]);
        printf(" ");
        for (int i = 0; i < 64; i++) printf("%02x", data[i]);
        printf("\n");
        fflush(stdout);
    }
    return 0;
}
"""


def build_probe() -> str:
    d = tempfile.mkdtemp(prefix="fvect17_")
    s_path = Path(d) / "runner.S"
    c_path = Path(d) / "probe.c"
    exe = Path(d) / "probe"
    s_path.write_text(RUNNER_S)
    c_path.write_text(PROBE_C)
    subprocess.run(["gcc", "-O2", "-o", str(exe), str(c_path), str(s_path)],
                   check=True, capture_output=True)
    return str(exe)


def host_probe(rows: list[dict[str, str]]) -> tuple[int, int]:
    exe = build_probe()
    lines: list[str] = []
    for r in rows:
        code = encode_row(r["op"], r["kind"])
        y0 = int(r["reg"], 16)
        y2 = int(r["src"], 16)
        state = b"".join(v.to_bytes(32, "little") for v in (y0, y0, y2, 0)) + (0x202).to_bytes(8, "little")
        data = int(r["mem"], 16).to_bytes(MEM_BYTES, "little")
        lines.append(code.hex())
        lines.append((state + data).hex())
    p = subprocess.run([exe], input=("\n".join(lines) + "\n").encode(),
                       capture_output=True, check=True)
    out = p.stdout.decode().splitlines()
    assert len(out) == len(rows), (len(out), len(rows), p.stderr.decode()[:200])
    bad = 0
    for r, line in zip(rows, out):
        parts = line.split()
        tag = parts[0]
        raw = bytes.fromhex(parts[1])
        data_out = bytes.fromhex(parts[2])
        got = int.from_bytes(raw[0:32], "little")
        y1 = int.from_bytes(raw[32:64], "little")
        y2 = int.from_bytes(raw[64:96], "little")
        y3 = int.from_bytes(raw[96:128], "little")
        fl = int.from_bytes(raw[128:136], "little")
        if (tag != "OK" or got != int(r["expect"], 16)
                or y1 != int(r["reg"], 16) or y2 != int(r["src"], 16) or y3 != 0
                or data_out != int(r["mem"], 16).to_bytes(MEM_BYTES, "little")
                or fl != 0x202):
            bad += 1
            if bad <= 10:
                print("MISMATCH", r["op"], r["kind"], tag,
                      "exp", r["expect"][:32], "got", f"{got:064x}"[:32],
                      "efl", f"{fl:x}", file=sys.stderr)
    return len(rows), bad


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--gen", metavar="JSON")
    ap.add_argument("--verify", nargs="?", const="", metavar="JSON")
    ap.add_argument("--host-probe", metavar="JSON")
    args = ap.parse_args()
    rows: list[dict[str, str]] = []
    if args.gen:
        rows = build_rows()
        doc = {
            "schema": SCHEMA,
            "version": VERSION,
            "count": len(rows),
            "digest": f"0x{fnv1a(canonical(rows).encode()):016x}",
            "format": "op|l|kind|reg|src|mem|expect|flags（reg/src/expect 256 位、mem 64 字节；kind=reg/mem，flags 恒为 -）",
            "rows": rows,
        }
        Path(args.gen).write_text(json.dumps(doc, indent=1) + "\n")
        print(f"generated {len(rows)} rows digest={doc['digest']}")
    target = args.verify or args.host_probe
    if target:
        doc = json.loads(Path(target).read_text())
        rows = doc["rows"]
        assert doc["schema"] == SCHEMA and doc["version"] == VERSION
        assert doc["count"] == len(rows)
        assert doc["digest"] == f"0x{fnv1a(canonical(rows).encode()):016x}"
        bad = 0
        for r in rows:
            expect = ref_eval(r["op"], int(r["reg"], 16), int(r["src"], 16), int(r["mem"], 16), r["kind"])
            if expect != int(r["expect"], 16):
                bad += 1
        print(f"verified {len(rows)} rows digest={doc['digest']} bad={bad}")
        if bad:
            sys.exit(1)
    if args.host_probe:
        n, bad = host_probe(rows)
        print(f"host-probe checked {n} bad {bad}")
        if bad:
            sys.exit(1)


if __name__ == "__main__":
    main()
