#!/usr/bin/env python3
"""PANOPT EVEX/AVX-512 写掩码 {k1..k7} / 归零 {z} 浮点算术期望值表（0.74.0 起，PANOPT-FVECT19）。

定位与红线（与 float_vectors_avx2_minmax.py 一致）：
- 离线工具，不进 Cargo workspace，不被 cargo test 依赖；产物是纯数据 JSON。
- 零外部 Python 依赖（仅标准库）。
- 期望值由**独立 Python 精确有理数语义模型**（Fraction + IEEE-754 RNE 收口）产生，
  再由 `--host-probe` 在真 CPU 上以**精确 EVEX 编码字节**（独立 .s 编写的 mmap
  执行器，逐行传 reg/src、k[aaa] 与 64 字节内存源）逐行比对 256 位目的/源向量、
  k0..k7、64 字节内存与 EFLAGS。
- 编码表由 GNU as 反汇编核对，语义按真机黑盒标定（见 ADR 0074）：
  * EVEX.128/256，map=0F（P0=0xF1）、无寄存器扩展、V'=1、aaa=1..7、z=0/1；
    z=0 合并（禁用 lane 保留目的旧值）、z=1 归零（禁用 lane 清零）；
    z=1 且 aaa=0 在真机 #UD；标量掩码只作用于低 32/64 位，XMM[127:bits] 恒取自第一源；
  * P1=(W<<7)|((vvvv^0xF)<<3)|(1<<2)|pp；PS: pp=0,W=0；PD: pp=1,W=1；
    SS: pp=2,W=0；SD: pp=3,W=1；
  * 标量（pp=2/3，L=0）：P2=0x08；6 opcode × SS/SD = 12 形态；
    EVEX.vvvv=1 选 ymm1 为第一源，ModRM.rm=2 寄存器源或 [rsi] m32/m64 内存源；
    仅写低 32/64 位，XMM[127:bits] 取自第一源原样、YMM 高半清零；
  * 广播（pp=0/1，P2 bit4=1，仅内存源）：P2=(L'L<<5)|(1<<4)|(1<<3)，
    L'L=00/01；6 opcode × PS/PD × L=0/1 = 24 形态；从 [rsi] 读 4/8 字节并
    广播到全部 lane；L=0 写 XMM 并清零 YMM 高半；
  * 源向量与内存源均不修改，所有形态均不写 EFLAGS；
  * pp/W 错配、z=1 且 aaa=0、P1 bit2=0、L'L=11、pp=2/3 且 b=1 且内存源在真机 #UD；
    b=1 且 mod=3（寄存器源）时 b 位忽略（含标量）；L'L=10（512 位）、标量 L=1、
    扩展寄存器为真机合法但超出本阶段子集，解释器显式 Fault + unsupported_opcodes 留痕。

行格式：`op|l|kind|dst|reg|src|mem|aaa|kmask|z|expect|flags`
- `dst`/`reg`/`src`/`expect` 为 256 位十六进制；`mem` 为 64 字节内存源（128 hex，小端整数）；
  `kind` 为 `reg`（寄存器源）/ `mem`（内存源）；`aaa`=1..7 选择 `k[aaa]`；`kmask` 为 `k[aaa]`
  16 位初值；`z`=0 合并（禁用 lane 保留目的旧值）/ `z`=1 归零；`flags` 恒为 `-`。
- `dst` 为 ymm0 目的初值，`reg` 为 EVEX.vvvv 第一源（ymm1），`src` 为 ymm2 第二源
  （`kind=reg` 时读取），`mem` 为 64 字节内存源（`kind=mem` 时读取）。

用法：
  python3 differential/float_vectors_avx512_fp_mask.py --gen differential/float_vectors_avx512_fp_mask.json
  python3 differential/float_vectors_avx512_fp_mask.py --verify differential/float_vectors_avx512_fp_mask.json
  python3 differential/float_vectors_avx512_fp_mask.py --host-probe differential/float_vectors_avx512_fp_mask.json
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

SCHEMA = "PANOPT-FVECT19"
VERSION = "0.74.0"

FNV_BASIS = 0xCBF29CE484222325
FNV_PRIME = 0x100000001B3
MEM_BYTES = 64

# 变体名 -> (opcode, L, lane_bits, kind, mode)  kind: 0=ADD 1=SUB 2=MUL 3=DIV 4=MIN 5=MAX
# mode: scalar (SS/SD，L=0) / bcast (PS/PD 内存源广播，L=0/1)
VARIANT_INFO = {
    "vaddss":  (0x58, 0, 32, 0, "scalar"),
    "vaddsd":  (0x58, 0, 64, 0, "scalar"),
    "vaddps_b_l0": (0x58, 0, 32, 0, "bcast"),
    "vaddps_b_l1": (0x58, 1, 32, 0, "bcast"),
    "vaddpd_b_l0": (0x58, 0, 64, 0, "bcast"),
    "vaddpd_b_l1": (0x58, 1, 64, 0, "bcast"),
    "vsubss":  (0x5C, 0, 32, 1, "scalar"),
    "vsubsd":  (0x5C, 0, 64, 1, "scalar"),
    "vsubps_b_l0": (0x5C, 0, 32, 1, "bcast"),
    "vsubps_b_l1": (0x5C, 1, 32, 1, "bcast"),
    "vsubpd_b_l0": (0x5C, 0, 64, 1, "bcast"),
    "vsubpd_b_l1": (0x5C, 1, 64, 1, "bcast"),
    "vmulss":  (0x59, 0, 32, 2, "scalar"),
    "vmulsd":  (0x59, 0, 64, 2, "scalar"),
    "vmulps_b_l0": (0x59, 0, 32, 2, "bcast"),
    "vmulps_b_l1": (0x59, 1, 32, 2, "bcast"),
    "vmulpd_b_l0": (0x59, 0, 64, 2, "bcast"),
    "vmulpd_b_l1": (0x59, 1, 64, 2, "bcast"),
    "vdivss":  (0x5E, 0, 32, 3, "scalar"),
    "vdivsd":  (0x5E, 0, 64, 3, "scalar"),
    "vdivps_b_l0": (0x5E, 0, 32, 3, "bcast"),
    "vdivps_b_l1": (0x5E, 1, 32, 3, "bcast"),
    "vdivpd_b_l0": (0x5E, 0, 64, 3, "bcast"),
    "vdivpd_b_l1": (0x5E, 1, 64, 3, "bcast"),
    "vminss":  (0x5D, 0, 32, 4, "scalar"),
    "vminsd":  (0x5D, 0, 64, 4, "scalar"),
    "vminps_b_l0": (0x5D, 0, 32, 4, "bcast"),
    "vminps_b_l1": (0x5D, 1, 32, 4, "bcast"),
    "vminpd_b_l0": (0x5D, 0, 64, 4, "bcast"),
    "vminpd_b_l1": (0x5D, 1, 64, 4, "bcast"),
    "vmaxss":  (0x5F, 0, 32, 5, "scalar"),
    "vmaxsd":  (0x5F, 0, 64, 5, "scalar"),
    "vmaxps_b_l0": (0x5F, 0, 32, 5, "bcast"),
    "vmaxps_b_l1": (0x5F, 1, 32, 5, "bcast"),
    "vmaxpd_b_l0": (0x5F, 0, 64, 5, "bcast"),
    "vmaxpd_b_l1": (0x5F, 1, 64, 5, "bcast"),
}
VARIANTS = list(VARIANT_INFO)
ROWS_PER_VARIANT = 56
KMASKS = (0x0000, 0x00A5, 0x00FF, 0x5555)


def fnv1a(data: bytes) -> int:
    h = FNV_BASIS
    for b in data:
        h ^= b
        h = (h * FNV_PRIME) & 0xFFFFFFFFFFFFFFFF
    return h


def canonical(rows: list[dict[str, str]]) -> str:
    return "".join(
        "|".join(r[k] for k in ("op", "l", "kind", "dst", "reg", "src", "mem", "aaa", "kmask", "z", "expect", "flags")) + "\n"
        for r in rows
    )


# ---------------------------------------------------------------- 编码（GNU as 核对）

def encode_row(r: dict[str, str]) -> bytes:
    """精确 EVEX 编码：dst=xmm0/ymm0；vvvv=1（ymm1）；广播仅 [rsi] 内存源。"""
    code, l, bits, _, mode = VARIANT_INFO[r["op"]]
    p0 = 0xF1
    w = 0 if bits == 32 else 1
    pp = (2 if bits == 32 else 3) if mode == "scalar" else (0 if bits == 32 else 1)
    p1 = (w << 7) | ((1 ^ 0xF) << 3) | (1 << 2) | pp
    aaa = int(r["aaa"], 10)
    z = int(r["z"], 10)
    p2 = ((z << 7) | (l << 5) | (1 << 3) | aaa) if mode == "scalar" else \
         ((z << 7) | (l << 5) | (1 << 4) | (1 << 3) | aaa)
    modrm = 0xC2 if (mode == "scalar" and r["kind"] == "reg") else 0x06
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


def ref_eval_unmasked(op: str, dst: int, reg: int, src: int, mem: int, kind: str) -> int:
    """无掩码 EVEX 算术核心（与 FVECT18 独立精确有理数模型同语义）。"""
    code, l, bits, op_kind, mode = VARIANT_INFO[op]
    dst_bits = 128 if l == 0 else 256
    mask = (1 << bits) - 1
    if mode == "scalar":
        b = (src if kind == "reg" else mem) & mask
        lo = ref_lane(bits, op_kind, reg & mask, b)
        return lo | (reg & (((1 << 128) - 1) ^ mask))
    bval = mem.to_bytes(MEM_BYTES, "little")[:bits // 8]
    b = int.from_bytes(bval, "little")
    out = 0
    for i in range(dst_bits // bits):
        out |= ref_lane(bits, op_kind, (reg >> (i * bits)) & mask, b) << (i * bits)
    return out


def ref_eval(op: str, dst: int, reg: int, src: int, mem: int, kind: str,
             aaa: int = 0, kmask: int = 0, z: int = 0) -> int:
    """独立 Python 语义模型：先算无掩码结果，再按 k 掩码合并/归零。"""
    _, l, bits, _, mode = VARIANT_INFO[op]
    base = ref_eval_unmasked(op, dst, reg, src, mem, kind)
    mask = (1 << bits) - 1
    if mode == "scalar":
        enabled = True if aaa == 0 else bool(kmask & 1)
        if enabled:
            lo = base & mask
        elif z == 0:
            lo = dst & mask
        else:
            lo = 0
        # 标量高位 [127:bits] 恒取自第一源（真机标定），L=0 清 YMM 高半
        return lo | (reg & (((1 << 128) - 1) ^ mask))
    dst_bits = 128 if l == 0 else 256
    out = 0
    for i in range(dst_bits // bits):
        shift = i * bits
        enabled = True if aaa == 0 else bool((kmask >> i) & 1)
        if enabled:
            v = (base >> shift) & mask
        elif z == 0:
            v = (dst >> shift) & mask
        else:
            v = 0
        out |= v << shift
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
    rng = random.Random(0x7400_0000_74)
    rows: list[dict[str, str]] = []
    for op in VARIANTS:
        _, l, bits, _, mode = VARIANT_INFO[op]
        reg_bytes = 32 if mode == "scalar" else (16 if l == 0 else 32)
        src_bytes = bits // 8 if mode == "scalar" else (16 if l == 0 else 32)
        idx = 0
        for aaa in range(1, 8):
            for z in (0, 1):
                for kmask in KMASKS:
                    kind = ("reg" if idx % 2 == 0 else "mem") if mode == "scalar" else "mem"
                    dst = rng.getrandbits(256)
                    reg = rng.getrandbits(256)
                    src = rng.getrandbits(256)
                    mem = rng.getrandbits(MEM_BYTES * 8)
                    pa = pattern(idx, reg_bytes, bits, rng)
                    pb = pattern((idx + 5) % 12, src_bytes, bits, rng)
                    reg = int.from_bytes(pa + reg.to_bytes(MEM_BYTES, "little")[len(pa):], "little")
                    if kind == "reg":
                        src = int.from_bytes(pb + src.to_bytes(MEM_BYTES, "little")[len(pb):], "little")
                    else:
                        mem = int.from_bytes(pb + mem.to_bytes(MEM_BYTES, "little")[len(pb):], "little")
                    expect = ref_eval(op, dst, reg, src, mem, kind, aaa, kmask, z)
                    rows.append({
                        "op": op, "l": str(l), "kind": kind,
                        "dst": f"{dst:064x}", "reg": f"{reg:064x}", "src": f"{src:064x}",
                        "mem": f"{mem:0128x}", "aaa": str(aaa), "kmask": f"{kmask:04x}",
                        "z": str(z), "expect": f"{expect:064x}", "flags": "-",
                    })
                    idx += 1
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
    kmovq 136(%r12), %k0
    kmovq 144(%r12), %k1
    kmovq 152(%r12), %k2
    kmovq 160(%r12), %k3
    kmovq 168(%r12), %k4
    kmovq 176(%r12), %k5
    kmovq 184(%r12), %k6
    kmovq 192(%r12), %k7
    pushq 128(%r12)
    popfq
    callq *%rdi
    pushfq
    popq 128(%r12)
    vmovdqu %ymm0, 0(%r12)
    vmovdqu %ymm1, 32(%r12)
    vmovdqu %ymm2, 64(%r12)
    vmovdqu %ymm3, 96(%r12)
    kmovq %k0, 136(%r12)
    kmovq %k1, 144(%r12)
    kmovq %k2, 152(%r12)
    kmovq %k3, 160(%r12)
    kmovq %k4, 168(%r12)
    kmovq %k5, 176(%r12)
    kmovq %k6, 184(%r12)
    kmovq %k7, 192(%r12)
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
        uint8_t state[200];
        for (int i = 0; i < 200; i++) {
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
        for (int i = 0; i < 200; i++) printf("%02x", state[i]);
        printf(" ");
        for (int i = 0; i < 64; i++) printf("%02x", data[i]);
        printf("\n");
        fflush(stdout);
    }
    return 0;
}
"""


def build_probe() -> str:
    d = tempfile.mkdtemp(prefix="fvect19_")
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
        code = encode_row(r)
        y0 = int(r["dst"], 16)
        y1 = int(r["reg"], 16)
        y2 = int(r["src"], 16)
        kregs = [0] * 8
        kregs[int(r["aaa"], 10)] = int(r["kmask"], 16)
        state = b"".join(v.to_bytes(32, "little") for v in (y0, y1, y2, 0))
        state += (0x202).to_bytes(8, "little")
        state += b"".join(v.to_bytes(8, "little") for v in kregs)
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
        kr = [int.from_bytes(raw[136 + 8*i:136 + 8*i + 8], "little") for i in range(8)]
        expected_kr = [0] * 8
        expected_kr[int(r["aaa"], 10)] = int(r["kmask"], 16)
        if (tag != "OK" or got != int(r["expect"], 16)
                or y1 != int(r["reg"], 16) or y2 != int(r["src"], 16) or y3 != 0
                or kr != expected_kr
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
            "format": "op|l|kind|dst|reg|src|mem|aaa|kmask|z|expect|flags（dst/reg/src/expect 256 位、mem 64 字节；aaa=1..7、kmask 16 位、z=0/1，flags 恒为 -）",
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
            expect = ref_eval(r["op"], int(r["dst"], 16), int(r["reg"], 16),
                              int(r["src"], 16), int(r["mem"], 16), r["kind"],
                              int(r["aaa"], 10), int(r["kmask"], 16), int(r["z"], 10))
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
