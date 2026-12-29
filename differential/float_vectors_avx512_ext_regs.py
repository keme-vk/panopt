#!/usr/bin/env python3
"""PANOPT EVEX 扩展寄存器 xmm/ymm/zmm16..31 + 浮点算术期望值表（0.80.0 起，PANOPT-FVECT25）。

定位与红线（与 FVECT23/FVECT24 一致）：
- 离线工具，不进 Cargo workspace，不被 cargo test 依赖；产物是纯数据 JSON。
- 零外部 Python 依赖（仅标准库）。
- 期望值由**独立 Python 精确有理数语义模型**（Fraction + IEEE-754 RNE 收口）按行内
  输入状态产生，再由 `--host-probe` 在真 CPU 上以**精确 EVEX 编码字节**（独立 .s
  编写的 32 寄存器 mmap 执行器，逐行传 zmm0..31、k0..k7、flags 与 64 字节内存源）
  逐行比对全部 32 个 512 位 ZMM、k0..k7、64 字节内存与 EFLAGS。

真机标定（AMD EPYC 9K65，GNU as 2.42 / objdump 核准，见 ADR 0080）：
- 24 形态：6 opcode（`VADD`58/`VSUB`5C/`VMUL`59/`VDIV`5E/`VMIN`5D/`VMAX`5F）
  × 2 精度（32/64）× 2 类型（打包 PS/PD / 标量 SS/SD），固定 `L'L=10`（512 位）。
- 精确编码 `62 P0 P1 P2 op modrm`：`P0 = 0xF1 | (dst&8?0:0x80) | (rm&16?0:0x40)
  | (rm&8?0:0x20) | (dst&16?0:0x10)`；`P1 = (w<<7)|((vvvv&15 ^ 0xF)<<3)|(1<<2)|pp`；
  `P2 = (z<<7)|(2<<5)|(bcast<<4)|(vvvv&16?0:0x08)|aaa`；`modrm = 0xC0|((dst&7)<<3)|(rm&7)`
  （寄存器源）或 `0x06`（内存源 `[rsi]`，紧邻 PROT_NONE 守卫页）。
- 真机核准：`ModRM.reg = R̄' R̄ reg3`、`ModRM.rm(mod=3) = X̄ B̄ rm3`、
  `vvvv = V̄' vvvv4`，即 reg/rm/vvvv 均可取 0..31；内存寻址仍按 GPR 0..15
  解析（`B̄` 扩 base、`X̄` 扩 SIB index）。
- 打包内存源 `bcast=1`（{1to16}/{1to8}）；标量内存源 `bcast=0` 仅读低 4/8 字节；
  标量 `bcast=1` 内存源真机 #UD（本表不生成）；`z=1 且 aaa=0` 真机 #UD。
- 打包：每个 lane 按 k[aaa] bit i 合并/归零，写满 512 位；标量：低 32/64 位按
  k[aaa] bit0 合并/归零，XMM[127:bits] 恒取自第一源（EVEX.vvvv），ZMM[511:128] 清零；
  全族保持 EFLAGS，源与内存不改写，k0..k7 不改写。

行格式：`op|mode|dst|vvvv|rm|kind|dst_in|vvvv_in|rm_in|mem|aaa|kmask|z|expect|flags`
- `mode` 为 `packed32`/`packed64`/`scalar32`/`scalar64`；`dst`/`vvvv`/`rm` 为 0..31；
  `dst_in`/`vvvv_in`/`rm_in` 为对应寄存器 512 位初值；`kind` 为 `reg`/`mem`；
  `mem` 为 64 字节（128 hex）；`aaa`=0..7、`kmask` 为 k[aaa] 64 位初值、`z`=0/1；
  `expect` 为目的 512 位（128 hex）；`flags` 恒为 `-`（每行自带完整输入，可独立复算）。

用法：
  python3 differential/float_vectors_avx512_ext_regs.py --gen differential/float_vectors_avx512_ext_regs.json
  python3 differential/float_vectors_avx512_ext_regs.py --verify differential/float_vectors_avx512_ext_regs.json
  python3 differential/float_vectors_avx512_ext_regs.py --host-probe differential/float_vectors_avx512_ext_regs.json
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

SCHEMA = "PANOPT-FVECT25"
VERSION = "0.80.0"

FNV_BASIS = 0xCBF29CE484222325
FNV_PRIME = 0x100000001B3
MEM_BYTES = 64
STATE_BYTES = 2176
INIT_FLAGS = 0x202 | 0x8D5

_BASE = {
    "vadd": (0x58, 0), "vsub": (0x5C, 1), "vmul": (0x59, 2),
    "vdiv": (0x5E, 3), "vmin": (0x5D, 4), "vmax": (0x5F, 5),
}
VARIANT_INFO = {}
for _name, (_code, _kind) in _BASE.items():
    for _mode, (_bits, _pp, _w, _packed) in {
        "packed32": (32, 0, 0, True), "packed64": (64, 1, 1, True),
        "scalar32": (32, 2, 0, False), "scalar64": (64, 3, 1, False),
    }.items():
        VARIANT_INFO[f"{_name}_{_mode}"] = (_code, _kind, _bits, _pp, _w, _packed)
VARIANTS = list(VARIANT_INFO)


def fnv1a(data: bytes) -> int:
    h = FNV_BASIS
    for b in data:
        h ^= b
        h = (h * FNV_PRIME) & 0xFFFF_FFFF_FFFF_FFFF
    return h


FIELDS = ("op", "mode", "dst", "vvvv", "rm", "kind", "dst_in", "vvvv_in", "rm_in",
          "mem", "aaa", "kmask", "z", "expect", "flags")


def canonical(rows: list[dict[str, str]]) -> str:
    return "".join("|".join(r[k] for k in FIELDS) + "\n" for r in rows)


def encode_row(r: dict[str, str]) -> bytes:
    code, _, _, pp, w, packed = VARIANT_INFO[r["op"]]
    dst, vvvv, rm = int(r["dst"]), int(r["vvvv"]), int(r["rm"])
    aaa, z = int(r["aaa"]), int(r["z"])
    p0 = 0xF1
    if dst & 8:  p0 &= ~0x80
    if dst & 16: p0 &= ~0x10
    if r["kind"] == "reg":
        if rm & 16: p0 &= ~0x40
        if rm & 8:  p0 &= ~0x20
    p1 = (w << 7) | (((vvvv & 15) ^ 0xF) << 3) | (1 << 2) | pp
    bcast = 1 if (packed and r["kind"] == "mem") else 0
    p2 = (z << 7) | (2 << 5) | (bcast << 4) | (0 if vvvv & 16 else 0x08) | aaa
    modrm = 0x06 if r["kind"] == "mem" else (0xC0 | ((dst & 7) << 3) | (rm & 7))
    return bytes([0x62, p0, p1, p2, code, modrm])


def _params(bits: int) -> tuple[int, int, int, int, int]:
    mant = 23 if bits == 32 else 52
    exp_bits = 8 if bits == 32 else 11
    bias = 127 if bits == 32 else 1023
    return mant, exp_bits, bias, (1 << exp_bits) - 1, bias


def _is_nan(bits: int, v: int) -> bool:
    mant, _, _, emax, _ = _params(bits)
    return ((v >> mant) & emax) == emax and (v & ((1 << mant) - 1)) != 0


def _is_inf(bits: int, v: int) -> bool:
    mant, _, _, emax, _ = _params(bits)
    return ((v >> mant) & emax) == emax and (v & ((1 << mant) - 1)) == 0


def _quiet(bits: int, v: int) -> int:
    return v | (1 << (22 if bits == 32 else 51))


def _decode(bits: int, v: int) -> Fraction | None:
    """有限 IEEE-754 位模式精确解码为 Fraction（NaN/Inf 返回 None）。"""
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
    n, d = x.numerator, x.denominator
    q, r = divmod(n, d)
    if r * 2 > d or (r * 2 == d and q & 1):
        q += 1
    return q


def _encode(bits: int, sign: int, v: Fraction) -> int:
    """非负 Fraction 精确舍入到 IEEE-754 RNE 位模式（含次正规、溢出到无穷）。"""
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


def sign_bit_zero(bits: int, sign: int) -> int:
    return (1 << (bits - 1)) if sign < 0 else 0


def ref_lane(bits: int, kind: int, a: int, b: int) -> int:
    """单 lane 精确 IEEE-754 语义（含 NaN 传播、±0 符号与 x86 indefinite）。"""
    indefinite = 0xFFC0_0000 if bits == 32 else 0xFFF8_0000_0000_0000
    if kind in (4, 5):
        if _is_nan(bits, a) or _is_nan(bits, b):
            return b
        sign_mask = 0x7FFF_FFFF if bits == 32 else 0x7FFF_FFFF_FFFF_FFFF
        if (a & sign_mask) == 0 and (b & sign_mask) == 0:
            return b
        fa, fb = _decode(bits, a), _decode(bits, b)
        if (fa is None and fb is None) or (fa == 0 and fb == 0):
            return b
        if fa is None:
            pick_a = (kind == 5) if (a >> (bits - 1)) == 0 else (kind == 4)
        elif fb is None:
            pick_a = (kind == 4) if (b >> (bits - 1)) == 0 else (kind == 5)
        else:
            pick_a = (fa < fb) if kind == 4 else (fa > fb)
        return a if pick_a else b
    if _is_nan(bits, a):
        return _quiet(bits, a)
    if _is_nan(bits, b):
        return _quiet(bits, b)
    sa = -1 if (a >> (bits - 1)) & 1 else 1
    sb = -1 if (b >> (bits - 1)) & 1 else 1
    fa, fb = _decode(bits, a), _decode(bits, b)
    mant, _, _, emax, _ = _params(bits)
    inf_bits = emax << mant
    if kind == 0:  # ADD
        if fa == 0 and fb == 0:
            return (1 << (bits - 1)) if (sa == -1 and sb == -1) else 0
        if fa is None and fb is None:
            return indefinite
        if fa is None or fb is None:
            sign = sa if fa is None else sb
            return sign_bit_zero(bits, sign) | inf_bits
        return _encode(bits, -1 if fa + fb < 0 else 1, abs(fa + fb))
    if kind == 1:  # SUB
        if fa == 0 and fb == 0:
            return (1 << (bits - 1)) if (sa == -1 and sb == 1) else 0
        if fa is None and fb is None:
            return indefinite
        if fa is None or fb is None:
            sign = sa if fa is None else -sb
            return sign_bit_zero(bits, sign) | inf_bits
        r = fa - fb
        return _encode(bits, -1 if r < 0 else 1, abs(r))
    _, _, _, emax, _ = _params(bits)
    mant = 23 if bits == 32 else 52
    inf_bits = emax << mant
    sign = -1 if sa * sb < 0 else 1
    if kind == 2:  # MUL
        if (fa == 0 and fb is None) or (fb == 0 and fa is None):
            return indefinite
        if fa is None or fb is None:
            return sign_bit_zero(bits, sign) | inf_bits
        return _encode(bits, sign, abs(fa * fb))
    # DIV
    if (fa == 0 and fb == 0) or (fa is None and fb is None):
        return indefinite
    if fb == 0:
        return indefinite if fa == 0 else sign_bit_zero(bits, sign) | inf_bits
    if fa is None:
        return sign_bit_zero(bits, sign) | inf_bits
    if fb is None:
        return sign_bit_zero(bits, sign)
    return _encode(bits, sign, abs(fa / fb))


def pattern(idx: int, nbytes: int, bits: int, rng: random.Random) -> bytes:
    """定向 IEEE-754 输入模式：±0、次正规、±1、±max finite、±inf、qNaN/SNaN、随机。"""
    sign = 1 << (bits - 1)
    max_fin = (0x7F7FFFFF if bits == 32 else 0x7FEFFFFFFFFFFFFF)
    inf = (0x7F800000 if bits == 32 else 0x7FF0000000000000)
    qnan = inf | (1 << (22 if bits == 32 else 51))
    snan = inf | 1
    specials = [
        0x00000000, sign, 0x00000001, sign | 1,
        0x000FFFFF if bits == 32 else 0x000FFFFFFFFFFFFF,
        0x00100000 if bits == 32 else 0x0010000000000000,
        0x3F800000 if bits == 32 else 0x3FF0000000000000,
        sign | (0x3F800000 if bits == 32 else 0x3FF0000000000000),
        max_fin, sign | max_fin,
        inf, sign | inf, qnan, sign | qnan, snan, sign | snan,
        0x40000000 if bits == 32 else 0x4000000000000000,
    ]
    lane_bytes = bits // 8
    lanes = nbytes // lane_bytes
    if idx % 12 == 0:
        words = [specials[0]] * lanes
    elif idx % 12 == 1:
        words = [specials[1]] * lanes
    elif idx % 12 == 2:
        words = [specials[10]] * lanes
    elif idx % 12 == 3:
        words = [specials[11]] * lanes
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


def zmm_from_row(r: dict[str, str]) -> list[int]:
    zmm = [0] * 32
    zmm[int(r["dst"])] = int(r["dst_in"], 16)
    zmm[int(r["vvvv"])] = int(r["vvvv_in"], 16)
    if r["kind"] == "reg":
        zmm[int(r["rm"])] = int(r["rm_in"], 16)
    return zmm


def ref_eval(r: dict[str, str], zmm: list[int]) -> int:
    """独立 Python 语义模型：EVEX.512 扩展寄存器打包/标量浮点算术 + 写掩码合并/归零。"""
    _, op_kind, bits, _, _, packed = VARIANT_INFO[r["op"]]
    dst, vvvv, rm = int(r["dst"]), int(r["vvvv"]), int(r["rm"])
    aaa, kmask, z = int(r["aaa"]), int(r["kmask"], 16), int(r["z"])
    mem = int(r["mem"], 16)
    kbits = 0xFFFF_FFFF_FFFF_FFFF if aaa == 0 else kmask
    out = zmm[dst]
    if packed:
        lane_bytes = bits // 8
        lanes = 64 // lane_bytes
        a_bytes = zmm[vvvv].to_bytes(64, "little")
        b_bytes = (zmm[rm].to_bytes(64, "little") if r["kind"] == "reg"
                   else mem.to_bytes(MEM_BYTES, "little")[:lane_bytes] * lanes)
        old_bytes = out.to_bytes(64, "little")
        res = bytearray(64)
        for i in range(lanes):
            a = int.from_bytes(a_bytes[i * lane_bytes:(i + 1) * lane_bytes], "little")
            b = int.from_bytes(b_bytes[i * lane_bytes:(i + 1) * lane_bytes], "little")
            if (kbits >> i) & 1:
                v = ref_lane(bits, op_kind, a, b)
            elif z:
                v = 0
            else:
                v = int.from_bytes(old_bytes[i * lane_bytes:(i + 1) * lane_bytes], "little")
            res[i * lane_bytes:(i + 1) * lane_bytes] = v.to_bytes(lane_bytes, "little")
        return int.from_bytes(res, "little")
    lmask = (1 << bits) - 1
    if r["kind"] == "reg":
        rhs = zmm[rm] & lmask
    else:
        rhs = int.from_bytes(mem.to_bytes(MEM_BYTES, "little")[: bits // 8], "little")
    enabled = True if aaa == 0 else bool(kmask & 1)
    if enabled:
        lo = ref_lane(bits, op_kind, zmm[vvvv] & lmask, rhs)
    elif z:
        lo = 0
    else:
        lo = out & lmask
    return ((zmm[vvvv] & ((1 << 128) - 1)) & ~lmask) | lo


def build_rows() -> list[dict[str, str]]:
    rng = random.Random(0x8000_0000_25)
    rows: list[dict[str, str]] = []
    ext_combos = [
        (0, 1, 2), (16, 17, 18), (24, 25, 26), (8, 9, 10), (31, 30, 29),
        (17, 1, 18), (8, 17, 2), (24, 17, 18), (1, 31, 16), (16, 15, 31),
    ]
    for op in VARIANTS:
        _, _, bits, _, _, _ = VARIANT_INFO[op]
        combos: list[tuple[str, int, int, int, int, int, int]] = [
            ("reg", 0, 0, 0, *ext_combos[0]),
            ("mem", 0, 0, 0, *ext_combos[1]),
        ]
        for aaa in range(1, 8):
            for z in (0, 1):
                k = 0xDEAD_BEEF_CAFE_1234 if (aaa + z) % 3 == 0 else 1
                kind = "reg" if (aaa + z) % 2 == 0 else "mem"
                combos.append((kind, aaa, k, z, *ext_combos[(aaa * 2 + z) % len(ext_combos)]))
        combos.extend([
            ("reg", 1, 0, 0, 16, 17, 18), ("reg", 1, 1, 1, 24, 25, 26),
            ("reg", 3, 0, 1, 31, 30, 29), ("mem", 2, 0, 0, 8, 17, 6),
            ("mem", 5, 1, 0, 24, 31, 6), ("mem", 7, 0, 1, 16, 15, 6),
            ("mem", 7, 1, 1, 31, 16, 6), ("reg", 6, 0xFFFF_FFFF_FFFF_FFFF, 0, 0, 31, 16),
            ("mem", 4, 0xAAAA_AAAA_AAAA_AAAA, 1, 16, 0, 6),
        ])
        assert len(combos) == 25
        for idx, (kind, aaa, kmask, z, dst, vvvv, rm) in enumerate(combos):
            if kind == "mem":
                # 内存源 [rsi] 的 ModRM.reg3=0、rm=6，故 dst 仅保留 bit3/bit4，
                # P0 的 X̄/B̄ 保持 1（不改 GPR 基址/变址）。
                dst = dst & 0x18
                rm = 6
            dst_in = rng.getrandbits(512)
            vvvv_in = int.from_bytes(pattern(idx, 64, bits, rng), "little")
            rm_in = int.from_bytes(pattern((idx + 5) % 12, 64, bits, rng), "little")
            mem = rng.getrandbits(MEM_BYTES * 8)
            if kind == "mem":
                pb = pattern((idx + 5) % 12, bits // 8, bits, rng)
                mem = int.from_bytes(pb + rng.getrandbits((MEM_BYTES - bits // 8) * 8)
                                     .to_bytes(MEM_BYTES - bits // 8, "little"), "little")
            r = {
                "op": op, "mode": op.rsplit("_", 1)[1],
                "dst": str(dst), "vvvv": str(vvvv), "rm": str(rm), "kind": kind,
                "dst_in": f"{dst_in:0128x}", "vvvv_in": f"{vvvv_in:0128x}",
                "rm_in": f"{rm_in:0128x}", "mem": f"{mem:0128x}",
                "aaa": str(aaa), "kmask": f"{kmask:016x}", "z": str(z),
                "expect": "0" * 128, "flags": "-",
            }
            r["expect"] = f"{ref_eval(r, zmm_from_row(r)):0128x}"
            rows.append(r)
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
    vmovdqu64 0(%r12), %zmm0
    vmovdqu64 64(%r12), %zmm1
    vmovdqu64 128(%r12), %zmm2
    vmovdqu64 192(%r12), %zmm3
    vmovdqu64 256(%r12), %zmm4
    vmovdqu64 320(%r12), %zmm5
    vmovdqu64 384(%r12), %zmm6
    vmovdqu64 448(%r12), %zmm7
    vmovdqu64 512(%r12), %zmm8
    vmovdqu64 576(%r12), %zmm9
    vmovdqu64 640(%r12), %zmm10
    vmovdqu64 704(%r12), %zmm11
    vmovdqu64 768(%r12), %zmm12
    vmovdqu64 832(%r12), %zmm13
    vmovdqu64 896(%r12), %zmm14
    vmovdqu64 960(%r12), %zmm15
    vmovdqu64 1024(%r12), %zmm16
    vmovdqu64 1088(%r12), %zmm17
    vmovdqu64 1152(%r12), %zmm18
    vmovdqu64 1216(%r12), %zmm19
    vmovdqu64 1280(%r12), %zmm20
    vmovdqu64 1344(%r12), %zmm21
    vmovdqu64 1408(%r12), %zmm22
    vmovdqu64 1472(%r12), %zmm23
    vmovdqu64 1536(%r12), %zmm24
    vmovdqu64 1600(%r12), %zmm25
    vmovdqu64 1664(%r12), %zmm26
    vmovdqu64 1728(%r12), %zmm27
    vmovdqu64 1792(%r12), %zmm28
    vmovdqu64 1856(%r12), %zmm29
    vmovdqu64 1920(%r12), %zmm30
    vmovdqu64 1984(%r12), %zmm31
    kmovq 2048(%r12), %k0
    kmovq 2056(%r12), %k1
    kmovq 2064(%r12), %k2
    kmovq 2072(%r12), %k3
    kmovq 2080(%r12), %k4
    kmovq 2088(%r12), %k5
    kmovq 2096(%r12), %k6
    kmovq 2104(%r12), %k7
    pushq 2112(%r12)
    popfq
    callq *%rdi
    pushfq
    popq 2112(%r12)
    vmovdqu64 %zmm0, 0(%r12)
    vmovdqu64 %zmm1, 64(%r12)
    vmovdqu64 %zmm2, 128(%r12)
    vmovdqu64 %zmm3, 192(%r12)
    vmovdqu64 %zmm4, 256(%r12)
    vmovdqu64 %zmm5, 320(%r12)
    vmovdqu64 %zmm6, 384(%r12)
    vmovdqu64 %zmm7, 448(%r12)
    vmovdqu64 %zmm8, 512(%r12)
    vmovdqu64 %zmm9, 576(%r12)
    vmovdqu64 %zmm10, 640(%r12)
    vmovdqu64 %zmm11, 704(%r12)
    vmovdqu64 %zmm12, 768(%r12)
    vmovdqu64 %zmm13, 832(%r12)
    vmovdqu64 %zmm14, 896(%r12)
    vmovdqu64 %zmm15, 960(%r12)
    vmovdqu64 %zmm16, 1024(%r12)
    vmovdqu64 %zmm17, 1088(%r12)
    vmovdqu64 %zmm18, 1152(%r12)
    vmovdqu64 %zmm19, 1216(%r12)
    vmovdqu64 %zmm20, 1280(%r12)
    vmovdqu64 %zmm21, 1344(%r12)
    vmovdqu64 %zmm22, 1408(%r12)
    vmovdqu64 %zmm23, 1472(%r12)
    vmovdqu64 %zmm24, 1536(%r12)
    vmovdqu64 %zmm25, 1600(%r12)
    vmovdqu64 %zmm26, 1664(%r12)
    vmovdqu64 %zmm27, 1728(%r12)
    vmovdqu64 %zmm28, 1792(%r12)
    vmovdqu64 %zmm29, 1856(%r12)
    vmovdqu64 %zmm30, 1920(%r12)
    vmovdqu64 %zmm31, 1984(%r12)
    kmovq %k0, 2048(%r12)
    kmovq %k1, 2056(%r12)
    kmovq %k2, 2064(%r12)
    kmovq %k3, 2072(%r12)
    kmovq %k4, 2080(%r12)
    kmovq %k5, 2088(%r12)
    kmovq %k6, 2096(%r12)
    kmovq %k7, 2104(%r12)
    vzeroupper
    popq %r12
    popq %rbx
    ret
.size run_code, .-run_code
"""

PROBE_C = r"""
#define _GNU_SOURCE
#include <stdio.h>
#include <stdint.h>
#include <signal.h>
#include <setjmp.h>
#include <sys/mman.h>
extern void run_code(void *code, uint8_t *state, uint8_t *data);
static sigjmp_buf jb;
static void onill(int s) { (void)s; siglongjmp(jb, 1); }
static void onsegv(int s) { (void)s; siglongjmp(jb, 2); }
static int hexv(char c) { return c <= '9' ? c - '0' : (c | 32) - 'a' + 10; }
static void unhex(const char *s, unsigned char *d, size_t n) {
    for (size_t i = 0; i < n; i++) d[i] = (unsigned char)((hexv(s[2*i]) << 4) | hexv(s[2*i+1]));
}
int main(void) {
    signal(SIGILL, onill);
    signal(SIGSEGV, onsegv);
    unsigned char *mem = mmap(NULL, 4096, PROT_READ|PROT_WRITE|PROT_EXEC, MAP_PRIVATE|MAP_ANONYMOUS, -1, 0);
    if (mem == MAP_FAILED) return 2;
    uint8_t *arena = mmap(NULL, 8192, PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_ANONYMOUS, -1, 0);
    if (arena == MAP_FAILED) return 3;
    if (mprotect(arena + 4096, 4096, PROT_NONE) != 0) return 3;
    uint8_t *data = arena + 4096 - 64;
    char line[20000];
    static unsigned char st[2176 + 64] __attribute__((aligned(64)));
    while (fgets(line, sizeof line, stdin)) {
        char *p = line, *c = strchr(p, '|'), *s = strchr(c + 1, '|'), *e = strchr(s + 1, '\n');
        if (!c || !s) break;
        *c = 0; *s = 0; if (e) *e = 0;
        size_t cl = strlen(p) / 2, sl = strlen(c + 1) / 2, ml = strlen(s + 1) / 2;
        memset(mem, 0xcc, 4096); unhex(p, mem, cl); mem[cl] = 0xC3;
        memset(st, 0, sizeof st); unhex(c + 1, st, sl);
        memset(data, 0, 64); unhex(s + 1, data, ml);
        int sj = sigsetjmp(jb, 1);
        if (sj == 0) { run_code(mem, st, data); printf("OK "); }
        else if (sj == 1) printf("ILL ");
        else printf("SEGV ");
        for (size_t i = 0; i < 2176; i++) printf("%02x", st[i]);
        printf(" ");
        for (size_t i = 0; i < 64; i++) printf("%02x", data[i]);
        printf("\n");
        fflush(stdout);
    }
    return 0;
}
"""


def host_probe(rows: list[dict[str, str]]) -> tuple[int, int]:
    with tempfile.TemporaryDirectory() as d:
        s_path = Path(d) / "probe.S"
        c_path = Path(d) / "probe.c"
        bin_path = Path(d) / "probe"
        s_path.write_text(RUNNER_S)
        c_path.write_text(PROBE_C)
        subprocess.run(["gcc", "-O2", "-o", str(bin_path), str(c_path), str(s_path)],
                       check=True, capture_output=True)
        inp = []
        for r in rows:
            zmm = zmm_from_row(r)
            st = bytearray(STATE_BYTES)
            for i in range(32):
                st[i * 64:(i + 1) * 64] = zmm[i].to_bytes(64, "little")
            kr = [0] * 8
            aaa = int(r["aaa"], 10)
            if aaa:
                kr[aaa] = int(r["kmask"], 16)
            for i in range(8):
                st[2048 + i * 8:2048 + i * 8 + 8] = kr[i].to_bytes(8, "little")
            st[2112:2120] = INIT_FLAGS.to_bytes(8, "little")
            inp.append((r, encode_row(r), zmm, bytes(st), int(r["mem"], 16).to_bytes(MEM_BYTES, "little")))
        lines = "".join(code.hex() + "|" + st.hex() + "|" + m.hex() + "\n" for _, code, _, st, m in inp)
        p = subprocess.run([str(bin_path)], input=lines, capture_output=True, text=True)
        out = p.stdout.splitlines()
        assert len(out) == len(inp), (len(out), len(inp), p.stderr.decode()[:300])
        bad = 0
        for (r, _, zmm, _, m), line in zip(inp, out):
            parts = line.split()
            tag = parts[0]
            raw = bytes.fromhex(parts[1])
            data_out = bytes.fromhex(parts[2])
            zs = [int.from_bytes(raw[i * 64:(i + 1) * 64], "little") for i in range(32)]
            fl = int.from_bytes(raw[2112:2120], "little")
            kr = [int.from_bytes(raw[2048 + 8 * i:2056 + 8 * i], "little") for i in range(8)]
            expected_kr = [0] * 8
            aaa = int(r["aaa"], 10)
            if aaa:
                expected_kr[aaa] = int(r["kmask"], 16)
            exp = ref_eval(r, zmm)
            if (tag != "OK" or zs[int(r["dst"])] != exp
                    or any(zs[i] != zmm[i] for i in range(32) if i != int(r["dst"]))
                    or kr != expected_kr or data_out != m or fl != INIT_FLAGS):
                bad += 1
                if bad <= 10:
                    print("MISMATCH", r["op"], r["dst"], r["vvvv"], r["rm"], tag,
                          "exp", f"{exp:0128x}"[:32], "got", f"{zs[int(r['dst'])]:0128x}"[:32],
                          "efl", f"{fl:x}", file=sys.stderr)
        return len(inp), bad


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
            "format": "op|mode|dst|vvvv|rm|kind|dst_in|vvvv_in|rm_in|mem|aaa|kmask|z|expect|flags（dst/vvvv/rm=0..31、状态/expect 512 位、mem 64 字节；flags 恒为 -）",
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
            if ref_eval(r, zmm_from_row(r)) != int(r["expect"], 16):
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
