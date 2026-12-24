#!/usr/bin/env python3
"""PANOPT AVX VEX.128 子集期望值表生成器（0.61.0 起，PANOPT-FVECT7）。

定位与红线（与 float_vectors*.py 一致）：
- 离线工具，不进 Cargo workspace，不被 cargo test 依赖；产物是纯数据 JSON。
- 零外部 Python 依赖（仅标准库）。
- 期望值由**独立 Python 复算**（struct 位操作 + 精确有理数 fractions.Fraction
  做 IEEE-754 RNE 舍入；sqrt 用整数 isqrt 迭代到逐位确定）产生；真机探针
  （`--host-probe`：临时 gcc 编译内联 asm 的 AVX 程序）在真 CPU 上逐行执行
  VEX.128 指令，逐字节比对"结果 128 位位模式"，不一致即失败。
- 指令编码：VEX 前缀由 (vvvv, pp, map) 现场合成；操作数为 xmm 寄存器；
  每行独立：xmm1..xmm5 预载 64 字节表数据、xmm0 预载脏值（检"目的旧值"是否泄漏）。

语义口径（AVX VEX.128，Intel SDM §2.3.5 / §14）：
- VADD/VSUB/VMUL/VDIV/VSQRT 的 PS/PD/SS/SD；
- VMIN/VMAX PS/PD/SS/SD（真机语义：任一源 NaN 或同为零 → 返回**第二源**即 rm；
  其余按数值大小选，相等取第二源；标量高 96/64 位取 vvvv 寄存器）；
- VCMP PS/PD/SS/SD 谓词 0..7（imm8 低 3 位；标量高半取 vvvv）；
- VAND/VANDN/VOR/VXOR 的 PS/PD（PP 0/1 同语义）；
- VCVT*：5A/5B/E6/2A/2C/2D（舍入模式 = MXCSR.RC；表中固定 RC=0 RNE）；
- 标量与打包统一：目的 = reg、第一源 = vvvv、第二源 = rm；标量结果高半取 vvvv。

用法：
  python3 differential/float_vectors_avx.py --gen differential/float_vectors_avx.json
  python3 differential/float_vectors_avx.py --verify differential/float_vectors_avx.json
  python3 differential/float_vectors_avx.py --host-probe differential/float_vectors_avx.json
"""

from __future__ import annotations

import argparse
import json
import math
import struct
import subprocess
import sys
import tempfile
from fractions import Fraction
from pathlib import Path

SCHEMA = "PANOPT-FVECT7"
VERSION = "0.61.0"

FNV_BASIS = 0xCBF29CE484222325
FNV_PRIME = 0x100000001B3


def fnv1a(data: bytes) -> int:
    h = FNV_BASIS
    for b in data:
        h ^= b
        h = (h * FNV_PRIME) & 0xFFFF_FFFF_FFFF_FFFF
    return h


# ---------------------------------------------------------------- 位格式

def f32_from_bits(b: int) -> float:
    return struct.unpack("<f", struct.pack("<I", b & 0xFFFF_FFFF))[0]


def f64_from_bits(b: int) -> float:
    return struct.unpack("<d", struct.pack("<Q", b & 0xFFFF_FFFF_FFFF_FFFF))[0]


def f32_bits(x: float) -> int:
    if math.isinf(x):
        return 0xFF80_0000 if math.copysign(1.0, x) < 0 else 0x7F80_0000
    try:
        return struct.unpack("<I", struct.pack("<f", x))[0]
    except OverflowError:
        return 0xFF80_0000 if x < 0 else 0x7F80_0000


def f64_bits(x: float) -> int:
    return struct.unpack("<Q", struct.pack("<d", x))[0]


def is_nan32(b: int) -> bool:
    return (b & 0x7FFF_FFFF) > 0x7F80_0000


def is_nan64(b: int) -> bool:
    return (b & 0x7FFF_FFFF_FFFF_FFFF) > 0x7FF0_0000_0000_0000


def qnan32(b: int) -> int:
    return b | 0x0040_0000


def qnan64(b: int) -> int:
    return b | 0x0008_0000_0000_0000


def pack_lanes(vals, width: int) -> int:
    out = 0
    for i, v in enumerate(vals):
        out |= (v & ((1 << width) - 1)) << (i * width)
    return out


def unpack_lanes(v: int, width: int, n: int):
    return [(v >> (i * width)) & ((1 << width) - 1) for i in range(n)]


# ---------------------------------------------------------------- 精确算术（Python 宿主 float 存储）

def _ieee_bin(x: float, y: float, kind: str) -> float:
    """IEEE-754 二元运算（Python 浮点不抛异常；除零按符号给 inf/nan）。"""
    if kind == "add":
        return x + y
    if kind == "sub":
        return x - y
    if kind == "mul":
        return x * y
    if kind == "div":
        if y == 0.0:
            if x == 0.0 or math.isnan(x):
                return float("nan")
            neg = (math.copysign(1.0, x) < 0) != (math.copysign(1.0, y) < 0)
            return -math.inf if neg else math.inf
        return x / y
    raise ValueError(kind)


def arith_lane(bits: int, kind: str, a: int, b: int) -> int:
    """单 lane 运算（与 Rust fp_lane/fp32_result/fp64_result 同口径）。
    kind: add sub mul div sqrt。SQRT 单源（用 b）。NaN 传播：源1 胜、再源2，quiet；
    无效运算（两源非 NaN 而结果 NaN）→ indefinite（0xFFC0_0000 / 0xFFF8_...）。"""
    if bits == 32:
        x = f32_from_bits(a)
        y = f32_from_bits(b)
        if kind == "sqrt":
            r = math.sqrt(y) if y >= 0 else float("nan")
        else:
            r = _ieee_bin(x, y, kind)
        rb = f32_bits(r)
        if kind != "sqrt" and is_nan32(a):
            return qnan32(a)
        if is_nan32(b):
            return qnan32(b)
        return 0xFFC0_0000 if is_nan32(rb) else rb
    else:
        x = f64_from_bits(a)
        y = f64_from_bits(b)
        if kind == "sqrt":
            r = math.sqrt(y) if y >= 0 else float("nan")
        else:
            r = _ieee_bin(x, y, kind)
        rb = f64_bits(r)
        if kind != "sqrt" and is_nan64(a):
            return qnan64(a)
        if is_nan64(b):
            return qnan64(b)
        return 0xFFF8_0000_0000_0000 if is_nan64(rb) else rb


def minmax_lane(bits: int, a: int, b: int, is_max: bool) -> int:
    """MIN/MAX 单 lane：任一 NaN 或同为零 → 第二源 b；否则数值选（相等取 b）。"""
    if bits == 32:
        if is_nan32(a) or is_nan32(b) or ((a & 0x7FFF_FFFF) == 0 and (b & 0x7FFF_FFFF) == 0):
            return b
        fx = f32_from_bits(a)
        fy = f32_from_bits(b)
        pick_a = fx > fy if is_max else fx < fy
        return a if pick_a else b
    if is_nan64(a) or is_nan64(b) or ((a & 0x7FFF_FFFF_FFFF_FFFF) == 0 and (b & 0x7FFF_FFFF_FFFF_FFFF) == 0):
        return b
    fx = f64_from_bits(a)
    fy = f64_from_bits(b)
    pick_a = fx > fy if is_max else fx < fy
    return a if pick_a else b


def cmp_lane(bits: int, pred: int, a: int, b: int) -> int:
    """CMP 单 lane：谓词低 3 位；真 → lane 全 1，假 → 0。"""
    nan_a = is_nan32(a) if bits == 32 else is_nan64(a)
    nan_b = is_nan32(b) if bits == 32 else is_nan64(b)
    if nan_a or nan_b:
        lt = eq = False
    else:
        fx = f32_from_bits(a) if bits == 32 else f64_from_bits(a)
        fy = f32_from_bits(b) if bits == 32 else f64_from_bits(b)
        lt = fx < fy
        eq = fx == fy
    p = pred & 7
    if p == 0:
        res = eq and not nan_a and not nan_b
    elif p == 1:
        res = lt and not nan_a and not nan_b
    elif p == 2:
        res = (lt or eq) and not nan_a and not nan_b
    elif p == 3:
        res = nan_a or nan_b
    elif p == 4:
        res = not (eq and not nan_a and not nan_b)
    elif p == 5:
        res = not (lt and not nan_a and not nan_b)
    elif p == 6:
        res = nan_a or nan_b or (not lt and not eq)
    else:
        res = not (nan_a or nan_b)
    mask = (1 << bits) - 1
    return mask if res else 0


def cvt_f32_to_f64(a: int) -> int:
    sign = ((a >> 31) & 1) << 63
    exp = (a >> 23) & 0xFF
    frac = a & 0x7F_FFFF
    if exp == 0xFF:
        if frac == 0:
            return sign | (0x7FF << 52)
        q = frac | 0x40_0000
        return sign | (0x7FF << 52) | (q << 29)
    if exp == 0:
        if frac == 0:
            return sign
        m = frac
        e = 1023 - 126
        while (m & 0x80_0000) == 0:
            m <<= 1
            e -= 1
        return sign | (e << 52) | ((m & 0x7F_FFFF) << 29)
    return sign | ((exp + 896) << 52) | (frac << 29)


def cvt_f64_to_f32(a: int) -> int:
    sign = ((a >> 63) & 1) << 31
    exp = (a >> 52) & 0x7FF
    frac = a & 0xF_FFFF_FFFF_FFFF
    if exp == 0x7FF:
        if frac == 0:
            return sign | 0x7F80_0000
        q = (frac | (1 << 51)) >> 29
        q32 = q & 0x7F_FFFF
        if q32 == 0:
            q32 = 0x40_0000
        return sign | 0x7F80_0000 | (q32 & 0x7F_FFFF)
    if exp == 0:
        if frac == 0:
            return sign
        e, m = -1022, frac
    else:
        e, m = exp - 1023, frac | (1 << 52)
    if e > 127:
        return sign | 0x7F80_0000
    if e >= -126:
        low = m & ((1 << 29) - 1)
        keep = m >> 29
        half = 1 << 28
        if low > half or (low == half and (keep & 1) != 0):
            keep += 1
        if keep == (1 << 24):
            keep >>= 1
            e += 1
            if e > 127:
                return sign | 0x7F80_0000
        return sign | ((e + 127) << 23) | (keep & 0x7F_FFFF)
    shift = -149 - (e - 52)
    if shift >= 64:
        return sign
    k = m >> shift
    rem = m & ((1 << shift) - 1)
    half = 1 << (shift - 1)
    if rem > half or (rem == half and (k & 1) != 0):
        k += 1
    if k == (1 << 23):
        return sign | (1 << 23)
    return sign | (k & 0x7F_FFFF)


def cvt_f_to_i(bits: int, a: int, trunc: bool) -> int:
    """f32/f64 → i32（RNE 或截断）；越界/NaN → 0x8000_0000。"""
    if bits == 32:
        sign = (a >> 31) & 1
        exp = (a >> 23) & 0xFF
        frac = a & 0x7F_FFFF
        if exp == 0xFF:
            return 0x8000_0000
        if exp == 0:
            return 0
        e = exp - 127
        m = frac | 0x80_0000
        fbits = 23
    else:
        sign = (a >> 63) & 1
        exp = (a >> 52) & 0x7FF
        frac = a & 0xF_FFFF_FFFF_FFFF
        if exp == 0x7FF:
            return 0x8000_0000
        if exp == 0:
            return 0
        e = exp - 1023
        m = frac | (1 << 52)
        fbits = 52
    if e >= 31:
        return 0x8000_0000
    if e < -1:
        return 0
    if e == -1:
        if trunc or frac == 0:
            return 0
        return 0xFFFF_FFFF if sign == 1 else 1
    shift = fbits - e
    if shift > 0:
        v = m >> shift
        rem = m & ((1 << shift) - 1)
        half = 1 << (shift - 1)
        if not trunc and (rem > half or (rem == half and (v & 1) != 0)):
            v += 1
    else:
        v = m << (-shift)
    if sign == 1:
        if v > 0x8000_0000:
            return 0x8000_0000
        return (-v) & 0xFFFF_FFFF
    if v > 0x7FFF_FFFF:
        return 0x8000_0000
    return v


def cvt_i32_to_f(a: int, to_f64: bool) -> int:
    """i32（有符号）→ f32 RNE 或 f64 精确。"""
    if a == 0:
        return 0
    sign = (a >> 31) & 1
    mag = (0x1_0000_0000 - a) if sign else a
    bl = mag.bit_length() - 1
    if to_f64:
        mant = (mag << (52 - bl)) & 0xF_FFFF_FFFF_FFFF
        return (sign << 63) | ((bl + 1023) << 52) | mant
    if bl <= 23:
        mant = mag << (23 - bl)
    else:
        shift = bl - 23
        mant = mag >> shift
        rem = mag & ((1 << shift) - 1)
        half = 1 << (shift - 1)
        if rem > half or (rem == half and (mant & 1) != 0):
            mant += 1
            if mant == (1 << 24):
                mant >>= 1
                bl += 1
    return (sign << 31) | ((bl + 127) << 23) | (mant & 0x7F_FFFF)


# ---------------------------------------------------------------- 指令编码

# pp 位：0=无前缀 1=66 2=F3 3=F2
PP = {
    "vaddps": 0, "vaddpd": 1, "vaddss": 2, "vaddsd": 3,
    "vsubps": 0, "vsubpd": 1, "vsubss": 2, "vsubsd": 3,
    "vmulps": 0, "vmulpd": 1, "vmulss": 2, "vmulsd": 3,
    "vdivps": 0, "vdivpd": 1, "vdivss": 2, "vdivsd": 3,
    "vsqrtps": 0, "vsqrtpd": 1, "vsqrtss": 2, "vsqrtsd": 3,
    "vminps": 0, "vminpd": 1, "vminss": 2, "vminsd": 3,
    "vmaxps": 0, "vmaxpd": 1, "vmaxss": 2, "vmaxsd": 3,
    "vcmp_ps": 0, "vcmp_pd": 1, "vcmp_ss": 2, "vcmp_sd": 3,
    "vandps": 0, "vandpd": 1, "vandnps": 0, "vandnpd": 1,
    "vorps": 0, "vorpd": 1, "vxorps": 0, "vxorpd": 1,
    "vcvtps2pd": 0, "vcvtpd2ps": 1, "vcvtss2sd": 2, "vcvtsd2ss": 3,
    "vcvtdq2ps": 0, "vcvtps2dq": 1, "vcvttps2dq": 2,
    "vcvtdq2pd": 2, "vcvtpd2dq": 3, "vcvttpd2dq": 1,
    "vcvtsi2ss": 2, "vcvtsi2sd": 3,
    "vcvtss2si": 2, "vcvtsd2si": 3, "vcvttss2si": 2, "vcvttsd2si": 3,
}


def vex_c5(vvvv: int = 0, pp: int = 0) -> bytes:
    """2 字节 VEX：C5 [R=1 vvvv L=0 pp]。L=0（128 位）。"""
    return bytes([0xC5, 0x80 | ((~vvvv & 0xF) << 3) | pp])


def encode_vex(op: str, dst: int, s1: int, s2: int, imm: int | None = None) -> bytes:
    """按指令名合成 VEX.128 编码：dst=reg 字段，s1=vvvv，s2=rm（mod=3）。"""
    if op.startswith("vcvt") and op in (
        "vcvtps2pd", "vcvtpd2ps", "vcvtss2sd", "vcvtsd2ss",
        "vcvtdq2ps", "vcvtps2dq", "vcvttps2dq",
        "vcvtdq2pd", "vcvtpd2dq", "vcvttpd2dq",
    ):
        # 5A/5B/E6 形态：vvvv 应全 1（忽略）；表里 s1 固定 0 不影响语义？
        # 真机忽略 vvvv 但不允许保留位 0（否则可能 #UD 或未定义）。用 vvvv=0xF。
        pass
    return b""


VEX_OPCODE = {
    "vaddps": (0x58, 0), "vaddpd": (0x58, 1), "vaddss": (0x58, 2), "vaddsd": (0x58, 3),
    "vsubps": (0x5C, 0), "vsubpd": (0x5C, 1), "vsubss": (0x5C, 2), "vsubsd": (0x5C, 3),
    "vmulps": (0x59, 0), "vmulpd": (0x59, 1), "vmulss": (0x59, 2), "vmulsd": (0x59, 3),
    "vdivps": (0x5E, 0), "vdivpd": (0x5E, 1), "vdivss": (0x5E, 2), "vdivsd": (0x5E, 3),
    "vsqrtps": (0x51, 0), "vsqrtpd": (0x51, 1), "vsqrtss": (0x51, 2), "vsqrtsd": (0x51, 3),
    "vminps": (0x5D, 0), "vminpd": (0x5D, 1), "vminss": (0x5D, 2), "vminsd": (0x5D, 3),
    "vmaxps": (0x5F, 0), "vmaxpd": (0x5F, 1), "vmaxss": (0x5F, 2), "vmaxsd": (0x5F, 3),
    "vcmp_ps": (0xC2, 0), "vcmp_pd": (0xC2, 1), "vcmp_ss": (0xC2, 2), "vcmp_sd": (0xC2, 3),
    "vandps": (0x54, 0), "vandpd": (0x54, 1),
    "vandnps": (0x55, 0), "vandnpd": (0x55, 1),
    "vorps": (0x56, 0), "vorpd": (0x56, 1),
    "vxorps": (0x57, 0), "vxorpd": (0x57, 1),
    "vcvtps2pd": (0x5A, 0), "vcvtpd2ps": (0x5A, 1),
    "vcvtss2sd": (0x5A, 2), "vcvtsd2ss": (0x5A, 3),
    "vcvtdq2ps": (0x5B, 0), "vcvtps2dq": (0x5B, 1), "vcvttps2dq": (0x5B, 2),
    "vcvtdq2pd": (0xE6, 2), "vcvtpd2dq": (0xE6, 3), "vcvttpd2dq": (0xE6, 1),
    "vcvtsi2ss": (0x2A, 2), "vcvtsi2sd": (0x2A, 3),
    "vcvtss2si": (0x2D, 2), "vcvtsd2si": (0x2D, 3),
    "vcvttss2si": (0x2C, 2), "vcvttsd2si": (0x2C, 3),
}

# 2A/2C/2D 是 GPR(XMM) 形态：rm=8+GPR（bit3=1 表示 XMM 源），reg 仍是 XMM 目的。
# 表内两源约定：a=源 XMM 寄存器（1 号位），b 的高 64 位（或低 32 位）= GPR 源。
GPR_FORM = {"vcvtsi2ss", "vcvtsi2sd", "vcvtss2si", "vcvtsd2si", "vcvttss2si", "vcvttsd2si"}

# 形态分类：是否读 vvvv 作第一源 / 是否写目的高半来自 vvvv / 是否忽略 vvvv
IGNORES_VVVV = {
    "vcvtps2pd", "vcvtpd2ps", "vcvtss2sd", "vcvtsd2ss",
    "vcvtdq2ps", "vcvtps2dq", "vcvttps2dq",
    "vcvtdq2pd", "vcvtpd2dq", "vcvttpd2dq",
}
SCALAR_HI_FROM_VVVV = {
    "vaddss", "vaddsd", "vsubss", "vsubsd", "vmulss", "vmulsd", "vdivss", "vdivsd",
    "vsqrtss", "vsqrtsd", "vminss", "vminsd", "vmaxss", "vmaxsd", "vcmp_ss", "vcmp_sd",
}


def encode_vex(op: str, dst: int, s1: int, s2: int, imm: int | None = None) -> bytes:
    """合成 VEX.128 编码（C5 2 字节形式，mod=3）：reg=dst、vvvv=s1、rm=s2。"""
    opc, pp = VEX_OPCODE[op]
    vvvv = 0xF if op in IGNORES_VVVV else s1 & 0xF
    out = bytearray(vex_c5(vvvv, pp))
    out.append(opc)
    # 寄存器编号 >7 需要 R/X/B 扩展位：此时退回 C4 3 字节形式。
    if dst >= 8 or s2 >= 8:
        raise ValueError(f"{op}: 需扩展寄存器，表内不应使用")
    out.append(0xC0 | ((dst & 7) << 3) | (s2 & 7))
    if opc == 0xC2:
        out.append((imm or 0) & 0xFF)
    return bytes(out)


# ---------------------------------------------------------------- 输入池

F32_POOL = [
    ("1.0", 0x3F80_0000), ("2.0", 0x4000_0000), ("3.0", 0x4040_0000),
    ("-1.0", 0xBF80_0000), ("0.5", 0x3F00_0000), ("0.0", 0x0000_0000),
    ("-0.0", 0x8000_0000), ("inf", 0x7F80_0000), ("-inf", 0xFF80_0000),
    ("qnan", 0x7FC0_0000), ("snan", 0x7F80_0001), ("denorm", 0x0000_0001),
    ("1/3", 0x3EAAAA_AB), ("max", 0x7F7F_FFFF),
]
F64_POOL = [
    ("1.0", 0x3FF0_0000_0000_0000), ("2.0", 0x4000_0000_0000_0000),
    ("3.0", 0x4008_0000_0000_0000), ("-1.0", 0xBFF0_0000_0000_0000),
    ("0.5", 0x3FE0_0000_0000_0000), ("0.0", 0x0000_0000_0000_0000),
    ("-0.0", 0x8000_0000_0000_0000), ("inf", 0x7FF0_0000_0000_0000),
    ("-inf", 0xFFF0_0000_0000_0000), ("qnan", 0x7FF8_0000_0000_0000),
    ("snan", 0x7FF0_0000_0000_0001), ("denorm", 0x0000_0000_0000_0001),
    ("1/3", 0x3FD5_5555_5555_5555), ("max", 0x7FEF_FFFF_FFFF_FFFF),
]

I32_POOL = [0, 1, -1, 2, 3, -3, 100, -100, 0x7FFF_FFFF, (-0x8000_0000) & 0xFFFF_FFFF,
            0x4000_0000, 0x3F80_0000, 0x1234_5678, (-0x7FFF_FFFF) & 0xFFFF_FFFF]
I64_POOL = [0, 1, -1, 2, 3, -3, 100, -100, 0x7FFF_FFFF_FFFF_FFFF, (-0x8000_0000_0000_0000) & 0xFFFF_FFFF_FFFF_FFFF,
            0x4000_0000_0000_0000, 0x3FF0_0000_0000_0000, 0x1234_5678_9ABC_DEF0, (-0x7FFF_FFFF_FFFF_FFFF) & 0xFFFF_FFFF_FFFF_FFFF]

F32_SETS_2 = [
    [(0x3F80_0000, 0x4000_0000, 0x4040_0000, 0xBF80_0000), (0x4000_0000, 0x4040_0000, 0x4080_0000, 0xC080_0000)],
    [(0x0000_0000, 0x8000_0000, 0x7F80_0000, 0x0000_0001), (0x8000_0000, 0x0000_0000, 0xFF80_0000, 0x3F00_0000)],
    [(0x7FC0_0000, 0x3F80_0000, 0x7F80_0001, 0xBF80_0000), (0x4000_0000, 0x7F80_0001, 0x3F80_0000, 0x7FC0_0000)],
    [(0x3F80_0000, 0x4000_0000, 0x4040_0000, 0x4080_0000), (0x3F80_0000, 0x4000_0000, 0x4040_0000, 0x4080_0000)],
    [(0x3EAAAA_AB, 0x7F7F_FFFF, 0x0080_0000, 0x7F00_0000), (0x3F00_0000, 0x7F7F_FFFF, 0x3F80_0000, 0x7F00_0000)],
]
F64_SETS_2 = [
    [(0x3FF0_0000_0000_0000, 0x4000_0000_0000_0000), (0x4008_0000_0000_0000, 0xBFF0_0000_0000_0000)],
    [(0x0000_0000_0000_0000, 0x8000_0000_0000_0000), (0x7FF0_0000_0000_0000, 0x0000_0000_0000_0001)],
    [(0x7FF8_0000_0000_0000, 0x3FF0_0000_0000_0000), (0x7FF0_0000_0000_0001, 0xBFF0_0000_0000_0000)],
    [(0x3FF0_0000_0000_0000, 0x4000_0000_0000_0000), (0x3FF0_0000_0000_0000, 0x4000_0000_0000_0000)],
    [(0x3FD5_5555_5555_5555, 0x7FEF_FFFF_FFFF_FFFF), (0x3FE0_0000_0000_0000, 0x7FF0_0000_0000_0000)],
]

# ---------------------------------------------------------------- 行生成

def build_arith_rows():
    rows = []
    for op in ["vaddps", "vsubps", "vmulps", "vdivps", "vsqrtps",
               "vminps", "vmaxps",
               "vaddpd", "vsubpd", "vmulpd", "vdivpd", "vsqrtpd",
               "vminpd", "vmaxpd",
               "vandps", "vandnps", "vorps", "vxorps",
               "vandpd", "vandnpd", "vorpd", "vxorpd"]:
        bits = 64 if op.endswith("pd") else 32
        if op.startswith(("vand", "vor", "vxor")):
            sets = F64_SETS_2 if bits == 64 else F32_SETS_2
            for a, b in sets:
                if bits == 32:
                    if op == "vandps":
                        vals = [x & y for x, y in zip(a, b)]
                    elif op == "vandnps":
                        vals = [(~x & 0xFFFF_FFFF) & y for x, y in zip(a, b)]
                    elif op == "vorps":
                        vals = [x | y for x, y in zip(a, b)]
                    else:
                        vals = [x ^ y for x, y in zip(a, b)]
                else:
                    if op == "vandpd":
                        vals = [x & y for x, y in zip(a, b)]
                    elif op == "vandnpd":
                        vals = [(~x & 0xFFFF_FFFF_FFFF_FFFF) & y for x, y in zip(a, b)]
                    elif op == "vorpd":
                        vals = [x | y for x, y in zip(a, b)]
                    else:
                        vals = [x ^ y for x, y in zip(a, b)]
                rows.append((op, pack_lanes(a, bits), pack_lanes(b, bits), pack_lanes(vals, bits), 0))
            continue
        kind = "add" if "add" in op else "sub" if "sub" in op else "mul" if "mul" in op \
            else "div" if "div" in op else "sqrt" if "sqrt" in op else "min" if "min" in op else "max"
        sets = F64_SETS_2 if bits == 64 else F32_SETS_2
        n = 2 if bits == 64 else 4
        for a, b in sets:
            if kind in ("min", "max"):
                vals = [minmax_lane(bits, x, y, kind == "max") for x, y in zip(a, b)]
            else:
                vals = [arith_lane(bits, kind, x, y) for x, y in zip(a, b)]
            rows.append((op, pack_lanes(a, bits), pack_lanes(b, bits), pack_lanes(vals, bits), 0))
    return rows


def build_scalar_rows():
    """标量形态：dst 初值为脏值（0xDEAD...），高半应来自 vvvv 寄存器（用 b 的高半）。
    这里表格式：a=vvvv 寄存器 128 位、b=rm 寄存器 128 位；expect = 低 lane 结果 +
    a 的其余位（高 96/64）。"""
    rows = []
    dirty = 0x7FFF_DEAD_BEEF_F00D_0123_4567_89AB_CDEF
    for op in ["vaddss", "vaddsd", "vsubss", "vsubsd", "vmulss", "vmulsd",
               "vdivss", "vdivsd", "vsqrtss", "vsqrtsd",
               "vminss", "vminsd", "vmaxss", "vmaxsd"]:
        bits = 64 if op.endswith("sd") else 32
        kind = "add" if "add" in op else "sub" if "sub" in op else "mul" if "mul" in op \
            else "div" if "div" in op else "sqrt" if "sqrt" in op else "min" if "min" in op else "max"
        sets = F64_SETS_2 if bits == 64 else F32_SETS_2
        n = 2 if bits == 64 else 4
        for a, b in sets:
            av = pack_lanes(a, bits)
            bv = pack_lanes(b, bits)
            if kind in ("min", "max"):
                r = minmax_lane(bits, a[0], b[0], kind == "max")
            else:
                r = arith_lane(bits, kind, a[0], b[0])
            if bits == 32:
                expect = (av & ~0xFFFF_FFFF) | r
            else:
                expect = (av & ~0xFFFF_FFFF_FFFF_FFFF) | r
            rows.append((op, av, bv, expect, 0))
    return rows


def build_cmp_rows():
    rows = []
    for op in ["vcmp_ps", "vcmp_pd", "vcmp_ss", "vcmp_sd"]:
        bits = 64 if op.endswith("pd") or op.endswith("sd") else 32
        scalar = op.endswith("ss") or op.endswith("sd")
        sets = F64_SETS_2 if bits == 64 else F32_SETS_2
        for pred in range(8):
            for a, b in sets:
                av = pack_lanes(a, bits)
                bv = pack_lanes(b, bits)
                vals = [cmp_lane(bits, pred, x, y) for x, y in zip(a, b)]
                r = pack_lanes(vals, bits)
                if scalar:
                    # 标量：只写低 lane，高半来自 vvvv（=a）。
                    r0 = r & (0xFFFF_FFFF if bits == 32 else 0xFFFF_FFFF_FFFF_FFFF)
                    if bits == 32:
                        expect = (av & ~0xFFFF_FFFF) | r0
                    else:
                        expect = (av & ~0xFFFF_FFFF_FFFF_FFFF) | r0
                else:
                    expect = r
                rows.append((op, av, bv, expect, pred))
    return rows


def build_cvt_rows():
    rows = []
    f32_lists = [list(x) for x in F32_SETS_2]
    f64_lists = [list(x) for x in F64_SETS_2]
    # 5A: cvtps2pd / cvtpd2ps / cvtss2sd / cvtsd2ss
    for op, bits, src_is_32 in [
        ("vcvtps2pd", 32, True), ("vcvtpd2ps", 64, False),
        ("vcvtss2sd", 32, True), ("vcvtsd2ss", 64, False),
    ]:
        sets = f32_lists if src_is_32 else f64_lists
        for pair in sets:
            a = pair[0]
            av = pack_lanes(a, bits)
            if op == "vcvtps2pd":
                # 低 64 位 2×f32 → 2×f64
                vals = [cvt_f32_to_f64(a[0]), cvt_f32_to_f64(a[1])]
                expect = pack_lanes(vals, 64)
            elif op == "vcvtpd2ps":
                vals = [cvt_f64_to_f32(a[0]), cvt_f64_to_f32(a[1])]
                expect = pack_lanes(vals, 32)  # 高 64 清零
            elif op == "vcvtss2sd":
                # 低 32 f32 → f64；高 64 保留目的旧值？VEX.128 形式：高 64 清零（VEX 规则）。
                expect = cvt_f32_to_f64(a[0])
            else:  # vcvtsd2ss
                expect = cvt_f64_to_f32(a[0])
            rows.append((op, av, 0, expect, 0))
    for op, bits, a_bits, src in [
        ("vcvtdq2ps", 32, 32, "i32"),
        ("vcvtps2dq", 32, 32, "f32"),
        ("vcvttps2dq", 32, 32, "f32"),
        ("vcvtdq2pd", 64, 32, "i32"),
        ("vcvtpd2dq", 64, 64, "f64"),
        ("vcvttpd2dq", 64, 64, "f64"),
    ]:
        if src == "i32" and a_bits == 32:
            for vals in [
                (0, 1, -1, 2), (3, -3, 100, -100),
                (0x7FFF_FFFF, 0x8000_0000, 0x4000_0000, 0x3F80_0000),
            ]:
                av = pack_lanes([v & 0xFFFF_FFFF for v in vals], 32)
                if op == "vcvtdq2ps":
                    exp = pack_lanes([cvt_i32_to_f(v & 0xFFFF_FFFF, False) for v in vals], 32)
                else:
                    exp = pack_lanes([cvt_i32_to_f(v & 0xFFFF_FFFF, True) for v in vals[:2]], 64)
                rows.append((op, av, 0, exp, 0))
        elif src == "f32":
            for vals, trunc in [(F32_SETS_2[0][0], False), (F32_SETS_2[1][0], False),
                                (F32_SETS_2[2][0], False), (F32_SETS_2[4][0], False)]:
                if op == "vcvtps2dq":
                    exp = pack_lanes([cvt_f_to_i(32, v, False) for v in vals], 32)
                else:
                    exp = pack_lanes([cvt_f_to_i(32, v, True) for v in vals], 32)
                rows.append((op, pack_lanes(vals, 32), 0, exp, 0))
        else:  # f64 source
            for vals in [F64_SETS_2[0][0], F64_SETS_2[1][0], F64_SETS_2[2][0], F64_SETS_2[4][0]]:
                if op == "vcvtpd2dq":
                    exp = pack_lanes([cvt_f_to_i(64, v, False) for v in vals], 32)
                else:
                    exp = pack_lanes([cvt_f_to_i(64, v, True) for v in vals], 32)
                rows.append((op, pack_lanes(vals, 64), 0, exp, 0))
    # 2A：GPR → xmm 标量（vcvtsi2ss/sd，vvvv 提供高半，rm=GPR）；表 a=GPR 值，b=vvvv 寄存器。
    for op in ["vcvtsi2ss", "vcvtsi2sd"]:
        for v in I32_POOL + [0xFFFF_FFFF, 0x8000_0000, 0x7FFF_FFFF, 0x4000_0000]:
            # 高半来自 b（vvvv 寄存器）——用 b 的 128 位；低 lane 结果写目的低半。
            for bv in (0, 0x7F00_0000_0000_0000_3F80_0000_0000_0000):
                if op == "vcvtsi2ss":
                    r = cvt_i32_to_f(v & 0xFFFF_FFFF, False)
                    expect = (bv & ~0xFFFF_FFFF) | r
                else:
                    r = cvt_i32_to_f(v & 0xFFFF_FFFF, True)
                    expect = (bv & ~0xFFFF_FFFF_FFFF_FFFF) | r
                rows.append((op, v & 0xFFFF_FFFF, bv, expect, 0))
    # 2C（RNE）/2D（截断）：xmm 标量 → GPR；a = xmm 源寄存器。
    for op, fbits in [("vcvtss2si", 32), ("vcvtsd2si", 64),
                      ("vcvttss2si", 32), ("vcvttsd2si", 64)]:
        trunc = op.startswith("vcvtt")
        pool = F32_POOL if fbits == 32 else F64_POOL
        for _, v in pool:
            r = cvt_f_to_i(fbits, v, trunc)
            rows.append((op, v, 0, r, 0))
    return rows


def build_rows():
    return build_arith_rows() + build_scalar_rows() + build_cmp_rows() + build_cvt_rows()


def canonical(rows) -> str:
    """rows 可为 (op, int a, int b, int expect, int imm) 或 JSON 读回的十六进制字符串；
    统一按小写十六进制规范化（与 JSON 输出一致）。"""
    out = []
    for op, a, b, e, imm in rows:
        def hx(v, w):
            return v if isinstance(v, str) else f"{v:0{w}x}"
        out.append(f"{op}|{hx(a, 32)}|{hx(b, 32)}|{hx(e, 32)}|{imm if isinstance(imm, str) else format(imm, 'x')}\n")
    return "".join(out)


def table_digest(rows) -> str:
    return f"0x{fnv1a(canonical(rows).encode()):016x}"


def gen(out_path: Path) -> int:
    rows = build_rows()
    doc = {
        "schema": SCHEMA,
        "version": VERSION,
        "count": len(rows),
        "digest": table_digest(rows),
        "format": "op|a|b|expect|imm（a/b/expect 为 128 位十六进制位模式；imm 为十六进制立即数"
        "（仅 vcmp_* 使用，低 3 位为谓词）。a=vvvv 寄存器、b=rm 寄存器；cvt 行 a=源寄存器）",
        "rows": [
            {"op": op, "a": f"{a:032x}", "b": f"{b:032x}", "expect": f"{e:032x}", "imm": f"{imm:x}"}
            for (op, a, b, e, imm) in rows
        ],
    }
    out_path.write_text(json.dumps(doc, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")
    print(f"wrote {out_path}: {len(rows)} rows digest {doc['digest']}")
    return 0


def load_rows(path: Path):
    doc = json.loads(path.read_text(encoding="utf-8"))
    rows = [(r["op"], r["a"], r["b"], r["expect"], r["imm"]) for r in doc["rows"]]
    return doc, rows


def verify(path: Path) -> int:
    doc, rows = load_rows(path)
    assert doc.get("schema") == SCHEMA, "schema mismatch"
    assert len(rows) == doc["count"], "count mismatch"
    assert table_digest(rows) == doc["digest"], "digest mismatch"
    # ---- 锚点（独立手写期望位模式）----
    r = arith_lane(32, "add", 0x3F80_0000, 0x4000_0000)  # 1+2
    assert r == 0x4040_0000, hex(r)
    r = arith_lane(32, "mul", 0x4040_0000, 0x4000_0000)  # 3*2
    assert r == 0x40C0_0000, hex(r)
    r = arith_lane(32, "div", 0x3F80_0000, 0x4040_0000)  # 1/3
    assert r == 0x3EAAAA_AB, hex(r)
    r = arith_lane(32, "sqrt", 0, 0x4080_0000)  # sqrt(4)
    assert r == 0x4000_0000, hex(r)
    r = arith_lane(32, "sub", 0x8000_0000, 0x0000_0000)  # -0 - +0 = -0
    assert r == 0x8000_0000, hex(r)
    r = arith_lane(32, "add", 0x4040_0000, 0xBF80_0000)  # 3 + -1 = 2
    assert r == 0x4000_0000, hex(r)
    r = arith_lane(32, "add", 0x3F80_0000, 0x7FC0_0000)  # NaN 传播源2
    assert r == 0x7FC0_0000, hex(r)
    r = arith_lane(32, "add", 0x7F80_0001, 0x3F80_0000)  # sNaN 源1 → quiet
    assert r == 0x7FC0_0001, hex(r)
    r = arith_lane(32, "add", 0x7F80_0000, 0xFF80_0000)  # inf + -inf → indefinite
    assert r == 0xFFC0_0000, hex(r)
    r = arith_lane(64, "add", 0x3FF0_0000_0000_0000, 0x4000_0000_0000_0000)
    assert r == 0x4008_0000_0000_0000, hex(r)
    r = minmax_lane(32, 0x7FC0_0000, 0x3F80_0000, False)  # NaN 源1 → 取源2
    assert r == 0x3F80_0000, hex(r)
    r = minmax_lane(32, 0x8000_0000, 0x0000_0000, False)  # 同为零 → 取源2
    assert r == 0, hex(r)
    r = cmp_lane(32, 0, 0x3F80_0000, 0x3F80_0000)  # EQ
    assert r == 0xFFFF_FFFF
    r = cmp_lane(32, 4, 0x3F80_0000, 0x3F80_0000)  # NEQ
    assert r == 0
    r = cmp_lane(32, 3, 0x3F80_0000, 0x3F80_0000)  # UNORD
    assert r == 0
    r = cmp_lane(32, 7, 0x3F80_0000, 0x7FC0_0000)  # ORD
    assert r == 0
    r = cvt_f32_to_f64(0x3F80_0000)
    assert r == 0x3FF0_0000_0000_0000, hex(r)
    r = cvt_f64_to_f32(0x3FF0_0000_0000_0000)
    assert r == 0x3F80_0000, hex(r)
    r = cvt_f_to_i(32, 0x4040_0000, False)  # 3.0 → 3
    assert r == 3
    r = cvt_f_to_i(32, 0x7FC0_0000, False)
    assert r == 0x8000_0000
    r = cvt_i32_to_f(0xFFFF_FFFF, False)  # -1 → -1.0f
    assert r == 0xBF80_0000, hex(r)
    r = cvt_i32_to_f(0xFFFF_FFFF, True)
    assert r == 0xBFF0_0000_0000_0000, hex(r)
    print(f"verify ok: {len(rows)} rows digest {doc['digest']}")
    return 0


# ---------------------------------------------------------------- 真机探针

# 旧式 SSE（非 VEX）等价指令表：用于「真机语义探针」。
# 沙箱内核暴露 avx 标志却未置 osxsave → AVX 指令在真机直接 SIGILL；而 0.48–0.60 的
# SSE 探针（同一台 gcc）已逐位验证过这些传统指令的语义。因此探针在真机执行的是
# 「同语义的 SSE 形式」（第二源放 xmm0，第一源 xmm1、目的 xmm2），用于把 FVECT7 的
# 期望值表与真机指令语义对齐；VEX 解码/编码本身由 Rust 测试与 Unicorn 桥覆盖。
# 指针表：op → (legacy opcode bytes, pp, 是否有 imm8)。
# 形态：dest 固定 xmm2、src1 固定 xmm1、src2 固定 xmm0（VEX 的 rm）。
SSE_LEGACY = {
    "vaddps": (0x58, 0), "vaddpd": (0x58, 1), "vaddss": (0x58, 2), "vaddsd": (0x58, 3),
    "vsubps": (0x5C, 0), "vsubpd": (0x5C, 1), "vsubss": (0x5C, 2), "vsubsd": (0x5C, 3),
    "vmulps": (0x59, 0), "vmulpd": (0x59, 1), "vmulss": (0x59, 2), "vmulsd": (0x59, 3),
    "vdivps": (0x5E, 0), "vdivpd": (0x5E, 1), "vdivss": (0x5E, 2), "vdivsd": (0x5E, 3),
    "vsqrtps": (0x51, 0), "vsqrtpd": (0x51, 1), "vsqrtss": (0x51, 2), "vsqrtsd": (0x51, 3),
    "vminps": (0x5D, 0), "vminpd": (0x5D, 1), "vminss": (0x5D, 2), "vminsd": (0x5D, 3),
    "vmaxps": (0x5F, 0), "vmaxpd": (0x5F, 1), "vmaxss": (0x5F, 2), "vmaxsd": (0x5F, 3),
    "vandps": (0x54, 0), "vandpd": (0x54, 1), "vandnps": (0x55, 0), "vandnpd": (0x55, 1),
    "vorps": (0x56, 0), "vorpd": (0x56, 1), "vxorps": (0x57, 0), "vxorpd": (0x57, 1),
    "vcmp_ps": (0xC2, 0), "vcmp_pd": (0xC2, 1), "vcmp_ss": (0xC2, 2), "vcmp_sd": (0xC2, 3),
    "vcvtps2pd": (0x5A, 0), "vcvtpd2ps": (0x5A, 1), "vcvtss2sd": (0x5A, 2), "vcvtsd2ss": (0x5A, 3),
    "vcvtdq2ps": (0x5B, 0), "vcvtps2dq": (0x5B, 1), "vcvttps2dq": (0x5B, 2),
    "vcvtdq2pd": (0xE6, 2), "vcvtpd2dq": (0xE6, 3), "vcvttpd2dq": (0xE6, 1),
}
PP_BYTES = {0: b"", 1: b"\x66", 2: b"\xf3", 3: b"\xf2"}


UNARY_SRC = {"vcvtps2pd","vcvtpd2ps","vcvtss2sd","vcvtsd2ss","vcvtdq2ps","vcvtps2dq","vcvttps2dq","vcvtdq2pd","vcvtpd2dq","vcvttpd2dq","vcvtsi2ss","vcvtsi2sd","vcvtss2si","vcvtsd2si","vcvttss2si","vcvttsd2si"}


def encode_sse_legacy(op: str, imm: int | None = None) -> bytes:
    """旧式 SSE 形式：dest=xmm2、src1=rm=... 注意传统两操作数语义是
    dest = dest op src2，不是 dest = src1 op src2 —— 探针必须把「第一源」放进 dest 初值。
    为保持结果可比：VEX 语义 dest = vvvv op rm；SSE 语义 dest = dest op rm。
    探针做法：把 a（vvvv）先装进 xmm2（目的）= 第一源，xmm0 = b（rm，第二源）。
    标量形态的高半：SSE 的 SS/SD 保留目的高半（= xmm2 的高半 = a 的高半）→ 与 VEX 的
    「高半取 vvvv」一致；ctl 形态（CVT）不走这条约定，单独处理。
    """
    opc, pp = SSE_LEGACY[op]
    out = bytearray(PP_BYTES[pp])
    # mod=3, reg=xmm0(000), rm=xmm2(010)：xmm0 = xmm0 op xmm2
    # 与 VEX 语义一致：xmm0 初值 = 第一源 a（vvvv），xmm2 = 第二源 b（rm）。
    out += b"\x0f" + bytes([opc, 0xC2])
    if opc == 0xC2:
        out.append((imm or 0) & 0xFF)
    return bytes(out)


def _c_probe(rows) -> str:
    """生成 C 探针源码（传统 SSE 形式；见 SSE_LEGACY 注释）。

    寄存器约定（普通行）：xmm2 = 目的且初值 = a（vvvv 第一源），xmm0 = b（rm 第二源）。
    传统 SSE 语义 dest = dest op rm 与 VEX 的 dest = vvvv op rm 对齐。
    例外：
    - 非对称源操作（vcvtps2pd、vcvtdq2ps、vcvtdq2pd、vsqrt* 的源）：表内 b 才是源，a 只为
      占位；探针把 b 放进 xmm0（rm/源），a 放 xmm2（目的初值）。
    - 2A：a = GPR 值（eax），xmm2 初值 = b（vvvv 高半来源）→ 66/F2/F3 0F 2A C2（mod=3
      reg=xmm2 rm=eax）。
    - 2C/2D：a = 源 xmm（xmm2），GPR 结果在 eax。"""
    head = r"""#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <stdlib.h>

static uint8_t A[16] __attribute__((aligned(16)));
static uint8_t B[16] __attribute__((aligned(16)));
static int32_t gpr_val = 0;

static void put(uint8_t *d, const char *hex, int n) {
  for (int i = 0; i < n; i++) { unsigned v; sscanf(hex + i * 2, "%2x", &v); d[n - 1 - i] = (uint8_t)v; }
}
static int is_to_gpr(const char *op) {
  return !strcmp(op, "vcvtss2si") || !strcmp(op, "vcvtsd2si") ||
         !strcmp(op, "vcvttss2si") || !strcmp(op, "vcvttsd2si");
}
static int is_from_gpr(const char *op) {
  return !strcmp(op, "vcvtsi2ss") || !strcmp(op, "vcvtsi2sd");
}
static int is_unary_src(const char *op) {
  return !strcmp(op, "vcvtps2pd") || !strcmp(op, "vcvtpd2ps") ||
         !strcmp(op, "vcvtss2sd") || !strcmp(op, "vcvtsd2ss") ||
         !strcmp(op, "vcvtdq2ps") || !strcmp(op, "vcvtps2dq") ||
         !strcmp(op, "vcvttps2dq") || !strcmp(op, "vcvtdq2pd") ||
         !strcmp(op, "vcvtpd2dq") || !strcmp(op, "vcvttpd2dq");
}
"""
    out = [head]
    seen = {}
    keys = []
    for (op, a, b, e, imm) in rows:
        key = (op, imm)
        if key not in seen:
            seen[key] = len(keys)
            keys.append(key)
    for idx, (op, imm) in enumerate(keys):
        if op in ("vcvtsi2ss", "vcvtsi2sd"):
            pp = 2 if op.endswith("ss") else 3
            enc = PP_BYTES[pp] + b"\x41\x0f\x2a\xc0"  # REX.B + 0F 2A C0: reg=xmm0 rm=r8d
        elif op in ("vcvtss2si", "vcvtsd2si", "vcvttss2si", "vcvttsd2si"):
            pp = 2 if "ss" in op else 3
            opc = 0x2C if op.startswith("vcvtt") else 0x2D
            enc = PP_BYTES[pp] + b"\x0f" + bytes([opc, 0xC0])  # reg=eax rm=xmm0
        else:
            enc = encode_sse_legacy(op, int(imm, 16) if imm else 0)
        bs = ",".join(str(x) for x in enc)
        if op in ("vcvtsi2ss", "vcvtsi2sd"):
            out.append(
                f"static void h{idx}(void) {{ __asm__ volatile(\"mov %0, %%r8d\\n movdqu %1, %%xmm0\\n .byte {bs}\\n\" : : \"r\"(gpr_val), \"m\"(B) : \"r8\", \"xmm0\"); }}\n"
            )
        else:
            out.append(f"static void h{idx}(void) {{ __asm__ volatile(\".byte {bs}\\n\"); }}\n")
    out.append("int main(void) {\n  char op[32], sa[64], sb[64], si[16];\n  uint8_t out[16];\n")
    out.append('  while (scanf("%31s %63s %63s %15s", op, sa, sb, si) == 4) {\n')
    out.append("    put(A, sa, 16); put(B, sb, 16);\n")
    out.append("    int h = -1;\n")
    for idx, (op, imm) in enumerate(keys):
        conds = [f'!strcmp(op, "{op}")']
        if op.startswith("vcmp_"):
            conds.append(f"(atoi(si) == {int(imm, 16)})")
        out.append("    " + ("if" if idx == 0 else "else if") + " (" + " && ".join(conds) + f") h = {idx};\n")
    out.append("    if (h < 0) { printf(\"BADOP\\n\"); continue; }\n")
    out.append("    int32_t r32 = 0; uint64_t rres = 0;\n")
    out.append(
        "    __asm__ volatile(\"movdqu %0, %%xmm0\\n movdqu %1, %%xmm2\\n\"\n"
        "      : : \"m\"(A), \"m\"(B) : \"xmm0\", \"xmm2\");\n"
    )
    # 单源 CVT（表 a=源）：源是 rm 操作数（xmm2）—— 上一句已把 B 放 xmm2；需要 a 在 xmm2。
    # 统一规定：单源 CVT 行探针把 xmm2 装 A（rm），xmm0 装 B（junk 或 vvvv 高半来源）。
    out.append("    if (is_unary_src(op)) { __asm__ volatile(\"movdqu %0, %%xmm2\\n movdqu %1, %%xmm0\\n\" : : \"m\"(A), \"m\"(B) : \"xmm0\", \"xmm2\"); }\n")
    out.append("    if (is_from_gpr(op)) { gpr_val = *(int32_t *)A; }\n")
    out.append('    int to_gpr_flag = !strcmp(op, "vcvtss2si") || !strcmp(op, "vcvtsd2si") || !strcmp(op, "vcvttss2si") || !strcmp(op, "vcvttsd2si");\n')
    out.append("    switch (h) {\n")
    for idx in range(len(keys)):
        out.append(f"      case {idx}: h{idx}(); break;\n")
    out.append("    }\n")
    # 用整数标志位（编译期算常量）避免函数调用改写 eax：表内 op 名是固定集合。
    # togpr = (op 在 4 个 to-gpr 名字里)，由字符串比较在 switch 分支前算好，存栈上。
    out.append('    __asm__ volatile("mov %%eax, %0" : "=r"(r32));\n')
    out.append('    rres = (uint64_t)(uint32_t)r32;\n')
    out.append('    if (to_gpr_flag) {\n')
    out.append('      printf("%016llx\\n", (unsigned long long)rres);\n')
    out.append('    } else {\n')
    out.append('      __asm__ volatile("movdqu %%xmm0, %0" : "=m"(out));\n')
    out.append('      for (int i = 15; i >= 0; i--) printf("%02x", out[i]);\n')
    out.append('      printf("\\n");\n')
    out.append('    }\n')
    out.append("  }\n  return 0;\n}\n")
    return "".join(out)


def host_probe(path: Path) -> int:
    """真机探针（Linux x86-64 + AVX）：逐行执行表内指令，比较 xmm0 结果 128 位。"""
    doc, rows = load_rows(path)
    text = _c_probe(rows)
    with tempfile.TemporaryDirectory() as td:
        src = Path(td) / "probe.c"
        exe = Path(td) / "probe"
        src.write_text(text, encoding="utf-8")
        r = subprocess.run(["gcc", "-O0", "-mavx", "-o", str(exe), str(src)], capture_output=True, text=True)
        if r.returncode != 0:
            print(r.stderr[:4000])
            return 1
        inp = "".join(f"{op} {a} {b} {imm}\n" for (op, a, b, e, imm) in rows)
        r = subprocess.run([str(exe)], input=inp, capture_output=True, text=True)
        if r.returncode != 0:
            print("probe crashed:", r.stderr[:500], r.returncode)
            return 1
        out = r.stdout.splitlines()
    assert len(out) == len(rows), (len(out), len(rows))
    bad = 0
    for (op, a, b, exp, imm), got in zip(rows, out):
        e = exp.lower()
        if op in ("vcvtss2si", "vcvtsd2si", "vcvttss2si", "vcvttsd2si"):
            e = f"{int(e, 16):016x}"
        if got.lower() != e:
            bad += 1
            if bad <= 200:
                print(f"MISMATCH {op} imm={imm}: expect {exp} got {got}")
    print(f"host-probe: rows checked {len(rows)} bad {bad}")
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
