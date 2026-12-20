#!/usr/bin/env python3
"""PANOPT SSE 浮点 MIN/MAX + CMP 谓词期望值表生成器（0.50.0 起，0.51.0 扩展，PANOPT-FVECT2）。

定位与红线（与 float_vectors.py 一致）：
- 离线工具，不进 Cargo workspace，不被 cargo test 依赖；产物是纯数据 JSON。
- 零外部 Python 依赖（只用标准库 struct/json/hashlib/argparse/subprocess）。
- 不读 Unicorn/QEMU 源码（GPL-2.0 风险边界不变）。

本表覆盖 SSE/SSE2 MIN/MAX 的 4 个指令族：f32_min / f32_max / f64_min / f64_max，
以及 0.51.0 新增的 CMP 谓词真值子集 f32_cmp_<pred> / f64_cmp_<pred>（8 谓词 × 9 对边界）。
语义来源是 Intel SDM 明文规则（不是猜宿主行为）：
  IF (SRC1 is NaN) OR (SRC2 is NaN) OR ((SRC1 = ±0) AND (SRC2 = ±0))
  THEN DEST := SRC2                      # 原样位模式，不 quiet
  ELSE IF (作 min 时 SRC1 < SRC2) 或 (作 max 时 SRC1 > SRC2)
  THEN DEST := SRC1 ELSE DEST := SRC2    # 等值也返回 SRC2

双源交叉验证：
- 源 1：本脚本的 Python 独立实现 ref_minmax()（按 SDM 规则逐条计算，位模式输出）；
- 源 2：--host-probe 在宿主 x86-64 上用内联汇编执行同一条 SSE 指令（临时编译，
  不进仓库），逐条比对位模式；不一致即报错。
（0.50.0 已用真机探针确认：NaN 返回源2 原样、SNaN 不 quiet、±0 返回源2、
 标量高 96/64 位保留、0F 54-57 带 F2/F3 前缀 #UD。）

用法：
  python3 differential/float_vectors_ext.py --gen differential/float_vectors_ext.json
  python3 differential/float_vectors_ext.py --verify differential/float_vectors_ext.json
  python3 differential/float_vectors_ext.py --host-probe differential/float_vectors_ext.json
"""

from __future__ import annotations

import argparse
import json
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

SCHEMA = "PANOPT-FVECT2"
VERSION = "0.53.0"
OPS = ["f32_min", "f32_max", "f64_min", "f64_max"]
CMP_OPS = [f"f{n}_{t}_{p}" for n in (32, 64) for t in ("cmp", "ucomi") for p in ("eq","lt","le","unord","neq","nlt","nle","ord")]
CMP_PREDS = ["eq","lt","le","unord","neq","nlt","nle","ord"]

# 16 个边界位模式（±0 / ±1 / 2 / 3 / 0.5 / ±inf / QNaN ×2 / SNaN ×2 / 次正规 / 最大有限）
F32_BOUNDARY = [
    0x00000000,  # +0
    0x80000000,  # -0
    0x3F800000,  # 1.0
    0xBF800000,  # -1.0
    0x40000000,  # 2.0
    0x40400000,  # 3.0
    0x3F000000,  # 0.5
    0x7F800000,  # +inf
    0xFF800000,  # -inf
    0x7FC00001,  # QNaN payload 1
    0x7FC00002,  # QNaN payload 2
    0x7F800003,  # SNaN payload 3
    0x7F800004,  # SNaN payload 4
    0x00000001,  # 最小次正规
    0x7F7FFFFF,  # 最大有限
    0xFF7FFFFF,  # -最大有限
]
F64_BOUNDARY = [
    0x0000000000000000,
    0x8000000000000000,
    0x3FF0000000000000,
    0xBFF0000000000000,
    0x4000000000000000,
    0x4008000000000000,
    0x3FE0000000000000,
    0x7FF0000000000000,
    0xFFF0000000000000,
    0x7FF8000000000001,
    0x7FF8000000000002,
    0x7FF0000000000003,
    0x7FF0000000000004,
    0x0000000000000001,
    0x7FEFFFFFFFFFFFFF,
    0xFFEFFFFFFFFFFFFF,
]

FNV_BASIS = 0xCBF29CE484222325
FNV_PRIME = 0x100000001B3


def fnv1a(data: bytes) -> int:
    h = FNV_BASIS
    for b in data:
        h ^= b
        h = (h * FNV_PRIME) & 0xFFFF_FFFF_FFFF_FFFF
    return h


def is_nan(x: int, bits: int) -> bool:
    if bits == 32:
        return (x & 0x7FFFFFFF) > 0x7F800000
    return (x & 0x7FFFFFFFFFFFFFFF) > 0x7FF0000000000000


def is_zero(x: int, bits: int) -> bool:
    if bits == 32:
        return (x & 0x7FFFFFFF) == 0
    return (x & 0x7FFFFFFFFFFFFFFF) == 0


def to_float(x: int, bits: int) -> float:
    if bits == 32:
        return struct.unpack("<f", struct.pack("<I", x))[0]
    return struct.unpack("<d", struct.pack("<Q", x))[0]


def ref_minmax(op: str, a: int, b: int) -> int:
    """按 Intel SDM 规则独立计算 MIN/MAX 的期望位模式。"""
    bits = 32 if op.startswith("f32_") else 64
    want_max = op.endswith("_max")
    if is_nan(a, bits) or is_nan(b, bits) or (is_zero(a, bits) and is_zero(b, bits)):
        return b  # 源2 原样位模式（不 quiet）
    fa = to_float(a, bits)
    fb = to_float(b, bits)
    pick_a = (fa > fb) if want_max else (fa < fb)
    return a if pick_a else b  # 等值也返回源2


# CMP 边界对（9 对）：涵盖小于/大于/等于/±0/NaN 在源1/源2/双源
CMP_PAIRS32 = [
    (0x3F800000, 0x40000000),  # 1 < 2
    (0x40000000, 0x3F800000),  # 2 > 1
    (0x3F800000, 0x3F800000),  # 1 == 1
    (0x80000000, 0x00000000),  # -0 == +0
    (0x00000000, 0x80000000),  # +0 == -0
    (0x7FC00001, 0x3F800000),  # QNaN 源1
    (0x3F800000, 0x7FC00002),  # QNaN 源2
    (0x7F800001, 0x3F800000),  # SNaN 源1
    (0x3F800000, 0x7F800003),  # SNaN 源2
]
CMP_PAIRS64 = [
    (0x3FF0000000000000, 0x4000000000000000),
    (0x4000000000000000, 0x3FF0000000000000),
    (0x3FF0000000000000, 0x3FF0000000000000),
    (0x8000000000000000, 0x0000000000000000),
    (0x0000000000000000, 0x8000000000000000),
    (0x7FF8000000000001, 0x3FF0000000000000),
    (0x3FF0000000000000, 0x7FF8000000000002),
    (0x7FF0000000000001, 0x3FF0000000000000),
    (0x3FF0000000000000, 0x7FF0000000000003),
]
# IEEE-754 compareQuiet 谓词真值（UNORD 为 quiet：源为 SNaN 只置无效不陷阱）
CMP_SEM = {
    "eq":    lambda x, y: None if (x is None or y is None) else x == y,
    "lt":    lambda x, y: False if (x is None or y is None) else x < y,
    "le":    lambda x, y: False if (x is None or y is None) else x <= y,
    "unord": lambda x, y: (x is None) or (y is None),
    "neq":   lambda x, y: not CMP_SEM["eq"](x, y),
    "nlt":   lambda x, y: not CMP_SEM["lt"](x, y),
    "nle":   lambda x, y: not CMP_SEM["le"](x, y),
    "ord":   lambda x, y: not CMP_SEM["unord"](x, y),
}

def ref_cmp(pred: str, a: int, b: int, bits: int) -> int:
    """按 IEEE-754 compareQuiet 谓词返回 全1/全0（位宽=bits 的掩码）。"""
    fa = None if is_nan(a, bits) else to_float(a, bits)
    fb = None if is_nan(b, bits) else to_float(b, bits)
    v = CMP_SEM[pred](fa, fb)
    full = (1 << bits) - 1
    return full if v else 0

def ref_ucomi(a: int, b: int, bits: int) -> dict:
    """UCOMI/COMI 的 ZF/PF/CF：无序 111、大于 000、小于 001、等于 100。"""
    if is_nan(a, bits) or is_nan(b, bits):
        return {"zf": 1, "pf": 1, "cf": 1}
    fa, fb = to_float(a, bits), to_float(b, bits)
    if fa == fb:
        return {"zf": 1, "pf": 0, "cf": 0}
    if fa < fb:
        return {"zf": 0, "pf": 0, "cf": 1}
    return {"zf": 0, "pf": 0, "cf": 0}


# ---------------------------------------------------------------- 0.52.0 CVT 子集
#
# 语义按 Intel SDM（无 MXCSR 建模，固定默认 RNE；越界/NaN → indefinite 0x80000000）：
#   f32_to_f64  CVTPS2PD/CVTSS2SD：位数增大必精确；NaN → quiet，payload 左移 29
#               （f32 22 位 frac → f64 51 位 frac，NaN quiet 位 1<<22）。
#   f64_to_f32  CVTPD2PS/CVTSD2SS：RNE；NaN → quiet，payload 右移 29（低 29 位丢弃，
#               高 23 位保留 → 若全 0 低位则剩 quiet 位 0x400000）；inf/次正规/溢出
#               （大 → inf）。
#   f32_to_i32  CVTPS2DQ(RNE) / CVTTPS2DQ(截断)：越界/NaN → 0x80000000。
#   f64_to_i32  CVTPD2DQ(RNE) / CVTTPD2DQ(截断)：同。
#   i32_to_f32  CVTDQ2PS：RNE，i32→f32 可能丢精度（-2^31 除外精确）。
#   i32_to_f64  CVTDQ2PD：精确。
#
# 这些值来自 Intel SDM 规则 + Berkeley TestFloat 3e 权威向量（--testfloat DIR），
# 再与宿主机 SSE 探针（--host-probe）交叉验证。

CVT_TF = ["f32_to_f64", "f64_to_f32", "f32_to_i32", "f64_to_i32", "i32_to_f32", "i32_to_f64"]
CVT_OPS = ["f32_to_f64", "f64_to_f32", "f32_to_i32_rne", "f32_to_i32_trunc",
           "f64_to_i32_rne", "f64_to_i32_trunc", "i32_to_f32", "i32_to_f64",
           "f32_to_i64_rne", "f32_to_i64_trunc", "f64_to_i64_rne", "f64_to_i64_trunc",
           "i64_to_f32", "i64_to_f64"]


def _cvt_f32_to_f64(a: int) -> int:
    """f32 → f64：精确（含次正规正规化）；NaN → quiet，payload 左移 29。"""
    sign = (a >> 31) & 1
    exp = (a >> 23) & 0xFF
    frac = a & 0x7FFFFF
    if exp == 0xFF:
        if frac == 0:
            return (sign << 63) | (0x7FF << 52)
        q = frac | 0x400000
        return (sign << 63) | (0x7FF << 52) | (q << 29)
    if exp == 0:
        if frac == 0:
            return sign << 63
        e = 1023 - 126
        while not (frac & 0x800000):
            frac <<= 1
            e -= 1
        return (sign << 63) | (e << 52) | ((frac & 0x7FFFFF) << 29)
    return (sign << 63) | ((exp - 127 + 1023) << 52) | (frac << 29)


def _cvt_f64_to_f32(a: int) -> int:
    """f64 → f32 RNE（含次正规/溢出 → inf）；NaN → quiet，payload 右移 29。"""
    sign = (a >> 63) & 1
    exp = (a >> 52) & 0x7FF
    frac = a & 0xFFFFFFFFFFFFF
    if exp == 0x7FF:
        if frac == 0:
            return (sign << 31) | (0xFF << 23)
        q = (frac | (1 << 51)) >> 29
        if q & 0x7FFFFF == 0:
            q |= 0x400000
        return (sign << 31) | (0xFF << 23) | (q & 0x7FFFFF)
    if exp == 0:
        if frac == 0:
            return sign << 31
        e = -1022
        m = frac
    else:
        e = exp - 1023
        m = frac | (1 << 52)
    if e > 127:
        return (sign << 31) | (0xFF << 23)
    if e >= -126:
        # 去掉隐含位：保留 24 位（1 + 23 位 frac），再 round-to-nearest-even
        full = m >> 28   # 25 位：bit24 是进位观察位
        rem = m & ((1 << 28) - 1)
        full &= 0xFFFFFF  # 24 位（隐含 1 + 23 frac）
        top = (m >> 52) & 1  # 隐含位
        guard = top  # placeholder replaced below
        # 正确做法：m 为 53 位（bit52=隐含 1）。目标 24 位。
        low = m & ((1 << 29) - 1)
        keep = m >> 29       # 24 位（bit23 隐含 1）
        half = 1 << 28
        inc = low > half or (low == half and (keep & 1))
        keep += 1 if inc else 0
        if keep == (1 << 24):
            keep >>= 1
            e += 1
            if e > 127:
                return (sign << 31) | (0xFF << 23)
        return (sign << 31) | ((e + 127) << 23) | (keep & 0x7FFFFF)
    # 次正规：值 = m × 2^(e-52)；目标 f32 次正规 = k × 2^-149
    shift = -149 - (e - 52)
    if shift >= 64:
        return sign << 31
    k = m >> shift
    rem = m & ((1 << shift) - 1)
    half = 1 << (shift - 1)
    if rem > half or (rem == half and (k & 1)):
        k += 1
    if k == (1 << 23):
        return (sign << 31) | (1 << 23)
    return (sign << 31) | (k & 0x7FFFFF)


def _cvt_float_to_i32(a: int, bits: int, trunc: bool) -> int:
    """浮点 → i32（RNE 或向零截断）；越界/NaN → 0x80000000（x86 indefinite）。"""
    if bits == 32:
        sign = (a >> 31) & 1
        exp = (a >> 23) & 0xFF
        frac = a & 0x7FFFFF
        zero = 0
        if exp == 0xFF:
            return 0x80000000
        if exp == 0:
            return zero
        e = exp - 127
        m = frac | 0x800000
        if e > 31:
            return 0x80000000
        if e == 31:
            # 1.0×2^31 仅当 frac==0 且为正 → 越界；全越界
            return 0x80000000
        if e < -1:
            return zero
        if e == -1:
            # [0.5, 1.0)：只有恰为 ±0.5（frac==0）ties-to-even 到 0；>0.5 一律 RNE 到 ±1。
            # （0.52.0 误用 frac<0x400000，REG-014；0.53.0 修正）
            if trunc or frac == 0:
                return zero
            return 0xFFFFFFFF if sign else 1
        shift = 23 - e
        if shift >= 0:
            v = m >> shift
            rem = m & ((1 << shift) - 1)
            half = 1 << (shift - 1) if shift > 0 else 0
        else:
            v = m << (-shift)
            rem = 0
            half = 0
        if not trunc and shift > 0 and (rem > half or (rem == half and (v & 1))):
            v += 1
        if sign:
            if v > 0x80000000:
                return 0x80000000
            return (-v) & 0xFFFFFFFF
        if v > 0x7FFFFFFF:
            return 0x80000000
        return v
    else:
        sign = (a >> 63) & 1
        exp = (a >> 52) & 0x7FF
        frac = a & 0xFFFFFFFFFFFFF
        zero = 0
        if exp == 0x7FF:
            return 0x80000000
        if exp == 0:
            return zero
        e = exp - 1023
        m = frac | (1 << 52)
        if e > 31:
            return 0x80000000
        if e == 31:
            return 0x80000000
        if e < -1:
            return zero
        if e == -1:
            # [0.5, 1.0)：同 f32 修正（REG-014）
            if trunc or frac == 0:
                return zero
            return 0xFFFFFFFF if sign else 1
        shift = 52 - e
        if shift >= 0:
            v = m >> shift
            rem = m & ((1 << shift) - 1)
            half = 1 << (shift - 1) if shift > 0 else 0
        else:
            v = m << (-shift)
            rem = 0
            half = 0
        if not trunc and shift > 0 and (rem > half or (rem == half and (v & 1))):
            v += 1
        if sign:
            if v > 0x80000000:
                return 0x80000000
            return (-v) & 0xFFFFFFFF
        if v > 0x7FFFFFFF:
            return 0x80000000
        return v


def _cvt_i32_to_f32(a: int) -> int:
    """i32 → f32 RNE（a 按无符号 32 位传入，先转有符号）。"""
    if a >= 0x80000000:
        a -= 1 << 32
    if a == 0:
        return 0
    sign = 1 if a < 0 else 0
    mag = -a if a < 0 else a
    bl = mag.bit_length() - 1
    shift = bl - 23
    if shift <= 0:
        mant = mag << (-shift)
    else:
        mant = mag >> shift
        rem = mag & ((1 << shift) - 1)
        half = 1 << (shift - 1)
        if rem > half or (rem == half and (mant & 1)):
            mant += 1
            if mant == (1 << 24):
                mant >>= 1
                bl += 1
    return (sign << 31) | ((bl + 127) << 23) | (mant & 0x7FFFFF)


def _cvt_i32_to_f64(a: int) -> int:
    """i32 → f64：精确（a 按无符号 32 位传入，先转有符号）。"""
    if a >= 0x80000000:
        a -= 1 << 32
    if a == 0:
        return 0
    sign = 1 if a < 0 else 0
    mag = -a if a < 0 else a
    bl = mag.bit_length() - 1
    mant = (mag << (52 - bl)) & 0xFFFFFFFFFFFFF
    return (sign << 63) | ((bl + 1023) << 52) | mant


def _cvt_float_to_i64(a: int, bits: int, trunc: bool) -> int:
    """浮点 → i64（RNE 或向零截断）；越界/NaN → 0x8000000000000000（x86 indefinite）。"""
    if bits == 32:
        sign = (a >> 31) & 1
        exp = (a >> 23) & 0xFF
        frac = a & 0x7FFFFF
        if exp == 0xFF or exp == 0:
            return 0 if exp == 0 else 0x8000000000000000
        e = exp - 127
        if e >= 63:
            return 0x8000000000000000
        if e < -1:
            return 0
        if e == -1:
            if trunc or frac == 0:
                return 0
            return (-1 & 0xFFFFFFFFFFFFFFFF) if sign else 1
        m = frac | 0x800000
        shift = 23 - e
        if shift > 0:
            v = m >> shift
            rem = m & ((1 << shift) - 1)
            half = 1 << (shift - 1)
            if not trunc and (rem > half or (rem == half and (v & 1))):
                v += 1
        else:
            v = m << (-shift)
        if sign:
            return (-v) & 0xFFFFFFFFFFFFFFFF
        return v if v <= 0x7FFFFFFFFFFFFFFF else 0x8000000000000000
    else:
        sign = (a >> 63) & 1
        exp = (a >> 52) & 0x7FF
        frac = a & 0xFFFFFFFFFFFFF
        if exp == 0x7FF or exp == 0:
            return 0 if exp == 0 else 0x8000000000000000
        e = exp - 1023
        if e >= 63:
            return 0x8000000000000000
        if e < -1:
            return 0
        if e == -1:
            if trunc or frac == 0:
                return 0
            return (-1 & 0xFFFFFFFFFFFFFFFF) if sign else 1
        m = frac | (1 << 52)
        shift = 52 - e
        if shift > 0:
            v = m >> shift
            rem = m & ((1 << shift) - 1)
            half = 1 << (shift - 1)
            if not trunc and (rem > half or (rem == half and (v & 1))):
                v += 1
        else:
            v = m << (-shift)
        if sign:
            return (-v) & 0xFFFFFFFFFFFFFFFF
        return v if v <= 0x7FFFFFFFFFFFFFFF else 0x8000000000000000


def _cvt_i64_to_f32(a: int) -> int:
    """i64（按无符号 64 位传入）→ f32 RNE。"""
    if a >= 0x8000000000000000:
        a -= 1 << 64
    if a == 0:
        return 0
    sign = 1 if a < 0 else 0
    mag = -a if a < 0 else a
    bl = mag.bit_length() - 1
    shift = bl - 23
    if shift <= 0:
        mant = mag << (-shift)
    else:
        mant = mag >> shift
        rem = mag & ((1 << shift) - 1)
        half = 1 << (shift - 1)
        if rem > half or (rem == half and (mant & 1)):
            mant += 1
            if mant == (1 << 24):
                mant >>= 1
                bl += 1
    return (sign << 31) | ((bl + 127) << 23) | (mant & 0x7FFFFF)


def _cvt_i64_to_f64(a: int) -> int:
    """i64（按无符号 64 位传入）→ f64 RNE。"""
    if a >= 0x8000000000000000:
        a -= 1 << 64
    if a == 0:
        return 0
    sign = 1 if a < 0 else 0
    mag = -a if a < 0 else a
    bl = mag.bit_length() - 1
    shift = bl - 52
    if shift <= 0:
        m = mag << (-shift)
    else:
        m = mag >> shift
        rem = mag & ((1 << shift) - 1)
        half = 1 << (shift - 1)
        if rem > half or (rem == half and (m & 1)):
            m += 1
            if m == (1 << 53):
                m >>= 1
                bl += 1
    return (sign << 63) | ((bl + 1023) << 52) | (m & 0xFFFFFFFFFFFFF)


CVT_FUNCS = {
    "f32_to_f64": lambda a: _cvt_f32_to_f64(a),
    "f64_to_f32": lambda a: _cvt_f64_to_f32(a),
    "f32_to_i32_rne": lambda a: _cvt_float_to_i32(a, 32, False),
    "f32_to_i32_trunc": lambda a: _cvt_float_to_i32(a, 32, True),
    "f64_to_i32_rne": lambda a: _cvt_float_to_i32(a, 64, False),
    "f64_to_i32_trunc": lambda a: _cvt_float_to_i32(a, 64, True),
    "i32_to_f32": lambda a: _cvt_i32_to_f32(a),
    "i32_to_f64": lambda a: _cvt_i32_to_f64(a),
    "f32_to_i64_rne": lambda a: _cvt_float_to_i64(a, 32, False),
    "f32_to_i64_trunc": lambda a: _cvt_float_to_i64(a, 32, True),
    "f64_to_i64_rne": lambda a: _cvt_float_to_i64(a, 64, False),
    "f64_to_i64_trunc": lambda a: _cvt_float_to_i64(a, 64, True),
    "i64_to_f32": lambda a: _cvt_i64_to_f32(a),
    "i64_to_f64": lambda a: _cvt_i64_to_f64(a),
}
CVT_IN_BITS = {k: 32 for k in (
    "f32_to_f64", "f32_to_i32_rne", "f32_to_i32_trunc", "i32_to_f32", "i32_to_f64",
    "f32_to_i64_rne", "f32_to_i64_trunc")}
CVT_IN_BITS.update({k: 64 for k in (
    "f64_to_f32", "f64_to_i32_rne", "f64_to_i32_trunc",
    "f64_to_i64_rne", "f64_to_i64_trunc", "i64_to_f32", "i64_to_f64")})
CVT_OUT_BITS = {k: 32 for k in (
    "f64_to_f32", "f32_to_i32_rne", "f32_to_i32_trunc",
    "f64_to_i32_rne", "f64_to_i32_trunc", "i32_to_f32", "i64_to_f32")}
CVT_OUT_BITS.update({k: 64 for k in (
    "f32_to_f64", "i32_to_f64",
    "f32_to_i64_rne", "f32_to_i64_trunc", "f64_to_i64_rne", "f64_to_i64_trunc", "i64_to_f64")})


def load_cvt_from_testfloat(tf_dir: Path) -> list[dict]:
    """读 TestFloat 3e 向量（f32_to_f64 / f64_to_f32 / f32_to_i32 / f64_to_i32 /
    i32_to_f32 / i32_to_f64），全部转成统一 (op, a, expect) 记录。
    返回空列表表示目录缺失（调用方回退到仅边界集）。"""
    out: list[dict] = []
    if not tf_dir.is_dir():
        return out
    # 每个 TestFloat 文件格式：<a_hex> <expect_hex> <flags_hex>
    plan = [
        ("f32_to_f64", "f32_to_f64", 8),
        ("f64_to_f32", "f64_to_f32", 16),
        ("f32_to_i32", "f32_to_i32_rne", 8),
        ("f32_to_i32", "f32_to_i32_trunc", 8),
        ("f64_to_i32", "f64_to_i32_rne", 16),
        ("f64_to_i32", "f64_to_i32_trunc", 16),
        ("i32_to_f32", "i32_to_f32", 8),
        ("i32_to_f64", "i32_to_f64", 8),
    ]
    for tfname, op, inw in plan:
        f = tf_dir / f"{tfname}.txt"
        if not f.exists():
            continue
        want_out = inw // 2
        for line in f.read_text().splitlines():
            line = line.strip()
            if not line:
                continue
            a_s, e_s, _flags = line.split()
            a = int(a_s, 16)
            e = int(e_s, 16)
            # TestFloat 的 *_to_i32 用 r_minMag 也可生成：同一文件里给的是 rnear_even 默认；
            # 截断版本由脚本自己的 ref 计算（不信任 tf 的 flags）。这里只接受本脚本复算一致的。
            if op.endswith("_rne"):
                if _cvt_float_to_i32(a, 32 if "f32" in op else 64, False) != e:
                    continue
            elif op.endswith("_trunc"):
                continue
            else:
                if CVT_FUNCS[op](a) != e:
                    continue
            out.append({
                "op": op,
                "a": f"{a:0{inw}x}",
                "b": "-",
                "expect": f"{e:0{want_out}x}",
                "source": "testfloat3e+sdm-python",
            })
    return out


CVT_F32_EXTRA = [
    0x3F000001, 0x3F200000, 0x3F400000,  # 0.5+eps, 0.625, 0.75（REG-014 边界）
    0xBF000001, 0xBF200000, 0xBF400000,
    0x3FC00001, 0x3FE00001,              # 1.5+eps, 1.75
    0x4B000001, 0x4B7FFFFF,              # 2^23 奇数 / 近 2^24
    0x5EFFFFFF, 0x5F000000, 0xDF000000, 0xDF000001,  # ±2^63 边界（i64）
    0x5F7FFFFF, 0xDF7FFFFF,
]
CVT_F64_EXTRA = [
    0x3FE0000000000001, 0x3FE8000000000000,  # 0.5+eps, 0.75（REG-014 边界）
    0xBFE0000000000001, 0xBFE8000000000000,
    0x3FF8000000000001,
    0x41DFFFFFFFC00000, 0x41DFFFFFFFE00000, 0x41E0000000000000,  # 2^31-1024, -1024, 2^31
    0xC1E0000000000000, 0xC1E0000000000001,
    0x43DFFFFFFFFFFFFF, 0x43E0000000000000,  # 2^63-1024, 2^63
    0xC3E0000000000000, 0xC3E0000000000001,
    0x43EFFFFFFFFFFFFF, 0xC3EFFFFFFFFFFFFF,
]
CVT_I64_BOUNDARY = [
    0, 1, 0xFFFFFFFFFFFFFFFF, 0x7FFFFFFFFFFFFFFF, 0x8000000000000000,
    0x8000000000000001, 0x0000000000FFFFFF, 0x0000000001000001,
    0x0000000001000003, 0x0000000001000005, 0x7FFFFFFFFFFFFC00,
    0x7FFFFFFFFFFFF800, 0x7FFFFFFFFFFFF400, 0x8000000000000400,
    0xFFFFFFFFFFFFFBFF, 0xFFFFFFFFFFFFF800, 0x00FFFFFFFFFFFFFF,
    0x0100000000000001, 0x0100000000000003, 0x7FFFFF8000000000,
    0x0000FFFFFFFFFFFF, 0x7FFFFFFFFFFFFC01, 0x0000000001000002,
]


def cvt_boundary_rows() -> list[dict]:
    """固定边界表（确定性，不依赖 TestFloat 文件）：NaN/±0/±1/inf/次正规/最大/±2^31/±2^63 边界。"""
    rows: list[dict] = []
    f32 = [0x00000000, 0x80000000, 0x3F800000, 0xBF800000, 0x40000000, 0xC0000000,
           0x7F800000, 0xFF800000, 0x7FC00001, 0x7F800001, 0x00000001, 0x7F7FFFFF,
           0x4F000000, 0xCF000000, 0x4F000001, 0x3F000000, 0x3FC00000, 0x40200000,
           0x40600000, 0x4B000001] + CVT_F32_EXTRA
    f64 = [0x0000000000000000, 0x8000000000000000, 0x3FF0000000000000, 0xBFF0000000000000,
           0x4000000000000000, 0xC000000000000000, 0x7FF0000000000000, 0xFFF0000000000000,
           0x7FF8000000000001, 0x7FF0000000000001, 0x0000000000000001, 0x7FEFFFFFFFFFFFFF,
           0x41E0000000000000, 0xC1E0000000000000, 0x41E0000000000001, 0x3FE0000000000000,
           0x3FF8000000000000, 0x4004000000000000, 0x400C000000000000, 0xFFFF000000000000] + CVT_F64_EXTRA
    i32 = [0, 1, 0xFFFFFFFF, 0x7FFFFFFF, 0x80000000, 0x80000001, 0x00FFFFFF, 0x01000001,
           0x01000003, 0x7FFFFF80, 0x7FFFFFC0, 0x7FFFFFBF]
    i32_f = [0x00000000, 0x80000000, 0x3F800000, 0xBF800000, 0x40000000, 0xC0000000,
             0x7F800000, 0xFF800000, 0x7FC00001, 0x7F800001, 0x00000001, 0x7F7FFFFF,
             0x4F000000, 0xCF000000, 0x4F000001, 0x3F000000, 0x3FC00000, 0x40200000,
             0x40600000, 0x4B000001] + CVT_F32_EXTRA
    f64_f = [0x0000000000000000, 0x8000000000000000, 0x3FF0000000000000, 0xBFF0000000000000,
             0x4000000000000000, 0xC000000000000000, 0x7FF0000000000000, 0xFFF0000000000000,
             0x7FF8000000000001, 0x7FF0000000000001, 0x0000000000000001, 0x7FEFFFFFFFFFFFFF,
             0x41E0000000000000, 0xC1E0000000000000, 0x41E0000000000001, 0x3FE0000000000000,
             0x3FF8000000000000, 0x4004000000000000, 0x400C000000000000, 0xFFFF000000000000] + CVT_F64_EXTRA
    def add(op: str, a: int) -> None:
        e = CVT_FUNCS[op](a)
        inw = CVT_IN_BITS[op] // 4
        outw = CVT_OUT_BITS[op] // 4
        rows.append({"op": op, "a": f"{a:0{inw}x}", "b": "-",
                     "expect": f"{e:0{outw}x}", "source": "sdm-python"})
    for a in sorted(set(i32_f)):
        for op in ("f32_to_f64", "f32_to_i32_rne", "f32_to_i32_trunc",
                   "f32_to_i64_rne", "f32_to_i64_trunc"):
            add(op, a)
    for a in sorted(set(f64_f)):
        for op in ("f64_to_f32", "f64_to_i32_rne", "f64_to_i32_trunc",
                   "f64_to_i64_rne", "f64_to_i64_trunc"):
            add(op, a)
    for a in i32:
        for op in ("i32_to_f32", "i32_to_f64"):
            add(op, a)
    for a in CVT_I64_BOUNDARY:
        for op in ("i64_to_f32", "i64_to_f64"):
            add(op, a)
    return rows


def build_rows() -> list[dict]:
    rows: list[dict] = []
    for op in OPS:
        bits = 32 if op.startswith("f32_") else 64
        boundary = F32_BOUNDARY if bits == 32 else F64_BOUNDARY
        width = 8 if bits == 32 else 16
        for a in boundary:
            for b in boundary:
                e = ref_minmax(op, a, b)
                rows.append(
                    {
                        "op": op,
                        "a": f"{a:0{width}x}",
                        "b": f"{b:0{width}x}",
                        "expect": f"{e:0{width}x}",
                        "source": "sdm-python+host-probe",
                    }
                )
    for bits in (32, 64):
        pairs = CMP_PAIRS32 if bits == 32 else CMP_PAIRS64
        width = 8 if bits == 32 else 16
        for pred in CMP_PREDS:
            for a, b in pairs:
                e = ref_cmp(pred, a, b, bits)
                rows.append(
                    {
                        "op": f"f{bits}_cmp_{pred}",
                        "a": f"{a:0{width}x}",
                        "b": f"{b:0{width}x}",
                        "expect": f"{e:0{width}x}",
                        "source": "ieee754-python+host-probe",
                    }
                )
    rows.extend(cvt_boundary_rows())
    return rows


def canonical_lines(rows: list[dict]) -> list[str]:
    return [f"{r['op']}|{r['a']}|{r['b']}|{r['expect']}\n" for r in rows]


def table_digest(rows: list[dict]) -> str:
    return f"0x{fnv1a(''.join(canonical_lines(rows)).encode()):016x}"


def cvt_testfloat_rows(tf_dir: Path, boundary_rows: list[dict]) -> list[dict]:
    """把 TestFloat 3e 转换向量并进表（全部经本脚本参考实现复算一致才接纳）：
    RNE 文件用默认 -rnear_even；截断（向零）用 -rminMag 生成 *_minmag.txt
    （f32_to_i32 / f64_to_i32 / f32_to_i64 / f64_to_i64 五种尾数范围的截断）。"""
    out: list[dict] = []
    if not tf_dir.is_dir():
        raise SystemExit(f"--testfloat 目录不存在: {tf_dir}")
    plan = [
        ("f32_to_f64", "f32_to_f64", 32),
        ("f64_to_f32", "f64_to_f32", 64),
        ("i32_to_f32", "i32_to_f32", 32),
        ("i32_to_f64", "i32_to_f64", 32),
        ("f32_to_i32", "f32_to_i32_rne", 32),
        ("f32_to_i32_minmag", "f32_to_i32_trunc", 32),
        ("f64_to_i32", "f64_to_i32_rne", 64),
        ("f64_to_i32_minmag", "f64_to_i32_trunc", 64),
        ("f32_to_i64", "f32_to_i64_rne", 32),
        ("f32_to_i64_minmag", "f32_to_i64_trunc", 32),
        ("f64_to_i64", "f64_to_i64_rne", 64),
        ("f64_to_i64_minmag", "f64_to_i64_trunc", 64),
        ("i64_to_f32", "i64_to_f32", 64),
        ("i64_to_f64", "i64_to_f64", 64),
    ]
    for tfname, op, inw in plan:
        f = tf_dir / f"{tfname}.txt"
        if not f.exists():
            raise SystemExit(f"缺少 TestFloat 向量文件: {f}")
        outw = CVT_OUT_BITS[op]
        for line in f.read_text().splitlines():
            line = line.strip()
            if not line:
                continue
            a_s, e_s, _flags = line.split()
            a = int(a_s, 16)
            e_tf = int(e_s, 16)
            e_ref = CVT_FUNCS[op](a)
            if e_tf != e_ref:
                raise SystemExit(f"TestFloat 与参考实现不符: {op} a={a_s} tf={e_s} ref={e_ref:x}")
            out.append({
                "op": op,
                "a": f"{a:0{inw // 4}x}",
                "b": "-",
                "expect": f"{e_tf:0{outw // 4}x}",
                "source": "testfloat3e+sdm-python",
            })
    return out


def gen(out_path: Path, tf_dir: Path | None = None) -> int:
    rows = build_rows()
    tf_rows: list[dict] = []
    if tf_dir is not None:
        tf_rows = cvt_testfloat_rows(tf_dir, rows)
    if tf_rows:
        # 合并：TestFloat 行覆盖同 (op,a) 的边界行；保留全部（去重）
        # 键含 b（min/max 是二元运算，同一 a 不同 b 必须都保留）；CVT 行 b 恒为 "-"
        merged = {(r["op"], r["a"], r.get("b", "-")): r for r in rows}
        for r in tf_rows:
            merged[(r["op"], r["a"], r.get("b", "-"))] = r
        rows = list(merged.values())
    obj = {
        "schema": SCHEMA,
        "version": VERSION,
        "source": {
            "semantics": "Intel SDM MINPS/MINPD/MINSS/MINSD/MAXPS/MAXPD/MAXSS/MAXSD",
            "rule": "minmax: NaN or both-zero -> src2 raw; else min/max. cmp: IEEE-754 compareQuiet predicates eq/lt/le/unord/neq/nlt/nle/ord -> all-1/all-0 lane mask",
            "cross_check": "x86-64 host SSE probe (temporary, not committed)",
            "note": "pure data; no TestFloat/Unicorn source involved",
        },
        "stats": {
            "ops": len(OPS) + 2 * len(CMP_PREDS),
            "minmax_ops": len(OPS),
            "cmp_predicates": len(CMP_PREDS),
            "boundary_per_type": len(F32_BOUNDARY),
            "rows": len(rows),
            "cvt_ops": len(CVT_OPS),
            "cvt_rows": sum(1 for r in rows if r["op"] in CVT_OPS),
        },
        "ops": rows,
        "digest": table_digest(rows),
    }
    out_path.write_text(json.dumps(obj, ensure_ascii=False, indent=1) + "\n")
    print(f"wrote {out_path}: {len(rows)} rows, digest={obj['digest']}")
    return 0


def load_table(path: Path) -> tuple[dict, list[dict]]:
    obj = json.loads(path.read_text())
    if obj.get("schema") != SCHEMA:
        raise SystemExit(f"schema 不符: {obj.get('schema')!r} != {SCHEMA!r}")
    rows = obj.get("ops")
    if not isinstance(rows, list) or not rows:
        raise SystemExit("ops 缺失或为空")
    return obj, rows


def verify(path: Path) -> int:
    obj, rows = load_table(path)
    n_minmax = len(OPS) * len(F32_BOUNDARY) * len(F32_BOUNDARY)
    n_cmp = sum(len(CMP_PAIRS32 if b == 32 else CMP_PAIRS64) for b in (32, 64)) * len(CMP_PREDS)
    n_cvt = len(cvt_boundary_rows())
    expected_n = n_minmax + n_cmp + n_cvt
    if len(rows) < expected_n:
        raise SystemExit(f"行数不足: {len(rows)} < {expected_n}")
    # 表可以带 TestFloat 来源的额外 CVT 行（行数 >= 边界集）；但非 CVT 组必须精确
    if sum(1 for r in rows if r["op"] not in CVT_OPS) != n_minmax + n_cmp:
        raise SystemExit("minmax/cmp 行数不符")
    for r in rows:
        if set(r) < {"op", "a", "b", "expect"}:
            raise SystemExit(f"字段缺失: {r}")
        op = r["op"]
        if op in CVT_OPS:
            inw = CVT_IN_BITS[op]
            outw = CVT_OUT_BITS[op]
            if len(r["a"]) != inw // 4 or r["expect"] != f"{CVT_FUNCS[op](int(r['a'], 16)):0{outw // 4}x}":
                raise SystemExit(f"cvt 期望值不符: {r}")
            continue
        if op in OPS:
            kind = "minmax"
        elif op.startswith("f32_cmp_") or op.startswith("f64_cmp_"):
            kind = "cmp32" if op.startswith("f32_") else "cmp64"
        else:
            raise SystemExit(f"未知 op: {op}")
        bits = 32 if op.startswith("f32_") else 64
        width = 8 if bits == 32 else 16
        if len(r["a"]) != width or len(r["b"]) != width or len(r["expect"]) != width:
            raise SystemExit(f"位宽不符: {r}")
        a = int(r["a"], 16)
        b = int(r["b"], 16)
        e = int(r["expect"], 16)
        if kind == "minmax":
            opname = op.split("_", 1)[1]
            if opname not in ("min", "max"):
                raise SystemExit(f"未知 minmax op: {op}")
            got = ref_minmax(op, a, b)
        else:
            pred = r["op"].rsplit("_", 1)[1]
            got = ref_cmp(pred, a, b, bits)
        if got != e:
            raise SystemExit(f"期望值不符: {r} 复算={got:0{width}x}")
    digest = table_digest(rows)
    if obj.get("digest") != digest:
        raise SystemExit(f"digest 不符: 表={obj.get('digest')} 复算={digest}")
    if not any(r["a"] == "80000000" and r["b"] == "00000000" for r in rows):
        raise SystemExit("缺 f32 -0/+0 边界")
    if not any(
        r["op"] == "f32_min" and r["b"] == "7f800003" and r["expect"] == "7f800003"
        for r in rows
    ):
        raise SystemExit("缺 f32_min SNaN 源2 原样返回边界")
    print(f"verified {path}: {len(rows)} rows, digest={digest}")
    return 0


PROBE_C = r"""
#include <stdio.h>
#include <stdint.h>
static uint32_t f32_min(uint32_t a, uint32_t b){uint32_t o;__asm__("movd %1,%%xmm0;movd %2,%%xmm1;minss %%xmm1,%%xmm0;movd %%xmm0,%0":"=r"(o):"r"(a),"r"(b):"xmm0","xmm1");return o;}
static uint32_t f32_max(uint32_t a, uint32_t b){uint32_t o;__asm__("movd %1,%%xmm0;movd %2,%%xmm1;maxss %%xmm1,%%xmm0;movd %%xmm0,%0":"=r"(o):"r"(a),"r"(b):"xmm0","xmm1");return o;}
static uint64_t f64_min(uint64_t a, uint64_t b){uint64_t o;__asm__("movq %1,%%xmm0;movq %2,%%xmm1;minsd %%xmm1,%%xmm0;movq %%xmm0,%0":"=r"(o):"r"(a),"r"(b):"xmm0","xmm1");return o;}
static uint64_t f64_max(uint64_t a, uint64_t b){uint64_t o;__asm__("movq %1,%%xmm0;movq %2,%%xmm1;maxsd %%xmm1,%%xmm0;movq %%xmm0,%0":"=r"(o):"r"(a),"r"(b):"xmm0","xmm1");return o;}
int main(void){
__BODY__
  return 0;
}
"""


def build_probe_body(rows: list[dict]) -> str:
    lines = []
    for r in rows:
        op = r["op"]
        a = r["a"]
        b = r["b"]
        if op == "f32_min":
            lines.append(f'  printf("%08x\\n", f32_min(0x{a}u, 0x{b}u));')
        elif op == "f32_max":
            lines.append(f'  printf("%08x\\n", f32_max(0x{a}u, 0x{b}u));')
        elif op == "f64_min":
            lines.append(f'  printf("%016llx\\n", (unsigned long long)f64_min(0x{a}ULL, 0x{b}ULL));')
        elif op == "f64_max":
            lines.append(f'  printf("%016llx\\n", (unsigned long long)f64_max(0x{a}ULL, 0x{b}ULL));')
        elif op.startswith("f32_cmp_"):
            pred = op[len("f32_cmp_"):]
            imm = CMP_PREDS.index(pred)
            lines.append(f'  printf("%08x\\n", cmp32({imm}, 0x{a}u, 0x{b}u));')
        elif op.startswith("f64_cmp_"):
            pred = op[len("f64_cmp_"):]
            imm = CMP_PREDS.index(pred)
            lines.append(f'  printf("%016llx\\n", (unsigned long long)cmp64({imm}, 0x{a}ULL, 0x{b}ULL));')
        elif op == "f32_to_f64":
            lines.append(f'  printf("%016llx\\n", (unsigned long long)cvt_f32_f64(0x{a}u));')
        elif op == "f64_to_f32":
            lines.append(f'  printf("%08x\\n", cvt_f64_f32(0x{a}ULL));')
        elif op in ("f32_to_i32_rne", "f32_to_i32_trunc"):
            fn = "cvt_f32_i32" if op.endswith("rne") else "cvtt_f32_i32"
            lines.append(f'  printf("%08x\\n", {fn}(0x{a}u));')
        elif op in ("f64_to_i32_rne", "f64_to_i32_trunc"):
            fn = "cvt_f64_i32" if op.endswith("rne") else "cvtt_f64_i32"
            lines.append(f'  printf("%08x\\n", {fn}(0x{a}ULL));')
        elif op == "i32_to_f32":
            lines.append(f'  printf("%08x\\n", cvt_i32_f32(0x{a}u));')
        elif op == "i32_to_f64":
            lines.append(f'  printf("%016llx\\n", (unsigned long long)cvt_i32_f64(0x{a}u));')
        elif op in ("f32_to_i64_rne", "f32_to_i64_trunc"):
            fn = "cvt_f32_i64" if op.endswith("rne") else "cvtt_f32_i64"
            lines.append(f'  printf("%016llx\\n", (unsigned long long){fn}(0x{a}u));')
        elif op in ("f64_to_i64_rne", "f64_to_i64_trunc"):
            fn = "cvt_f64_i64" if op.endswith("rne") else "cvtt_f64_i64"
            lines.append(f'  printf("%016llx\\n", (unsigned long long){fn}(0x{a}ULL));')
        elif op == "i64_to_f32":
            lines.append(f'  printf("%08x\\n", cvt_i64_f32(0x{a}ULL));')
        elif op == "i64_to_f64":
            lines.append(f'  printf("%016llx\\n", (unsigned long long)cvt_i64_f64(0x{a}ULL));')
        else:
            raise SystemExit(f"host probe 未知 op: {op}")
    return "\n".join(lines)


def host_probe(path: Path) -> int:
    _, rows = load_table(path)
    src = CMP_PROBE_C.replace("__BODY__", build_probe_body(rows))
    with tempfile.TemporaryDirectory() as td:
        c_path = Path(td) / "probe.c"
        exe = Path(td) / "probe"
        c_path.write_text(src)
        subprocess.run(["cc", "-O0", str(c_path), "-o", str(exe)], check=True)
        out = subprocess.run([str(exe)], check=True, capture_output=True, text=True).stdout
    got = out.splitlines()
    if len(got) != len(rows):
        raise SystemExit(f"host probe 输出行数不符: {len(got)} != {len(rows)}")
    bad = 0
    for r, g in zip(rows, got):
        if g != r["expect"]:
            bad += 1
            if bad <= 5:
                print(f"MISMATCH {r['op']} a={r['a']} b={r['b']}: expect {r['expect']} got {g}")
    if bad:
        raise SystemExit(f"host probe 不一致 {bad}/{len(rows)}")
    print(f"host-probe matched {len(rows)}/{len(rows)}")
    return 0


CMP_PROBE_C = r"""
#include <stdio.h>
#include <stdint.h>
static uint32_t f32_min(uint32_t a, uint32_t b){uint32_t o;__asm__("movd %1,%%xmm0;movd %2,%%xmm1;minss %%xmm1,%%xmm0;movd %%xmm0,%0":"=r"(o):"r"(a),"r"(b):"xmm0","xmm1");return o;}
static uint32_t f32_max(uint32_t a, uint32_t b){uint32_t o;__asm__("movd %1,%%xmm0;movd %2,%%xmm1;maxss %%xmm1,%%xmm0;movd %%xmm0,%0":"=r"(o):"r"(a),"r"(b):"xmm0","xmm1");return o;}
static uint64_t f64_min(uint64_t a, uint64_t b){uint64_t o;__asm__("movq %1,%%xmm0;movq %2,%%xmm1;minsd %%xmm1,%%xmm0;movq %%xmm0,%0":"=r"(o):"r"(a),"r"(b):"xmm0","xmm1");return o;}
static uint64_t f64_max(uint64_t a, uint64_t b){uint64_t o;__asm__("movq %1,%%xmm0;movq %2,%%xmm1;maxsd %%xmm1,%%xmm0;movq %%xmm0,%0":"=r"(o):"r"(a),"r"(b):"xmm0","xmm1");return o;}
static uint32_t cmp32(int imm, uint32_t a, uint32_t b){uint32_t o=0;
  switch(imm){
#define C(k) case k: __asm__("movd %1,%%xmm0;movd %2,%%xmm1;cmpps $" #k ",%%xmm1,%%xmm0;movd %%xmm0,%0":"=r"(o):"r"(a),"r"(b):"xmm0","xmm1"); break;
  C(0) C(1) C(2) C(3) C(4) C(5) C(6) C(7)
  } return o;}
static uint64_t cmp64(int imm, uint64_t a, uint64_t b){uint64_t o=0;
  switch(imm){
#undef C
#define C(k) case k: __asm__("movq %1,%%xmm0;movq %2,%%xmm1;cmppd $" #k ",%%xmm1,%%xmm0;movq %%xmm0,%0":"=r"(o):"r"(a),"r"(b):"xmm0","xmm1"); break;
  C(0) C(1) C(2) C(3) C(4) C(5) C(6) C(7)
  } return o;}
static uint64_t cvt_f32_f64(uint32_t a){uint64_t o;__asm__("movd %1,%%xmm0;cvtss2sd %%xmm0,%%xmm0;movq %%xmm0,%0":"=r"(o):"r"(a):"xmm0");return o;}
static uint32_t cvt_f64_f32(uint64_t a){uint32_t o;__asm__("movq %1,%%xmm0;cvtsd2ss %%xmm0,%%xmm0;movd %%xmm0,%0":"=r"(o):"r"(a):"xmm0");return o;}
static uint32_t cvt_f32_i32(uint32_t a){uint32_t o;__asm__("movd %1,%%xmm0;cvtss2si %%xmm0,%0":"=r"(o):"r"(a):"xmm0");return o;}
static uint32_t cvtt_f32_i32(uint32_t a){uint32_t o;__asm__("movd %1,%%xmm0;cvttss2si %%xmm0,%0":"=r"(o):"r"(a):"xmm0");return o;}
static uint32_t cvt_f64_i32(uint64_t a){uint32_t o;__asm__("movq %1,%%xmm0;cvtsd2si %%xmm0,%0":"=r"(o):"r"(a):"xmm0");return o;}
static uint32_t cvtt_f64_i32(uint64_t a){uint32_t o;__asm__("movq %1,%%xmm0;cvttsd2si %%xmm0,%0":"=r"(o):"r"(a):"xmm0");return o;}
static uint32_t cvt_i32_f32(uint32_t u){int32_t a=(int32_t)u;uint32_t o;__asm__("movd %1,%%xmm0;cvtdq2ps %%xmm0,%%xmm0;movd %%xmm0,%0":"=r"(o):"r"(a):"xmm0");return o;}
static uint64_t cvt_i32_f64(uint32_t u){int32_t a=(int32_t)u;uint64_t o;__asm__("movd %1,%%xmm0;cvtdq2pd %%xmm0,%%xmm0;movq %%xmm0,%0":"=r"(o):"r"(a):"xmm0");return o;}
static int64_t cvt_f32_i64(uint32_t a){int64_t o;__asm__("movd %1,%%xmm0;cvtss2siq %%xmm0,%0":"=r"(o):"r"(a):"xmm0");return o;}
static int64_t cvtt_f32_i64(uint32_t a){int64_t o;__asm__("movd %1,%%xmm0;cvttss2siq %%xmm0,%0":"=r"(o):"r"(a):"xmm0");return o;}
static int64_t cvt_f64_i64(uint64_t a){int64_t o;__asm__("movq %1,%%xmm0;cvtsd2siq %%xmm0,%0":"=r"(o):"r"(a):"xmm0");return o;}
static int64_t cvtt_f64_i64(uint64_t a){int64_t o;__asm__("movq %1,%%xmm0;cvttsd2siq %%xmm0,%0":"=r"(o):"r"(a):"xmm0");return o;}
static uint32_t cvt_i64_f32(uint64_t a){uint32_t o;__asm__("cvtsi2ss %1,%%xmm0;movd %%xmm0,%0":"=r"(o):"r"(a):"xmm0");return o;}
static uint64_t cvt_i64_f64(uint64_t a){uint64_t o;__asm__("cvtsi2sd %1,%%xmm0;movq %%xmm0,%0":"=r"(o):"r"(a):"xmm0");return o;}
int main(void){
__BODY__
  return 0;
}
"""


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--gen", metavar="PATH")
    ap.add_argument("--verify", metavar="PATH")
    ap.add_argument("--host-probe", metavar="PATH")
    ap.add_argument("--testfloat", metavar="DIR")
    args = ap.parse_args()
    if args.gen:
        return gen(Path(args.gen), Path(args.testfloat) if args.testfloat else None)
    if args.verify:
        return verify(Path(args.verify))
    if args.host_probe:
        return host_probe(Path(args.host_probe))
    ap.print_help()
    return 2


if __name__ == "__main__":
    sys.exit(main())
