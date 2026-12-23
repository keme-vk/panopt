#!/usr/bin/env python3
"""PANOPT x87 四则子集期望值表生成器（0.59.0 起，PANOPT-FVECT5）。

定位与红线（与 float_vectors*.py 一致）：
- 离线工具，不进 Cargo workspace，不被 cargo test 依赖；产物是纯数据 JSON。
- 零外部 Python 依赖（仅标准库 + 同目录 float_vectors.py 的 fnv1a 概念复刻）。
- 期望值由**独立精确有理数复算**（fractions.Fraction）产生；真机探针
  （`--host-probe`：临时 gcc 编译一个内联 asm 的 C 程序，逐行在真 x87 上执行）
  逐位比对"结果 + 状态字标志 + TOP"，不一致即失败。

语义口径（0.59.0 真机探针确认，2026-12-23，gcc 13.3.0 / x86-64）：
- 80 位扩展格式：sign=bit79、exp=bits78..64（偏置 16383）、mant=bits63..0
  （bit63 = 显式整数位 j；exp=0 且 j=1 称 pseudo-denormal，按次正规参与 DE）。
- 控制字：PC(bits9..8) 0→24 位、2→53 位、3→64 位、1（保留）实测按 64 位；
  RC(bits11..10) 0=最近偶、1=向 −inf、2=向 +inf、3=向零。
- PC 的效果 = 把结果舍入到 "p 位精度、指数范围 [−16382, 16383] 的 IEEE 格式"
  （次正规网格 2^(emin−p+1)：p=24 → 2^-16405，p=53 → 2^-16434，p=64 → 2^-16445；
  正规范围外不会按 f32/f64 的指数范围截断 —— 实测 PC=53 的 2^2000 仍有限）。
- 四则与 FSTP m32/m64 的 underflow 均为**舍入后 tininess**（真机 4373 行探针确认：
  舍入结果仍 ≥ 2^-16382 即不置 UE；结果为次正规/零且不精确 → UE+PE）。
- 除零路径只置 ZE（不置 DE，即便分子为次正规）；DE 仅在参与运算的次正规操作数路径
  （含 inf/0/次正规结果等普通路径，但除零特例除外）置位。
- 无效编码操作数（exp≠0 且 j=0 的 unnormal；exp=7FFF 且 j=0 的「不支持 NaN」）
  优先于 NaN 传播，按无效运算处理（真机探针）；FSTP m32/m64 对其输出负规范 QNaN + IE。
- 无效运算（0×inf、inf−inf、0/0、inf/inf、unnormal 操作数、SNaN）→ 负 indefinite
  `0xFFF8C0000000000000`（sign=1、exp=7FFF、mant=0xC000000000000000），IE。
- 双 NaN：先把每个 NaN 的 quiet 位（bit62）置位作为比较键取大者；相等取符号 0 者；
  IE 当且仅当任一 **SNaN**（quiet 位为 0 或 j 位为 0 的非规范编码）。
- 零的结果符号：两零同号→该符号；异号/抵消→ rc==1 时 −0，否则 +0。
- C1 = "本次舍入使 |结果| 增大"（含溢出到 inf）；PE/UE/OE/ZE/DE 为粘滞标志。
- 状态字低标志位：IE=0x01 DE=0x02 ZE=0x04 OE=0x08 UE=0x10 PE=0x20 C1=0x200；
  TOP 在 bits13..11，由驱动栈深度决定（表内不存 TOP，探针比对时屏蔽 0x3800）。

用法：
  python3 differential/float_vectors_x87.py --gen differential/float_vectors_x87.json
  python3 differential/float_vectors_x87.py --verify differential/float_vectors_x87.json
  python3 differential/float_vectors_x87.py --host-probe differential/float_vectors_x87.json
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
import tempfile
from fractions import Fraction
from pathlib import Path

SCHEMA = "PANOPT-FVECT5"
VERSION = "0.59.0"

FNV_BASIS = 0xCBF29CE484222325
FNV_PRIME = 0x100000001B3

# 状态字位
IE = 0x01
DE = 0x02
ZE = 0x04
OE = 0x08
UE = 0x10
PE = 0x20
C1 = 0x200

MANT_J = 1 << 63
QUIET = 1 << 62
INDEF = (1 << 79) | (0x7FFF << 64) | 0xC000000000000000
PINF = (0x7FFF << 64) | MANT_J

EMIN = -16382
EMAX = 16383


def fnv1a(data: bytes) -> int:
    h = FNV_BASIS
    for b in data:
        h ^= b
        h = (h * FNV_PRIME) & 0xFFFF_FFFF_FFFF_FFFF
    return h


# ---------------------------------------------------------------- 80 位格式

def pack80(sign: int, exp: int, mant: int) -> int:
    return (sign << 79) | (exp << 64) | (mant & ((1 << 64) - 1))


def parts(v: int):
    return (v >> 79) & 1, (v >> 64) & 0x7FFF, v & ((1 << 64) - 1)


def classify(v: int) -> str:
    s, e, m = parts(v)
    if e == 0x7FFF:
        if m == MANT_J:
            return "inf"
        if m >> 63 == 0:
            # 真机探针：exp=7FFF 且 j=0 的编码（含 quiet 位=1）按「不支持格式」处理，
            # 算术 → 负 indefinite + IE；FSTP m32/m64 → 负规范 QNaN + IE。
            return "invalid"
        if (m >> 62) & 1 == 1:
            return "qnan"
        return "snan"
    if e == 0:
        return "zero" if m == 0 else "denorm"  # 含 pseudo-denormal（j=1）
    if m >> 63 == 0:
        return "unnormal"
    return "normal"


def floor_log2(fr: Fraction) -> int:
    n, d = fr.numerator, fr.denominator
    e = n.bit_length() - d.bit_length()
    if e >= 0:
        if n < (d << e):
            e -= 1
    else:
        if (n << (-e)) < d:
            e -= 1
    return e


def pow2(k: int) -> Fraction:
    return Fraction(2) ** k


def magnitude(v: int) -> Fraction:
    """有限非零 80 位值的精确绝对值（Fraction）。"""
    _, e, m = parts(v)
    ef = e if e != 0 else 1
    return Fraction(m) * pow2(ef - 16383 - 63)


def pack80_exact(sign: int, mag: Fraction) -> int:
    """把可被 80 位格式精确表示的非负有理数打包。"""
    if mag == 0:
        return pack80(sign, 0, 0)
    e = floor_log2(mag)
    if e >= EMIN:
        m = mag / pow2(e - 63)
        assert m.denominator == 1, (mag, e)
        return pack80(sign, e + 16383, int(m))
    f = mag / pow2(-16445)
    assert f.denominator == 1 and f < (1 << 63), (mag, f)
    return pack80(sign, 0, int(f))


# ---------------------------------------------------------------- 舍入内核

def overflow_result(sign: int, rc: int, flags_base: int):
    """溢出：返回 (值, 标志)。值 = ±inf 或 ±max（80 位）。"""
    if rc == 0:
        isinf = True
    elif rc == 1:
        isinf = sign == 1
    elif rc == 2:
        isinf = sign == 0
    else:
        isinf = False
    if isinf:
        v = pack80(sign, 0x7FFF, MANT_J)
    else:
        v = pack80(sign, 0x7FFE, (1 << 64) - 1)
    fl = flags_base | OE | PE | (C1 if isinf else 0)
    return v, fl


def round80(sign: int, mag: Fraction, p: int, rc: int, base: int, tiny_after: bool):
    """把 mag>0 舍入到（p 位精度、指数 [-16382,16383]）的 80 位存储格式。

    返回 (bits, flags)；flags 含 base（DE 等）以及 PE/UE/OE/C1。
    """
    if mag == 0:
        return pack80(sign, 0, 0), base
    e = floor_log2(mag)
    if e > EMAX:
        return overflow_result(sign, rc, base)
    tiny_before = mag < pow2(EMIN)
    s = max(e, EMIN) - p + 1
    scaled = mag / pow2(s)
    q0 = scaled.numerator // scaled.denominator
    rem = scaled - q0
    inexact = rem != 0
    half = Fraction(1, 2)
    if rc == 0:
        inc = rem > half or (rem == half and (q0 & 1) == 1)
    elif rc == 1:
        inc = sign == 1 and inexact
    elif rc == 2:
        inc = sign == 0 and inexact
    else:
        inc = False
    q = q0 + (1 if inc else 0)
    fl = base | (PE if inexact else 0) | (C1 if inc else 0)
    if q == 0:
        return pack80(sign, 0, 0), fl | (UE if inexact else 0)
    res = q * pow2(s)
    e_res = floor_log2(res)
    if e_res > EMAX:
        return overflow_result(sign, rc, base)
    tiny = (res < pow2(EMIN)) if tiny_after else tiny_before
    if tiny and inexact:
        fl |= UE
    return pack80_exact(sign, res), fl


def round_ieee(sign: int, mag: Fraction, p: int, emin: int, emax: int, rc: int, base: int):
    """舍入到标准 IEEE 格式 (p, emin, emax)，tininess 取舍入后。

    返回 (kind, value, flags)；kind ∈ {"zero","finite","overflow"}，
    overflow 时 value 为 is_inf（bool）；finite/zero 时 value 为 (q, s) 表示 q*2^s。
    """
    if mag == 0:
        return "zero", None, base
    e = floor_log2(mag)
    if e > emax:
        return "overflow", is_inf_for(sign, rc), base | OE | PE | (C1 if is_inf_for(sign, rc) else 0)
    s = max(e, emin) - p + 1
    scaled = mag / pow2(s)
    q0 = scaled.numerator // scaled.denominator
    rem = scaled - q0
    inexact = rem != 0
    half = Fraction(1, 2)
    if rc == 0:
        inc = rem > half or (rem == half and (q0 & 1) == 1)
    elif rc == 1:
        inc = sign == 1 and inexact
    elif rc == 2:
        inc = sign == 0 and inexact
    else:
        inc = False
    q = q0 + (1 if inc else 0)
    fl = base | (PE if inexact else 0) | (C1 if inc else 0)
    if q == 0:
        return "zero", None, fl | (UE if inexact else 0)
    e_res = (q.bit_length() - 1) + s
    if e_res > emax:
        isinf = is_inf_for(sign, rc)
        return "overflow", isinf, base | OE | PE | (C1 if isinf else 0)
    if e_res < emin and inexact:
        fl |= UE
    return "finite", (q, s), fl


def is_inf_for(sign: int, rc: int) -> bool:
    if rc == 0:
        return True
    if rc == 1:
        return sign == 1
    if rc == 2:
        return sign == 0
    return False


# ---------------------------------------------------------------- 四则

ARITH_OPS = ("fadd", "fsub", "fsubr", "fmul", "fdiv", "fdivr")


def nan_result(a: int, b: int):
    cands = [(a, classify(a)), (b, classify(b))]
    ie = 0
    best = None
    for v, c in cands:
        if c == "snan":
            ie = IE
    for v, c in cands:
        if c not in ("qnan", "snan"):
            continue
        s, _, m = parts(v)
        key = m | QUIET
        if best is None:
            best = (key, s)
        else:
            if key > best[0]:
                best = (key, s)
            elif key == best[0] and best[1] == 1 and s == 0:
                best = (key, s)
    key, s = best
    return pack80(s, 0x7FFF, key), ie


def arith(op: str, a: int, b: int, cw: int):
    """返回 (result_bits80, flags)；result = a <op> b（操作数按语义顺序）。"""
    assert op in ARITH_OPS
    rc = (cw >> 10) & 3
    pc = (cw >> 8) & 3
    p = 24 if pc == 0 else (53 if pc == 2 else 64)

    ca, cb = classify(a), classify(b)
    sa, sb = parts(a)[0], parts(b)[0]

    # 1) 无效编码操作数（unnormal / exp=7FFF 且 j=0）：优先于 NaN 传播（真机探针）
    if ca in ("unnormal", "invalid") or cb in ("unnormal", "invalid"):
        return INDEF, IE
    # 2) NaN 传播（含 SNaN → IE）
    if ca in ("qnan", "snan") or cb in ("qnan", "snan"):
        return nan_result(a, b)

    de = DE if (ca == "denorm" or cb == "denorm") else 0

    # 3) 归约到 add / mul / div（符号翻转或交换）
    kind = op
    if op == "fsub":
        kind = "fadd"
        b ^= 1 << 79
        sb ^= 1
        cb = classify(b)
    elif op == "fsubr":
        kind = "fadd"
        a ^= 1 << 79
        sa ^= 1
        ca = classify(a)
    elif op == "fdivr":
        kind = "fdiv"
        a, b = b, a
        sa, sb = sb, sa
        ca, cb = cb, ca

    if kind == "fadd":
        if ca == "inf" and cb == "inf":
            if sa == sb:
                return pack80(sa, 0x7FFF, MANT_J), de
            return INDEF, IE
        if ca == "inf":
            return a, de
        if cb == "inf":
            return b, de
        if ca == "zero" and cb == "zero":
            sgn = sa if sa == sb else (1 if rc == 1 else 0)
            return pack80(sgn, 0, 0), de
        if ca == "zero":
            sgn, mag = sb, magnitude(b)
        elif cb == "zero":
            sgn, mag = sa, magnitude(a)
        else:
            va = (-1 if sa else 1) * magnitude(a)
            vb = (-1 if sb else 1) * magnitude(b)
            tot = va + vb
            if tot == 0:
                sgn = 1 if rc == 1 else 0
                return pack80(sgn, 0, 0), de
            sgn, mag = (1 if tot < 0 else 0), abs(tot)
        return round80(sgn, mag, p, rc, de, tiny_after=True)

    if kind == "fmul":
        sgn = sa ^ sb
        if (ca == "zero" and cb == "inf") or (ca == "inf" and cb == "zero"):
            return INDEF, IE
        if ca == "inf" or cb == "inf":
            return pack80(sgn, 0x7FFF, MANT_J), de
        if ca == "zero" or cb == "zero":
            return pack80(sgn, 0, 0), de
        return round80(sgn, magnitude(a) * magnitude(b), p, rc, de, tiny_after=True)

    # fdiv
    sgn = sa ^ sb
    if (ca == "zero" and cb == "zero") or (ca == "inf" and cb == "inf"):
        return INDEF, IE
    if ca == "inf":
        return pack80(sgn, 0x7FFF, MANT_J), de
    if cb == "inf":
        return pack80(sgn, 0, 0), de
    if cb == "zero":
        return pack80(sgn, 0x7FFF, MANT_J), ZE
    if ca == "zero":
        return pack80(sgn, 0, 0), de
    return round80(sgn, magnitude(a) / magnitude(b), p, rc, de, tiny_after=True)


# ---------------------------------------------------------------- 转换

def fld32(w: int):
    """FLD m32fp：f32 位模式 → (80 位值, 标志)。"""
    s = (w >> 31) & 1
    e = (w >> 23) & 0xFF
    f = w & 0x7FFFFF
    if e == 0xFF:
        if f == 0:
            return pack80(s, 0x7FFF, MANT_J), 0
        mant = MANT_J | (f << 40)
        if (f >> 22) & 1:
            return pack80(s, 0x7FFF, mant), 0
        return pack80(s, 0x7FFF, mant | QUIET), IE
    if e == 0:
        if f == 0:
            return pack80(s, 0, 0), 0
        return pack80_exact(s, Fraction(f, 1 << 149)), DE
    mag = Fraction((1 << 23) | f) * pow2(e - 150)
    return pack80_exact(s, mag), 0


def fld64(w: int):
    """FLD m64fp：f64 位模式 → (80 位值, 标志)。"""
    s = (w >> 63) & 1
    e = (w >> 52) & 0x7FF
    f = w & ((1 << 52) - 1)
    if e == 0x7FF:
        if f == 0:
            return pack80(s, 0x7FFF, MANT_J), 0
        mant = MANT_J | (f << 11)
        if (f >> 51) & 1:
            return pack80(s, 0x7FFF, mant), 0
        return pack80(s, 0x7FFF, mant | QUIET), IE
    if e == 0:
        if f == 0:
            return pack80(s, 0, 0), 0
        return pack80_exact(s, Fraction(f, 1 << 1074)), DE
    mag = Fraction((1 << 52) | f) * pow2(e - 1075)
    return pack80_exact(s, mag), 0


def fst32(v: int, cw: int):
    """FSTP m32fp：80 位值 → (f32 位模式, 标志)。tininess 取舍入后。"""
    rc = (cw >> 10) & 3
    c = classify(v)
    s = parts(v)[0]
    m = parts(v)[2]
    if c == "inf":
        return (s << 31) | 0x7F800000, 0
    if c in ("unnormal", "invalid"):
        return 0xFFC00000, IE
    if c in ("qnan", "snan"):
        frac = ((m & ~MANT_J) >> 40) & 0x3FFFFF
        out = (s << 31) | 0x7F800000 | (1 << 22) | frac
        return out, (IE if c == "snan" else 0)
    if c == "zero":
        return s << 31, 0
    kind, val, fl = round_ieee(s, magnitude(v), 24, -126, 127, rc, 0)
    return (s << 31) | pack_f32(kind, val), fl


def fst64(v: int, cw: int):
    rc = (cw >> 10) & 3
    c = classify(v)
    s = parts(v)[0]
    m = parts(v)[2]
    if c == "inf":
        return (s << 63) | 0x7FF0000000000000, 0
    if c in ("unnormal", "invalid"):
        return 0xFFF8000000000000, IE
    if c in ("qnan", "snan"):
        frac = ((m & ~MANT_J) >> 11) & ((1 << 52) - 1)
        out = (s << 63) | 0x7FF0000000000000 | (1 << 51) | frac
        return out, (IE if c == "snan" else 0)
    if c == "zero":
        return s << 63, 0
    kind, val, fl = round_ieee(s, magnitude(v), 53, -1022, 1023, rc, 0)
    return (s << 63) | pack_f64(kind, val), fl


def pack_f32(kind: str, val) -> int:
    if kind == "overflow":
        return 0x7F800000 if val else 0x7F7FFFFF
    if kind == "zero":
        return 0
    q, s = val
    e = (q.bit_length() - 1) + s
    if e >= -126:
        m = q * 2 ** (s - (e - 23)) if s >= e - 23 else q >> (e - 23 - s)
        return ((e + 127) << 23) | (m & 0x7FFFFF)
    return q * 2 ** (s + 149) if s + 149 >= 0 else q >> (-(s + 149))


def pack_f64(kind: str, val) -> int:
    if kind == "overflow":
        return 0x7FF0000000000000 if val else 0x7FEFFFFFFFFFFFFF
    if kind == "zero":
        return 0
    q, s = val
    e = (q.bit_length() - 1) + s
    if e >= -1022:
        m = q * 2 ** (s - (e - 52)) if s >= e - 52 else q >> (e - 52 - s)
        return ((e + 1023) << 52) | (m & ((1 << 52) - 1))
    return q * 2 ** (s + 1074) if s + 1074 >= 0 else q >> (-(s + 1074))


# ---------------------------------------------------------------- 表构建

def v80(sign: int, exp: int, mant: int) -> int:
    return pack80(sign, exp, mant)


# 80 位值池（24 个；含 ±0、±1、±max、min、denorm、±inf、QNaN/SNaN、2^±1000、1/3、π、-1.5）
ONE_M = MANT_J
POOL = [
    ("pz", v80(0, 0, 0)),
    ("nz", v80(1, 0, 0)),
    ("one", v80(0, 0x3FFF, ONE_M)),
    ("none", v80(1, 0x3FFF, ONE_M)),
    ("two", v80(0, 0x4000, ONE_M)),
    ("three", v80(0, 0x4000, 0xC000000000000000)),
    ("half", v80(0, 0x3FFE, ONE_M)),
    ("one_p30", v80(0, 0x3FFF, ONE_M | (1 << 33))),
    ("one_p63", v80(0, 0x3FFF, ONE_M | 1)),
    ("neg15", v80(1, 0x3FFF, 0xC000000000000000)),
    ("seven", v80(0, 0x4001, 0xE000000000000000)),
    ("third", v80(0, 0x3FFD, 0xAAAAAAAAAAAAAAAB)),
    ("pi", v80(0, 0x4000, 0xC90FDAA22168C235)),
    ("max", v80(0, 0x7FFE, (1 << 64) - 1)),
    ("nmax", v80(1, 0x7FFE, (1 << 64) - 1)),
    ("min", v80(0, 1, ONE_M)),
    ("den", v80(0, 0, 1)),
    ("denmax", v80(0, 0, (1 << 63) - 1)),
    ("pinf", v80(0, 0x7FFF, ONE_M)),
    ("ninf", v80(1, 0x7FFF, ONE_M)),
    ("qnan", v80(0, 0x7FFF, 0xC000000000000001)),
    ("snan", v80(0, 0x7FFF, 0x8000000000000001)),
    ("big", v80(0, 0x3FFF + 1000, ONE_M)),
    ("tiny", v80(0, 0x3FFE - 1000, ONE_M)),
    ("unnorm", v80(0, 0x7FFE, 0x4000000000000000)),
    ("j0nan", v80(0, 0x7FFF, 0x4000000000000000)),
    ("pseudo", v80(0, 0, ONE_M)),
]
VAL = dict(POOL)
FINITE_POOL = [n for n, _ in POOL if classify(VAL[n]) in ("zero", "normal", "denorm")]

DEFAULT_CW = 0x037F
CW_SWEEP = [0x077F, 0x0B7F, 0x0F7F, 0x007F, 0x027F]  # rc1/rc2/rc3, pc24, pc53

# cw 扫描用的配对（挑舍入/溢出/下溢/NaN/特殊值敏感的组合）
CW_PAIRS = [
    ("one", "three"), ("one", "two"), ("one_p30", "one"), ("one_p63", "one"),
    ("min", "two"), ("min", "three"), ("max", "two"), ("max", "max"),
    ("third", "ten"), ("one", "den"), ("den", "two"), ("den", "three"),
    ("one_p30", "three"), ("seven", "third"), ("pi", "seven"), ("neg15", "seven"),
    ("tiny", "tiny"), ("big", "big"), ("pz", "nz"), ("one", "none"),
    ("qnan", "one"), ("snan", "third"), ("min", "den"), ("max", "nmax"),
]
VAL["ten"] = v80(0, 0x4002, 0xA000000000000000)  # 10.0
VAL["nunnorm"] = v80(1, 0x7FFE, 0x4000000000000000)
VAL["nj0nan"] = v80(1, 0x7FFF, 0x4000000000000000)

# 转换表用的值/位模式
FLD32 = [
    ("1.0", 0x3F800000), ("-0.0", 0x80000000), ("+0.0", 0x00000000),
    ("min_den", 0x00000001), ("max_den", 0x007FFFFF), ("min_norm", 0x00800000),
    ("max", 0x7F7FFFFF), ("-max", 0xFF7FFFFF), ("inf", 0x7F800000), ("-inf", 0xFF800000),
    ("qnan", 0x7FC00000), ("qnan_p1", 0x7FC00001), ("snan_p1", 0x7F800001),
    ("neg_snan", 0xFF800001), ("2.5", 0x40200000),
]
FLD64 = [
    ("1.0", 0x3FF0000000000000), ("-0.0", 0x8000000000000000), ("+0.0", 0),
    ("min_den", 1), ("max_den", 0x000FFFFFFFFFFFFF), ("min_norm", 0x0010000000000000),
    ("max", 0x7FEFFFFFFFFFFFFF), ("inf", 0x7FF0000000000000), ("-inf", 0xFFF0000000000000),
    ("qnan", 0x7FF8000000000000), ("qnan_p1", 0x7FF8000000000001), ("snan_p1", 0x7FF0000000000001),
    ("neg_snan", 0xFFF0000000000001), ("2.5", 0x4004000000000000),
]
FST_POOL = [
    "pz", "nz", "one", "neg15", "third", "pi", "one_p30", "one_p63", "max", "nmax",
    "min", "den", "denmax", "pinf", "ninf", "qnan", "snan", "big", "tiny",
    "one", "seven", "unnorm", "j0nan", "pseudo", "nunnorm", "nj0nan",
]


def rows_arith():
    rows = []
    pool = [(n, VAL[n]) for n, _ in POOL]
    for op in ARITH_OPS:
        for na, a in pool:
            for nb, b in pool:
                v, fl = arith(op, a, b, DEFAULT_CW)
                rows.append((op, f"{a:020x}", f"{b:020x}", f"{DEFAULT_CW:04x}", f"{v:020x}", f"{fl:04x}"))
    for cw in CW_SWEEP:
        for op in ARITH_OPS:
            for na, nb in CW_PAIRS:
                a, b = VAL[na], VAL[nb]
                v, fl = arith(op, a, b, cw)
                rows.append((op, f"{a:020x}", f"{b:020x}", f"{cw:04x}", f"{v:020x}", f"{fl:04x}"))
    return rows


def rows_conv():
    rows = []
    for name, w in FLD32:
        v, fl = fld32(w)
        rows.append(("fld32", f"{w:08x}", "-", f"{DEFAULT_CW:04x}", f"{v:020x}", f"{fl:04x}"))
    for name, w in FLD64:
        v, fl = fld64(w)
        rows.append(("fld64", f"{w:016x}", "-", f"{DEFAULT_CW:04x}", f"{v:020x}", f"{fl:04x}"))
    for cw_rc in range(4):
        cw = DEFAULT_CW | (cw_rc << 10)
        for name in FST_POOL:
            v = VAL[name]
            o32, fl32 = fst32(v, cw)
            rows.append(("fst32", f"{v:020x}", "-", f"{cw:04x}", f"{o32:08x}", f"{fl32:04x}"))
            o64, fl64 = fst64(v, cw)
            rows.append(("fst64", f"{v:020x}", "-", f"{cw:04x}", f"{o64:016x}", f"{fl64:04x}"))
    return rows


def build_rows():
    return rows_arith() + rows_conv()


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
        "format": "op|a|b|cw|expect|flags（a/b/expect 为十六进制位模式：80 位 20 hex；"
        "fld32 8 hex、fld64 16 hex、fst32 8 hex、fst64 16 hex；flags 为状态字低标志"
        "（屏蔽 TOP 0x3800）；a=第一语义操作数，b=第二语义操作数）",
        "rows": [
            {"op": op, "a": a, "b": b, "cw": cw, "expect": e, "flags": f}
            for (op, a, b, cw, e, f) in rows
        ],
    }
    out_path.write_text(json.dumps(doc, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")
    print(f"wrote {out_path}: {len(rows)} rows digest {doc['digest']}")
    return 0


def load_rows(path: Path):
    doc = json.loads(path.read_text(encoding="utf-8"))
    rows = [(r["op"], r["a"], r["b"], r["cw"], r["expect"], r["flags"]) for r in doc["rows"]]
    return doc, rows


def verify(path: Path) -> int:
    doc, rows = load_rows(path)
    assert doc.get("schema") == SCHEMA, "schema mismatch"
    assert len(rows) == doc["count"], "count mismatch"
    assert table_digest(rows) == doc["digest"], "digest mismatch"
    # ---- 锚点（独立写出期望位模式，不共享生成路径的输出）----
    one = VAL["one"]
    two = VAL["two"]
    three = VAL["three"]
    # 2 + 3 = 5 = 0x4001A000000000000000
    v, fl = arith("fadd", two, three, DEFAULT_CW)
    assert v == 0x4001A000000000000000 and fl == 0, (hex(v), fl)
    # 2 - 3 = -1 = 0xBFFF8000000000000000
    v, fl = arith("fsub", two, three, DEFAULT_CW)
    assert v == 0xBFFF8000000000000000 and fl == 0
    # 3 - 2（fsubr: 3,2 → 2−3? 口径：fsubr(a,b) = b − a）；用 fsub(three,two)=1 断言
    v, fl = arith("fsub", three, two, DEFAULT_CW)
    assert v == 0x3FFF8000000000000000 and fl == 0
    # 1/3 (PC=64, RNE) = 0x3FFDAAAAAAAAAAAAAAAB，PE + C1
    v, fl = arith("fdiv", one, three, DEFAULT_CW)
    assert v == 0x3FFDAAAAAAAAAAAAAAAB and fl == (PE | C1), (f"{v:020x}", hex(fl))
    # PC=24: 1/3 = 0x3FFDAAAAAB0000000000
    v, fl = arith("fdiv", one, three, 0x007F)
    assert v == 0x3FFDAAAAAB0000000000 and fl == (PE | C1)
    # 0×inf → 负 indefinite + IE
    v, fl = arith("fmul", VAL["pz"], VAL["pinf"], DEFAULT_CW)
    assert v == INDEF and fl == IE
    # 1/0 → +inf + ZE
    v, fl = arith("fdiv", one, VAL["pz"], DEFAULT_CW)
    assert v == PINF and fl == ZE
    # max*2 → +inf（RNE）OE|PE|C1；向零 → max 有限 OE|PE
    v, fl = arith("fmul", VAL["max"], two, DEFAULT_CW)
    assert v == PINF and fl == (OE | PE | C1)
    v, fl = arith("fmul", VAL["max"], two, 0x0F7F)
    assert v == VAL["max"] and fl == (OE | PE)
    # FLD m32: QNaN/SNaN/denorm 锚点
    v, fl = fld32(0x7FC00001)
    assert v == 0x7FFFC000010000000000 and fl == 0
    v, fl = fld32(0x7F800001)
    assert v == 0x7FFFC000010000000000 and fl == IE
    v, fl = fld32(0x00000001)
    assert v == 0x3F6A8000000000000000 and fl == DE
    # FSTP m32: 1/3 (RNE) = 0x3EAAAAAB；tiny-after 边界 2^-126(1−2^-25) → 00800000 无 UE
    o, fl = fst32(arith("fdiv", one, three, DEFAULT_CW)[0], DEFAULT_CW)
    assert o == 0x3EAAAAAB and fl == (PE | C1), (hex(o), hex(fl))
    print(f"verify ok: {len(rows)} rows digest {doc['digest']}")
    return 0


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
  for (int i = 0; i < n; i++) { unsigned v; sscanf(hex + i * 2, "%2x", &v); d[n - 1 - i] = (uint8_t)v; }
}
static void show80(const void *p) { const uint8_t *s = p; for (int i = 9; i >= 0; i--) printf("%02x", s[i]); }
static void start(uint16_t cw) {
  memset(A, 0, 16); memset(B, 0, 16); memset(OUT, 0, 16); memset(MEM, 0, 16);
  CW = cw;
  __asm__ volatile("fninit");
  __asm__ volatile("fldcw %0" :: "m"(CW));
}
static void op_add(void) { __asm__ volatile(".byte 0xD8,0xC1"); }
static void op_sub(void) { __asm__ volatile(".byte 0xD8,0xE1"); }
static void op_subr(void) { __asm__ volatile(".byte 0xD8,0xE9"); }
static void op_mul(void) { __asm__ volatile(".byte 0xD8,0xC9"); }
static void op_div(void) { __asm__ volatile(".byte 0xD8,0xF1"); }
static void op_divr(void) { __asm__ volatile(".byte 0xD8,0xF9"); }

int main(void) {
  char op[16], sa[32], sb[32];
  unsigned cw;
  while (scanf("%15s %31s %31s %x", op, sa, sb, &cw) == 4) {
    start((uint16_t)cw);
    if (!strcmp(op, "fld32")) {
      put(MEM, sa, 4);
      __asm__ volatile("flds %0" :: "m"(*(float *)MEM));
      __asm__ volatile("fnstsw %0" : "=m"(SW));
      __asm__ volatile("fstpt %0" : "=m"(*(long double *)OUT));
      printf("fld32 ");
      show80(OUT);
      printf(" %04x\n", (unsigned)(SW & 0x7FFF & ~0x3800u));
    } else if (!strcmp(op, "fld64")) {
      put(MEM, sa, 8);
      __asm__ volatile("fldl %0" :: "m"(*(double *)MEM));
      __asm__ volatile("fnstsw %0" : "=m"(SW));
      __asm__ volatile("fstpt %0" : "=m"(*(long double *)OUT));
      printf("fld64 ");
      show80(OUT);
      printf(" %04x\n", (unsigned)(SW & 0x7FFF & ~0x3800u));
    } else if (!strcmp(op, "fst32")) {
      put(A, sa, 10);
      __asm__ volatile("fldt %0" :: "m"(*(long double *)A));
      __asm__ volatile("fstps %0" :: "m"(*(float *)MEM));
      __asm__ volatile("fnstsw %0" : "=m"(SW));
      printf("fst32 %08x %04x\n", *(uint32_t *)MEM, (unsigned)(SW & 0x7FFF & ~0x3800u));
    } else if (!strcmp(op, "fst64")) {
      put(A, sa, 10);
      __asm__ volatile("fldt %0" :: "m"(*(long double *)A));
      __asm__ volatile("fstpl %0" :: "m"(*(double *)MEM));
      __asm__ volatile("fnstsw %0" : "=m"(SW));
      printf("fst64 %016llx %04x\n", (unsigned long long)*(uint64_t *)MEM, (unsigned)(SW & 0x7FFF & ~0x3800u));
    } else {
      put(B, sb, 10);
      __asm__ volatile("fldt %0" :: "m"(*(long double *)B));
      put(A, sa, 10);
      __asm__ volatile("fldt %0" :: "m"(*(long double *)A));
      if (!strcmp(op, "fadd")) op_add();
      else if (!strcmp(op, "fsub")) op_sub();
      else if (!strcmp(op, "fsubr")) op_subr();
      else if (!strcmp(op, "fmul")) op_mul();
      else if (!strcmp(op, "fdiv")) op_div();
      else if (!strcmp(op, "fdivr")) op_divr();
      __asm__ volatile("fnstsw %0" : "=m"(SW));
      __asm__ volatile("fstpt %0" : "=m"(*(long double *)OUT));
      printf("%s ", op);
      show80(OUT);
      printf(" %04x\n", (unsigned)(SW & 0x7FFF & ~0x3800u));
    }
  }
  return 0;
}
"""


def host_probe(path: Path) -> int:
    doc, rows = load_rows(path)
    with tempfile.TemporaryDirectory() as td:
        src = Path(td) / "probe.c"
        exe = Path(td) / "probe"
        src.write_text(PROBE_C, encoding="utf-8")
        r = subprocess.run(["gcc", "-O0", "-o", str(exe), str(src)], capture_output=True, text=True)
        if r.returncode != 0:
            print(r.stderr[:2000])
            return 1
        inp = "".join(f"{op} {a} {b} {cw}\n" for (op, a, b, cw, _, _) in rows)
        r = subprocess.run([str(exe)], input=inp, capture_output=True, text=True)
        if r.returncode != 0:
            print("probe crashed:", r.stderr[:500])
            return 1
        out = r.stdout.splitlines()
    assert len(out) == len(rows), (len(out), len(rows))
    bad = 0
    for (op, a, b, cw, exp, fl), line in zip(rows, out):
        f = line.split()
        got_v, got_fl = f[1], f[2]
        if got_v != exp or got_fl != fl:
            bad += 1
            if bad <= 20:
                print(f"MISMATCH {op} a={a} b={b} cw={cw}: expect {exp}/{fl} got {got_v}/{got_fl}")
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
