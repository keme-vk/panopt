#!/usr/bin/env python3
"""PANOPT FMA3 YMM（256 位）期望值表生成器（0.63.0 起，PANOPT-FVECT8）。

定位与红线（与 float_vectors*.py 一致）：
- 离线工具，不进 Cargo workspace，不被 cargo test 依赖；产物是纯数据 JSON。
- 零外部 Python 依赖（仅标准库 + 同目录 float_vectors_fma.py 的纯函数）。

为什么需要 FVECT8：
- 0.63.0 把 FMA3 从 128 位 XMM 形态扩到 YMM 形态（VEX.L=1，打包 PS/PD，
  132/213/231 × VFMADD/VFMSUB/VFNMADD/VFNMSUB/VFMADDSUB/VFMSUBADD）。
  **Unicorn 2.1.4 不支持 VEX FMA3（UC_ERR_INSN_INVALID）**，不能当差分真后端
  （ADR 0056/0057/0062/0063）。
- 期望值来自独立复算：复用 FVECT3 的精确有理数 `ref_fma`（单舍入 RNE）逐 lane
  计算，外加 0.63.0 真机 `-mfma` 复核（见 ADR 0063）。

语义口径（0.57.0/0.58.0 已定稿，FVECT3/FVECT4 同源）：
- 行内 a = xmm0(dst)、b = xmm1(rm)、c = xmm2(vvvv)；
  132：dst × rm + vvvv；213：vvvv × dst + rm；231：vvvv × rm + dst。
- NaN 优先级：按语义操作数顺序 (a → b → c) 取第一个 NaN 并 quiet 化（REG-015）。
- 0×inf / inf−inf → x86 负 indefinite（REG-016）。
- VFMADDSUB 偶 lane 减、奇 lane 加；VFMSUBADD 反之（lane 编号跨整个 256 位：
  f32 共 8 lane、f64 共 4 lane；每个 128 位半内奇偶模式相同，因为半长 4/2 为偶数）。
- 打包读取/写满是 256 位（= 低/高 128 位各一份），每 lane 独立计算。

用法：
  python3 differential/float_vectors_fma256.py --gen differential/float_vectors_fma256.json
  python3 differential/float_vectors_fma256.py --verify differential/float_vectors_fma256.json
  python3 differential/float_vectors_fma256.py --host-probe differential/float_vectors_fma256.json
"""

from __future__ import annotations

import argparse
import json
import math
import struct
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from float_vectors_fma import F32, F64, _decode, _is_nan, fnv1a, ref_fma

SCHEMA = "PANOPT-FVECT8"
VERSION = "0.63.0"

ORDERS = ("132", "213", "231")
VARIANTS = ("fmadd", "fmsub", "fnmadd", "fnmsub", "fmaddsub", "fmsubadd")
# 旋转取样：两套步长 × 17 个起点；每个 op 再叠 9 条特殊向量（NaN/无效/零/次正规/溢出）
STRIDES = ((1, 3, 7), (2, 5, 11))


def ops_for(prec: str) -> list[str]:
    return [f"{prec}_{v}{o}" for v in VARIANTS for o in ORDERS]


def unpack_op(op: str):
    prec, rest = op.split("_", 1)
    for variant in sorted(VARIANTS, key=len, reverse=True):
        if rest.startswith(variant):
            order = rest[len(variant) :]
            assert order in ORDERS, op
            return prec, variant, order
    raise AssertionError(op)


def _width(prec: str):
    ebits, mbits = (11, 52) if prec == "f64" else (8, 23)
    return ebits, mbits, ebits + mbits + 1


def semantic_operands(order: str, d: int, r: int, v: int):
    """按 order 把 (dst, rm, vvvv) 排成语义 (a, b, c)：结果 = a×b + c（乘号后 c 可被取反）。"""
    if order == "132":
        return d, r, v
    if order == "213":
        return v, d, r
    return v, r, d


def lane_args(op: str, d: int, r: int, v: int, lane: int):
    """把 (a,b,c) 套上运算类型/奇偶的符号变换，得到传给 ref_fma 的三元组。"""
    prec, variant, order = unpack_op(op)
    _, mbits, w = _width(prec)
    sign = 1 << (w - 1)
    a, b, c = semantic_operands(order, d, r, v)
    if variant == "fmadd":
        pass
    elif variant == "fmsub":
        c ^= sign
    elif variant == "fnmadd":
        a ^= sign
    elif variant == "fnmsub":
        a ^= sign
        c ^= sign
    elif variant == "fmaddsub":
        if lane % 2 == 0:
            c ^= sign
    else:  # fmsubadd
        if lane % 2 == 1:
            c ^= sign
    return a, b, c


def lane_expect(op: str, d: int, r: int, v: int, lane: int, ebits: int, mbits: int) -> int:
    """xmm0=d, xmm1=r(rm), xmm2=v(vvvv) 的第 lane 个元素（256 位内全局 lane 编号）。"""
    _, _, order = unpack_op(op)
    a, b, c = semantic_operands(order, d, r, v)
    maxexp = (1 << ebits) - 1
    qbit = 1 << (mbits - 1)
    # NaN：语义顺序 a→b→c 第一个，quiet 化并保留 payload（变换前判定）
    for bits in (a, b, c):
        s, e, m = _decode(bits, ebits, mbits)
        if _is_nan(e, m, ebits):
            return (s << (ebits + mbits)) | (maxexp << mbits) | qbit | (m & (qbit - 1))
    ta, tb, tc = lane_args(op, d, r, v, lane)
    return ref_fma(ta, tb, tc, ebits, mbits)


def _pack(xs, width: int) -> int:
    out = 0
    for i, x in enumerate(xs):
        out |= x << (i * width)
    return out


def _unpack(x: int, lanes: int, width: int, mask: int):
    return [(x >> (i * width)) & mask for i in range(lanes)]


def make_row(op: str, triples) -> dict:
    prec = op.split("_", 1)[0]
    ebits, mbits, w = _width(prec)
    lanes = 8 if prec == "f32" else 4
    assert len(triples) == lanes
    a = _pack([t[0] for t in triples], w)
    b = _pack([t[1] for t in triples], w)
    c = _pack([t[2] for t in triples], w)
    exp = _pack([lane_expect(op, *t, i, ebits, mbits) for i, t in enumerate(triples)], w)
    return {
        "op": op,
        "a": f"{a:064x}",
        "b": f"{b:064x}",
        "c": f"{c:064x}",
        "expect": f"{exp:064x}",
    }


def _special_vectors(prec: str):
    """每 op 共用的 9 条特殊向量（256 位内 lane 级布局）。"""
    T = F32 if prec == "f32" else F64
    lanes = 8 if prec == "f32" else 4
    half = lanes // 2

    def rep(v):
        return [v] * lanes

    one, zero, nzero = T["1"], T["+0"], T["-0"]
    inf, ninf = T["inf"], T["-inf"]
    q2, s1 = T["qnan2"], T["snan1"]
    mx, ms, mn = T["max"], T["min_sub"], T["min_norm"]
    return [
        # 1) a 全 lane sNaN：quiet 化并保留 payload
        (rep(s1), rep(one), rep(one)),
        # 2) NaN 只在 a 的高半（低半正常）：高半独立、低半不被污染
        (rep(one)[:half] + [s1] * half, rep(one), rep(one)),
        # 3) NaN 只在 a 的低半（高半正常）
        ([q2] * half + rep(one)[:half], rep(one), rep(one)),
        # 4) 0 × inf → 负 indefinite
        (rep(zero), rep(inf), rep(one)),
        # 5) inf×1 + (−inf) → 负 indefinite
        (rep(inf), rep(one), rep(ninf)),
        # 6) (+0)×(−0) + (−0) → −0（零符号规则）
        (rep(zero), rep(nzero), rep(nzero)),
        # 7) 精确抵消 1×1 + (−1) → +0（RNE 下为 +0）
        (rep(one), rep(one), rep(T["-1"])),
        # 8) max×max + 1.0 → +inf（精确乘积溢出）
        (rep(mx), rep(mx), rep(one)),
        # 9) 次正规 × 最小正规 + 次正规（次正规路径）
        (rep(ms), rep(mn), rep(ms)),
    ]


def _rotation_vectors(prec: str):
    T = F32 if prec == "f32" else F64
    n = len(T)
    names = list(T)
    lanes = 8 if prec == "f32" else 4
    out = []
    for sa, sb, sc in STRIDES:
        for r in range(n):
            a = [T[names[(r + sa * i) % n]] for i in range(lanes)]
            b = [T[names[(r + sb * i) % n]] for i in range(lanes)]
            c = [T[names[(r + sc * i) % n]] for i in range(lanes)]
            out.append((a, b, c))
    # 全非 NaN 的 13 个边界（覆盖所有有限/±0/±inf/次正规/极值）：让 --host-probe 与
    # libm 的 fma/fmaf 能逐 lane 交叉验证整块（NaN 行只能靠真机 -mfma 复核）。
    clean = [k for k in names if not k.startswith(("q", "s"))]
    m = len(clean)
    for r in range(m):
        a = [T[clean[(r + 1 * i) % m]] for i in range(lanes)]
        b = [T[clean[(r + 3 * i) % m]] for i in range(lanes)]
        c = [T[clean[(r + 7 * i) % m]] for i in range(lanes)]
        out.append((a, b, c))
    return out


def build_rows():
    rows = []
    for prec in ("f32", "f64"):
        # 池内每个向量是 (a_lanes, b_lanes, c_lanes) 三个列表 → 折成 lane 三元组列表
        pool = [
            list(zip(a, b, c))
            for (a, b, c) in (_rotation_vectors(prec) + _special_vectors(prec))
        ]
        for op in ops_for(prec):
            for triples in pool:
                rows.append(make_row(op, triples))
    return rows


def canonical(rows) -> str:
    return "".join(
        f"{r['op']}|{r['a']}|{r['b']}|{r['c']}|{r['expect']}\n" for r in rows
    )


def table_digest(rows) -> str:
    return f"0x{fnv1a(canonical(rows).encode()):016x}"


def gen(out_path: Path) -> int:
    rows = build_rows()
    doc = {
        "schema": SCHEMA,
        "version": VERSION,
        "count": len(rows),
        "digest": table_digest(rows),
        "format": "op|a|b|c|expect（a=xmm0(dst) b=xmm1(rm) c=xmm2(vvvv)，256 位 = 8×f32/4×f64 小端 lane；RNE 单舍入）",
        "rows": rows,
    }
    out_path.write_text(
        json.dumps(doc, ensure_ascii=False, indent=1) + "\n", encoding="utf-8"
    )
    print(f"wrote {out_path}: {len(rows)} rows digest {doc['digest']}")
    return 0


def load(path: Path):
    doc = json.loads(path.read_text(encoding="utf-8"))
    return doc, doc["rows"]


def verify(path: Path) -> int:
    doc, rows = load(path)
    assert doc.get("schema") == SCHEMA, "schema mismatch"
    assert len(rows) == doc["count"], "count mismatch"
    assert table_digest(rows) == doc["digest"], "digest mismatch"
    # 锚点（独立写出期望位模式，不经 make_row 的 lane_expect 路径）
    # f32_fmadd132：1×1+1=2 全 8 lane
    row = make_row("f32_fmadd132", [(F32["1"], F32["1"], F32["1"])] * 8)
    assert row["expect"] == f"{_pack([F32['2']] * 8, 32):064x}", row["expect"]
    # f32_fmaddsub213：dst=1 rm=10 vvvv=3 → a=v=3 b=d=1 c=r=10 → 3×1 ∓ 10 = [-7, 13, ...]
    neg7 = 0xC0E00000
    pos13 = 0x41500000
    want = _pack([neg7, pos13] * 4, 32)
    row = make_row("f32_fmaddsub213", [(F32["1"], 0x41200000, 0x40400000)] * 8)
    assert row["expect"] == f"{want:064x}", row["expect"]
    # f64_fnmsub132：1×1 −(−1) 的负形 → −(1×1) − 1 = −2 全 4 lane
    row = make_row("f64_fnmsub132", [(F64["1"], F64["1"], F64["1"])] * 4)
    assert row["expect"] == f"{_pack([0xC000000000000000] * 4, 64):064x}", row["expect"]
    # NaN 只在 a 高半：低半 2.0、高半 qNaN(snan1)
    half = 4
    triples = [(F32["1"], F32["1"], F32["1"])] * half + [
        (F32["snan1"], F32["1"], F32["1"])
    ] * half
    row = make_row("f32_fmadd132", triples)
    q = 0x7FC00001  # snan1 → quiet，payload 1
    want = _pack([F32["2"]] * half + [q] * half, 32)
    assert row["expect"] == f"{want:064x}", row["expect"]
    print(f"verify ok: {len(rows)} rows digest {doc['digest']}")
    return 0


def host_probe(path: Path) -> int:
    """用宿主 libm 的 fma/fmaf 逐 lane 交叉验证（跳过含 NaN 输入或 NaN 结果的行）。"""
    import ctypes

    libm = ctypes.CDLL("libm.so.6")
    libm.fma.restype = ctypes.c_double
    libm.fma.argtypes = [ctypes.c_double] * 3
    libm.fmaf.restype = ctypes.c_float
    libm.fmaf.argtypes = [ctypes.c_float] * 3
    doc, rows = load(path)
    bad = 0
    checked = 0
    skipped = 0
    for r in rows:
        op = r["op"]
        prec = op.split("_", 1)[0]
        ebits, mbits, w = _width(prec)
        lanes = 8 if prec == "f32" else 4
        mask = (1 << w) - 1
        a = int(r["a"], 16)
        b = int(r["b"], 16)
        c = int(r["c"], 16)
        exp = int(r["expect"], 16)
        al = _unpack(a, lanes, w, mask)
        bl = _unpack(b, lanes, w, mask)
        cl = _unpack(c, lanes, w, mask)
        el = _unpack(exp, lanes, w, mask)
        got = 0
        skip_row = False
        for lane in range(lanes):
            ta, tb, tc = lane_args(op, al[lane], bl[lane], cl[lane], lane)
            if w == 64:
                fa = struct.unpack("<d", struct.pack("<Q", ta))[0]
                fb = struct.unpack("<d", struct.pack("<Q", tb))[0]
                fc = struct.unpack("<d", struct.pack("<Q", tc))[0]
            else:
                fa = struct.unpack("<f", struct.pack("<I", ta))[0]
                fb = struct.unpack("<f", struct.pack("<I", tb))[0]
                fc = struct.unpack("<f", struct.pack("<I", tc))[0]
            if any(map(math.isnan, (fa, fb, fc))):
                skip_row = True
                break
            if w == 64:
                g = libm.fma(fa, fb, fc)
                if math.isnan(g):
                    skip_row = True
                    break
                gb = struct.unpack("<Q", struct.pack("<d", g))[0]
            else:
                g = libm.fmaf(fa, fb, fc)
                if math.isnan(g):
                    skip_row = True
                    break
                gb = struct.unpack("<I", struct.pack("<f", g))[0]
            got |= gb << (lane * w)
        if skip_row:
            skipped += 1
            continue
        checked += 1
        if got != exp:
            bad += 1
            if bad < 10:
                print(
                    f"MISMATCH {op} a={r['a']} b={r['b']} c={r['c']} "
                    f"expect={r['expect']} libm={got:064x}"
                )
    print(f"host-probe: rows checked {checked} bad {bad} skipped {skipped}")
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
