#!/usr/bin/env python3
"""PANOPT FMA3 addsub 期望值表生成器（0.58.0 起，PANOPT-FVECT4）。

定位与红线（与 float_vectors*.py 一致）：
- 离线工具，不进 Cargo workspace，不被 cargo test 依赖；产物是纯数据 JSON。
- 零外部 Python 依赖（仅标准库 + 同目录 float_vectors_fma.py 的纯函数）。

为什么需要 FVECT4：
- 0.58.0 落地 VFMADDSUB / VFMSUBADD（128 位 XMM 形态：2 运算 × 3 顺序 × PS/PD）。
  Unicorn 2.1.4 不支持 VEX FMA3（UC_ERR_INSN_INVALID），不能当真后端（ADR 0056/0057）。
- 期望值来自独立复算：复用 FVECT3 的精确有理数 `ref_fma`（单舍入 RNE）逐 lane 计算，
  外加 0.58.0 真机探针确认的 lane 奇偶符号与 NaN 优先级（见 ADR 0058）。

语义口径（0.58.0 真机探针确认）：
- 驱动约定：xmm0 = dst，xmm1 = rm，xmm2 = vvvv。
  - 132：dst × rm ± vvvv；213：vvvv × dst ± rm；231：vvvv × rm ± dst。
- VFMADDSUB：偶 lane 减（a×b − c）、奇 lane 加（a×b + c）；
  VFMSUBADD：偶 lane 加、奇 lane 减。
- NaN 优先级（REG-015 修复后）：按语义操作数顺序 (a → b → c) 取第一个 NaN 并 quiet。
- 打包读取/写满是 128 位；每 lane 独立计算。

用法：
  python3 differential/float_vectors_fma_addsub.py --gen differential/float_vectors_fma_addsub.json
  python3 differential/float_vectors_fma_addsub.py --verify differential/float_vectors_fma_addsub.json
  python3 differential/float_vectors_fma_addsub.py --host-probe differential/float_vectors_fma_addsub.json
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

SCHEMA = "PANOPT-FVECT4"
VERSION = "0.58.0"

ORDERS = ("132", "213", "231")
VARIANTS = ("fmaddsub", "fmsubadd")


def ops_for(prec: str) -> list[str]:
    return [f"{prec}_{v}{o}" for v in VARIANTS for o in ORDERS]


def unpack_op(op: str):
    prec, rest = op.split("_", 1)
    variant = "fmaddsub" if rest.startswith("fmaddsub") else "fmsubadd"
    order = rest[-3:]
    assert order in ORDERS, op
    return prec, variant, order


def lane_expect(op, d: int, r: int, v: int, lane: int, ebits: int, mbits: int) -> int:
    """xmm0=d, xmm1=r(rm), xmm2=v(vvvv) 的第 lane 个元素。"""
    _, variant, order = unpack_op(op)
    if order == "132":
        a, b, c = d, r, v
    elif order == "213":
        a, b, c = v, d, r
    else:
        a, b, c = v, r, d
    maxexp = (1 << ebits) - 1
    qbit = 1 << (mbits - 1)
    for bits in (a, b, c):
        s, e, m = _decode(bits, ebits, mbits)
        if _is_nan(e, m, ebits):
            return (s << (ebits + mbits)) | (maxexp << mbits) | qbit | (m & (qbit - 1))
    # 真机探针 2026-12-23：fmaddsub 偶 lanel 减、奇加；fmsubadd 反之
    sub = (variant == "fmaddsub") == (lane % 2 == 0)
    if sub:
        c ^= 1 << (ebits + mbits)
    return ref_fma(a, b, c, ebits, mbits)


def _pack(xs, width: int) -> int:
    out = 0
    for i, x in enumerate(xs):
        out |= x << (i * width)
    return out


def _width(prec: str):
    ebits, mbits = (11, 52) if prec == "f64" else (8, 23)
    return ebits, mbits, ebits + mbits + 1


def make_row(op: str, triples) -> dict:
    prec, _, _ = unpack_op(op)
    ebits, mbits, w = _width(prec)
    lanes = 4 if prec == "f32" else 2
    assert len(triples) == lanes
    a = _pack([t[0] for t in triples], w)
    b = _pack([t[1] for t in triples], w)
    c = _pack([t[2] for t in triples], w)
    exp = _pack(
        [lane_expect(op, *t, i, ebits, mbits) for i, t in enumerate(triples)], w
    )
    return {
        "op": op,
        "a": f"{a:032x}",
        "b": f"{b:032x}",
        "c": f"{c:032x}",
        "expect": f"{exp:032x}",
    }


def build_rows():
    rows = []
    # c 方向取 4 个精选边界（+0/-0/1/max），与 A、B 的 17 个边界组合
    # → 17×17×4 = 1156 个三元组/精度：f64 按 2 lane 打包 578 行/op，f32 按 4 lane 293→289 行/op。
    c_sel = ["+0", "-0", "1", "max"]
    for prec, T in (("f64", F64), ("f32", F32)):
        combos = [(T[a], T[b], T[c]) for a in T for b in T for c in c_sel]
        lanes = 2 if prec == "f64" else 4
        assert len(combos) % lanes == 0
        for op in ops_for(prec):
            for i in range(0, len(combos), lanes):
                rows.append(make_row(op, combos[i : i + lanes]))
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
        "format": "op|a|b|c|expect（a=xmm0(dst) b=xmm1(rm) c=xmm2(vvvv)，128 位小端 lane；RNE 单舍入）",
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
    # 锚点（独立写出期望位模式，不与生成路径共享 make_row 的输出）
    # 1×1±1：fmaddsub132 偶减奇加 → [0, 2, 0, 2]（f32）
    one32 = F32["1"]
    row = make_row("f32_fmaddsub132", [(one32, one32, one32)] * 4)
    want = _pack([0, F32["2"], 0, F32["2"]], 32)
    assert row["expect"] == f"{want:032x}", row["expect"]
    # f64 fmsubadd132 1×1±1 → [2, 0]
    one64 = F64["1"]
    row = make_row("f64_fmsubadd132", [(one64, one64, one64)] * 2)
    want = _pack([F64["2"], 0], 64)
    assert row["expect"] == f"{want:032x}", row["expect"]
    # 213：dst=1 rm=100 vvvv=10 → a=v=10 b=d=1 c=r=100（f64）
    d, r, v = F64["1"], 0x4059000000000000, 0x4024000000000000  # 1, 100, 10
    row = make_row("f64_fmaddsub213", [(d, r, v)] * 2)
    # lane0 偶减：10*1-100=-90 (c056800000000000)；lane1 奇加：10*1+100=110 (405b800000000000)
    assert row["expect"] == f"{_pack([0xC056800000000000, 0x405B800000000000], 64):032x}"
    # 231：同样 d/r/v → a=v=10 b=r=100 c=d=1；fmsubadd：偶加=1001、奇减=999
    row = make_row("f64_fmsubadd231", [(d, r, v)] * 2)
    assert row["expect"] == f"{_pack([0x408F480000000000, 0x408F380000000000], 64):032x}"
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
        prec, variant, order = unpack_op(op)
        ebits, mbits, w = _width(prec)
        lanes = 4 if prec == "f32" else 2
        sign = 1 << (w - 1)
        a = int(r["a"], 16)
        b = int(r["b"], 16)
        c = int(r["c"], 16)
        exp = int(r["expect"], 16)
        lmask = (1 << w) - 1
        got_pack = 0
        skip_row = False
        for lane in range(lanes):
            x0 = (a >> (lane * w)) & lmask
            x1 = (b >> (lane * w)) & lmask
            x2 = (c >> (lane * w)) & lmask
            if order == "132":
                ta, tb, tc = x0, x1, x2
            elif order == "213":
                ta, tb, tc = x2, x0, x1
            else:
                ta, tb, tc = x2, x1, x0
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
            sub = (variant == "fmaddsub") == (lane % 2 == 0)
            if sub:
                tc ^= sign
                if w == 64:
                    fc = struct.unpack("<d", struct.pack("<Q", tc))[0]
                else:
                    fc = struct.unpack("<f", struct.pack("<I", tc))[0]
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
            got_pack |= gb << (lane * w)
        if skip_row:
            skipped += 1
            continue
        checked += 1
        if got_pack != exp:
            bad += 1
            if bad < 10:
                print(
                    f"MISMATCH {op} a={r['a']} b={r['b']} c={r['c']} expect={r['expect']} libm={got_pack:032x}"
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
