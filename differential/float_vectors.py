#!/usr/bin/env python3
"""PANOPT 浮点期望值表生成器（0.48.0 前置工具）。

定位（不要误读）：
- 这是**离线工具**，不是 SDK 主产物。不进 Cargo workspace，不被 cargo test 依赖，
  不链接进 rlib / cdylib / CLI / Python 主包。
- 期望值权威来自 Berkeley TestFloat 3e（BSD-3-Clause，UC Berkeley）生成向量，
  经本脚本转换成 PANOPT 自己的纯数据 JSON 表。TestFloat/SoftFloat 的 C 源码
  **不进仓库**，只有编译后的临时二进制在 /tmp 里用一次，产物是纯数据（无传染性）。
- 便携复算只覆盖"正常有限数且结果有限"子集（Python struct + 宿主 double），
  用作交叉验证；NaN / inf / 次正规 / 双舍入边界直接信任 TestFloat 权威值，
  并在每条记录标 source，不静默冒充"已复算"。

为什么这么做（不读 Unicorn/QEMU 源码）：
- x87 / SSE 浮点语义是公开标准（Intel SDM + IEEE-754）；实现标准不构成 GPL 衍生作品。
- Unicorn 是 GPL-2.0，读其源码实现会有衍生作品风险；本工具完全不接触它。

用法：
  # 需先准备好 TestFloat 向量文件（testfloat_gen 输出），见 --help
  python3 differential/float_vectors.py --vectors /tmp/tf-vectors/ \
      --out differential/float_vectors.json

  # 仅验证已生成的表（不重新生成）
  python3 differential/float_vectors.py --verify differential/float_vectors.json

零外部 Python 依赖（只用标准库 struct/json/hashlib/argparse）。
"""

from __future__ import annotations

import argparse
import json
import math
import struct
import sys
from pathlib import Path

SCHEMA = "PANOPT-FVECT1"
VERSION = "0.48.0"
OPS = ["f32_add", "f32_sub", "f32_mul", "f32_div", "f32_sqrt",
       "f64_add", "f64_sub", "f64_mul", "f64_div", "f64_sqrt"]
# 每运算抽样上限（TestFloat 每类 46464 条，全量入仓太大）
SAMPLE_PER_OP = 200
FNV_BASIS = 0xCBF29CE484222325
FNV_PRIME = 0x100000001B3


def fnv1a(data: bytes) -> int:
    h = FNV_BASIS
    for b in data:
        h ^= b
        h = (h * FNV_PRIME) & 0xFFFF_FFFF_FFFF_FFFF
    return h


# ---------------------------------------------------------------- 便携复算

def f32_from_bits(h: str) -> float:
    return struct.unpack("<f", struct.pack("<I", int(h, 16)))[0]


def f64_from_bits(h: str) -> float:
    return struct.unpack("<d", struct.pack("<Q", int(h, 16)))[0]


def bits32(v: float) -> str | None:
    try:
        return format(struct.unpack("<I", struct.pack("<f", v))[0], "08x")
    except OverflowError:
        return None


def bits64(v: float) -> str | None:
    try:
        return format(struct.unpack("<Q", struct.pack("<d", v))[0], "016x")
    except OverflowError:
        return None


def portable_compute(op: str, a: str, b: str | None) -> str | None:
    """只对正常有限数做便携复算；失败/边界返回 None（信任 TestFloat）。"""
    try:
        if op.startswith("f32_"):
            fa, fb = f32_from_bits(a), f32_from_bits(b) if b else None
            kind = op[4:]
            if not math.isfinite(fa) or (fb is not None and not math.isfinite(fb)):
                return None
            if kind == "add": r = fa + fb
            elif kind == "sub": r = fa - fb
            elif kind == "mul": r = fa * fb
            elif kind == "div": r = fa / fb if fb else None
            elif kind == "sqrt": r = math.sqrt(fa) if fa >= 0 else None
            else: return None
            if r is None or not math.isfinite(r):
                return None
            return bits32(r)
        else:
            fa, fb = f64_from_bits(a), f64_from_bits(b) if b else None
            kind = op[4:]
            if not math.isfinite(fa) or (fb is not None and not math.isfinite(fb)):
                return None
            if kind == "add": r = fa + fb
            elif kind == "sub": r = fa - fb
            elif kind == "mul": r = fa * fb
            elif kind == "div": r = fa / fb if fb else None
            elif kind == "sqrt": r = math.sqrt(fa) if fa >= 0 else None
            else: return None
            if r is None or not math.isfinite(r):
                return None
            return bits64(r)
    except (ValueError, OverflowError, ZeroDivisionError):
        return None


# ---------------------------------------------------------------- 向量解析

def parse_testfloat_line(line: str, op: str) -> dict | None:
    parts = line.split()
    width = 8 if op.startswith("f32_") else 16
    # 一元 sqrt: a, expect, flags；二元: a, b, expect, flags
    need = 3 if op.endswith("sqrt") else 4
    if len(parts) < need:
        return None
    try:
        a = parts[0].lower().rjust(width, "0")
        if op.endswith("sqrt"):
            b, exp, flags = None, parts[1].lower(), parts[2]
        else:
            b, exp, flags = parts[1].lower(), parts[2].lower(), parts[3]
        if len(a) != width or (b and len(b) != width) or len(exp) != width:
            return None
        int(a, 16); int(exp, 16); int(flags, 16)
        if b: int(b, 16)
    except ValueError:
        return None
    return {"op": op, "a": a, "b": b, "expect": exp, "flags": flags}


def ieee_manual_boundary() -> list[dict]:
    """显式注入 IEEE-754 标准边界位模式（TestFloat 随机序列不一定命中这些精确值）。

    期望值按 IEEE-754 语义直接给出，source=ieee-manual，与 TestFloat 权威向量并列，
    供解释器实现覆盖 ±0 / ±inf / NaN / 次正规 / 最大有限值等边界。
    """
    out: list[dict] = []
    # f32: a+b，b=+0，期望=a（含 ±0 / NaN / inf / 次正规 / max 的恒等加）
    # 元组: (a, b, expect, flags) —— expect 显式给出，不能默认等于 a
    f32_cases = [
        ("00000000", "00000000", "00000000", "00"),   # +0 + +0 = +0
        ("80000000", "00000000", "00000000", "00"),   # -0 + +0 = +0（RNE，IEEE-754 6.3）
        ("80000000", "80000000", "80000000", "00"),   # -0 + -0 = -0
        ("7f800000", "00000000", "7f800000", "00"),   # +inf + +0 = +inf
        ("ff800000", "00000000", "ff800000", "00"),   # -inf + +0 = -inf
        ("7fc00000", "00000000", "7fc00000", "00"),   # qNaN + +0 = qNaN（保留原 payload）
        ("00000001", "00000000", "00000001", "00"),   # 最小次正规
        ("007fffff", "00000000", "007fffff", "00"),   # 最大次正规
        ("7f7fffff", "00000000", "7f7fffff", "00"),   # 最大有限值
    ]
    for a, b, expect, flags in f32_cases:
        out.append({"op": "f32_add", "a": a, "b": b, "expect": expect,
                    "flags": flags, "source": "ieee-manual"})
    # f64 同理
    f64_cases = [
        ("0000000000000000", "0000000000000000", "0000000000000000", "00"),
        ("8000000000000000", "0000000000000000", "0000000000000000", "00"),  # -0 + +0 = +0
        ("8000000000000000", "8000000000000000", "8000000000000000", "00"),  # -0 + -0 = -0
        ("7ff0000000000000", "0000000000000000", "7ff0000000000000", "00"),
        ("fff0000000000000", "0000000000000000", "fff0000000000000", "00"),
        ("7ff8000000000000", "0000000000000000", "7ff8000000000000", "00"),
        ("0000000000000001", "0000000000000000", "0000000000000001", "00"),
        ("000fffffffffffff", "0000000000000000", "000fffffffffffff", "00"),
        ("7fefffffffffffff", "0000000000000000", "7fefffffffffffff", "00"),
    ]
    for a, b, expect, flags in f64_cases:
        out.append({"op": "f64_add", "a": a, "b": b, "expect": expect,
                    "flags": flags, "source": "ieee-manual"})
    return out


def canonical_digest(entries: list[dict]) -> str:
    """对规范化序列做 FNV-1a；字段顺序固定。"""
    buf = []
    for e in entries:
        buf.append(f"{e['op']}|{e['a']}|{e['b'] or '-'}|{e['expect']}|{e['flags']}\n")
    return f"0x{fnv1a(''.join(buf).encode('ascii')):016x}"


def load_vectors(vec_dir: Path, sample: int) -> tuple[list[dict], dict]:
    entries: list[dict] = []
    stats: dict[str, dict] = {}
    for op in OPS:
        path = vec_dir / f"{op}.txt"
        if not path.exists():
            raise SystemExit(f"缺向量文件: {path}（见 --help 准备方法）")
        lines = [ln.strip() for ln in path.read_text(encoding="ascii").splitlines() if ln.strip()]
        parsed = [p for ln in lines if (p := parse_testfloat_line(ln, op))]
        if not parsed:
            raise SystemExit(f"{op} 无可解析向量")

        # 交叉验证：标注哪些被便携复算确认
        confirmed = 0
        for e in parsed:
            got = portable_compute(op, e["a"], e["b"])
            if got is not None:
                e["source"] = "testfloat+portable" if got == e["expect"] else "testfloat-only"
                if got == e["expect"]:
                    confirmed += 1
            else:
                e["source"] = "testfloat"  # 边界/NaN/inf，信任权威源

        # 分层抽样：先取特殊值（flags 含异常或位模式为边界），再按固定步长补齐
        special = [e for e in parsed if e["flags"] != "00" or
                   e["a"] in ("00000000", "80000000", "7f800000", "ff800000",
                              "0000000000000000", "8000000000000000",
                              "7ff0000000000000", "fff0000000000000")]
        chosen: list[dict] = []
        seen: set[str] = set()
        for e in special:
            if len(chosen) >= sample:
                break
            k = f"{e['a']}|{e['b']}|{e['expect']}"
            if k not in seen:
                seen.add(k); chosen.append(e)
        step = max(1, len(parsed) // sample)
        for i in range(0, len(parsed), step):
            if len(chosen) >= sample:
                break
            e = parsed[i]
            k = f"{e['a']}|{e['b']}|{e['expect']}"
            if k not in seen:
                seen.add(k); chosen.append(e)
        chosen.sort(key=lambda e: (e["a"], e["b"] or "", e["expect"]))
        entries.extend(chosen)
        stats[op] = {"total": len(parsed), "sampled": len(chosen),
                     "portable_confirmed": confirmed}
    # 显式边界向量（与 TestFloat 抽样并列，不重复）
    manual = ieee_manual_boundary()
    existing = {(e["op"], e["a"], e["b"]) for e in entries}
    added = 0
    for e in manual:
        if (e["op"], e["a"], e["b"]) not in existing:
            entries.append(e); added += 1
    stats["ieee_manual_boundary"] = {"total": len(manual), "sampled": added,
                                      "portable_confirmed": 0}
    return entries, stats


def build_table(entries: list[dict], stats: dict) -> dict:
    return {
        "schema": SCHEMA,
        "version": VERSION,
        "source": {
            "testfloat": "3e",
            "softfloat_license": "BSD-3-Clause",
            "note": "期望值来自 Berkeley TestFloat 3e（BSD），纯数据无传染性；便携复算仅作正常数交叉验证",
        },
        "stats": stats,
        "ops": entries,
        "digest": canonical_digest(entries),
    }


def verify_table(path: Path) -> int:
    obj = json.loads(path.read_text(encoding="utf-8"))
    if obj.get("schema") != SCHEMA:
        print(f"FAIL: schema {obj.get('schema')} != {SCHEMA}", file=sys.stderr)
        return 1
    want = obj.get("digest")
    got = canonical_digest(obj.get("ops", []))
    if want != got:
        print(f"FAIL: digest {want} != {got}", file=sys.stderr)
        return 1
    # 每条记录字段完整
    for i, e in enumerate(obj.get("ops", [])):
        if not all(k in e for k in ("op", "a", "b", "expect", "flags", "source")):
            print(f"FAIL: op[{i}] 字段缺失", file=sys.stderr)
            return 1
    print(f"OK: {SCHEMA} digest={got} ops={len(obj['ops'])}")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description="PANOPT 浮点期望值表生成器")
    ap.add_argument("--vectors", help="TestFloat 向量目录（含 <op>.txt）")
    ap.add_argument("--out", help="输出 JSON 表路径")
    ap.add_argument("--sample", type=int, default=SAMPLE_PER_OP)
    ap.add_argument("--verify", help="仅验证已有表")
    args = ap.parse_args()

    if args.verify:
        return verify_table(Path(args.verify))

    if not args.vectors or not args.out:
        ap.error("生成表需要 --vectors 与 --out")

    entries, stats = load_vectors(Path(args.vectors), args.sample)
    table = build_table(entries, stats)
    text = json.dumps(table, ensure_ascii=False, indent=1, sort_keys=False) + "\n"
    Path(args.out).write_text(text, encoding="utf-8")
    print(f"wrote {args.out}: {len(entries)} ops, digest={table['digest']}", file=sys.stderr)
    for op, s in stats.items():
        print(f"  {op:10} total={s['total']:6} sampled={s['sampled']:4} "
              f"portable_confirmed={s['portable_confirmed']:6}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
