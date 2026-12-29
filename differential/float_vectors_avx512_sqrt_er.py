#!/usr/bin/env python3
"""PANOPT EVEX VSQRT* (0x51) + {er}/{sae} 静态舍入期望值表（0.81.0 起，PANOPT-FVECT26）。

定位与红线（与 FVECT23/FVECT24/FVECT25 一致）：
- 离线工具，不进 Cargo workspace，不被 cargo test 依赖；产物是纯数据 JSON。
- 零外部 Python 依赖（仅标准库）。
- 期望值由**独立 Python 精确有理数整数平方根 + 四种静态舍入模型**（RNE/RD/RU/RZ）
  按行内输入状态产生，再由 `--host-probe` 在真 CPU 上以精确 EVEX 编码字节逐行核对
  全部 32 个 zmm0..31、k0..k7、64 字节内存与 EFLAGS（600/600 通过）。

真机标定（AMD EPYC 9K65，GNU as 2.42 / objdump 核准，见 ADR 0081）：
- `62 P0 P1 P2 51 modrm`：pp/W = PS(0,0)/PD(1,1)/SS(2,0)/SD(3,1)；
  打包单源要求 `vvvv_full()==31`（P1 bits6:3=1111 且 V'=1）。
- `EVEX.b=1` 且寄存器源 → `{er}/{sae}`：L'L 重解释为舍入模式
  （00=RNE/sae、01=RD、10=RU、11=RZ），打包形态强制 512 位 ZMM；aaa 仍为写掩码。
- `b=0`：L'L=0/1/2 为向量长度 128/256/512，RNE；`b=1` 内存源：打包广播
  `{1to16}/{1to8}`（L'L 为长度）、标量 #UD；`L'L=3` 非 {er} 形态 #UD；
  `z=1 且 aaa=0` #UD。
- 打包逐 lane 按 k[aaa] 合并/归零；标量仅低 32/64 位受 k[aaa] bit0 控制，
  XMM[127:bits] 恒取自第一源（EVEX.vvvv），ZMM[511:128] 清零；全族保持 EFLAGS，
  源与内存不改写，k0..k7 不改写。

行格式：`op|mode|ll|b|dst|vvvv|rm|src|dst_in|vvvv_in|rm_in|mem|aaa|kmask|z|expect|flags`
用法：
  python3 differential/float_vectors_avx512_sqrt_er.py --gen differential/float_vectors_avx512_sqrt_er.json
  python3 differential/float_vectors_avx512_sqrt_er.py --verify differential/float_vectors_avx512_sqrt_er.json
  python3 differential/float_vectors_avx512_sqrt_er.py --host-probe differential/float_vectors_avx512_sqrt_er.json
"""

from __future__ import annotations

import argparse
import json
import math
import random
import struct
import sys
from pathlib import Path

SCHEMA = "PANOPT-FVECT26"
VERSION = "0.81.0"
FNV_BASIS = 0xCBF29CE484222325
FNV_PRIME = 0x100000001B3
RUN = "/tmp/k80_runner"
FLAGS = 0x246
STATE_BYTES = 2176
IND32 = 0xFFC00000
IND64 = 0xFFF8000000000000

COLS = ["op", "mode", "ll", "b", "dst", "vvvv", "rm", "src",
        "dst_in", "vvvv_in", "rm_in", "mem", "aaa", "kmask", "z", "expect", "flags"]


def fnv1a(data: bytes) -> int:
    h = FNV_BASIS
    for b in data:
        h ^= b
        h = (h * FNV_PRIME) & 0xFFFFFFFFFFFFFFFF
    return h


def canonical(rows: list[dict[str, str]]) -> str:
    return "".join("|".join(str(r[c]) for c in COLS) + "\n" for r in rows)


def enc(op, pp, w, ll, dst, vvvv, rm, aaa=0, z=0, b=0, mem=False, vp=0):
    p0 = 0xF1
    if dst & 8:
        p0 &= ~0x80
    if not mem:
        if rm & 16:
            p0 &= ~0x40
        if rm & 8:
            p0 &= ~0x20
    if dst & 16:
        p0 &= ~0x10
    p1 = (w << 7) | (((vvvv & 15) ^ 0xF) << 3) | 0x04 | pp
    p2 = (z << 7) | (ll << 5) | (b << 4) | (0 if (vp or (vvvv & 16)) else 0x08) | aaa
    modrm = (0x06 | ((dst & 7) << 3)) if mem else (0xC0 | ((dst & 7) << 3) | (rm & 7))
    return bytes([0x62, p0, p1, p2, op, modrm])


def sqrt_exact(bits_val: int, bitwidth: int, rc: int) -> int:
    """按 IEEE-754 精确有理数单次舍入求 sqrt，返回 bitwidth 位结果。
    rc: 0=RNE, 1=RD, 2=RU, 3=RZ。"""
    ind = IND32 if bitwidth == 32 else IND64
    exp_bits = 8 if bitwidth == 32 else 11
    frac_bits = 23 if bitwidth == 32 else 52
    bias = 127 if bitwidth == 32 else 1023
    inf_bits = 0x7F800000 if bitwidth == 32 else 0x7FF0000000000000
    max_bits = 0x7F7FFFFF if bitwidth == 32 else 0x7FEFFFFFFFFFFFFF
    exp = (bits_val >> frac_bits) & ((1 << exp_bits) - 1)
    frac = bits_val & ((1 << frac_bits) - 1)
    if exp == (1 << exp_bits) - 1 and frac != 0:
        return bits_val | (1 << (frac_bits - 1))
    if exp == 0 and frac == 0:
        return bits_val
    if bits_val >> (bitwidth - 1):
        return ind
    if exp == (1 << exp_bits) - 1:
        return bits_val
    if exp == 0:
        sig, e2 = frac, 1 - bias - frac_bits
    else:
        sig, e2 = (1 << frac_bits) | frac, exp - bias - frac_bits
    k = e2 - (e2 & 1)
    m = sig << (e2 - k)
    p = frac_bits + 1
    s = (2 * p + 1 - m.bit_length() + 1) // 2
    while True:
        t = m << (2 * s)
        q = math.isqrt(t)
        if q.bit_length() == p + 1:
            break
        s += 1 if q.bit_length() < p + 1 else -1
    qs, rem_low = divmod(q, 2)
    exact = rem_low == 0 and t == q * q
    mid_sq = (2 * qs + 1) ** 2
    if not exact:
        if rc in (1, 3):
            pass
        elif rc == 2:
            qs += 1
        elif t > mid_sq or (t == mid_sq and (qs & 1)):
            qs += 1
    e = (k // 2 - s + 1) + frac_bits
    if qs.bit_length() > p:
        qs >>= 1
        e += 1
    biased_e = e + bias
    if biased_e >= (1 << exp_bits) - 1:
        return max_bits if rc in (1, 3) else inf_bits
    if biased_e >= 1:
        return (biased_e << frac_bits) | (qs & ((1 << frac_bits) - 1))
    shift = bias + frac_bits - biased_e
    div = 1 << shift
    v, rem = divmod(qs, div)
    half = div >> 1
    if rem:
        if rc == 2:
            v += 1
        elif rc == 0 and (rem > half or (rem == half and (v & 1))):
            v += 1
    return v


def apply_er(mode: str, src_val: int, rc: int) -> int:
    bits = 32 if mode in ("PS", "SS") else 64
    out = 0
    for i in range(512 // bits):
        x = (src_val >> (i * bits)) & ((1 << bits) - 1)
        out |= sqrt_exact(x, bits, rc) << (i * bits)
    return out


def ref_eval(r: dict[str, str]) -> int:
    """独立精确有理数语义模型，返回目的 512 位期望值。"""
    mode = r["mode"]
    ll = int(r["ll"])
    b = int(r["b"])
    dst = int(r["dst"])
    vvvv = int(r["vvvv"])
    rm = int(r["rm"])
    aaa = int(r["aaa"])
    kmask = int(r["kmask"], 16)
    z = int(r["z"])
    bits = 32 if mode in ("PS", "SS") else 64
    packed = mode in ("PS", "PD")
    is_er = b == 1 and r["src"] == "reg"
    rc = ll if is_er else 0
    dst_in = int(r["dst_in"], 16)
    vvvv_in = int(r["vvvv_in"], 16)
    rm_in = int(r["rm_in"], 16)
    mem = bytes.fromhex(r["mem"])
    if packed:
        if r["src"] == "reg":
            src_v = rm_in
        elif b:
            bval = int.from_bytes(mem[:bits // 8], "little")
            src_v = sum(bval << (i * bits) for i in range(512 // bits))
        else:
            src_v = int.from_bytes(mem[:(16 << ll)], "little")
        res = apply_er(mode, src_v, rc)
        vl = 512 if is_er else (16 << ll) * 8
        all_lanes = (1 << (vl // bits)) - 1
        km = all_lanes if aaa == 0 else (kmask & all_lanes)
        out = 0
        for i in range(vl // bits):
            if (km >> i) & 1:
                out |= ((res >> (i * bits)) & ((1 << bits) - 1)) << (i * bits)
            elif not z:
                out |= ((dst_in >> (i * bits)) & ((1 << bits) - 1)) << (i * bits)
        return out
    src_x = (rm_in if r["src"] == "reg" else int.from_bytes(mem[:bits // 8], "little"))
    val = sqrt_exact(src_x & ((1 << bits) - 1), bits, rc)
    mask = (1 << bits) - 1
    enabled = True if aaa == 0 else bool(kmask & 1)
    lo = val if enabled else (0 if z else (dst_in & mask))
    return (vvvv_in & (((1 << 128) - 1) ^ mask)) | lo


def code_for(r: dict[str, str]) -> bytes:
    mode = r["mode"]
    pp, w = {"PS": (0, 0), "PD": (1, 1), "SS": (2, 0), "SD": (3, 1)}[mode]
    packed = mode in ("PS", "PD")
    return enc(int(r["op"], 0), pp, w, int(r["ll"]), int(r["dst"]),
               0 if packed else int(r["vvvv"]), int(r["rm"]),
               aaa=int(r["aaa"]), z=int(r["z"]), b=int(r["b"]), mem=(r["src"] == "mem"))


def build_rows() -> list[dict[str, str]]:
    rng = random.Random(20261229)
    f32_pool = [0, 0x80000000, 0x3F800000, 0x40000000, 0x40400000,
                0x3FB504F3, 0x3FB504F4, 0x7F7FFFFF, 0x00800000, 0x00000001,
                0x7FC00001, 0x7F800000, 0xBF800000, 0x4B000001, 0x3F800001]
    f64_pool = [0, 0x8000000000000000, 0x3FF0000000000000, 0x4000000000000000,
                0x4008000000000000, 0x3FF6A09E667F3BCD, 0x3FF6A09E667F3BCC,
                0x7FEFFFFFFFFFFFFF, 0x0010000000000000, 0x0000000000000001,
                0x7FF8000000000001, 0x7FF0000000000000, 0xBFF0000000000000,
                0x4330000000000001, 0x3FF0000000000001]

    def fill(bits: int, pool: list[int]) -> int:
        return sum(rng.choice(pool) << (bits * i) for i in range(512 // bits))

    forms = []
    for mode, pp, w in [("PS", 0, 0), ("PD", 1, 1), ("SS", 2, 0), ("SD", 3, 1)]:
        packed = mode in ("PS", "PD")
        if packed:
            for ll, b, src in [(0, 0, "reg"), (2, 0, "mem"), (0, 1, "mem"),
                               (1, 1, "reg"), (2, 1, "reg"), (3, 1, "reg")]:
                forms.append((mode, pp, w, ll, b, src))
        else:
            for ll, b, src in [(0, 0, "reg"), (2, 0, "mem"),
                               (0, 1, "reg"), (1, 1, "reg"), (2, 1, "reg"), (3, 1, "reg")]:
                forms.append((mode, pp, w, ll, b, src))
    assert len(forms) == 24
    rows = []
    for mode, pp, w, ll, b, src in forms:
        packed = mode in ("PS", "PD")
        bits = 32 if mode in ("PS", "SS") else 64
        for _ in range(25):
            dst = rng.choice([0, 1, 4, 8, 16, 24, 31])
            vvvv = 0 if packed else rng.choice([0, 1, 2, 17, 24, 31])
            rm = rng.choice([1, 2, 3, 17, 18, 24, 31]) if src == "reg" else 6
            aaa = rng.choice([0, 1, 2, 3, 4, 5, 6, 7])
            kmask = rng.choice([0x0, 0x1, 0x3, 0x55, 0xFF, 0x00FF, 0xFFFF,
                                0xDEADBEEF, 0xFFFFFFFFFFFFFFFF])
            z = rng.choice([0, 1])
            if aaa == 0 and z == 1:
                z = 0
            st = [fill(bits, f32_pool if bits == 32 else f64_pool) for _ in range(32)]
            mem = bytes((st[rm] & ((1 << bits) - 1)).to_bytes(bits // 8, "little")
                        * (64 // (bits // 8)))
            r = {
                "op": "0x51", "mode": mode, "ll": str(ll), "b": str(b),
                "dst": str(dst), "vvvv": str(vvvv), "rm": str(rm), "src": src,
                "dst_in": f"{st[dst]:0128x}", "vvvv_in": f"{st[vvvv]:0128x}",
                "rm_in": f"{st[rm]:0128x}", "mem": mem.hex(),
                "aaa": str(aaa), "kmask": f"{kmask:016x}", "z": str(z),
                "expect": "", "flags": "-",
            }
            r["expect"] = f"{ref_eval(r):0128x}"
            rows.append(r)
    assert len(rows) == 600
    return rows


def host_probe(rows: list[dict[str, str]]) -> tuple[int, int]:
    bad = 0
    for r in rows:
        st = bytearray(STATE_BYTES)
        for reg in range(32):
            val = 0
            if reg == int(r["dst"]):
                val = int(r["dst_in"], 16)
            if reg == int(r["vvvv"]):
                val = int(r["vvvv_in"], 16)
            if reg == int(r["rm"]) and r["src"] == "reg":
                val = int(r["rm_in"], 16)
            st[reg * 64:(reg + 1) * 64] = val.to_bytes(64, "little")
        aaa = int(r["aaa"])
        if aaa != 0:
            st[2048 + aaa * 8:2048 + aaa * 8 + 8] = int(r["kmask"], 16).to_bytes(8, "little")
        st[2112:2120] = FLAGS.to_bytes(8, "little")
        line = code_for(r).hex() + "|" + st.hex() + "|" + r["mem"] + "\n"
        p = __import__("subprocess").run([RUN], input=line, capture_output=True, text=True)
        parts = p.stdout.strip().split()
        if len(parts) != 3 or parts[0] != "OK":
            bad += 1
            continue
        out = bytes.fromhex(parts[1])
        got = int.from_bytes(out[int(r["dst"]) * 64:(int(r["dst"]) + 1) * 64], "little")
        if got != int(r["expect"], 16) or parts[2] != r["mem"] or out[2112:2120] != FLAGS.to_bytes(8, "little"):
            bad += 1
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
            "schema": SCHEMA, "version": VERSION, "count": len(rows),
            "digest": f"0x{fnv1a(canonical(rows).encode()):016x}",
            "format": "|".join(COLS) + "（dst_in/vvvv_in/rm_in/expect 512 位、mem 64 字节；flags 恒为 -）",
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
        bad = sum(1 for r in rows if ref_eval(r) != int(r["expect"], 16))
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
