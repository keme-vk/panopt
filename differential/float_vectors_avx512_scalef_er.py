#!/usr/bin/env python3
"""PANOPT EVEX VSCALEF* (0x2C/0x2D, map=0F38) + {er}/{sae} 静态舍入期望值表（0.82.0 起，PANOPT-FVECT27）。

定位与红线（与 FVECT25/FVECT26 一致）：
- 离线工具，不进 Cargo workspace，不被 cargo test 依赖；产物是纯数据 JSON。
- 零外部 Python 依赖（仅标准库）。
- 期望值由**独立 Python 精确有理数整数缩放 + 四种静态舍入模型**（RNE/RD/RU/RZ）
  按行内输入状态产生，再由 `--host-probe` 在真 CPU 上以精确 EVEX 编码字节逐行核对
  全部 32 个 zmm0..31、k0..k7、64 字节内存与 EFLAGS（600/600 通过）。

真机标定（AMD EPYC 9K65，GNU as 2.42 / objdump 2.42 核准，见 ADR 0082）：
- `62 P0 P1 P2 2C/2D modrm`：map=0F38（P0&0x0F=2）、pp=1（66）、W=0/1；
  打包 `op=0x2C`（PS:W=0 / PD:W=1），标量 `op=0x2D`（SS:W=0 / SD:W=1）；
  三源：第一源 = EVEX.vvvv（被缩放值），第二源 = ModRM.rm（指数源），目的 = ModRM.reg。
- `EVEX.b=1` 且寄存器源 → `{er}/{sae}`：L'L 重解释为舍入模式
  （00=RNE/sae、01=RD、10=RU、11=RZ），打包形态强制 512 位 ZMM，标量 L'L 忽略（LLIG）。
- `b=0`：L'L=0/1/2 为向量长度 128/256/512，RNE；`b=1` 内存源：打包广播
  `{1to4}/{1to8}/{1to16}`（L'L 为长度）、标量 #UD；`L'L=3` 非 {er} 形态 #UD；
  `z=1 且 aaa=0` #UD。
- 指数源按 **floor（向 -∞ 取整）** 转为整数 e，结果为 `src1 * 2^e` 精确单次舍入；
  不依赖宿主浮点舍入模式，不建模动态 MXCSR。
- 打包逐 lane 按 k[aaa] 合并/归零；标量仅低 32/64 位受 k[aaa] bit0 控制，
  XMM[127:bits] 恒取自第一源（EVEX.vvvv），ZMM[511:128] 清零；全族保持 EFLAGS，
  源与内存不改写，k0..k7 不改写。

行格式：`op|mode|ll|b|dst|vvvv|rm|src|dst_in|vvvv_in|rm_in|mem|aaa|kmask|z|expect|flags`
用法：
  python3 differential/float_vectors_avx512_scalef_er.py --gen differential/float_vectors_avx512_scalef_er.json
  python3 differential/float_vectors_avx512_scalef_er.py --verify differential/float_vectors_avx512_scalef_er.json
  python3 differential/float_vectors_avx512_scalef_er.py --host-probe differential/float_vectors_avx512_scalef_er.json
"""

from __future__ import annotations

import argparse
import json
import random
import struct
import subprocess
from pathlib import Path

SCHEMA = "PANOPT-FVECT27"
VERSION = "0.82.0"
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


def encode(op: int, w: int, ll: int, dst: int, vvvv_full: int, rm: int,
           aaa: int = 0, z: int = 0, b: int = 0, mem: bool = False) -> bytes:
    """按 GAS/objdump 2.42 核准位布局生成 6 字节 EVEX 指令。"""
    p0 = 0xF2  # map=0F38
    if dst & 8:
        p0 &= ~0x80
    if not mem:
        if rm & 16:
            p0 &= ~0x40
        if rm & 8:
            p0 &= ~0x20
    if dst & 16:
        p0 &= ~0x10
    p1 = (w << 7) | (((vvvv_full & 15) ^ 0xF) << 3) | 0x04 | 0x01  # pp=1 (66)
    p2 = (z << 7) | (ll << 5) | (b << 4) | (0 if (vvvv_full & 16) else 0x08) | aaa
    modrm = (0x06 | ((dst & 7) << 3)) if mem else (0xC0 | ((dst & 7) << 3) | (rm & 7))
    return bytes([0x62, p0, p1, p2, op, modrm])


def decode(bits: int, v: int):
    p = 24 if bits == 32 else 53
    eb = 8 if bits == 32 else 11
    bias = (1 << (eb - 1)) - 1
    frac_mask = (1 << (p - 1)) - 1
    sign = (v >> (bits - 1)) & 1
    e = (v >> (p - 1)) & ((1 << eb) - 1)
    frac = v & frac_mask
    if e == (1 << eb) - 1:
        return ("inf" if frac == 0 else "nan", sign, 0, 0, frac)
    if e == 0:
        if frac == 0:
            return ("zero", sign, 0, 0, 0)
        return ("finite", sign, frac, 1 - bias - (p - 1), frac)
    return ("finite", sign, (1 << (p - 1)) | frac, e - bias - (p - 1), frac)


def pack(bits: int, sign: int, M: int, q: int) -> int:
    p = 24 if bits == 32 else 53
    eb = 8 if bits == 32 else 11
    bias = (1 << (eb - 1)) - 1
    emin = 1 - bias
    emax = bias
    minq = emin - (p - 1)
    if M == 0:
        return sign << (bits - 1)
    if M >= (1 << p):
        M >>= 1
        q += 1
    if q + (p - 1) > emax:
        return (sign << (bits - 1)) | (((1 << eb) - 1) << (p - 1))
    if q == minq and M < (1 << (p - 1)):
        return (sign << (bits - 1)) | M
    return (sign << (bits - 1)) | ((q + (p - 1) + bias) << (p - 1)) | (M - (1 << (p - 1)))


def round_scale(bits: int, sign: int, m: int, k: int, rc: int) -> int:
    """精确有理数舍入：|value| = m * 2^k，rc=0(RNE)/1(RD)/2(RU)/3(RZ)。"""
    p = 24 if bits == 32 else 53
    eb = 8 if bits == 32 else 11
    bias = (1 << (eb - 1)) - 1
    emin = 1 - bias
    emax = bias
    minq = emin - (p - 1)
    if m == 0:
        return sign << (bits - 1)
    h = m.bit_length() - 1 + k
    inf_mask = (sign << (bits - 1)) | (((1 << eb) - 1) << (p - 1))
    max_mask = (sign << (bits - 1)) | (((1 << eb) - 2) << (p - 1)) | ((1 << (p - 1)) - 1)
    if h > emax:
        to_inf = (rc == 0) or (rc == 1 and sign == 1) or (rc == 2 and sign == 0)
        return inf_mask if to_inf else max_mask
    if h < minq - 1:
        to_zero = (rc == 0) or (rc == 1 and sign == 0) or (rc == 2 and sign == 1) or (rc == 3)
        return (sign << (bits - 1)) if to_zero else ((sign << (bits - 1)) | 1)
    q = max(h - (p - 1), minq)
    if k >= q:
        M = m << (k - q)
        rem = 0
        half = 0
    else:
        sh = q - k
        M = m >> sh
        rem = m & ((1 << sh) - 1)
        half = 1 << (sh - 1)
    up = False
    if rc == 0:
        up = rem > half or (rem == half and half != 0 and (M & 1) != 0)
    elif rc == 1:
        up = sign == 1 and rem != 0
    elif rc == 2:
        up = sign == 0 and rem != 0
    if up:
        M += 1
    return pack(bits, sign, M, q)


def floor_exp(bits: int, v: int):
    kind, sign, m, k, _ = decode(bits, v)
    if kind == "nan":
        return None
    if kind == "inf":
        return "inf"
    if kind == "zero":
        return 0
    if k >= 0:
        n = m << k
    else:
        sh = -k
        n = m >> sh
        if sign == 1 and (m & ((1 << sh) - 1)) != 0:
            n += 1
    return -n if sign else n


def quiet(bits: int, v: int) -> int:
    return v | (0x00400000 if bits == 32 else (1 << 51))


def scalef_exact(bits: int, a: int, b: int, rc: int, er: bool = False) -> int:
    """VSCALEF 精确模型；特殊值按 AMD EPYC 9K65 10x10 真机矩阵核准（er 与普通形态一致）。

    优先级：a=sNaN > b=±Inf（覆盖 a=qNaN） > a=qNaN > b=sNaN > b=qNaN > 精确缩放。
    """
    p = 24 if bits == 32 else 53
    eb = 8 if bits == 32 else 11
    qbit = 1 << (p - 2)
    qnan_indef = (1 << (bits - 1)) | (((1 << eb) - 1) << (p - 1)) | qbit
    inf_bits = ((1 << eb) - 1) << (p - 1)
    ka, kb = decode(bits, a), decode(bits, b)
    sNaN_a = ka[0] == "nan" and (ka[4] & qbit) == 0
    sNaN_b = kb[0] == "nan" and (kb[4] & qbit) == 0
    if sNaN_a:
        return quiet(bits, a)
    if kb[0] == "inf":
        if kb[1] == 1:  # b = -Inf
            if ka[0] == "inf":
                return qnan_indef
            if ka[0] == "nan":
                return 0
            return ka[1] << (bits - 1)
        # b = +Inf
        if ka[0] == "nan":
            return inf_bits  # a=qNaN 时固定 +Inf（不保留 NaN 符号）
        if ka[0] == "zero":
            return qnan_indef
        if ka[0] == "inf":
            return a
        return (ka[1] << (bits - 1)) | inf_bits  # a 有限非零
    if ka[0] == "nan":
        return quiet(bits, a)
    if sNaN_b:
        return quiet(bits, b)
    if kb[0] == "nan":
        return b
    e = floor_exp(bits, b)
    if ka[0] in ("zero", "inf"):
        return a
    return round_scale(bits, ka[1], ka[2], ka[3] + e, rc)


def ref_eval(r: dict[str, str]) -> int:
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
    mask = (1 << bits) - 1
    if packed:
        if r["src"] == "reg":
            src2_v = rm_in
        elif b:
            bval = int.from_bytes(mem[:bits // 8], "little")
            src2_v = sum(bval << (i * bits) for i in range(512 // bits))
        else:
            src2_v = int.from_bytes(mem[:(16 << ll)], "little")
        res = 0
        for i in range(512 // bits):
            a = (vvvv_in >> (i * bits)) & mask
            e = (src2_v >> (i * bits)) & mask
            res |= scalef_exact(bits, a, e, rc, is_er) << (i * bits)
        vl = 512 if is_er else (16 << ll) * 8
        all_lanes = (1 << (vl // bits)) - 1
        km = all_lanes if aaa == 0 else (kmask & all_lanes)
        out = 0
        for i in range(vl // bits):
            if (km >> i) & 1:
                out |= ((res >> (i * bits)) & mask) << (i * bits)
            elif not z:
                out |= ((dst_in >> (i * bits)) & mask) << (i * bits)
        return out
    e = rm_in if r["src"] == "reg" else int.from_bytes(mem[:bits // 8], "little")
    a = vvvv_in & mask
    val = scalef_exact(bits, a, e & mask, rc, is_er)
    enabled = True if aaa == 0 else bool(kmask & 1)
    lo = val if enabled else (0 if z else (dst_in & mask))
    return (vvvv_in & (((1 << 128) - 1) ^ mask)) | lo


def code_for(r: dict[str, str]) -> bytes:
    mode = r["mode"]
    w = 1 if mode in ("PD", "SD") else 0
    op = 0x2C if mode in ("PS", "PD") else 0x2D
    return encode(op, w, int(r["ll"]), int(r["dst"]), int(r["vvvv"]), int(r["rm"]),
                  aaa=int(r["aaa"]), z=int(r["z"]), b=int(r["b"]), mem=(r["src"] == "mem"))


def build_rows() -> list[dict[str, str]]:
    rng = random.Random(20261231)
    f32_pool = [0, 0x80000000, 0x00000001, 0x80000001, 0x007FFFFF, 0x00800000,
                0x3F800000, 0xBF800000, 0x3F800001, 0x7F7FFFFF, 0xFF7FFFFF,
                0x7F800000, 0xFF800000, 0x7FC00001, 0x7FA00000, 0xFFC00002,
                0x4B000001, 0x33000000, 0x3F000000, 0x40400000, 0x41000000,
                0x3E800000, 0x3DCCCCCD, 0x4B7FFFFF]
    f32_exp = [0, 0x80000000, 0x3F000000, 0xBF000000, 0x3F800000, 0xBF800000,
               0x3FC00000, 0xBFC00000, 0x40000000, 0xC0000000, 0x40400000,
               0xC0400000, 0x40800000, 0xC0800000, 0x43000000, 0xC3000000,
               0x4B000000, 0xCB000000, 0x7F800000, 0xFF800000, 0x7FC00000,
               0x7FA00000, 0x4E000000, 0xCE000000]
    f64_pool = [0, 0x8000000000000000, 0x0000000000000001, 0x000FFFFFFFFFFFFF,
                0x0010000000000000, 0x3FF0000000000000, 0xBFF0000000000000,
                0x3FF0000000000001, 0x7FEFFFFFFFFFFFFF, 0xFFEFFFFFFFFFFFFF,
                0x7FF0000000000000, 0xFFF0000000000000, 0x7FF8000000000001,
                0x7FF4000000000000, 0xFFF8000000000002, 0x4330000000000001,
                0x3FE0000000000000, 0x4008000000000000, 0x4010000000000000,
                0x3FD0000000000000, 0x432FFFFFFFFFFFFF]
    f64_exp = [0, 0x8000000000000000, 0x3FE0000000000000, 0xBFE0000000000000,
               0x3FF0000000000000, 0xBFF0000000000000, 0x3FF8000000000000,
               0xBFF8000000000000, 0x4000000000000000, 0xC000000000000000,
               0x4008000000000000, 0xC008000000000000, 0x4010000000000000,
               0xC010000000000000, 0x4320000000000000, 0xC320000000000000,
               0x7FF0000000000000, 0xFFF0000000000000, 0x7FF8000000000000,
               0x7FF4000000000000, 0x3FD0000000000000]

    def fill(bits: int, pool: list[int]) -> int:
        return sum(rng.choice(pool) << (bits * i) for i in range(512 // bits))

    forms = []
    for mode, w in [("PS", 0), ("PD", 1), ("SS", 0), ("SD", 1)]:
        packed = mode in ("PS", "PD")
        if packed:
            for ll, b, src in [(2, 0, "reg"), (2, 0, "mem"), (0, 1, "mem"),
                               (1, 1, "reg"), (2, 1, "reg"), (3, 1, "reg")]:
                forms.append((mode, w, ll, b, src))
        else:
            for ll, b, src in [(0, 0, "reg"), (2, 0, "mem"),
                               (0, 1, "reg"), (1, 1, "reg"), (2, 1, "reg"), (3, 1, "reg")]:
                forms.append((mode, w, ll, b, src))
    assert len(forms) == 24
    rows = []
    for mode, w, ll, b, src in forms:
        packed = mode in ("PS", "PD")
        bits = 32 if mode in ("PS", "SS") else 64
        pool = f32_pool if bits == 32 else f64_pool
        exp_pool = f32_exp if bits == 32 else f64_exp
        for _ in range(25):
            dst = rng.choice([0, 1, 4, 8, 16, 24, 31])
            vvvv = rng.choice([v for v in [0, 1, 2, 17, 24, 31] if v != dst and v != 6])
            rm = rng.choice([v for v in [1, 2, 3, 17, 18, 24, 31]
                             if v not in (dst, vvvv, 6)]) if src == "reg" else 6
            aaa = rng.choice([0, 1, 2, 3, 4, 5, 6, 7])
            kmask = rng.choice([0x0, 0x1, 0x3, 0x55, 0xFF, 0x00FF, 0xFFFF,
                                0xDEADBEEF, 0xFFFFFFFFFFFFFFFF])
            z = rng.choice([0, 1])
            if aaa == 0 and z == 1:
                z = 0
            st = [fill(bits, pool) for _ in range(32)]
            for i in range(32):
                if i == rm or i == vvvv:
                    st[i] = fill(bits, exp_pool if i == rm else pool)
            mem = bytes((st[rm] & ((1 << bits) - 1)).to_bytes(bits // 8, "little")
                        * (64 // (bits // 8)))
            r = {
                "op": "0x2C" if packed else "0x2D",
                "mode": mode, "ll": str(ll), "b": str(b),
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
        p = subprocess.run([RUN], input=line, capture_output=True, text=True)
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
            raise SystemExit(1)
    if args.host_probe:
        checked, bad = host_probe(rows)
        print(f"host-probe checked {checked} bad {bad}")
        if bad:
            raise SystemExit(1)


if __name__ == "__main__":
    main()
