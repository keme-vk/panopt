#!/usr/bin/env python3
"""PANOPT EVEX.512（512 位 ZMM）打包浮点算术期望值表（0.78.0 起，PANOPT-FVECT23）。

定位与红线（与 FVECT19/FVECT22 一致）：
- 离线工具，不进 Cargo workspace，不被 cargo test 依赖；产物是纯数据 JSON。
- 零外部 Python 依赖（仅标准库）。
- 期望值由**独立 Python 精确有理数语义模型**（Fraction + IEEE-754 RNE 收口）产生，
  再由 `--host-probe` 在真 CPU 上以**精确 EVEX 编码字节**（独立 .s 编写的 mmap
  执行器，逐行传 zmm0..zmm3、k0..k7、flags 与 64 字节内存源）逐行比对 512 位
  目的/源向量、k0..k7、64 字节内存与 EFLAGS。

真机标定（AMD EPYC 9K65，GNU as 2.42 / objdump 核准，见 ADR 0078）：
- 6 opcode：`VADD`(58)、`VSUB`(5C)、`VMUL`(59)、`VDIV`(5E)、`VMIN`(5D)、`VMAX`(5F)；
  PS（pp=0,W=0，16 个 32 位 lane）/ PD（pp=1,W=1，8 个 64 位 lane）；L'L=10（512 位）。
- 精确编码 `62 F1 p1 p2 op modrm`，`p1 = (w<<7)|((vvvv^0xF)<<3)|(1<<2)|pp`（PS=0x74、
  PD=0xF5，本族 vvvv=1）；`p2 = (z<<7)|(2<<5)|(b<<4)|(1<<3)|aaa`；
  `modrm = 0xC2`（寄存器源 zmm2）/ `0x06`（内存源 [rsi]，64 字节或广播 4/8 字节）。
- `aaa=0` 无掩码（16/8 位全开）；`aaa=1..7` 选 k[aaa]，z=0 合并、z=1 归零；
  `z=1 且 aaa=0` 真机 #UD；`b=1` 且内存源广播 `{1to16}`/`{1to8}`，`b=1` 且
  `mod=3` 时真机忽略 b 位按普通寄存器源执行。
- 所有形态保持 EFLAGS，源向量与内存源不改写，k0..k7 不改写；EVEX.128/256 与
  VZEROUPPER 均清 ZMM[511:128]。

行格式：`op|kind|dst|reg|src|mem|aaa|kmask|z|expect|flags`
- `dst`/`reg`/`src`/`expect` 为 512 位十六进制；`mem` 为 64 字节内存源（128 hex）；
  `kind` 为 `reg`（寄存器源）/ `mem`（64 字节内存源）/ `bcast`（广播内存源）；
  `aaa`=0..7、`kmask` 为 k[aaa] 16 位初值、`z`=0/1（aaa=0 时 z 恒为 0）；`flags` 恒为 `-`。
- `dst` 为 zmm0 目的初值，`reg` 为 EVEX.vvvv 第一源（zmm1），`src` 为 zmm2 第二源
  （`kind=reg` 时读取），`mem` 为 [rsi] 内存源（`kind=mem`/`bcast` 时读取）。

用法：
  python3 differential/float_vectors_avx512_zmm_fp_arith.py --gen differential/float_vectors_avx512_zmm_fp_arith.json
  python3 differential/float_vectors_avx512_zmm_fp_arith.py --verify differential/float_vectors_avx512_zmm_fp_arith.json
  python3 differential/float_vectors_avx512_zmm_fp_arith.py --host-probe differential/float_vectors_avx512_zmm_fp_arith.json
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

SCHEMA = "PANOPT-FVECT23"
VERSION = "0.78.0"

FNV_BASIS = 0xCBF29CE484222325
FNV_PRIME = 0x100000001B3
MEM_BYTES = 64
STATE_BYTES = 328
INIT_FLAGS = 0x202 | 0x8D5

# op -> (opcode, lane_bits, kind)  kind: 0=ADD 1=SUB 2=MUL 3=DIV 4=MIN 5=MAX
VARIANT_INFO = {
    "vaddps": (0x58, 32, 0),
    "vaddpd": (0x58, 64, 0),
    "vsubps": (0x5C, 32, 1),
    "vsubpd": (0x5C, 64, 1),
    "vmulps": (0x59, 32, 2),
    "vmulpd": (0x59, 64, 2),
    "vdivps": (0x5E, 32, 3),
    "vdivpd": (0x5E, 64, 3),
    "vminps": (0x5D, 32, 4),
    "vminpd": (0x5D, 64, 4),
    "vmaxps": (0x5F, 32, 5),
    "vmaxpd": (0x5F, 64, 5),
}
VARIANTS = list(VARIANT_INFO)


def fnv1a(data: bytes) -> int:
    h = FNV_BASIS
    for b in data:
        h ^= b
        h = (h * FNV_PRIME) & 0xFFFF_FFFF_FFFF_FFFF
    return h


def canonical(rows: list[dict[str, str]]) -> str:
    return "".join(
        "|".join(r[k] for k in ("op", "kind", "dst", "reg", "src", "mem", "aaa", "kmask", "z", "expect", "flags")) + "\n"
        for r in rows
    )


# ---------------------------------------------------------------- 精确编码（GNU as 核对）

def encode_row(r: dict[str, str]) -> bytes:
    """dst=zmm0；vvvv=1（zmm1）；ModRM.rm=zmm2 或 [rsi]。"""
    code, bits, _ = VARIANT_INFO[r["op"]]
    w = 0 if bits == 32 else 1
    pp = 0 if bits == 32 else 1
    p1 = (w << 7) | ((1 ^ 0xF) << 3) | (1 << 2) | pp
    aaa = int(r["aaa"], 10)
    z = int(r["z"], 10)
    b = 1 if r["kind"] == "bcast" else 0
    p2 = (z << 7) | (2 << 5) | (b << 4) | (1 << 3) | aaa
    modrm = 0xC2 if r["kind"] == "reg" else 0x06
    return bytes([0x62, 0xF1, p1, p2, code, modrm])


# ---------------------------------------------------------------- 独立精确有理数语义模型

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


def ref_eval(r: dict[str, str]) -> int:
    """独立 Python 语义模型：512 位四半 + 写掩码合并/归零。"""
    _, bits, op_kind = VARIANT_INFO[r["op"]]
    n = 512 // bits
    lmask = (1 << bits) - 1
    dst = int(r["dst"], 16)
    reg = int(r["reg"], 16)
    src = int(r["src"], 16)
    mem = int(r["mem"], 16)
    aaa = int(r["aaa"], 10)
    kmask = int(r["kmask"], 16)
    z = int(r["z"], 10)
    if r["kind"] == "bcast":
        b = mem.to_bytes(MEM_BYTES, "little")[: bits // 8]
        bv = int.from_bytes(b, "little")
        rhs = [bv] * n
    elif r["kind"] == "mem":
        mb = mem.to_bytes(MEM_BYTES, "little")
        rhs = [int.from_bytes(mb[i * bits // 8:(i + 1) * bits // 8], "little") for i in range(n)]
    else:
        rhs = [(src >> (i * bits)) & lmask for i in range(n)]
    out = 0
    for i in range(n):
        shift = i * bits
        enabled = True if aaa == 0 else bool((kmask >> i) & 1)
        if enabled:
            v = ref_lane(bits, op_kind, (reg >> shift) & lmask, rhs[i])
        elif z:
            v = 0
        else:
            v = (dst >> shift) & lmask
        out |= v << shift
    return out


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


def build_rows() -> list[dict[str, str]]:
    rng = random.Random(0x7800_0000_23)
    rows: list[dict[str, str]] = []
    for op in VARIANTS:
        _, bits, _ = VARIANT_INFO[op]
        n = 512 // bits
        full_k = (1 << n) - 1
        # 每个形态 50 行：aaa=0 无掩码 2 行 + aaa=1..7 × z=0/1 × 3 组 kmask = 42 行
        # + 6 行广播定向边界。
        combos: list[tuple[str, int, int, int]] = [
            ("reg", 0, 0, 0),
            ("mem", 0, 0, 0),
        ]
        kmasks = [full_k, full_k ^ 1, 0x5555 & full_k]
        for aaa in range(1, 8):
            for z in (0, 1):
                for j, km in enumerate(kmasks):
                    combos.append(("reg" if (aaa + z + j) % 2 == 0 else "mem", aaa, km, z))
        combos.extend([("bcast", 0, 0, 0), ("bcast", 1, 1, 0), ("bcast", 1, 1, 1),
                       ("bcast", 3, full_k, 0), ("bcast", 7, full_k ^ 1, 1),
                       ("bcast", 5, 0x5555 & full_k, 0)])
        assert len(combos) == 50
        for idx, (kind, aaa, kmask, z) in enumerate(combos):
            dst = rng.getrandbits(512)
            reg = rng.getrandbits(512)
            src = rng.getrandbits(512)
            mem = rng.getrandbits(MEM_BYTES * 8)
            pa = pattern(idx, 64, bits, rng)
            pb = pattern((idx + 5) % 12, 64 if kind != "bcast" else bits // 8, bits, rng)
            reg = int.from_bytes(pa, "little")
            if kind == "reg":
                src = int.from_bytes(pb, "little")
            elif kind == "bcast":
                mem = int.from_bytes(pb + mem.to_bytes(MEM_BYTES, "little")[len(pb):], "little")
                # 广播源之后 60/56 字节填随机非零，验证精确只读 4/8 字节
                mem = int.from_bytes(pb + rng.getrandbits((MEM_BYTES - len(pb)) * 8).to_bytes(MEM_BYTES - len(pb), "little"), "little")
            else:
                mem = int.from_bytes(pb, "little")
            r = {
                "op": op, "kind": kind,
                "dst": f"{dst:0128x}", "reg": f"{reg:0128x}", "src": f"{src:0128x}",
                "mem": f"{mem:0128x}", "aaa": str(aaa), "kmask": f"{kmask:04x}",
                "z": str(z), "expect": "0" * 128, "flags": "-",
            }
            r["expect"] = f"{ref_eval(r):0128x}"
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
    kmovq 264(%r12), %k0
    kmovq 272(%r12), %k1
    kmovq 280(%r12), %k2
    kmovq 288(%r12), %k3
    kmovq 296(%r12), %k4
    kmovq 304(%r12), %k5
    kmovq 312(%r12), %k6
    kmovq 320(%r12), %k7
    pushq 256(%r12)
    popfq
    callq *%rdi
    pushfq
    popq 256(%r12)
    vmovdqu64 %zmm0, 0(%r12)
    vmovdqu64 %zmm1, 64(%r12)
    vmovdqu64 %zmm2, 128(%r12)
    vmovdqu64 %zmm3, 192(%r12)
    kmovq %k0, 264(%r12)
    kmovq %k1, 272(%r12)
    kmovq %k2, 280(%r12)
    kmovq %k3, 288(%r12)
    kmovq %k4, 296(%r12)
    kmovq %k5, 304(%r12)
    kmovq %k6, 312(%r12)
    kmovq %k7, 320(%r12)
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
    /* 64 字节数据区紧邻 PROT_NONE 守卫页：512 位内存源读越界即 SIGSEGV */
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
        uint8_t state[328];
        for (int i = 0; i < 328; i++) {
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
        if (sj == 0) { run_code(mem, state, data); printf("OK "); }
        else if (sj == 1) printf("ILL ");
        else printf("SEGV ");
        for (int i = 0; i < 328; i++) printf("%02x", state[i]);
        printf(" ");
        for (int i = 0; i < 64; i++) printf("%02x", data[i]);
        printf("\n");
        fflush(stdout);
    }
    return 0;
}
"""


def build_probe() -> str:
    d = tempfile.mkdtemp(prefix="fvect23_")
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
        z0 = int(r["dst"], 16)
        z1 = int(r["reg"], 16)
        z2 = int(r["src"], 16)
        kregs = [0] * 8
        aaa = int(r["aaa"], 10)
        if aaa:
            kregs[aaa] = int(r["kmask"], 16)
        state = b"".join(v.to_bytes(64, "little") for v in (z0, z1, z2, 0))
        state += INIT_FLAGS.to_bytes(8, "little")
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
        zs = [int.from_bytes(raw[i * 64:(i + 1) * 64], "little") for i in range(4)]
        fl = int.from_bytes(raw[256:264], "little")
        kr = [int.from_bytes(raw[264 + 8 * i:272 + 8 * i], "little") for i in range(8)]
        expected_kr = [0] * 8
        aaa = int(r["aaa"], 10)
        if aaa:
            expected_kr[aaa] = int(r["kmask"], 16)
        if (tag != "OK" or zs[0] != int(r["expect"], 16)
                or zs[1:] != [int(r["reg"], 16), int(r["src"], 16), 0]
                or kr != expected_kr
                or data_out != int(r["mem"], 16).to_bytes(MEM_BYTES, "little")
                or fl != INIT_FLAGS):
            bad += 1
            if bad <= 10:
                print("MISMATCH", r["op"], r["kind"], tag,
                      "exp", r["expect"][:32], "got", f"{zs[0]:0128x}"[:32],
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
            "format": "op|kind|dst|reg|src|mem|aaa|kmask|z|expect|flags（dst/reg/src/expect 512 位、mem 64 字节；aaa=0..7、kmask 16 位、z=0/1，flags 恒为 -）",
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
            if ref_eval(r) != int(r["expect"], 16):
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
