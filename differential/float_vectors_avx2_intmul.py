#!/usr/bin/env python3
"""PANOPT AVX2 整数乘加/水平减法/符号/绝对值/舍入乘法期望值表（0.70.0 起，PANOPT-FVECT15）。

定位与红线（与 float_vectors_avx2_extend.py 一致）：
- 离线工具，不进 Cargo workspace，不被 cargo test 依赖；产物是纯数据 JSON。
- 零外部 Python 依赖（仅标准库）。
- 期望值由**独立 Python 语义模型**产生，再由 `--host-probe` 在真 CPU 上以
  **精确 VEX3 编码字节**（独立 .s 编写的 mmap 执行器，逐行传 reg/src 与 64 字节
  内存源）逐行比对 256 位目的/源向量、64 字节内存与 EFLAGS。
- 编码表由 GNU as 反汇编核对，语义按真机黑盒标定（见 ADR 0070）：
  * VEX.128/256，map=2（0F38）、pp=66、W 忽略、无 imm8；
  * 双源 10 个 opcode（VEX.vvvv=1 选 ymm1 为第一源，ModRM.rm 为第二源）：
    04 VPMADDUBSW、05 VPHSUBW、06 VPHSUBD、07 VPHSUBSW、
    08 VPSIGNB、09 VPSIGNW、0A VPSIGND、0B VPMULHRSW、
    28 VPMULDQ、40 VPMULLD；
  * 单源 3 个 opcode（VEX.vvvv 必须为 0，ModRM.rm 为唯一源）：
    1C VPABSB、1D VPABSW、1E VPABSD；
  * 共 13 个 opcode × L=0/1 = 26 个形态；L=0 写 XMM 并清零 YMM 高半；
    源向量与内存源均不修改，所有形态均不写 EFLAGS；
  * pp≠66 或单源 VEX.vvvv≠0 在宿主 AMD EPYC 9K65 真机 #UD；W=0/1 语义等价。

行格式：`op|l|kind|reg|src|mem|expect|flags`
- `reg`/`src`/`expect` 为 256 位十六进制；`mem` 为 64 字节内存源（128 hex，小端整数）；
  `kind` 为 `reg`（寄存器源）/ `mem`（内存源）；`flags` 恒为 `-`。
- 双源：`reg` 既是目的初值也是 VEX.vvvv 第一源（ymm1），`src`/`mem` 为第二源；
  单源：`reg` 是目的初值（ymm1 亦置该值以校验不变），`src`/`mem` 为唯一源。

用法：
  python3 differential/float_vectors_avx2_intmul.py --gen differential/float_vectors_avx2_intmul.json
  python3 differential/float_vectors_avx2_intmul.py --verify differential/float_vectors_avx2_intmul.json
  python3 differential/float_vectors_avx2_intmul.py --host-probe differential/float_vectors_avx2_intmul.json
"""

from __future__ import annotations

import argparse
import json
import random
import subprocess
import sys
import tempfile
from pathlib import Path

SCHEMA = "PANOPT-FVECT15"
VERSION = "0.70.0"

FNV_BASIS = 0xCBF29CE484222325
FNV_PRIME = 0x100000001B3
MEM_BYTES = 64

# 变体名 -> (opcode, L, unary)
VARIANT_INFO = {
    "vpmaddubsw_l0": (0x04, 0, False),
    "vpmaddubsw_l1": (0x04, 1, False),
    "vphsubw_l0":    (0x05, 0, False),
    "vphsubw_l1":    (0x05, 1, False),
    "vphsubd_l0":    (0x06, 0, False),
    "vphsubd_l1":    (0x06, 1, False),
    "vphsubsw_l0":   (0x07, 0, False),
    "vphsubsw_l1":   (0x07, 1, False),
    "vpsignb_l0":    (0x08, 0, False),
    "vpsignb_l1":    (0x08, 1, False),
    "vpsignw_l0":    (0x09, 0, False),
    "vpsignw_l1":    (0x09, 1, False),
    "vpsignd_l0":    (0x0A, 0, False),
    "vpsignd_l1":    (0x0A, 1, False),
    "vpmulhrsw_l0":  (0x0B, 0, False),
    "vpmulhrsw_l1":  (0x0B, 1, False),
    "vpabsb_l0":     (0x1C, 0, True),
    "vpabsb_l1":     (0x1C, 1, True),
    "vpabsw_l0":     (0x1D, 0, True),
    "vpabsw_l1":     (0x1D, 1, True),
    "vpabsd_l0":     (0x1E, 0, True),
    "vpabsd_l1":     (0x1E, 1, True),
    "vpmuldq_l0":    (0x28, 0, False),
    "vpmuldq_l1":    (0x28, 1, False),
    "vpmulld_l0":    (0x40, 0, False),
    "vpmulld_l1":    (0x40, 1, False),
}

VARIANTS = list(VARIANT_INFO)
ROWS_PER_VARIANT = 24


def fnv1a(data: bytes) -> int:
    h = FNV_BASIS
    for b in data:
        h ^= b
        h = (h * FNV_PRIME) & 0xFFFFFFFFFFFFFFFF
    return h


def canonical(rows: list[dict[str, str]]) -> str:
    return "".join(
        "|".join(r[k] for k in ("op", "l", "kind", "reg", "src", "mem", "expect", "flags")) + "\n"
        for r in rows
    )


MASK = lambda b: (1 << b) - 1


def sat_s(val: int, bits: int) -> int:
    lo, hi = -(1 << (bits - 1)), (1 << (bits - 1)) - 1
    return max(lo, min(hi, val))


def sat(val: int, bits: int) -> int:
    return sat_s(val, bits) & MASK(bits)


def lane(v: int, i: int, bits: int) -> int:
    return (v >> (i * bits)) & MASK(bits)


def signed(v: int, bits: int) -> int:
    v &= MASK(bits)
    return v - (1 << bits) if v & (1 << (bits - 1)) else v


# ---------------------------------------------------------------- 编码（GNU as 核对）

def encode_row(op: str, kind: str) -> bytes:
    """精确 VEX3 编码：dst=xmm0/ymm0；双源 vvvv=1（ymm1），单源 vvvv=0；modrm=3 rm=2 或 [rsi]。"""
    code, l, unary = VARIANT_INFO[op]
    vvvv = 0 if unary else 1
    b2 = ((vvvv ^ 0xF) << 3) | (l << 2) | 1  # W=0、pp=66
    modrm = 0xC2 if kind == "reg" else 0x06
    return bytes([0xC4, 0xE2, b2, code, modrm])


# ---------------------------------------------------------------- 独立语义模型

def ref_eval(op: str, reg: int, src: int, mem: int, kind: str) -> int:
    """独立 Python 语义模型；reg=第一源(vvvv)，rm 源=src(kind=reg) 或 mem 低 dst_bits(kind=mem)。"""
    code, l, unary = VARIANT_INFO[op]
    dst_bits = 128 if l == 0 else 256
    a = reg
    b = src.to_bytes(MEM_BYTES, "little")[:dst_bits // 8] if kind == "reg" else mem.to_bytes(MEM_BYTES, "little")[:dst_bits // 8]
    b = int.from_bytes(b, "little")
    out = 0
    if code == 0x04:  # VPMADDUBSW
        n = dst_bits // 16
        for i in range(n):
            p = 0
            for j in range(2):
                p += lane(a, 2 * i + j, 8) * signed(lane(b, 2 * i + j, 8), 8)
            out |= sat(p, 16) << (16 * i)
    elif code in (0x05, 0x06, 0x07):  # VPHSUBW / VPHSUBD / VPHSUBSW
        in_bits = 16 if code in (0x05, 0x07) else 32
        out_bits = in_bits
        conv = (lambda p: sat(p, out_bits)) if code == 0x07 else (lambda p: p & MASK(out_bits))
        halves = 1 if l == 0 else 2
        per_half = (128 // in_bits) // 2
        total_out = 128 // out_bits
        for h in range(halves):
            in_base = h * (128 // in_bits)
            out_base = h * total_out
            for i in range(per_half):
                pa = signed(lane(a, in_base + 2 * i, in_bits), in_bits) - signed(lane(a, in_base + 2 * i + 1, in_bits), in_bits)
                pb = signed(lane(b, in_base + 2 * i, in_bits), in_bits) - signed(lane(b, in_base + 2 * i + 1, in_bits), in_bits)
                out |= conv(pa) << (out_bits * (out_base + i))
                out |= conv(pb) << (out_bits * (out_base + per_half + i))
    elif code in (0x08, 0x09, 0x0A):  # VPSIGNB/W/D
        bits = {0x08: 8, 0x09: 16, 0x0A: 32}[code]
        n = dst_bits // bits
        for i in range(n):
            av = lane(a, i, bits)
            bv = signed(lane(b, i, bits), bits)
            r = ((-av) & MASK(bits)) if bv < 0 else (av if bv > 0 else 0)
            out |= r << (bits * i)
    elif code == 0x0B:  # VPMULHRSW：四舍五入右移 15 位，取低 16 位（不饱和）
        n = dst_bits // 16
        for i in range(n):
            av = signed(lane(a, i, 16), 16)
            bv = signed(lane(b, i, 16), 16)
            out |= (((av * bv + 0x4000) >> 15) & MASK(16)) << (16 * i)
    elif code in (0x1C, 0x1D, 0x1E):  # VPABSB/W/D
        bits = {0x1C: 8, 0x1D: 16, 0x1E: 32}[code]
        n = dst_bits // bits
        for i in range(n):
            av = signed(lane(b, i, bits), bits)
            out |= (abs(av) & MASK(bits)) << (bits * i)
    elif code == 0x28:  # VPMULDQ：偶数 32 位 lane 有符号乘 → 64 位
        n = dst_bits // 64
        for i in range(n):
            av = signed(lane(a, 2 * i, 32), 32)
            bv = signed(lane(b, 2 * i, 32), 32)
            out |= ((av * bv) & MASK(64)) << (64 * i)
    elif code == 0x40:  # VPMULLD：32 位无符号乘取低 32 位
        n = dst_bits // 32
        for i in range(n):
            av = lane(a, i, 32)
            bv = lane(b, i, 32)
            out |= ((av * bv) & MASK(32)) << (32 * i)
    else:
        raise ValueError(code)
    return out


def pattern(idx: int, nbytes: int, rng: random.Random) -> bytes:
    """定向输入模式：全 0、全 FF、符号边界、交替、递增、随机。"""
    if idx % 12 == 0:
        return b"\x00" * nbytes
    if idx % 12 == 1:
        return b"\xff" * nbytes
    if idx % 12 == 2:
        return b"\x80" * nbytes
    if idx % 12 == 3:
        return b"\x7f" * nbytes
    if idx % 12 == 4:
        return bytes(0x80 if j % 2 == 0 else 0x7F for j in range(nbytes))
    if idx % 12 == 5:
        return bytes((j * 37 + 0x81) & 0xFF for j in range(nbytes))
    if idx % 12 == 6:
        return bytes((0x00 if j % 4 < 2 else 0x80) for j in range(nbytes))
    return bytes(rng.getrandbits(8) for _ in range(nbytes))


def build_rows() -> list[dict[str, str]]:
    rng = random.Random(0x7000_0000_70)
    rows: list[dict[str, str]] = []
    for op in VARIANTS:
        _, l, unary = VARIANT_INFO[op]
        src_bytes = 16 if l == 0 else 32
        for i in range(ROWS_PER_VARIANT):
            kind = "reg" if i < 12 else "mem"
            reg = rng.getrandbits(256)
            src = rng.getrandbits(256)
            mem = rng.getrandbits(MEM_BYTES * 8)
            # 定向注入第一源与第二源（/内存源低 src_bytes），覆盖饱和、舍入、符号与绝对值边界
            pa = pattern(i, src_bytes, rng)
            pb = pattern((i + 5) % 12, src_bytes, rng)
            ra = int.from_bytes(pa + reg.to_bytes(MEM_BYTES, "little")[src_bytes:], "little")
            reg = ra
            if kind == "reg":
                src = int.from_bytes(pb + src.to_bytes(MEM_BYTES, "little")[src_bytes:], "little")
            else:
                mem = int.from_bytes(pb + mem.to_bytes(MEM_BYTES, "little")[src_bytes:], "little")
            expect = ref_eval(op, reg, src, mem, kind)
            rows.append({
                "op": op,
                "l": str(l),
                "kind": kind,
                "reg": f"{reg:064x}",
                "src": f"{src:064x}",
                "mem": f"{mem:0128x}",
                "expect": f"{expect:064x}",
                "flags": "-",
            })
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
    vmovdqu 0(%r12), %ymm0
    vmovdqu 32(%r12), %ymm1
    vmovdqu 64(%r12), %ymm2
    vmovdqu 96(%r12), %ymm3
    pushq 128(%r12)
    popfq
    callq *%rdi
    pushfq
    popq 128(%r12)
    vmovdqu %ymm0, 0(%r12)
    vmovdqu %ymm1, 32(%r12)
    vmovdqu %ymm2, 64(%r12)
    vmovdqu %ymm3, 96(%r12)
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
    /* 数据紧邻 PROT_NONE 守卫页：源读越界即 SIGSEGV */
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
        uint8_t state[136];
        for (int i = 0; i < 136; i++) {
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
        if (sj == 0) {
            run_code(mem, state, data);
            printf("OK ");
        } else if (sj == 1) {
            printf("ILL ");
        } else {
            printf("SEGV ");
        }
        for (int i = 0; i < 136; i++) printf("%02x", state[i]);
        printf(" ");
        for (int i = 0; i < 64; i++) printf("%02x", data[i]);
        printf("\n");
        fflush(stdout);
    }
    return 0;
}
"""


def build_probe() -> str:
    d = tempfile.mkdtemp(prefix="fvect15_")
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
        code = encode_row(r["op"], r["kind"])
        y0 = int(r["reg"], 16)
        y2 = int(r["src"], 16)
        state = b"".join(v.to_bytes(32, "little") for v in (y0, y0, y2, 0)) + (0x202).to_bytes(8, "little")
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
        got = int.from_bytes(raw[0:32], "little")
        y1 = int.from_bytes(raw[32:64], "little")
        y2 = int.from_bytes(raw[64:96], "little")
        y3 = int.from_bytes(raw[96:128], "little")
        fl = int.from_bytes(raw[128:136], "little")
        if (tag != "OK" or got != int(r["expect"], 16)
                or y1 != int(r["reg"], 16) or y2 != int(r["src"], 16) or y3 != 0
                or data_out != int(r["mem"], 16).to_bytes(MEM_BYTES, "little")
                or fl != 0x202):
            bad += 1
            if bad <= 10:
                print("MISMATCH", r["op"], r["kind"], tag,
                      "exp", r["expect"][:32], "got", f"{got:064x}"[:32],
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
            "format": "op|l|kind|reg|src|mem|expect|flags（reg/src/expect 256 位、mem 64 字节；kind=reg/mem，flags 恒为 -）",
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
            expect = ref_eval(r["op"], int(r["reg"], 16), int(r["src"], 16), int(r["mem"], 16), r["kind"])
            if expect != int(r["expect"], 16):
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
