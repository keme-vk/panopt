#!/usr/bin/env python3
"""PANOPT AVX2/SSE4.1 有符号/无符号整数极值期望值表（0.71.0 起，PANOPT-FVECT16）。

定位与红线（与 float_vectors_avx2_intmul.py 一致）：
- 离线工具，不进 Cargo workspace，不被 cargo test 依赖；产物是纯数据 JSON。
- 零外部 Python 依赖（仅标准库）。
- 期望值由**独立 Python 语义模型**产生，再由 `--host-probe` 在真 CPU 上以
  **精确 VEX3 编码字节**（独立 .s 编写的 mmap 执行器，逐行传 reg/src 与 64 字节
  内存源）逐行比对 256 位目的/源向量、64 字节内存与 EFLAGS。
- 编码表由 GNU as 反汇编核对，语义按真机黑盒标定（见 ADR 0071）：
  * VEX.128/256，map=2（0F38）、pp=66、W 忽略、无 imm8；
  * 双源 8 个 opcode（VEX.vvvv=1 选 ymm1 为第一源，ModRM.rm 为第二源）：
    38 VPMINSB、39 VPMINSD、3A VPMINUW、3B VPMINUD、
    3C VPMAXSB、3D VPMAXSD、3E VPMAXUW、3F VPMAXUD；
  * 共 8 个 opcode × L=0/1 = 16 个形态；L=0 写 XMM 并清零 YMM 高半；
    源向量与内存源均不修改，所有形态均不写 EFLAGS；
  * pp≠66 在宿主 AMD EPYC 9K65 真机 #UD；W=0/1 语义等价。

行格式：`op|l|kind|reg|src|mem|expect|flags`
- `reg`/`src`/`expect` 为 256 位十六进制；`mem` 为 64 字节内存源（128 hex，小端整数）；
  `kind` 为 `reg`（寄存器源）/ `mem`（内存源）；`flags` 恒为 `-`。
- `reg` 既是目的初值也是 VEX.vvvv 第一源（ymm1），`src`/`mem` 为第二源。

用法：
  python3 differential/float_vectors_avx2_minmax.py --gen differential/float_vectors_avx2_minmax.json
  python3 differential/float_vectors_avx2_minmax.py --verify differential/float_vectors_avx2_minmax.json
  python3 differential/float_vectors_avx2_minmax.py --host-probe differential/float_vectors_avx2_minmax.json
"""

from __future__ import annotations

import argparse
import json
import random
import subprocess
import sys
import tempfile
from pathlib import Path

SCHEMA = "PANOPT-FVECT16"
VERSION = "0.71.0"

FNV_BASIS = 0xCBF29CE484222325
FNV_PRIME = 0x100000001B3
MEM_BYTES = 64

# 变体名 -> (opcode, L, lane_bits, signed)
VARIANT_INFO = {
    "vpminsb_l0": (0x38, 0, 8,  True),
    "vpminsb_l1": (0x38, 1, 8,  True),
    "vpminsd_l0": (0x39, 0, 32, True),
    "vpminsd_l1": (0x39, 1, 32, True),
    "vpminuw_l0": (0x3A, 0, 16, False),
    "vpminuw_l1": (0x3A, 1, 16, False),
    "vpminud_l0": (0x3B, 0, 32, False),
    "vpminud_l1": (0x3B, 1, 32, False),
    "vpmaxsb_l0": (0x3C, 0, 8,  True),
    "vpmaxsb_l1": (0x3C, 1, 8,  True),
    "vpmaxsd_l0": (0x3D, 0, 32, True),
    "vpmaxsd_l1": (0x3D, 1, 32, True),
    "vpmaxuw_l0": (0x3E, 0, 16, False),
    "vpmaxuw_l1": (0x3E, 1, 16, False),
    "vpmaxud_l0": (0x3F, 0, 32, False),
    "vpmaxud_l1": (0x3F, 1, 32, False),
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


def lane(v: int, i: int, bits: int) -> int:
    return (v >> (i * bits)) & MASK(bits)


def signed(v: int, bits: int) -> int:
    v &= MASK(bits)
    return v - (1 << bits) if v & (1 << (bits - 1)) else v


# ---------------------------------------------------------------- 编码（GNU as 核对）

def encode_row(op: str, kind: str) -> bytes:
    """精确 VEX3 编码：dst=xmm0/ymm0；双源 vvvv=1（ymm1）；modrm=3 rm=2 或 [rsi]。"""
    code, l, _, _ = VARIANT_INFO[op]
    b2 = ((1 ^ 0xF) << 3) | (l << 2) | 1  # W=0、pp=66
    modrm = 0xC2 if kind == "reg" else 0x06
    return bytes([0xC4, 0xE2, b2, code, modrm])


# ---------------------------------------------------------------- 独立语义模型

def ref_eval(op: str, reg: int, src: int, mem: int, kind: str) -> int:
    """独立 Python 语义模型；reg=第一源(vvvv)，rm 源=src(kind=reg) 或 mem 低 dst_bits(kind=mem)。"""
    code, l, bits, sgn = VARIANT_INFO[op]
    dst_bits = 128 if l == 0 else 256
    a = reg
    b = src.to_bytes(MEM_BYTES, "little")[:dst_bits // 8] if kind == "reg" else mem.to_bytes(MEM_BYTES, "little")[:dst_bits // 8]
    b = int.from_bytes(b, "little")
    f = min if code in (0x38, 0x39, 0x3A, 0x3B) else max
    out = 0
    n = dst_bits // bits
    for i in range(n):
        av = signed(lane(a, i, bits), bits) if sgn else lane(a, i, bits)
        bv = signed(lane(b, i, bits), bits) if sgn else lane(b, i, bits)
        out |= (f(av, bv) & MASK(bits)) << (bits * i)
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
    if idx % 12 == 7:
        return (b"\x00\x00\x00\x80\xff\xff\xff\x7f" * (nbytes // 8))
    return bytes(rng.getrandbits(8) for _ in range(nbytes))


def build_rows() -> list[dict[str, str]]:
    rng = random.Random(0x7100_0000_71)
    rows: list[dict[str, str]] = []
    for op in VARIANTS:
        _, l, _, _ = VARIANT_INFO[op]
        src_bytes = 16 if l == 0 else 32
        for i in range(ROWS_PER_VARIANT):
            kind = "reg" if i < 12 else "mem"
            reg = rng.getrandbits(256)
            src = rng.getrandbits(256)
            mem = rng.getrandbits(MEM_BYTES * 8)
            pa = pattern(i, src_bytes, rng)
            pb = pattern((i + 5) % 12, src_bytes, rng)
            reg = int.from_bytes(pa + reg.to_bytes(MEM_BYTES, "little")[src_bytes:], "little")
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
    d = tempfile.mkdtemp(prefix="fvect16_")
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
