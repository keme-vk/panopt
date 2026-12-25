#!/usr/bin/env python3
"""PANOPT AVX2 256 位窄到宽符号/零扩展搬移期望值表（0.69.0 起，PANOPT-FVECT14）。

定位与红线（与 float_vectors_avx2_maskmov.py 一致）：
- 离线工具，不进 Cargo workspace，不被 cargo test 依赖；产物是纯数据 JSON。
- 零外部 Python 依赖（仅标准库）。
- 期望值由**独立 Python 语义模型**产生，再由 `--host-probe` 在真 CPU 上以
  **精确 VEX3 编码字节**（独立 .s 编写的 mmap 执行器，逐行传 reg/src 与 64 字节
  内存源）逐行比对 256 位寄存器、源向量、64 字节内存与 EFLAGS。
- 编码表由 GNU as 反汇编核对，语义按真机黑盒标定（见 ADR 0069）：
  * VEX.128/256，map=2（0F38）、pp=66、W 忽略、vvvv 必须为 0、无 imm8；
    ModRM.reg=目的向量，ModRM.rm=源（mod=3 寄存器 xmm 或内存 m{src_bytes}）。
  * op=0x20..0x25（VPMOVSXBW/BD/BQ/WD/WQ/DQ）与 0x30..0x35
    （VPMOVZXBW/BD/BQ/WD/WQ/DQ），共 12 个 opcode × L=0/1 = 24 个形态。
  * 源宽度（字节）由 opcode 与 L 决定：L=1 恰为 L=0 的两倍；输入 lane 宽
    in_bits∈{8,16,32}，输出 lane 宽 = 目的宽度(128/256) / lane 数。
  * 符号扩展仅对 VPMOVSX 生效；VPMOVZX 零扩展；L=0 写 XMM 并清零 YMM 高 128 位；
    源向量与内存源均不修改，所有形态均不写 EFLAGS。
  * pp≠66 或 vvvv≠0 在宿主 AMD EPYC 9K65 真机 #UD；W=0/1 均合法且语义相同。

行格式：`op|l|kind|reg|src|mem|expect|flags`
- `reg`/`src`/`expect` 为 256 位十六进制；`mem` 为 64 字节内存源（128 hex，小端整数）；
  `kind` 为 `reg`（寄存器源）/ `mem`（内存源）；`flags` 恒为 `-`。

用法：
  python3 differential/float_vectors_avx2_extend.py --gen differential/float_vectors_avx2_extend.json
  python3 differential/float_vectors_avx2_extend.py --verify differential/float_vectors_avx2_extend.json
  python3 differential/float_vectors_avx2_extend.py --host-probe differential/float_vectors_avx2_extend.json
"""

from __future__ import annotations

import argparse
import json
import random
import subprocess
import sys
import tempfile
from pathlib import Path

SCHEMA = "PANOPT-FVECT14"
VERSION = "0.69.0"

FNV_BASIS = 0xCBF29CE484222325
FNV_PRIME = 0x100000001B3
MEM_BYTES = 64

# 变体名 -> (opcode, L, in_bits, src_bytes_L0, src_bytes_L1, signed)
VARIANT_INFO = {
    "vpmovsxbw_l0": (0x20, 0, 8,  8, 16, True),
    "vpmovsxbw_l1": (0x20, 1, 8,  8, 16, True),
    "vpmovsxbd_l0": (0x21, 0, 8,  4,  8, True),
    "vpmovsxbd_l1": (0x21, 1, 8,  4,  8, True),
    "vpmovsxbq_l0": (0x22, 0, 8,  2,  4, True),
    "vpmovsxbq_l1": (0x22, 1, 8,  2,  4, True),
    "vpmovsxwd_l0": (0x23, 0, 16, 8, 16, True),
    "vpmovsxwd_l1": (0x23, 1, 16, 8, 16, True),
    "vpmovsxwq_l0": (0x24, 0, 16, 4,  8, True),
    "vpmovsxwq_l1": (0x24, 1, 16, 4,  8, True),
    "vpmovsxdq_l0": (0x25, 0, 32, 8, 16, True),
    "vpmovsxdq_l1": (0x25, 1, 32, 8, 16, True),
    "vpmovzxbw_l0": (0x30, 0, 8,  8, 16, False),
    "vpmovzxbw_l1": (0x30, 1, 8,  8, 16, False),
    "vpmovzxbd_l0": (0x31, 0, 8,  4,  8, False),
    "vpmovzxbd_l1": (0x31, 1, 8,  4,  8, False),
    "vpmovzxbq_l0": (0x32, 0, 8,  2,  4, False),
    "vpmovzxbq_l1": (0x32, 1, 8,  2,  4, False),
    "vpmovzxwd_l0": (0x33, 0, 16, 8, 16, False),
    "vpmovzxwd_l1": (0x33, 1, 16, 8, 16, False),
    "vpmovzxwq_l0": (0x34, 0, 16, 4,  8, False),
    "vpmovzxwq_l1": (0x34, 1, 16, 4,  8, False),
    "vpmovzxdq_l0": (0x35, 0, 32, 8, 16, False),
    "vpmovzxdq_l1": (0x35, 1, 32, 8, 16, False),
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


# ---------------------------------------------------------------- 编码（GNU as 核对）

def encode_row(op: str, kind: str) -> bytes:
    """精确 VEX3 编码：dst=xmm0/ymm0, vvvv=0；mod=3 rm=2 为寄存器源，rm=6 为 [rsi]。"""
    code, l, _, _, _, _ = VARIANT_INFO[op]
    b2 = 0x78 | (l << 2) | 1  # W=0（W 忽略）、vvvv=0、L=l、pp=66
    modrm = 0xC2 if kind == "reg" else 0x06
    return bytes([0xC4, 0xE2, b2, code, modrm])


# ---------------------------------------------------------------- 独立语义模型

def ref_eval(op: str, reg: int, src: int, mem: int, kind: str) -> int:
    """独立 Python 语义模型；返回 256 位目的结果。"""
    _, l, in_bits, sb0, sb1, signed = VARIANT_INFO[op]
    sb = sb0 if l == 0 else sb1
    dst_bits = 128 if l == 0 else 256
    raw = src.to_bytes(MEM_BYTES, "little")[:sb] if kind == "reg" else mem.to_bytes(MEM_BYTES, "little")[:sb]
    n = len(raw) * 8 // in_bits
    assert n * in_bits == len(raw) * 8 and dst_bits % n == 0
    out_bits = dst_bits // n
    out = 0
    for i in range(n):
        v = int.from_bytes(raw[i * (in_bits // 8):(i + 1) * (in_bits // 8)], "little")
        if signed and v & (1 << (in_bits - 1)):
            v -= 1 << in_bits
        v &= (1 << out_bits) - 1
        out |= v << (out_bits * i)
    return out


def build_rows() -> list[dict[str, str]]:
    rng = random.Random(0x6900_0000_69)
    rows: list[dict[str, str]] = []
    for op in VARIANTS:
        _, l, in_bits, sb0, sb1, signed = VARIANT_INFO[op]
        sb = sb0 if l == 0 else sb1
        n = sb * 8 // in_bits
        sign = 1 << (in_bits - 1)
        for i in range(ROWS_PER_VARIANT):
            kind = "reg" if i < 12 else "mem"
            reg = rng.getrandbits(256)
            src = rng.getrandbits(256)
            mem = rng.getrandbits(MEM_BYTES * 8)
            raw = src.to_bytes(MEM_BYTES, "little")[:sb] if kind == "reg" else mem.to_bytes(MEM_BYTES, "little")[:sb]
            # 定向模式：全 0、全 0xFF、仅最高 lane 置符号位、交替符号位、随机
            if i % 12 == 0:
                raw = b"\x00" * sb
            elif i % 12 == 1:
                raw = b"\xff" * sb
            elif i % 12 == 2:
                raw = bytearray(sb)
                raw[(n - 1) * (in_bits // 8)] = 0x80
                raw = bytes(raw)
            elif i % 12 == 3:
                raw = bytes(0x80 if j % 2 == 0 else 0x7F for j in range(sb))
            elif i % 12 == 4:
                raw = bytes((j * 37 + 0x81) & 0xFF for j in range(sb))
            else:
                raw = bytes(rng.getrandbits(8) for _ in range(sb))
            if kind == "reg":
                src = int.from_bytes(raw + src.to_bytes(MEM_BYTES, "little")[sb:], "little")
            else:
                mem = int.from_bytes(raw + mem.to_bytes(MEM_BYTES, "little")[sb:], "little")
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
    d = tempfile.mkdtemp(prefix="fvect14_")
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
        state = b"".join(v.to_bytes(32, "little") for v in (y0, 0, y2, 0)) + (0x202).to_bytes(8, "little")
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
                or y1 != 0 or y2 != int(r["src"], 16) or y3 != 0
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
    ap.add_argument("--verify", metavar="JSON")
    ap.add_argument("--host-probe", metavar="JSON")
    args = ap.parse_args()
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
