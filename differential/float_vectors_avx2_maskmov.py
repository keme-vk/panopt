#!/usr/bin/env python3
"""PANOPT AVX2 256 位掩码加载/存储期望值表（0.68.0 起，PANOPT-FVECT13）。

定位与红线（与 float_vectors_avx2_gather.py 一致）：
- 离线工具，不进 Cargo workspace，不被 cargo test 依赖；产物是纯数据 JSON。
- 零外部 Python 依赖（仅标准库）。
- 期望值由**独立 Python 语义模型**产生，再由 `--host-probe` 在真 CPU 上以
  **精确 VEX3 编码字节**（独立 .s 编写的 mmap 执行器，逐行传 reg/mask 与 64 字节
  内存源）逐行比对 256 位寄存器、64 字节内存与 EFLAGS。
- 编码表由 GNU as 反汇编核对，语义按真机黑盒标定（见 ADR 0068）：
  * VEX.256/128，map=2（0F38）、pp=66、无 imm8；ModRM.reg=目的/源向量，
    VEX.vvvv=掩码向量，ModRM=0x06（[rsi] 内存源，无 SIB）。
  * op=0x8C（VPMASKMOVD/Q，W=0/1 × L=0/1）与 op=0x2C/0x2D（VMASKMOVPS/PD
    load，W=0）、0x2E/0x2F（VMASKMOVPS/PD store，W=0）共 12 个合法形态。
  * 0x2C/0x2D/0x2E/0x2F 的 W=1 与 pp≠1 在宿主 AMD EPYC 9K65 真机 #UD。
  * 32 位 lane 掩码位为 bit31（0x8C W=0 / 0x2C / 0x2E）；64 位 lane 掩码位为
    bit63（0x8C W=1 / 0x2D / 0x2F）。
  * **load 禁用 lane 清零目的对应 lane**（与 gather 保留 dst 原值不同），且不访存；
    **store 禁用lane 保留内存原值**，且不访存；源/掩码向量均不被修改。
  * L=0 写 XMM 并清零 YMM 高 128 位（load）；所有形态均不写 EFLAGS。

行格式：`op|kind|reg|mask|mem|expect|expect_mem|flags`
- `reg`/`mask`/`expect` 为 256 位十六进制；`mem`/`expect_mem` 为 64 字节内存源（128 hex，小端整数）；
  `kind` 为 `load`/`store`；`flags` 恒为 `-`。

用法：
  python3 differential/float_vectors_avx2_maskmov.py --gen differential/float_vectors_avx2_maskmov.json
  python3 differential/float_vectors_avx2_maskmov.py --verify differential/float_vectors_avx2_maskmov.json
  python3 differential/float_vectors_avx2_maskmov.py --host-probe differential/float_vectors_avx2_maskmov.json
"""

from __future__ import annotations

import argparse
import json
import random
import subprocess
import sys
import tempfile
from pathlib import Path

SCHEMA = "PANOPT-FVECT13"
VERSION = "0.68.0"

FNV_BASIS = 0xCBF29CE484222325
FNV_PRIME = 0x100000001B3
MEM_BYTES = 64

# 变体名 -> (opcode, W, L, kind, lane_bits)
VARIANT_INFO = {
    "vpmaskmovd_w0_l0": (0x8C, 0, 0, "load", 32),
    "vpmaskmovd_w0_l1": (0x8C, 0, 1, "load", 32),
    "vpmaskmovd_w1_l0": (0x8C, 1, 0, "load", 64),
    "vpmaskmovd_w1_l1": (0x8C, 1, 1, "load", 64),
    "vmaskmovps_load_l0": (0x2C, 0, 0, "load", 32),
    "vmaskmovps_load_l1": (0x2C, 0, 1, "load", 32),
    "vmaskmovpd_load_l0": (0x2D, 0, 0, "load", 64),
    "vmaskmovpd_load_l1": (0x2D, 0, 1, "load", 64),
    "vmaskmovps_store_l0": (0x2E, 0, 0, "store", 32),
    "vmaskmovps_store_l1": (0x2E, 0, 1, "store", 32),
    "vmaskmovpd_store_l0": (0x2F, 0, 0, "store", 64),
    "vmaskmovpd_store_l1": (0x2F, 0, 1, "store", 64),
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
        "|".join(r[k] for k in ("op", "kind", "reg", "mask", "mem", "expect", "expect_mem", "flags")) + "\n"
        for r in rows
    )


# ---------------------------------------------------------------- 编码（GNU as 核对）

def encode_row(op: str) -> bytes:
    """精确 VEX3 编码：dst/src=xmm0/ymm0, vvvv=mask=xmm1/ymm1, [rsi]。"""
    code, w, l, _, _ = VARIANT_INFO[op]
    b2 = (w << 7) | ((1 ^ 0xF) << 3) | (l << 2) | 1
    return bytes([0xC4, 0xE2, b2, code, 0x06])


# ---------------------------------------------------------------- 独立语义模型

def ref_eval(op: str, reg: int, mask: int, mem: int) -> tuple[int, int]:
    """独立 Python 语义模型；返回 (expect_reg256, expect_mem64)。"""
    _, _, l, kind, lane_bits = VARIANT_INFO[op]
    width = 128 if l == 0 else 256
    n = width // lane_bits
    data_mask = (1 << lane_bits) - 1
    sign = 1 << (lane_bits - 1)
    out_reg = 0 if kind == "load" else reg
    out_mem = bytearray(mem.to_bytes(MEM_BYTES, "little"))
    for i in range(n):
        m = (mask >> (lane_bits * i)) & data_mask
        if m & sign:
            byte_off = (lane_bits // 8) * i
            if kind == "load":
                word = int.from_bytes(out_mem[byte_off:byte_off + lane_bits // 8], "little")
                out_reg |= word << (lane_bits * i)
            else:
                word = (reg >> (lane_bits * i)) & data_mask
                out_mem[byte_off:byte_off + lane_bits // 8] = word.to_bytes(lane_bits // 8, "little")
    expect_mem = int.from_bytes(out_mem, "little")
    return out_reg, expect_mem


def build_rows() -> list[dict[str, str]]:
    rng = random.Random(0x6800_0000_68)
    rows: list[dict[str, str]] = []
    for op in VARIANTS:
        _, _, l, kind, lane_bits = VARIANT_INFO[op]
        width = 128 if l == 0 else 256
        n = width // lane_bits
        sign = 1 << (lane_bits - 1)
        data_mask = (1 << lane_bits) - 1
        for i in range(ROWS_PER_VARIANT):
            reg = rng.getrandbits(256)
            mem = rng.getrandbits(MEM_BYTES * 8)
            mask = 0
            if i == 0:
                for j in range(n):
                    mask |= sign << (lane_bits * j)
            elif i == 1:
                # 全 lane 禁用锚点行：掩码向量全 0，验证 load 清零目的 / store 不写内存
                mask = 0
            elif i == 2:
                for j in range(n):
                    if j % 2 == 0:
                        mask |= sign << (lane_bits * j)
            elif i == 3:
                mask = sign << (lane_bits * (n - 1))
            else:
                for j in range(n):
                    if rng.randrange(2):
                        mask |= sign << (lane_bits * j)
                    else:
                        mask |= rng.randrange(sign) << (lane_bits * j)
            expect, expect_mem = ref_eval(op, reg, mask, mem)
            rows.append({
                "op": op,
                "kind": kind,
                "reg": f"{reg:064x}",
                "mask": f"{mask:064x}",
                "mem": f"{mem:0128x}",
                "expect": f"{expect:064x}",
                "expect_mem": f"{expect_mem:0128x}",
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
    /* 数据紧邻 PROT_NONE 守卫页：任何禁用 lane 访存都会触发 SIGSEGV */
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
    d = tempfile.mkdtemp(prefix="fvect13_")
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
        code = encode_row(r["op"])
        y0 = int(r["reg"], 16)
        y1 = int(r["mask"], 16)
        state = b"".join(v.to_bytes(32, "little") for v in (y0, y1, 0, 0)) + (0x202).to_bytes(8, "little")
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
                or y1 != int(r["mask"], 16) or y2 != 0 or y3 != 0
                or data_out != int(r["expect_mem"], 16).to_bytes(MEM_BYTES, "little")
                or fl != 0x202):
            bad += 1
            if bad <= 10:
                print("MISMATCH", r["op"], r["reg"][:16], r["mask"][:16], tag,
                      "exp", r["expect"][:32], "got", f"{got:064x}"[:32],
                      "mem_exp", r["expect_mem"][:16], "mem_got", data_out[:8].hex(),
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
            "format": "op|kind|reg|mask|mem|expect|expect_mem|flags（reg/mask/expect 256 位、mem/expect_mem 64 字节；kind=load/store，flags 恒为 -）",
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
            expect, expect_mem = ref_eval(r["op"], int(r["reg"], 16), int(r["mask"], 16), int(r["mem"], 16))
            if expect != int(r["expect"], 16) or expect_mem != int(r["expect_mem"], 16):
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
