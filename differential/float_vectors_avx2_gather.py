#!/usr/bin/env python3
"""PANOPT AVX2 256 位 gather 期望值表（0.67.0 起，PANOPT-FVECT12）。

定位与红线（与 float_vectors_avx2_varshift.py 一致）：
- 离线工具，不进 Cargo workspace，不被 cargo test 依赖；产物是纯数据 JSON。
- 零外部 Python 依赖（仅标准库）。
- 期望值由**独立 Python 语义模型**（逐 lane 地址计算 + 内存字读取）产生，再由
  `--host-probe` 在真 CPU 上以**精确 VEX/VSIB 编码字节**（独立 .s 编写的 mmap
  执行器，逐行传 dst/idx/mask 与 64 字节内存源）逐行比对 256 位结果与 EFLAGS。
- 编码表由 GNU as 反汇编核对，语义按真机黑盒标定（见 ADR 0067）：
  * VEX.256/128，map=2（0F38）、pp=66、W=0/1、L=0/1、无 imm8；
    ModRM.reg=dst/mask-dest，VEX.vvvv=mask 源，VSIB.index=索引向量，base=GPR。
  * op=0x90（VPGATHERDD/QD/DQ/QQ）与 op=0x92（VGATHERDPS/QPS/DPD/QDPD）
    在相同 W/L/scale 下语义一致（纯搬移，浮点 NaN 不 quiet）。
  * W=0 → 32 位数据 lane（mask 位为 bit31）；W=1 → 64 位数据 lane（mask 位 bit63）。
  * 索引 lane 恒为 32 位零扩展（第 i 个数据 lane 使用第 i 个 32 位索引 lane）；
    SIB.scale=4/8 仅决定地址缩放，地址 = base + scale * index_lane；
    仅 mask 位为 1 的 lane 读内存，否则保留 dst 原值。
  * gather 执行后 VEX.vvvv 指定的 mask 向量被清零（真机标定：含禁用 lane 与高半）。
  * L=0 写 XMM 并清零 YMM 高 128 位；所有形态均不写 EFLAGS。
  * op=0x91 / 0x93 在宿主 AMD EPYC 9K65 真机 #UD → 解释器显式 Fault + 报表。

行格式：`op|dst|idx|mask|mem|expect|expect_mask|flags`
- `dst`/`idx`/`mask`/`expect`/`expect_mask` 为 256 位十六进制；`mem` 为 64 字节内存源（128 hex）；
  `flags` 恒为 `-`。

用法：
  python3 differential/float_vectors_avx2_gather.py --gen differential/float_vectors_avx2_gather.json
  python3 differential/float_vectors_avx2_gather.py --verify differential/float_vectors_avx2_gather.json
  python3 differential/float_vectors_avx2_gather.py --host-probe differential/float_vectors_avx2_gather.json
"""

from __future__ import annotations

import argparse
import json
import random
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

SCHEMA = "PANOPT-FVECT12"
VERSION = "0.67.0"

FNV_BASIS = 0xCBF29CE484222325
FNV_PRIME = 0x100000001B3
MASK256 = (1 << 256) - 1
MEM_BYTES = 64

# 变体名 -> (opcode, W, scale)
VARIANT_INFO = {
    "vpgatherdd": (0x90, 0, 4),
    "vpgatherqd": (0x90, 0, 8),
    "vpgatherdq": (0x90, 1, 4),
    "vpgatherqq": (0x90, 1, 8),
    "vgatherdps": (0x92, 0, 4),
    "vgatherqps": (0x92, 0, 8),
    "vgatherdpd": (0x92, 1, 4),
    "vgatherqpd": (0x92, 1, 8),
}

VARIANTS = [f"{name}_l{l}" for name in VARIANT_INFO for l in (0, 1)]
ROWS_PER_VARIANT = 24


def fnv1a(data: bytes) -> int:
    h = FNV_BASIS
    for b in data:
        h ^= b
        h = (h * FNV_PRIME) & 0xFFFFFFFFFFFFFFFF
    return h


def canonical(rows: list[dict[str, str]]) -> str:
    return "".join(
        "|".join(r[k] for k in ("op", "dst", "idx", "mask", "mem", "expect", "expect_mask", "flags")) + "\n"
        for r in rows
    )


# ---------------------------------------------------------------- 编码（GNU as 核对）

def encode_row(op: str, l: int) -> bytes:
    """精确 VEX3+VSIB 编码：dst=xmm0/ymm0, vvvv=mask=xmm3/ymm3,
    VSIB.index=xmm2/ymm2, base=rsi, disp8=0（modrm=0x04）。"""
    name = op.rsplit("_l", 1)[0]
    code, w, scale = VARIANT_INFO[name]
    b1 = 0xE2  # map=2, R=X=B=1（反转位全 0）
    b2 = (w << 7) | ((3 ^ 0xF) << 3) | (l << 2) | 1
    sib = ((2 if scale == 4 else 3) << 6) | (2 << 3) | 6
    return bytes([0xC4, b1, b2, code, 0x04, sib])


# ---------------------------------------------------------------- 独立语义模型

def ref_eval(op: str, dst: int, idx: int, mask: int, mem: int, l: int) -> int:
    """独立 Python 语义模型；返回 256 位期望值。"""
    name = op.rsplit("_l", 1)[0]
    _, w, scale = VARIANT_INFO[name]
    data_bits = 32 if w == 0 else 64
    lane_bits = 128 if l == 0 else 256
    n = lane_bits // data_bits
    data_mask = (1 << data_bits) - 1
    idx_mask = 0xFFFFFFFF
    out = dst & ((1 << lane_bits) - 1)  # L=0 清 YMM 高半
    for i in range(n):
        m = (mask >> (data_bits * i)) & data_mask
        if (m >> (data_bits - 1)) & 1:
            ix = (idx >> (32 * i)) & idx_mask
            addr = scale * ix
            word = 0
            for b in range(data_bits // 8):
                word |= ((mem >> (8 * (addr + b))) & 0xFF) << (8 * b)
            out = (out & ~(data_mask << (data_bits * i))) | (word << (data_bits * i))
    return out


def build_rows() -> list[dict[str, str]]:
    rng = random.Random(0x6700_0000_67)
    rows: list[dict[str, str]] = []
    for op in VARIANTS:
        l = int(op.rsplit("_l", 1)[1])
        _, w, scale = VARIANT_INFO[op.rsplit("_l", 1)[0]]
        data_bits = 32 if w == 0 else 64
        lane_bits = 128 if l == 0 else 256
        n = lane_bits // data_bits
        idx_mask = 0xFFFFFFFF
        sign = 1 << (data_bits - 1)
        max_ix = (MEM_BYTES - data_bits // 8) // scale
        mem = rng.getrandbits(MEM_BYTES * 8)
        for i in range(ROWS_PER_VARIANT):
            dst = rng.getrandbits(256)
            idx = 0
            mask = 0
            if i == 0:
                # 全 lane 启用，索引 0..n-1
                for j in range(8):
                    idx |= ((j % (max_ix + 1)) if j < n else idx_mask) << (32 * j)
                    if j < n:
                        mask |= sign << (data_bits * j)
            elif i == 1:
                # 全 lane 禁用，含越界索引（故障抑制）
                for j in range(8):
                    idx |= idx_mask << (32 * j)
                mask = 0
            elif i == 2:
                # 交替 mask，禁用 lane 放越界索引
                for j in range(8):
                    if j < n:
                        idx |= ((j % (max_ix + 1)) if j % 2 == 0 else idx_mask) << (32 * j)
                        if j % 2 == 0:
                            mask |= sign << (data_bits * j)
                    else:
                        idx |= idx_mask << (32 * j)
            elif i == 3:
                # 仅最高 lane 启用，其余 lane 放越界索引
                for j in range(8):
                    idx |= idx_mask << (32 * j)
                mask = sign << (data_bits * (n - 1))
                idx = (idx & ~(idx_mask << (32 * (n - 1)))) | (max_ix << (32 * (n - 1)))
            else:
                for j in range(8):
                    if j < n and rng.randrange(2):
                        mask |= sign << (data_bits * j)
                        idx |= rng.randrange(max_ix + 1) << (32 * j)
                    else:
                        # 禁用 lane 故意混入大/越界索引与低 mask 位
                        idx |= rng.randrange(idx_mask + 1) << (32 * j)
                        if j < n and rng.randrange(2):
                            mask |= rng.randrange(sign) << (data_bits * j)
            expect = ref_eval(op, dst, idx, mask, mem, l)
            rows.append({
                "op": op,
                "dst": f"{dst:064x}",
                "idx": f"{idx:064x}",
                "mask": f"{mask:064x}",
                "mem": f"{mem:0128x}",
                "expect": f"{expect:064x}",
                "expect_mask": f"{0:064x}",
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
extern void run_code(void *code, uint8_t *state, const uint8_t *mem);
static sigjmp_buf jb;
static void onill(int s) { (void)s; siglongjmp(jb, 1); }
static void onsegv(int s) { (void)s; siglongjmp(jb, 2); }
int main(void) {
    signal(SIGILL, onill);
    signal(SIGSEGV, onsegv);
    unsigned char *mem = mmap(NULL, 4096, PROT_READ|PROT_WRITE|PROT_EXEC,
                              MAP_PRIVATE|MAP_ANONYMOUS, -1, 0);
    if (mem == MAP_FAILED) return 2;
    char line[1024];
    while (fgets(line, sizeof(line), stdin)) {
        size_t n = 0;
        for (char *p = line; *p && *p != '\n'; p += 2) {
            unsigned v;
            if (sscanf(p, "%2x", &v) != 1) return 4;
            mem[n++] = (unsigned char)v;
        }
        mem[n] = 0xC3;
        uint8_t state[136], data[64];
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
        if (sigsetjmp(jb, 1) == 0) {
            run_code(mem, state, data);
            printf("OK ");
        } else {
            printf("ILL ");
        }
        for (int i = 0; i < 136; i++) printf("%02x", state[i]);
        printf("\n");
        fflush(stdout);
    }
    return 0;
}
"""


def build_probe() -> str:
    d = tempfile.mkdtemp(prefix="fvect12_")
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
        op = r["op"]
        l = int(op.rsplit("_l", 1)[1])
        code = encode_row(op, l)
        y0 = int(r["dst"], 16)
        y2 = int(r["idx"], 16)
        y3 = int(r["mask"], 16)
        state = b"".join(v.to_bytes(32, "little") for v in (y0, 0, y2, y3)) + (0x202).to_bytes(8, "little")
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
        got = int.from_bytes(raw[0:32], "little")
        y2 = int.from_bytes(raw[64:96], "little")
        y3 = int.from_bytes(raw[96:128], "little")
        fl = int.from_bytes(raw[128:136], "little")
        if (tag != "OK" or got != int(r["expect"], 16)
                or y2 != int(r["idx"], 16) or y3 != int(r["expect_mask"], 16) or fl != 0x202):
            bad += 1
            if bad <= 10:
                print("MISMATCH", r["op"], r["dst"][:16], r["idx"][:16], r["mask"][:16],
                      tag, "exp", r["expect"][:32], "got", f"{got:064x}"[:32],
                      "mask_exp", r["expect_mask"][:16], "mask_got", f"{y3:016x}",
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
            "format": "op|dst|idx|mask|mem|expect|expect_mask|flags（dst/idx/mask/expect/expect_mask 256 位、mem 64 字节；flags 恒为 -）",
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
        assert doc["digest"] == f"0x{fnv1a(canonical(rows).encode()):016x}", "digest 不符"
        rebuilt = build_rows()
        assert canonical(rebuilt) == canonical(rows), "行集与生成器不符"
        print(f"verified {len(rows)} rows digest={doc['digest']}")
    if args.host_probe:
        total, bad = host_probe(json.loads(Path(args.host_probe).read_text())["rows"])
        print(f"host-probe checked {total} bad {bad}")
        if bad:
            raise SystemExit(1)


if __name__ == "__main__":
    main()
