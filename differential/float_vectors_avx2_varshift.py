#!/usr/bin/env python3
"""PANOPT AVX2 变量移位期望值表（0.66.0 起，PANOPT-FVECT11）。

定位与红线（与 float_vectors_avx2_perm.py 一致）：
- 离线工具，不进 Cargo workspace，不被 cargo test 依赖；产物是纯数据 JSON。
- 零外部 Python 依赖（仅标准库）。
- 期望值由**独立 Python 语义模型**（逐 lane 位操作）产生，再由 `--host-probe`
  在真 CPU 上以**精确 VEX 编码字节**（独立 .s 编写的 mmap 执行器，逐行传
  256 位初态）逐行比对 256 位结果与 EFLAGS，不一致即失败。
- 编码表由 GNU as 反汇编核对，语义角色逐族按真机黑盒标定（见 ADR 0066）：
  * VEX.256 / VEX.128，map=2（0F38）、pp=66、L=0/1、无 imm8；
    vvvv=data（ymm1/xmm1），rm=count（ymm2/xmm2），dst=ymm0/xmm0。
  * VPSLLVD（0F38 47，W=0）、VPSLLVQ（0F38 47，W=1）。
  * VPSRLVD（0F38 45，W=0）、VPSRLVQ（0F38 45，W=1）。
  * VPSRAVD（0F38 46，W=0；W=1 为非法形态，真机 #UD）。
  * 左移/逻辑右移：count >= lane bits 时结果为 0（不做硬件 count 截断）。
  * 算术右移：等效 count = min(count, lane bits - 1)；正数右移为 0、
    负数右移为全 1（符号位填满）。
  * L=0 写 XMM 并清零 YMM 高 128 位；所有形态均不写 EFLAGS。

行格式：`op|a|b|imm|expect|flags`
- `a`=vvvv（data，256 位十六进制）、`b`=rm（count，256 位十六进制）、
  `expect`=256 位十六进制、`imm` 恒为 `-`、`flags` 恒为 `-`（不写 EFLAGS）。

用法：
  python3 differential/float_vectors_avx2_varshift.py --gen differential/float_vectors_avx2_varshift.json
  python3 differential/float_vectors_avx2_varshift.py --verify differential/float_vectors_avx2_varshift.json
  python3 differential/float_vectors_avx2_varshift.py --host-probe differential/float_vectors_avx2_varshift.json
"""

from __future__ import annotations

import argparse
import json
import random
import subprocess
import sys
import tempfile
from pathlib import Path

SCHEMA = "PANOPT-FVECT11"
VERSION = "0.66.0"

FNV_BASIS = 0xCBF29CE484222325
FNV_PRIME = 0x100000001B3
MASK256 = (1 << 256) - 1

# op 后缀 -> (opcode, W, lane bits)
VARIANT_INFO = {
    "vpsllvd": (0x47, 0, 32),
    "vpsllvq": (0x47, 1, 64),
    "vpsrlvd": (0x45, 0, 32),
    "vpsrlvq": (0x45, 1, 64),
    "vpsravd": (0x46, 0, 32),
}

VARIANTS = [f"{name}_l{l}" for name in VARIANT_INFO for l in (0, 1)]

ROWS_PER_VARIANT = 48


def fnv1a(data: bytes) -> int:
    h = FNV_BASIS
    for b in data:
        h ^= b
        h = (h * FNV_PRIME) & 0xFFFFFFFFFFFFFFFF
    return h


def canonical(rows: list[dict[str, str]]) -> str:
    return "".join(
        "|".join(r[k] for k in ("op", "a", "b", "imm", "expect", "flags")) + "\n"
        for r in rows
    )


# ---------------------------------------------------------------- 编码（GNU as 核对）

def vex3(map_: int, pp: int, l: int, w: int, vvvv: int, r: int, x: int, b: int,
         op: int, modrm: int) -> bytes:
    b1 = ((r ^ 1) << 7) | ((x ^ 1) << 6) | ((b ^ 1) << 5) | map_
    b2 = (w << 7) | ((vvvv ^ 0xF) << 3) | (l << 2) | pp
    return bytes([0xC4, b1, b2, op, modrm])


def encode_row(op: str, l: int) -> bytes:
    """返回精确 VEX3 编码；dst=ymm0/xmm0，vvvv=ymm1/xmm1，rm=ymm2/xmm2。"""
    name = op.rsplit("_l", 1)[0]
    code, w, _ = VARIANT_INFO[name]
    return vex3(2, 1, l, w, 1, 0, 0, 0, code, 0xC2)


# ---------------------------------------------------------------- 独立语义模型

def ref_eval(op: str, a: int, b: int, l: int) -> int:
    """独立 Python 语义模型；返回 256 位期望值。"""
    a &= MASK256
    b &= MASK256
    name = op.rsplit("_l", 1)[0]
    _, _, bits = VARIANT_INFO[name]
    out_bits = 128 if l == 0 else 256
    lane_mask = (1 << bits) - 1
    sign_bit = 1 << (bits - 1)
    out = 0
    for i in range(out_bits // bits):
        d = (a >> (bits * i)) & lane_mask
        c = (b >> (bits * i)) & lane_mask
        if name == "vpsllvd" or name == "vpsllvq":
            v = 0 if c >= bits else ((d << c) & lane_mask)
        elif name == "vpsrlvd" or name == "vpsrlvq":
            v = 0 if c >= bits else (d >> c)
        else:
            # VPSRAVD：等效 count 截断到 bits-1（真机标定）
            sd = d - (1 << bits) if (d & sign_bit) else d
            v = (sd >> min(c, bits - 1)) & lane_mask
        out |= v << (bits * i)
    return out


def build_rows() -> list[dict[str, str]]:
    rng = random.Random(0x6600_0000_66)
    rows: list[dict[str, str]] = []
    for op in VARIANTS:
        l = int(op.rsplit("_l", 1)[1])
        _, _, bits = VARIANT_INFO[op.rsplit("_l", 1)[0]]
        lm = (1 << bits) - 1
        special_counts = [0, 1, 2, bits - 2, bits - 1, bits, bits + 1,
                          bits * 2 - 1, lm - 1, lm, lm >> 1, (lm >> 1) + 1]
        special_data = [0, lm, 1, lm >> 1, (lm >> 1) + 1, 0x80000000 & lm,
                        0x7FFFFFFF & lm, 0xAAAAAAAA & lm, 0x55555555 & lm]
        for i in range(ROWS_PER_VARIANT):
            if i == 0:
                a = rng.getrandbits(256)
                b = 0
            elif i == 1:
                a = 0
                b = MASK256
            elif i == 2:
                a = MASK256
                b = MASK256
            elif i == 3:
                a = MASK256
                b = 0
            elif i < 20:
                # 定向覆盖 count 边界（每 lane 独立选特殊 count，data 混合特殊/随机）
                a = rng.getrandbits(256) if i % 2 else 0
                for shift in range(0, (128 if l == 0 else 256), bits):
                    if rng.randrange(3):
                        a |= special_data[rng.randrange(len(special_data))] << shift
                    b |= special_counts[rng.randrange(len(special_counts))] << shift
            else:
                a = rng.getrandbits(256)
                b = rng.getrandbits(256)
                # 一半样本混入边界 count，保证覆盖饱和度与算术右移折顶
                if i % 2 == 0:
                    for shift in range(0, (128 if l == 0 else 256), bits):
                        if rng.randrange(2):
                            b = (b & ~(lm << shift)) | (special_counts[rng.randrange(len(special_counts))] << shift)
            expect = ref_eval(op, a, b, l)
            rows.append({
                "op": op,
                "a": f"{a:064x}",
                "b": f"{b:064x}",
                "imm": "-",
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
    movq %rdx, %rax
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
    d = tempfile.mkdtemp(prefix="fvect11_")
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
        a = int(r["a"], 16)
        b = int(r["b"], 16)
        code = encode_row(op, l)
        y0 = 0xDEADBEEF5A5A5A5A_5A5A5A5A5A5A5A5A_5A5A5A5A5A5A5A5A_5A5A5A5A5A5A5A5A
        state = b"".join(v.to_bytes(32, "little") for v in (y0, a, b, 0)) + (0x202).to_bytes(8, "little")
        lines.append(code.hex())
        lines.append((state + b"\x00" * 64).hex())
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
        y1 = int.from_bytes(raw[32:64], "little")
        y2 = int.from_bytes(raw[64:96], "little")
        fl = int.from_bytes(raw[128:136], "little")
        if (tag != "OK" or got != int(r["expect"], 16)
                or y1 != int(r["a"], 16) or y2 != int(r["b"], 16) or fl != 0x202):
            bad += 1
            if bad <= 10:
                print("MISMATCH", r["op"], r["a"][:16], r["b"][:16],
                      tag, "exp", r["expect"][:32], "got", f"{got:064x}"[:32],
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
            "format": "op|a|b|imm|expect|flags（256 位十六进制；a=vvvv=data、b=rm=count；imm/flags 恒为 -）",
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
