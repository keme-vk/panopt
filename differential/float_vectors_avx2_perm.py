#!/usr/bin/env python3
"""PANOPT AVX2 256 位整数洗牌/广播/混合期望值表（0.65.0 起，PANOPT-FVECT10）。

定位与红线（与 float_vectors_avx_perm.py 一致）：
- 离线工具，不进 Cargo workspace，不被 cargo test 依赖；产物是纯数据 JSON。
- 零外部 Python 依赖（仅标准库）。
- 期望值由**独立 Python 语义模型**（逐 lane 位操作）产生，再由 `--host-probe`
  在真 CPU 上以**精确 VEX 编码字节**（独立 .s 编写的 mmap 执行器，逐行传
  256 位初态 + 64 字节内存源）逐行比对 256 位结果与 EFLAGS，不一致即失败。
- 编码表由 GNU as 反汇编核对，语义角色逐族按真机黑盒标定（见 ADR 0065）：
  * VPERMD（0F38 36，L=1、W=0）：data=rm、idx=vvvv，每 lane 取 idx&7。
  * VPERMQ（0F3A 00，L=1、vvvv=0、W 任意）：源=rm 全 256 位 4 个 qword；
    低半用 imm[3:0]、高半用 imm[7:4]，半内 qword0 取 sel=imm[1:0]、
    qword1 取 sel=imm[3:2]。
  * VPERM2I128（0F3A 46，L=1、W=0）：[vvvv.lo,vvvv.hi,rm.lo,rm.hi]，
    lo=imm[3]?0:表[imm[1:0]]，hi=imm[7]?0:表[imm[5:4]]，imm[2]/[6] 忽略。
  * VPBLENDD（0F3A 02，L=0/1、W=0）：lane i 取 rm 当 imm8[i]=1，否则 vvvv；
    低半用 imm[3:0]，高半用 imm[7:4]。
  * VPBROADCASTB/W/D/Q（0F38 78/79/58/59，L=0/1、W=0、vvvv=0）：
    取 rm 低 8/16/32/64 位或等宽内存源广播；L=0 写 XMM 清高 128。
  * VBROADCASTI128（0F38 5A，L=1、W=0、vvvv=0、仅内存源 m128）：
    低 128 位复制到高 128 位。

行格式：`op|a|b|imm|expect|flags`
- `a`=vvvv（256 位十六进制）、`b`=rm 或内存源（256 位十六进制）、
  `expect`=256 位十六进制、`imm`=2 位十六进制、`flags` 恒为 `-`（不写 EFLAGS）。

用法：
  python3 differential/float_vectors_avx2_perm.py --gen differential/float_vectors_avx2_perm.json
  python3 differential/float_vectors_avx2_perm.py --verify differential/float_vectors_avx2_perm.json
  python3 differential/float_vectors_avx2_perm.py --host-probe differential/float_vectors_avx2_perm.json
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

SCHEMA = "PANOPT-FVECT10"
VERSION = "0.65.0"

FNV_BASIS = 0xCBF29CE484222325
FNV_PRIME = 0x100000001B3
MASK128 = (1 << 128) - 1
MASK256 = (1 << 256) - 1

BROADCAST_OPS = {
    "vpbroadcastb_reg": (0x78, 8),
    "vpbroadcastb_mem": (0x78, 8),
    "vpbroadcastw_reg": (0x79, 16),
    "vpbroadcastw_mem": (0x79, 16),
    "vpbroadcastd_reg": (0x58, 32),
    "vpbroadcastd_mem": (0x58, 32),
    "vpbroadcastq_reg": (0x59, 64),
    "vpbroadcastq_mem": (0x59, 64),
    "vbroadcasti128_mem": (0x5A, 128),
}

# 每个 (op, l) 变体的行数
ROWS_PER_VARIANT = 24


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
         op: int, modrm: int, imm: int | None = None) -> bytes:
    b1 = ((r ^ 1) << 7) | ((x ^ 1) << 6) | ((b ^ 1) << 5) | map_
    b2 = (w << 7) | ((vvvv ^ 0xF) << 3) | (l << 2) | pp
    out = bytes([0xC4, b1, b2, op, modrm])
    return out if imm is None else out + bytes([imm])


def encode_row(op: str, l: int, imm: int) -> tuple[bytes, int | None]:
    """返回 (精确编码, 内存源字节数或 None)。dst=ymm0/xmm0，rm=ymm2 或 [rax]。"""
    if op == "vpermd_l1":
        return vex3(2, 1, 1, 0, 1, 0, 0, 0, 0x36, 0xC2), None
    if op == "vpermq_l1":
        return vex3(3, 1, 1, 1, 0, 0, 0, 0, 0x00, 0xC2, imm), None
    if op == "vperm2i128_l1":
        return vex3(3, 1, 1, 0, 1, 0, 0, 0, 0x46, 0xC2, imm), None
    if op.startswith("vpblendd_l"):
        return vex3(3, 1, l, 0, 1, 0, 0, 0, 0x02, 0xC2, imm), None
    if op.startswith("vbroadcasti128_mem_"):
        return vex3(2, 1, 1, 0, 0, 0, 0, 0, 0x5A, 0x00), 16
    for base, (code, width) in BROADCAST_OPS.items():
        if base == "vbroadcasti128_mem":
            continue
        if op == f"{base}_l{l}":
            modrm = 0x00 if base.endswith("_mem") else 0xC2
            return vex3(2, 1, l, 0, 0, 0, 0, 0, code, modrm), (width // 8 if base.endswith("_mem") else None)
    raise ValueError(f"未知 op: {op}")


# ---------------------------------------------------------------- 独立语义模型

def half(v: int, h: int) -> int:
    return (v >> (128 * h)) & MASK128


def join(lo: int, hi: int) -> int:
    return (lo & MASK128) | ((hi & MASK128) << 128)


def pack_lanes(ls: list[int], w: int) -> int:
    out = 0
    mask = (1 << w) - 1
    for i, v in enumerate(ls):
        out |= (v & mask) << (w * i)
    return out


def lanes(v: int, w: int) -> list[int]:
    mask = (1 << w) - 1
    return [(v >> (w * i)) & mask for i in range(256 // w)]


def ref_eval(op: str, a: int, b: int, imm: int, l: int) -> int:
    """独立 Python 语义模型；返回 256 位期望值。"""
    a &= MASK256
    b &= MASK256
    if op == "vpermd_l1":
        # data=rm(b)，idx=vvvv(a)，每 lane 取 idx&7
        return pack_lanes([(b >> (32 * ((a >> (32 * i)) & 7))) & 0xFFFFFFFF for i in range(8)], 32)
    if op == "vpermq_l1":
        out = 0
        for h in (0, 1):
            im = (imm >> (4 * h)) & 0xF
            q0 = (b >> (64 * (im & 3))) & 0xFFFFFFFFFFFFFFFF
            q1 = (b >> (64 * ((im >> 2) & 3))) & 0xFFFFFFFFFFFFFFFF
            out |= (q0 | (q1 << 64)) << (128 * h)
        return out
    if op == "vperm2i128_l1":
        table = [half(a, 0), half(a, 1), half(b, 0), half(b, 1)]
        lo = 0 if (imm & 0x08) else table[imm & 3]
        hi = 0 if (imm & 0x80) else table[(imm >> 4) & 3]
        return join(lo, hi)
    if op.startswith("vpblendd_l"):
        out = 0
        for h in (0, 1 if l == 1 else -1):
            if h < 0:
                break
            im = (imm >> (4 * h)) & 0xF
            av = half(a, h)
            bv = half(b, h)
            out |= pack_lanes(
                [((bv >> (32 * i)) & 0xFFFFFFFF) if (im >> i) & 1 else ((av >> (32 * i)) & 0xFFFFFFFF)
                 for i in range(4)],
                32,
            ) << (128 * h)
        return out
    if op.startswith("vbroadcasti128_mem_"):
        return join(b & MASK128, b & MASK128)
    for base, (_, width) in BROADCAST_OPS.items():
        if base == "vbroadcasti128_mem":
            continue
        if op == f"{base}_l{l}":
            mask = (1 << width) - 1
            word = b & mask
            count = (128 if l == 0 else 256) // width
            return pack_lanes([word] * count, width)
    raise ValueError(f"未知 op: {op}")


VARIANTS = (
    ["vpermd_l1", "vpermq_l1", "vperm2i128_l1", "vpblendd_l0", "vpblendd_l1"]
    + [f"{base}_l{l}" for base in BROADCAST_OPS for l in (0, 1)]
)


def build_rows() -> list[dict[str, str]]:
    rng = random.Random(0x6500_0000_65)
    rows: list[dict[str, str]] = []
    for op in VARIANTS:
        l = int(op.rsplit("_l", 1)[1])
        for i in range(ROWS_PER_VARIANT):
            if i == 0:
                a = rng.getrandbits(256)
                b = 0
                imm = 0
            elif i == 1:
                a = 0
                b = MASK256
                imm = 0xFF
            elif i == 2:
                a = rng.getrandbits(256)
                b = rng.getrandbits(256)
                imm = 0x5A
            elif i == 3:
                a = MASK256
                b = rng.getrandbits(256)
                imm = 0xA5
            else:
                a = rng.getrandbits(256)
                b = rng.getrandbits(256)
                imm = rng.getrandbits(8)
            # 广播与 VPERMQ 的 vvvv 必须为 0
            if op != "vpermd_l1" and op != "vperm2i128_l1" and not op.startswith("vpblendd_l"):
                a = 0
            expect = ref_eval(op, a, b, imm, l)
            rows.append({
                "op": op,
                "a": f"{a:064x}",
                "b": f"{b:064x}",
                "imm": f"{imm:02x}",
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
    d = tempfile.mkdtemp(prefix="fvect10_")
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
        imm = int(r["imm"], 16)
        code, mlen = encode_row(op, l, imm)
        y0, y1, y2, y3 = 0xDEADBEEF5A5A5A5A_5A5A5A5A5A5A5A5A_5A5A5A5A5A5A5A5A_5A5A5A5A5A5A5A5A, a, b, 0
        state = b"".join(v.to_bytes(32, "little") for v in (y0, y1, y2, y3)) + (0x202).to_bytes(8, "little")
        if mlen is not None:
            data = (b & ((1 << (8 * mlen)) - 1)).to_bytes(mlen, "little").ljust(64, b"\x00")
        else:
            data = b"\x00" * 64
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
        fl = int.from_bytes(raw[128:136], "little")
        if tag != "OK" or got != int(r["expect"], 16) or fl != 0x202:
            bad += 1
            if bad <= 10:
                print("MISMATCH", r["op"], r["a"][:16], r["b"][:16], r["imm"],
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
            "format": "op|a|b|imm|expect|flags（256 位十六进制；a=vvvv、b=rm 或内存源；flags 恒为 -）",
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
