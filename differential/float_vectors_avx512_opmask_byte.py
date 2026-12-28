#!/usr/bin/env python3
"""PANOPT AVX-512BW 字节 opmask 形态期望值表（0.77.0 起，PANOPT-FVECT22）。

定位与红线（与 float_vectors_avx512_opmask_arith.py 一致）：
- 离线工具，不进 Cargo workspace，不被 cargo test 依赖；产物是纯数据 JSON。
- 零外部 Python 依赖（仅标准库）。
- 期望值由独立 Python 精确位运算语义模型产生，再由 `--host-probe` 在真 CPU 上以
  精确 VEX 编码字节（独立 .s 编写的 mmap 执行器，逐行传 k0..k7、GPR rax/rbx/rcx/rdx、
  EFLAGS 与 64 字节守卫页相邻数据区）逐行核对 k0..k7、GPR、内存与 EFLAGS。

形态族（GNU as / AMD EPYC 9K65 真机核准，见 ADR 0077）：
  * 三源逻辑/加 `KANDB(0x41)`/`KANDNB(0x42)`/`KORB(0x45)`/`KXORB(0x47)`/`KADDB(0x4A)`：
    map=0F、`L=1`、`pp=1(66)`、`W=0`、`VEX.vvvv=k2`、`ModRM.reg=k1(dst)`、`ModRM.rm=k3`：
    `c5 (0x85 | ((~k2&0xf)<<3)) op /r`；均 8 位运算、结果零扩展、不写 EFLAGS。
  * 单源/测试 `KNOTB(0x44)`/`KTESTB(0x99)`/`KORTESTB(0x98)`：
    map=0F、`L=0`、`pp=1(66)`、`W=0`、`vvvv=1111b`、`ModRM.reg=k1`、`ModRM.rm=k2`：
    `c5 f9 op /r`；`KNOTB` 写 `k1=(~k2)&0xff`；`KTESTB`/`KORTESTB` 不写 k，
    清空全部 ALU 状态位后按 8 位结果写 ZF/CF。
  * 移位 `KSHIFTLB(0x32)`/`KSHIFTRB(0x30)`：
    map=0F3A、`pp=1(0F)`、`L=0`、`W=0`、`vvvv=1111b`、`ModRM.reg=k1`、`ModRM.rm=k2` + imm8：
    `c4 e3 79 op /r imm8`；imm8 ≥ 8 → 0；不写 EFLAGS。
  * `KMOVB(0x90/0x91/0x92/0x93)`：map=0F、`L=0`、`pp=1(66)`、`W=0`、`vvvv=1111b`：
    `KMOVB_KK`  `c5 f9 90 mod=3`：`k1 ← k2 & 0xff`；
    `KMOVB_M2K` `c5 f9 90 [rsi]`：`k1 ← byte[mem]`（零扩展）；
    `KMOVB_K2M` `c5 f9 91 [rsi]`：`byte[mem] ← k1 & 0xff`；
    `KMOVB_G2K` `c5 f9 92 mod=3`：`k1 ← GPR32 & 0xff`；
    `KMOVB_K2G` `c5 f9 93 mod=3`：`GPR32 ← k2 & 0xff`（零扩展到 64 位）。
  * `k0` 可读写；全族不写 EFLAGS（除 `KTESTB`/`KORTESTB` 清空 ALU 位后写 ZF/CF）。

行格式：`op|width|dst|src|imm|kvals|gprs|mem|expect_k|expect_gpr|expect_mem|flags`
- `dst`/`src` 为寄存器编号（k0..k7 或 GPR 索引 0..3 = rax/rbx/rcx/rdx）；
- `kvals` 为 k0..k7 的 8 个 64 位初值，`gprs` 为 rax/rbx/rcx/rdx 的 4 个 64 位初值；
- `mem` 为 8 字节内存初值；`expect_k`/`expect_gpr`/`expect_mem` 为全量期望值；
- `flags` 为期望 ALU 状态位（0x8d5 掩码）：保持时为 `8d5`；KTESTB/KORTESTB 为
  `41`/`40`/`01`/`00`（且非 ALU 位 0x202 保持）。

用法：
  python3 differential/float_vectors_avx512_opmask_byte.py --gen differential/float_vectors_avx512_opmask_byte.json
  python3 differential/float_vectors_avx512_opmask_byte.py --verify differential/float_vectors_avx512_opmask_byte.json
  python3 differential/float_vectors_avx512_opmask_byte.py --host-probe differential/float_vectors_avx512_opmask_byte.json
"""

from __future__ import annotations

import argparse
import json
import random
import subprocess
import sys
import tempfile
from pathlib import Path

SCHEMA = "PANOPT-FVECT22"
VERSION = "0.77.0"
FORMAT = ("op|width|dst|src|imm|kvals|gprs|mem|expect_k|expect_gpr|expect_mem|flags"
          "（kvals 8×64 位、gprs 4×64 位、mem/expect_mem 8 字节、flags 为 0x8d5 掩码期望）")
TER_NARY = ("KANDB", "KANDNB", "KORB", "KXORB", "KADDB")
UNARY = ("KNOTB", "KTESTB", "KORTESTB")
SHIFTS = ("KSHIFTLB", "KSHIFTRB")
KMOVS = ("KMOVB_KK", "KMOVB_M2K", "KMOVB_K2M", "KMOVB_G2K", "KMOVB_K2G")
FORMS = TER_NARY + UNARY + SHIFTS + KMOVS
TER_OPCODE = {"KANDB": 0x41, "KANDNB": 0x42, "KORB": 0x45, "KXORB": 0x47, "KADDB": 0x4A}
UNARY_OPCODE = {"KNOTB": 0x44, "KORTESTB": 0x98, "KTESTB": 0x99}
SHIFT_OPCODE = {"KSHIFTRB": 0x30, "KSHIFTLB": 0x32}
# 执行器保存 GPR 顺序：rax, rbx, rcx, rdx；ModRM.rm/reg 编码为 rax=0, rcx=1, rdx=2, rbx=3
GPR_ENC = (0, 3, 1, 2)
ROWS_PER_FORM = 40


def fnv1a(data: bytes) -> int:
    h = 0xcbf29ce484222325
    for b in data:
        h ^= b
        h = (h * 0x100000001b3) & 0xffffffffffffffff
    return h


def canonical(rows: list[dict[str, str]]) -> str:
    return "\n".join("|".join(r[k] for k in
                              ("op", "width", "dst", "src", "imm", "kvals", "gprs",
                               "mem", "expect_k", "expect_gpr", "expect_mem", "flags"))
                     for r in rows) + "\n"


def encode_row(r: dict[str, str]) -> bytes:
    op = r["op"]
    dst = int(r["dst"], 16) & 7
    src = int(r["src"], 16) & 7
    imm = int(r["imm"], 16) & 0xff
    pfx2 = lambda f, L, pp: bytes([0xc5, 0x80 | (f << 3) | (L << 2) | pp])
    if op in TER_NARY:
        # dst=k1, src=k2(vvvv), 第三源 k3 由 kvals 中固定序号给出（见 build_rows）
        return pfx2((~src) & 0xf, 1, 1) + bytes([TER_OPCODE[op], 0xc0 | (dst << 3) | 3])
    if op in UNARY:
        return pfx2(15, 0, 1) + bytes([UNARY_OPCODE[op], 0xc0 | (dst << 3) | src])
    if op in SHIFTS:
        return bytes([0xc4, 0xe3, 0x79, SHIFT_OPCODE[op], 0xc0 | (dst << 3) | src, imm])
    if op == "KMOVB_KK":
        return pfx2(15, 0, 1) + bytes([0x90, 0xc0 | (dst << 3) | src])
    if op == "KMOVB_M2K":
        return pfx2(15, 0, 1) + bytes([0x90, 0x06 | (dst << 3)])
    if op == "KMOVB_K2M":
        return pfx2(15, 0, 1) + bytes([0x91, 0x06 | (dst << 3)])
    if op == "KMOVB_G2K":
        return pfx2(15, 0, 1) + bytes([0x92, 0xc0 | (dst << 3) | GPR_ENC[src]])
    if op == "KMOVB_K2G":
        return pfx2(15, 0, 1) + bytes([0x93, 0xc0 | (GPR_ENC[dst] << 3) | src])
    raise ValueError(op)


def ref_eval(r: dict[str, str], kregs: list[int], gprs: list[int],
             mem: int) -> tuple[list[int], list[int], int, int]:
    """独立 Python 精确字节位运算模型：返回 (k_after, gpr_after, mem_after, alu_flags)。"""
    op = r["op"]
    dst = int(r["dst"], 16) & 7
    src = int(r["src"], 16) & 7
    imm = int(r["imm"], 16) & 0xff
    k = list(kregs)
    g = list(gprs)
    m = mem
    flags = 0x8d5
    if op in TER_NARY:
        a = k[src] & 0xff
        b = k[3] & 0xff
        val = {"KANDB": a & b, "KANDNB": (~a) & b & 0xff,
               "KORB": a | b, "KXORB": a ^ b, "KADDB": a + b}[op] & 0xff
        k[dst] = val
    elif op == "KNOTB":
        k[dst] = (~k[src]) & 0xff
    elif op in ("KTESTB", "KORTESTB"):
        a, b = k[dst] & 0xff, k[src] & 0xff
        flags = 0
        if op == "KTESTB":
            if (a & b) == 0:
                flags |= 0x40
            if ((~a) & b & 0xff) == 0:
                flags |= 0x01
        else:
            u = (a | b) & 0xff
            if u == 0:
                flags |= 0x40
            if u == 0xff:
                flags |= 0x01
    elif op == "KSHIFTLB":
        a = k[src] & 0xff
        k[dst] = ((a << imm) & 0xff) if imm < 8 else 0
    elif op == "KSHIFTRB":
        a = k[src] & 0xff
        k[dst] = (a >> imm) & 0xff if imm < 8 else 0
    elif op == "KMOVB_KK":
        k[dst] = k[src] & 0xff
    elif op == "KMOVB_M2K":
        k[dst] = m & 0xff
    elif op == "KMOVB_K2M":
        m = (m & ~0xff) | (k[dst] & 0xff)
    elif op == "KMOVB_G2K":
        k[dst] = g[src] & 0xff
    elif op == "KMOVB_K2G":
        g[dst] = k[src] & 0xff
    else:
        raise ValueError(op)
    return k, g, m, flags


EDGE_K = (0, 1, 0x55, 0xaa, 0x80, 0xff, 0x1234, 0x00ff00ff,
          0xdead_beef, 0x0123_4567_89ab_cdef, (1 << 64) - 1)
EDGE_G = (0, 0xff, 0x1234, 0xdead_beef, 0x0123_4567_89ab_cdef,
          0x0000_0000_0000_00ff, (1 << 64) - 1)
IMMS = (0, 1, 2, 3, 4, 7, 8, 9, 15, 63, 128, 255)


def build_rows() -> list[dict[str, str]]:
    rng = random.Random(20261229)
    rows: list[dict[str, str]] = []
    for op in FORMS:
        for i in range(ROWS_PER_FORM):
            dst = i % 8 if op not in ("KMOVB_G2K", "KMOVB_K2G") else i % 4
            src = (i + 1) % 8 if op not in ("KMOVB_G2K", "KMOVB_K2G") else (i + 1) % 4
            kregs = [rng.getrandbits(64) for _ in range(8)]
            for j in range(8):
                if rng.randrange(3) == 0:
                    kregs[j] = EDGE_K[rng.randrange(len(EDGE_K))]
            gprs = [rng.getrandbits(64) for _ in range(4)]
            for j in range(4):
                if rng.randrange(3) == 0:
                    gprs[j] = EDGE_G[rng.randrange(len(EDGE_G))]
            mem = rng.getrandbits(64) if rng.randrange(3) else EDGE_G[rng.randrange(len(EDGE_G))]
            imm = IMMS[i % len(IMMS)] if op in SHIFTS else 0
            r = {
                "op": op, "width": "B",
                "dst": f"{dst:016x}", "src": f"{src:016x}", "imm": f"{imm:02x}",
                "kvals": ",".join(f"{v:016x}" for v in kregs),
                "gprs": ",".join(f"{v:016x}" for v in gprs),
                "mem": f"{mem:016x}",
            }
            ek, eg, em, fl = ref_eval(r, kregs, gprs, mem)
            r["expect_k"] = ",".join(f"{v:016x}" for v in ek)
            r["expect_gpr"] = ",".join(f"{v:016x}" for v in eg)
            r["expect_mem"] = f"{em:016x}"
            r["flags"] = f"{fl:02x}"
            rows.append(r)
    return rows


def parse_list(s: str, n: int) -> list[int]:
    vals = [int(x, 16) for x in s.split(",")]
    assert len(vals) == n
    return vals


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
    kmovq 136(%r12), %k0
    kmovq 144(%r12), %k1
    kmovq 152(%r12), %k2
    kmovq 160(%r12), %k3
    kmovq 168(%r12), %k4
    kmovq 176(%r12), %k5
    kmovq 184(%r12), %k6
    kmovq 192(%r12), %k7
    pushq 128(%r12)
    popfq
    movq 208(%r12), %rbx
    movq 216(%r12), %rcx
    movq 224(%r12), %rdx
    movq 200(%r12), %rax
    callq *%rdi
    pushfq
    popq 128(%r12)
    movq %rbx, 208(%r12)
    movq %rcx, 216(%r12)
    movq %rdx, 224(%r12)
    movq %rax, 200(%r12)
    kmovq %k0, %rax
    movq %rax, 136(%r12)
    kmovq %k1, %rax
    movq %rax, 144(%r12)
    kmovq %k2, %rax
    movq %rax, 152(%r12)
    kmovq %k3, %rax
    movq %rax, 160(%r12)
    kmovq %k4, %rax
    movq %rax, 168(%r12)
    kmovq %k5, %rax
    movq %rax, 176(%r12)
    kmovq %k6, %rax
    movq %rax, 184(%r12)
    kmovq %k7, %rax
    movq %rax, 192(%r12)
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
extern void run_code(void *code, uint8_t *state, uint8_t *data);
static sigjmp_buf jb;
static void onill(int s) { (void)s; siglongjmp(jb, 1); }
static void onsegv(int s) { (void)s; siglongjmp(jb, 2); }
int main(void) {
    signal(SIGILL, onill);
    signal(SIGSEGV, onsegv);
    unsigned char *mem = mmap(NULL, 4096, PROT_READ|PROT_WRITE|PROT_EXEC,
                              MAP_PRIVATE|MAP_ANONYMOUS, -1, 0);
    if (mem == MAP_FAILED) return 2;
    uint8_t *arena = mmap(NULL, 8192, PROT_READ|PROT_WRITE,
                          MAP_PRIVATE|MAP_ANONYMOUS, -1, 0);
    if (arena == MAP_FAILED) return 3;
    if (mprotect(arena + 4096, 4096, PROT_NONE) != 0) return 3;
    uint8_t *data = arena + 4096 - 64;
    char line[2048];
    while (fgets(line, sizeof(line), stdin)) {
        size_t n = 0;
        for (char *p = line; *p && *p != '\n'; p += 2) {
            unsigned v;
            if (sscanf(p, "%2x", &v) != 1) return 4;
            mem[n++] = (unsigned char)v;
        }
        mem[n] = 0xC3;
        uint8_t state[232];
        for (int i = 0; i < 232; i++) {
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
        for (int i = 0; i < 232; i++) printf("%02x", state[i]);
        printf(" ");
        for (int i = 0; i < 64; i++) printf("%02x", data[i]);
        printf("\n");
        fflush(stdout);
    }
    return 0;
}
"""


def build_probe() -> str:
    d = tempfile.mkdtemp(prefix="fvect22_")
    s_path, c_path = Path(d) / "runner.S", Path(d) / "probe.c"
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
        kregs = parse_list(r["kvals"], 8)
        gprs = parse_list(r["gprs"], 4)
        mem = int(r["mem"], 16)
        state = (bytes(128) + (0x202 | 0x8d5).to_bytes(8, "little")
                 + b"".join(v.to_bytes(8, "little") for v in kregs)
                 + b"".join(v.to_bytes(8, "little") for v in gprs))
        # 64 字节数据区：相邻守卫页，逐字节核对除低 8 字节之外的全部字节
        data = bytearray(0x0123456789abcdef.to_bytes(8, "little") * 8)
        data[:8] = mem.to_bytes(8, "little")
        lines.append(encode_row(r).hex())
        lines.append((state + bytes(data)).hex())
    p = subprocess.run([exe], input=("\n".join(lines) + "\n").encode(),
                       capture_output=True, check=True)
    out = p.stdout.decode().splitlines()
    assert len(out) == len(rows), (len(out), len(rows), p.stderr.decode()[:200])
    bad = 0
    for r, line in zip(rows, out):
        parts = line.split()
        tag, raw, data_out = parts[0], bytes.fromhex(parts[1]), bytes.fromhex(parts[2])
        fl = int.from_bytes(raw[128:136], "little")
        kr = [int.from_bytes(raw[136 + 8*i:144 + 8*i], "little") for i in range(8)]
        gr = [int.from_bytes(raw[200 + 8*i:208 + 8*i], "little") for i in range(4)]
        mem_out = int.from_bytes(data_out[:8], "little")
        want_k = parse_list(r["expect_k"], 8)
        want_g = parse_list(r["expect_gpr"], 4)
        want_m = int(r["expect_mem"], 16)
        want_data = bytearray(0x0123456789abcdef.to_bytes(8, "little") * 8)
        want_data[:8] = want_m.to_bytes(8, "little")
        if (tag != "OK" or kr != want_k or gr != want_g or mem_out != want_m
                or (fl & 0x8d5) != int(r["flags"], 16) or (fl & ~0x8d5) != 0x202
                or data_out != bytes(want_data)):
            bad += 1
            if bad <= 10:
                print("MISMATCH", r["op"], tag, "fl", f"{fl:x}",
                      "k", kr, "want_k", want_k, file=sys.stderr)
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
            "format": FORMAT,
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
            ek, eg, em, fl = ref_eval(r, parse_list(r["kvals"], 8),
                                      parse_list(r["gprs"], 4), int(r["mem"], 16))
            if (ek != parse_list(r["expect_k"], 8) or eg != parse_list(r["expect_gpr"], 4)
                    or em != int(r["expect_mem"], 16) or fl != int(r["flags"], 16)):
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
