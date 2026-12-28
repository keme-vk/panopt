#!/usr/bin/env python3
"""PANOPT AVX-512 opmask 逻辑/测试指令期望值表（0.75.0 起，PANOPT-FVECT20）。

定位与红线（与 float_vectors_avx512_fp_mask.py 一致）：
- 离线工具，不进 Cargo workspace，不被 cargo test 依赖；产物是纯数据 JSON。
- 零外部 Python 依赖（仅标准库）。
- 期望值由独立 Python 位运算语义模型产生，再由 `--host-probe` 在真 CPU 上以
  精确 VEX 编码字节（独立 .s 编写的 mmap 执行器，逐行传 k0..k7 与 EFLAGS）逐行
  核对 k0..k7、EFLAGS 与 64 字节守卫页相邻数据区。

形态族（VEX map=0F，GNU as / 真机标定，见 ADR 0075）：
  * KAND(0x41) / KANDN(0x42) / KOR(0x45) / KXOR(0x47)：三源，VEX.vvvv=k3、
    ModRM.reg=k1(目的)、ModRM.rm=k2；要求 VEX.L=1；
  * KNOT(0x44) / KORTEST(0x98) / KTEST(0x99)：单源/测试，VEX.vvvv 编码 1111b、
    ModRM.reg=k1、ModRM.rm=k2；要求 VEX.L=0；KNOT 写 k1，KTEST/KORTEST
    只写 EFLAGS 的 ZF/CF 而不写 k；
  * 宽度 W/D/Q(16/32/64 位)：W 写 k1 截断到 nbits 并零扩展；k0 是可读写的普通 opmask
    寄存器（Intel SDM 2.5.1.1：仅 EVEX 谓词位 aaa=0 表示“不掩码”，k0 在显式操作数中
    可正常作为源/目的，Init/Host-probe 显式覆盖 k0 读写）；
    KTEST: ZF=(k1&k2)==0、CF=((~k1)&k2)==0；
    KORTEST: ZF=(k1|k2)==0、CF=(k1|k2)==mask。
  * 编码前缀（R=1,X=1,B=0,map=0F）：
    - 三源 W: 2-byte VEX `c5 (0x84 | ((~vvvv&0xf)<<3))`
    - 三源 D: 3-byte VEX `c4 e1 (0x85 | ((~vvvv&0xf)<<3))`
    - 三源 Q: 3-byte VEX `c4 e1 (0x84 | ((~vvvv&0xf)<<3))`
    - 单源 W/D/Q: `c5 f8` / `c4 e1 f9` / `c4 e1 f8`
  * 非法形态（L 错配、pp/W 错配、map≠0F、vvvv≥8、mod≠3、k 寄存器越界、
    冗余 3-byte VEX 等）真机 #UD，解释器显式 Fault + unsupported_opcodes 留痕。

行格式：`op|width|k1|k2|k3|kvals|expect|flags`
- `k1`/`k2`/`k3` 为寄存器编号（0..7，64 位 hex 表示）；`kvals` 为 k0..k7 的 8 个 64 位初值（逗号分隔，k0 可读写）；
  `expect` 为 k1 写回的 64 位结果 hex；
- `width` 为 `W`/`D`/`Q`；`flags` 为 EFLAGS 的 ZF/CF 位掩码（bit6=ZF、bit0=CF，2 位 hex；逻辑/KNOT 恒 00）。

用法：
  python3 differential/float_vectors_avx512_opmask_logic.py --gen differential/float_vectors_avx512_opmask_logic.json
  python3 differential/float_vectors_avx512_opmask_logic.py --verify differential/float_vectors_avx512_opmask_logic.json
  python3 differential/float_vectors_avx512_opmask_logic.py --host-probe differential/float_vectors_avx512_opmask_logic.json
"""

from __future__ import annotations

import argparse
import json
import random
import subprocess
import sys
import tempfile
from pathlib import Path

SCHEMA = "PANOPT-FVECT20"
VERSION = "0.75.0"
FORMAT = "op|width|k1|k2|k3|kvals|expect|flags（k1/k2/k3 为寄存器编号、kvals 为 k0..k7 初值、expect 64 位 hex；width=W/D/Q；flags=ZF/CF 位掩码 hex）"
OPS = ("KAND", "KANDN", "KOR", "KXOR", "KNOT", "KORTEST", "KTEST")
WIDTHS = {"W": 16, "D": 32, "Q": 64}
OPCODE = {"KAND": 0x41, "KANDN": 0x42, "KNOT": 0x44, "KOR": 0x45,
          "KXOR": 0x47, "KORTEST": 0x98, "KTEST": 0x99}
TERNARY = {"KAND", "KANDN", "KOR", "KXOR"}
UNARY = {"KNOT", "KORTEST", "KTEST"}
ROWS_PER_FORM = 32


def fnv1a(data: bytes) -> int:
    h = 0xcbf29ce484222325
    for b in data:
        h ^= b
        h = (h * 0x100000001b3) & 0xffffffffffffffff
    return h


def canonical(rows: list[dict[str, str]]) -> str:
    return "\n".join("|".join(r[k] for k in
                              ("op", "width", "k1", "k2", "k3", "kvals", "expect", "flags"))
                     for r in rows) + "\n"


def encode_row(r: dict[str, str]) -> bytes:
    op = r["op"]
    width = r["width"]
    k1 = int(r["k1"], 16) & 7
    k2 = int(r["k2"], 16) & 7
    k3 = int(r["k3"], 16) & 7
    modrm = 0xc0 | (k1 << 3) | k2
    opcode = OPCODE[op]
    if op in TERNARY:
        f = ((~k3) & 0xf) << 3
        if width == "W":
            pfx = bytes([0xc5, 0x84 | f])
        elif width == "D":
            pfx = bytes([0xc4, 0xe1, 0x85 | f])
        else:
            pfx = bytes([0xc4, 0xe1, 0x84 | f])
    else:
        if width == "W":
            pfx = bytes([0xc5, 0xf8])
        elif width == "D":
            pfx = bytes([0xc4, 0xe1, 0xf9])
        else:
            pfx = bytes([0xc4, 0xe1, 0xf8])
    return pfx + bytes([opcode, modrm])


def ref_eval(op: str, width: str, k1: int, k2: int, k3: int) -> tuple[int, int]:
    """独立 Python 精确位运算语义模型：返回 (k1_new, EFLAGS(ZF|CF))。"""
    mask = (1 << WIDTHS[width]) - 1
    a = k1 & mask
    b = k2 & mask
    c = k3 & mask
    if op == "KAND":
        return (c & b) & mask, 0
    if op == "KANDN":
        return ((~c) & b) & mask, 0
    if op == "KOR":
        return (c | b) & mask, 0
    if op == "KXOR":
        return (c ^ b) & mask, 0
    if op == "KNOT":
        return (~b) & mask, 0
    if op == "KTEST":
        zf = 1 if (a & b) == 0 else 0
        cf = 1 if ((~a & mask) & b) == 0 else 0
        return a, (zf << 6) | cf
    if op == "KORTEST":
        u = a | b
        zf = 1 if u == 0 else 0
        cf = 1 if u == mask else 0
        return a, (zf << 6) | cf
    raise ValueError(op)


EDGE = [
    0, 1, 0xffff, 0x8000, 0x5555, 0xaaaa,
    0xffffffff, 0x80000000, 0x55555555, 0xaaaaaaaa,
    (1 << 64) - 1, 1 << 63, 0x0123456789abcdef, 0xfedcba9876543210,
]


def build_rows() -> list[dict[str, str]]:
    rng = random.Random(20261228)
    rows: list[dict[str, str]] = []
    for op in OPS:
        for width in WIDTHS:
            for i in range(ROWS_PER_FORM):
                # k1/k2/k3 字段为寄存器编号（0..7；k0 是可读写的普通 opmask 寄存器）
                k1 = i % 8
                k2 = (i + 3) % 8
                k3 = (i + 5) % 8
                kregs = [rng.getrandbits(64) for _ in range(8)]
                for j in range(8):
                    # 混合边界值与随机值：覆盖 0/全 1/交替位/单比特/宽截断边界
                    if rng.randrange(3) == 0:
                        kregs[j] = EDGE[rng.randrange(len(EDGE))]
                expect, flags = ref_eval(op, width, kregs[k1], kregs[k2], kregs[k3])
                rows.append({
                    "op": op, "width": width,
                    "k1": f"{k1:016x}", "k2": f"{k2:016x}", "k3": f"{k3:016x}",
                    "kvals": ",".join(f"{v:016x}" for v in kregs),
                    "expect": f"{expect:016x}", "flags": f"{flags:02x}",
                })
    return rows


def parse_kvals(r: dict[str, str]) -> list[int]:
    vals = [int(x, 16) for x in r["kvals"].split(",")]
    assert len(vals) == 8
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
    callq *%rdi
    pushfq
    popq 128(%r12)
    kmovq %k0, 136(%r12)
    kmovq %k1, 144(%r12)
    kmovq %k2, 152(%r12)
    kmovq %k3, 160(%r12)
    kmovq %k4, 168(%r12)
    kmovq %k5, 176(%r12)
    kmovq %k6, 184(%r12)
    kmovq %k7, 192(%r12)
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
        uint8_t state[200];
        for (int i = 0; i < 200; i++) {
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
        for (int i = 0; i < 200; i++) printf("%02x", state[i]);
        printf(" ");
        for (int i = 0; i < 64; i++) printf("%02x", data[i]);
        printf("\n");
        fflush(stdout);
    }
    return 0;
}
"""


def build_probe() -> str:
    d = tempfile.mkdtemp(prefix="fvect20_")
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
        kregs = parse_kvals(r)
        # 预置全部 ALU 状态位（OF/SF/PF/AF/ZF/CF），核对逻辑指令保留、KTEST/KORTEST 清空
        state = bytes(128) + (0x202 | 0x8d5).to_bytes(8, "little")
        state += b"".join(v.to_bytes(8, "little") for v in kregs)
        data = 0x0123456789abcdef.to_bytes(64, "little")
        lines.append(code.hex())
        lines.append((state + data).hex())
    p = subprocess.run([exe], input=("\n".join(lines) + "\n").encode(),
                       capture_output=True, check=True)
    out = p.stdout.decode().splitlines()
    assert len(out) == len(rows), (len(out), len(rows), p.stderr.decode()[:200])
    bad = 0
    for r, line in zip(rows, out):
        parts = line.split()
        tag, raw, data_out = parts[0], bytes.fromhex(parts[1]), bytes.fromhex(parts[2])
        fl = int.from_bytes(raw[128:136], "little")
        kr = [int.from_bytes(raw[136 + 8*i:136 + 8*i + 8], "little") for i in range(8)]
        k1_idx = int(r["k1"], 16)
        kregs = parse_kvals(r)
        expected_kr = list(kregs)
        expected_kr[k1_idx] = int(r["expect"], 16) if r["op"] not in UNARY or r["op"] == "KNOT" else kregs[k1_idx]
        expected_fl = ((0x202 | 0x8d5) if r["op"] not in ("KTEST", "KORTEST")
                       else (0x202 | (int(r["flags"], 16) & 0x41)))
        if (tag != "OK" or kr != expected_kr
                or (fl & 0x8d5) != (expected_fl & 0x8d5)
                or (fl & ~0x8d5) != 0x202
                or data_out != 0x0123456789abcdef.to_bytes(64, "little")):
            bad += 1
            if bad <= 10:
                print("MISMATCH", r["op"], r["width"], tag,
                      "exp", f"{expected_kr[k1_idx]:016x}", "got", f"{kr[k1_idx]:016x}",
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
            kregs = parse_kvals(r)
            expect, flags = ref_eval(r["op"], r["width"],
                                    kregs[int(r["k1"], 16)], kregs[int(r["k2"], 16)],
                                    kregs[int(r["k3"], 16)])
            if expect != int(r["expect"], 16) or flags != int(r["flags"], 16):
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
