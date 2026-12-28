#!/usr/bin/env python3
"""PANOPT AVX-512 opmask 加/交错/移位指令期望值表（0.76.0 起，PANOPT-FVECT21）。

定位与红线（与 float_vectors_avx512_opmask_logic.py 一致）：
- 离线工具，不进 Cargo workspace，不被 cargo test 依赖；产物是纯数据 JSON。
- 零外部 Python 依赖（仅标准库）。
- 期望值由独立 Python 精确位运算语义模型产生，再由 `--host-probe` 在真 CPU 上以
  精确 VEX 编码字节（独立 .s 编写的 mmap 执行器，逐行传 k0..k7 与 EFLAGS）逐行
  核对 k0..k7、EFLAGS 与 64 字节守卫页相邻数据区。

形态族（GNU as / 真机核准，见 ADR 0076）：
  * KADD(0x4A, map=0F, L=1)：三源加法，`VEX.vvvv=k2`、`ModRM.reg=k1(dst)`、
    `ModRM.rm=k3`，宽度 W/D/Q(16/32/64 位)：
    - W: `c5 (0x84 | ((~k2&0xf)<<3))`（pp=0, W=0）
    - D: `c4 e1 (0x85 | ((~k2&0xf)<<3))`（pp=1, W=1）
    - Q: `c4 e1 (0x84 | ((~k2&0xf)<<3))`（pp=0, W=1）
  * KUNPCK(0x4B, map=0F, L=1)：三源交错，同 KADD 源/目的约定，宽度 BW/WD/DQ：
    - BW(8→16): `c5 (0x8d | f)`（pp=1, W=0），结果 `(k2&0xff)<<8 | (k3&0xff)`
    - WD(16→32): `c5 (0x8c | f)`（pp=0, W=0），结果 `(k2&0xffff)<<16 | (k3&0xffff)`
    - DQ(32→64): `c4 e1 (0x84 | f)`（pp=0, W=1），结果 `(k2&0xffffffff)<<32 | (k3&0xffffffff)`
  * KSHIFTR(0x30/0x31) / KSHIFTL(0x32/0x33)，map=0F3A, pp=1(0F), L=0,
    `VEX.vvvv` 编码 1111b（无第一源），`ModRM.reg=k1(dst)`、`ModRM.rm=k2` + imm8：
    - W: 0x30/0x32, W=1（16 位；W=0 为真机 8 位超子集别名，非规范形态拒绝）；
      D: 0x31/0x33, W=0（32 位）；Q: 0x31/0x33, W=1（64 位）；
    - 移位量 imm8 >= 位宽 → 结果 0；超过位宽的高位截断并零扩展。
  * 全部 12 个形态均 `k0` 可读写（Intel SDM 2.5.1.1），且**完全不改 EFLAGS**
    （真机预置 `0x202|0x8d5` 全 ALU 状态位保持）。

行格式：`op|width|k1|k2|k3|imm|kvals|expect|flags`
- `k1`/`k2`/`k3` 为寄存器编号（0..7，64 位 hex）；`imm` 为移位量（2 位 hex，
  KADD/KUNPCK 恒 00）；`kvals` 为 k0..k7 的 8 个 64 位初值；`expect` 为 k1 写回结果；
- `width` 为 `W`/`D`/`Q`（KADD、KSHIFTL/R）或 `BW`/`WD`/`DQ`（KUNPCK）；
- `flags` 恒 `00`（EFLAGS 保持，不写 ZF/CF）。

用法：
  python3 differential/float_vectors_avx512_opmask_arith.py --gen differential/float_vectors_avx512_opmask_arith.json
  python3 differential/float_vectors_avx512_opmask_arith.py --verify differential/float_vectors_avx512_opmask_arith.json
  python3 differential/float_vectors_avx512_opmask_arith.py --host-probe differential/float_vectors_avx512_opmask_arith.json
"""

from __future__ import annotations

import argparse
import json
import random
import subprocess
import sys
import tempfile
from pathlib import Path

SCHEMA = "PANOPT-FVECT21"
VERSION = "0.76.0"
FORMAT = ("op|width|k1|k2|k3|imm|kvals|expect|flags（k1/k2/k3/imm 为寄存器编号与移位量、"
          "kvals 为 k0..k7 初值、expect 64 位 hex；width=W/D/Q 或 BW/WD/DQ；flags 恒 00）")
FORMS = (
    ("KADD", "W"), ("KADD", "D"), ("KADD", "Q"),
    ("KUNPCK", "BW"), ("KUNPCK", "WD"), ("KUNPCK", "DQ"),
    ("KSHIFTL", "W"), ("KSHIFTL", "D"), ("KSHIFTL", "Q"),
    ("KSHIFTR", "W"), ("KSHIFTR", "D"), ("KSHIFTR", "Q"),
)
WIDTHS = {"W": 16, "D": 32, "Q": 64, "BW": 16, "WD": 32, "DQ": 64}
SHIFT_OPCODE = {"KSHIFTL": {"W": 0x32, "D": 0x33, "Q": 0x33},
                "KSHIFTR": {"W": 0x30, "D": 0x31, "Q": 0x31}}
ROWS_PER_FORM = 48


def fnv1a(data: bytes) -> int:
    h = 0xcbf29ce484222325
    for b in data:
        h ^= b
        h = (h * 0x100000001b3) & 0xffffffffffffffff
    return h


def canonical(rows: list[dict[str, str]]) -> str:
    return "\n".join("|".join(r[k] for k in
                              ("op", "width", "k1", "k2", "k3", "imm", "kvals", "expect", "flags"))
                     for r in rows) + "\n"


def encode_row(r: dict[str, str]) -> bytes:
    op, width = r["op"], r["width"]
    k1 = int(r["k1"], 16) & 7
    k2 = int(r["k2"], 16) & 7
    k3 = int(r["k3"], 16) & 7
    imm = int(r["imm"], 16) & 0xff
    if op == "KADD":
        f = ((~k2) & 0xf) << 3
        if width == "W":
            pfx = bytes([0xc5, 0x80 | f | 0x04])
        elif width == "D":
            pfx = bytes([0xc4, 0xe1, 0x80 | f | 0x04 | 0x01 | 0x80])
        else:
            pfx = bytes([0xc4, 0xe1, 0x80 | f | 0x04 | 0x80])
        return pfx + bytes([0x4a, 0xc0 | (k1 << 3) | k3])
    if op == "KUNPCK":
        f = ((~k2) & 0xf) << 3
        if width == "BW":
            pfx = bytes([0xc5, 0x80 | f | 0x04 | 0x01])
        elif width == "WD":
            pfx = bytes([0xc5, 0x80 | f | 0x04])
        else:
            pfx = bytes([0xc4, 0xe1, 0x80 | f | 0x04 | 0x80])
        return pfx + bytes([0x4b, 0xc0 | (k1 << 3) | k3])
    opb = SHIFT_OPCODE[op][width]
    W = 0x80 if width in ("Q", "W") else 0
    pfx = bytes([0xc4, 0xe3, W | (0xf << 3) | 0x01])
    return pfx + bytes([opb, 0xc0 | (k1 << 3) | k2, imm])


def ref_eval(op: str, width: str, k2: int, k3: int, imm: int) -> tuple[int, int]:
    """独立 Python 精确位运算语义模型：返回 (k1_new, EFLAGS 变化位)。"""
    nb = WIDTHS[width]
    mask = (1 << nb) - 1
    a = k2 & mask
    b = k3 & mask
    if op == "KADD":
        return (a + b) & mask, 0
    if op == "KUNPCK":
        half = nb // 2
        hm = (1 << half) - 1
        return ((a & hm) << half) | (b & hm), 0
    if op == "KSHIFTL":
        return ((a << imm) & mask) if imm < nb else 0, 0
    if op == "KSHIFTR":
        return (a >> imm) & mask if imm < nb else 0, 0
    raise ValueError(op)


EDGE = [
    0, 1, 0x00ff, 0x00ff00ff, 0xffff, 0x8000,
    0xffffffff, 0x80000000, 0x55555555, 0xaaaaaaaa,
    (1 << 64) - 1, 1 << 63, 0x0123456789abcdef, 0xfedcba9876543210,
]
IMMS = (0, 1, 2, 3, 7, 8, 15, 16, 17, 31, 32, 33, 63, 64, 127, 255)


def build_rows() -> list[dict[str, str]]:
    rng = random.Random(20261228)
    rows: list[dict[str, str]] = []
    for op, width in FORMS:
        for i in range(ROWS_PER_FORM):
            k1 = i % 8
            k2 = (i + 1) % 8
            k3 = (i + 5) % 8
            kregs = [rng.getrandbits(64) for _ in range(8)]
            for j in range(8):
                if rng.randrange(3) == 0:
                    kregs[j] = EDGE[rng.randrange(len(EDGE))]
            imm = IMMS[i % len(IMMS)] if op.startswith("KSHIFT") else 0
            expect, flags = ref_eval(op, width, kregs[k2], kregs[k3], imm)
            rows.append({
                "op": op, "width": width,
                "k1": f"{k1:016x}", "k2": f"{k2:016x}", "k3": f"{k3:016x}",
                "imm": f"{imm:02x}",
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
    d = tempfile.mkdtemp(prefix="fvect21_")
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
        # 预置全部 ALU 状态位（OF/SF/PF/AF/ZF/CF），核对全部保持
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
        expected_kr[k1_idx] = int(r["expect"], 16)
        if (tag != "OK" or kr != expected_kr
                or (fl & 0x8d5) != 0x8d5 or (fl & ~0x8d5) != 0x202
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
                                    kregs[int(r["k2"], 16)], kregs[int(r["k3"], 16)],
                                    int(r["imm"], 16))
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
