#!/usr/bin/env python3
"""PANOPT AVX VEX 0F38/0F3A 浮点洗牌/广播/混合/测试期望值表（0.64.0 起，PANOPT-FVECT9）。

定位与红线（与 float_vectors_avx.py / float_vectors_fma256.py 一致）：
- 离线工具，不进 Cargo workspace，不被 cargo test 依赖；产物是纯数据 JSON。
- 零外部 Python 依赖（仅标准库）。
- 期望值由**独立 Python 语义模型**（逐 lane 位操作）产生，再由 `--host-probe`
  在真 CPU 上以**精确 VEX 编码字节**（独立 .s 编写的 mmap 执行器，逐行传
  256 位初态 + 64 字节内存源）逐行比对 256 位结果与 EFLAGS(CF/ZF)，不一致即失败。
- 编码表由 GNU as 反汇编核对（见 ADR 0064）；vvvv/reg/rm 角色逐族按真机黑盒标定，
  不靠猜测（尤其 VPERMILPS/PD 的 reg 形式索引位与 VPERM2F128 的 imm8 位映射）。

行格式：`op|a|b|imm|expect|flags`
- `a`/`b`/`expect`：256 位小端十六进制（64 hex 字符）；VEX.128 形态只使用低 128 位，
  且写 XMM 时高 128 位清零；VTEST 不写目的寄存器（expect = a）。
- `imm`：2 位十六进制立即数（无 imm8 的形态为 0）。
- `flags`：`CF,ZF` 或 `-`（仅 VTESTPS/VTESTPD 写标志，OF/SF/AF/PF 恒为 0）。

形态清单（14 个 op × L 组合，pp=66、W=0）：
- 0F38 0C/0D VPERMILPS/PD reg（data=vvvv, idx=rm；PS 逐 lane idx&3，PD 逐 lane (idx>>1)&1）
- 0F3A 04/05 VPERMILPS/PD imm8（源=rm；PS 每 lane imm8[2i+1:2i]，PD 每 lane imm8[i]）
- 0F38 0E/0F VTESTPS/PD（vvvv=0 必需；ZF=(a&b) 无符号位，CF=((~a)&b) 无符号位）
- 0F38 18/19/1A VBROADCASTSS/SD/F128（内存源；18 支持 L=0/1，19/1A 仅 L=1）
- 0F3A 18/19 VINSERTF128/VEXTRACTF128（imm8[0] 选半；VEXTRACTF128 源=ModRM.reg、目的=ModRM.rm）
- 0F3A 06 VPERM2F128（lo=imm8[3]?0:[vvvv0,vvvv1,rm0,rm1][imm8[1:0]]，
  hi=imm8[7]?0:[...][imm8[5:4]]；imm8[2]/[6] 忽略）
- 0F3A 0C/0D VBLENDPS/PD（lane i 取 rm 当 imm8[i]=1，否则取 vvvv）

用法：
  python3 differential/float_vectors_avx_perm.py --gen differential/float_vectors_avx_perm.json
  python3 differential/float_vectors_avx_perm.py --verify differential/float_vectors_avx_perm.json
  python3 differential/float_vectors_avx_perm.py --host-probe differential/float_vectors_avx_perm.json
"""

from __future__ import annotations

import argparse
import json
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

SCHEMA = "PANOPT-FVECT9"
VERSION = "0.64.0"

FNV_BASIS = 0xCBF29CE484222325
FNV_PRIME = 0x100000001B3
MASK128 = (1 << 128) - 1
MASK256 = (1 << 256) - 1

# ---------------------------------------------------------------- 编码（真机/汇编器核对）

def vex3(map_: int, pp: int, l: int, w: int, vvvv: int, r: int, x: int, b: int,
         op: int, modrm: int, imm: int | None = None) -> bytes:
    b1 = ((r ^ 1) << 7) | ((x ^ 1) << 6) | ((b ^ 1) << 5) | map_
    b2 = (w << 7) | ((vvvv ^ 0xF) << 3) | (l << 2) | pp
    out = bytes([0xC4, b1, b2, op, modrm])
    return out if imm is None else out + bytes([imm])

# ---------------------------------------------------------------- 独立语义模型

def half(v: int, h: int) -> int:
    return (v >> (128 * h)) & MASK128


def join(lo: int, hi: int) -> int:
    return (lo & MASK128) | ((hi & MASK128) << 128)


def pack_lanes(ls: list[int], w: int) -> int:
    out = 0
    for i, v in enumerate(ls):
        out |= (v & ((1 << w) - 1)) << (w * i)
    return out


def ref_eval(op: str, a: int, b: int, imm: int, l: int) -> tuple[int, str]:
    """独立语义模型；返回 (expect256, '-' 或 'CF,ZF')。"""
    a &= MASK256
    b &= MASK256
    if op == "vpermilps_imm":
        if l == 0:
            src = half(b, 0)
            return pack_lanes([(src >> (32 * ((imm >> (2 * i)) & 3))) & 0xFFFFFFFF for i in range(4)], 32), "-"
        ls = []
        for i in range(8):
            sel = (imm >> (2 * (i % 4))) & 3
            ls.append((half(b, i // 4) >> (32 * sel)) & 0xFFFFFFFF)
        return pack_lanes(ls, 32), "-"
    if op == "vpermilpd_imm":
        if l == 0:
            src = half(b, 0)
            return pack_lanes([(src >> (64 * ((imm >> i) & 1))) & 0xFFFFFFFFFFFFFFFF for i in range(2)], 64), "-"
        ls = []
        for i in range(4):
            sel = (imm >> i) & 1
            ls.append((half(b, i // 2) >> (64 * sel)) & 0xFFFFFFFFFFFFFFFF)
        return pack_lanes(ls, 64), "-"
    if op in ("vpermilps_reg", "vpermilpd_reg"):
        w = 32 if op == "vpermilps_reg" else 64
        n = (128 if l == 0 else 256) // w
        out_ls = []
        for i in range(n):
            h = i // (128 // w)
            idx = (half(b, h) >> (w * (i % (128 // w)))) & ((1 << w) - 1)
            sel = (idx & 3) if w == 32 else ((idx >> 1) & 1)
            out_ls.append((half(a, h) >> (w * sel)) & ((1 << w) - 1))
        return pack_lanes(out_ls, w), "-"
    if op in ("vtestps", "vtestpd"):
        w = 32 if op == "vtestps" else 64
        sign = 1 << (w - 1)
        zf = 1
        cf = 1
        for h in (0, 1 if l == 1 else -1):
            if h < 0:
                break
            for i in range(128 // w):
                av = (half(a, h) >> (w * i)) & ((1 << w) - 1)
                bv = (half(b, h) >> (w * i)) & ((1 << w) - 1)
                if ((av & bv) & sign) != 0:
                    zf = 0
                if (((~av) & bv) & sign) != 0:
                    cf = 0
        return a, f"{cf},{zf}"
    if op in ("vblendps", "vblendpd"):
        w = 32 if op == "vblendps" else 64
        out_ls = []
        for i in range((128 if l == 0 else 256) // w):
            bit = (imm >> i) & 1
            out_ls.append(((b >> (w * i)) if bit else (a >> (w * i))) & ((1 << w) - 1))
        return pack_lanes(out_ls, w), "-"
    if op == "vperm2f128":
        def sel(k: int) -> int:
            return [half(a, 0), half(a, 1), half(b, 0), half(b, 1)][k]
        lo = 0 if (imm & 0x08) else sel(imm & 3)
        hi = 0 if (imm & 0x80) else sel((imm >> 4) & 3)
        return join(lo, hi), "-"
    if op == "vinsertf128":
        lo = (b & MASK128) if (imm & 1) == 0 else half(a, 0)
        hi = half(a, 1) if (imm & 1) == 0 else (b & MASK128)
        return join(lo, hi), "-"
    if op == "vextractf128":
        return half(a, imm & 1), "-"
    if op == "vbroadcastss":
        return pack_lanes([b & 0xFFFFFFFF] * (4 if l == 0 else 8), 32), "-"
    if op == "vbroadcastsd":
        return pack_lanes([b & 0xFFFFFFFFFFFFFFFF] * 4, 64), "-"
    if op == "vbroadcastf128":
        return join(b & MASK128, b & MASK128), "-"
    raise ValueError(f"未知 op: {op}")


def encode_row(op: str, l: int, imm: int) -> tuple[bytes, str, int | None]:
    """返回 (精确编码, 槽位模式, 内存长度)。"""
    if op == "vpermilps_imm":
        return vex3(3, 1, l, 0, 0, 0, 0, 0, 0x04, 0xC1, imm), "vvvv0_rm1", None
    if op == "vpermilpd_imm":
        return vex3(3, 1, l, 0, 0, 0, 0, 0, 0x05, 0xC1, imm), "vvvv0_rm1", None
    if op == "vpermilps_reg":
        return vex3(2, 1, l, 0, 1, 0, 0, 0, 0x0C, 0xC2), "vvvv1_rm2", None
    if op == "vpermilpd_reg":
        return vex3(2, 1, l, 0, 1, 0, 0, 0, 0x0D, 0xC2), "vvvv1_rm2", None
    if op == "vtestps":
        return vex3(2, 1, l, 0, 0, 0, 0, 0, 0x0E, 0xC1), "vvvv0_rm1", None
    if op == "vtestpd":
        return vex3(2, 1, l, 0, 0, 0, 0, 0, 0x0F, 0xC1), "vvvv0_rm1", None
    if op == "vblendps":
        return vex3(3, 1, l, 0, 1, 0, 0, 0, 0x0C, 0xC2, imm), "vvvv1_rm2", None
    if op == "vblendpd":
        return vex3(3, 1, l, 0, 1, 0, 0, 0, 0x0D, 0xC2, imm), "vvvv1_rm2", None
    if op == "vperm2f128":
        return vex3(3, 1, 1, 0, 1, 0, 0, 0, 0x06, 0xC2, imm), "vvvv1_rm2", None
    if op == "vinsertf128":
        return vex3(3, 1, 1, 0, 1, 0, 0, 0, 0x18, 0xC2, imm), "vvvv1_rm2", None
    if op == "vextractf128":
        return vex3(3, 1, 1, 0, 0, 0, 0, 0, 0x19, 0xC8, imm), "extract", None
    if op == "vbroadcastss":
        return vex3(2, 1, l, 0, 0, 0, 0, 0, 0x18, 0x00), "mem", 4
    if op == "vbroadcastsd":
        return vex3(2, 1, 1, 0, 0, 0, 0, 0, 0x19, 0x00), "mem", 8
    if op == "vbroadcastf128":
        return vex3(2, 1, 1, 0, 0, 0, 0, 0, 0x1A, 0x00), "mem", 16
    raise ValueError(f"未知 op: {op}")


def fnv1a(data: bytes) -> int:
    h = FNV_BASIS
    for byte in data:
        h ^= byte
        h = (h * FNV_PRIME) & 0xFFFF_FFFF_FFFF_FFFF
    return h


# ---------------------------------------------------------------- 行集生成

def vec32(words: list[int]) -> int:
    """取前 4 个 32 位字重复到 YMM 的两个 128 位半（共 256 位）。"""
    assert len(words) == 8
    return pack_lanes(words[:4] + words[:4], 32)


def rotate(words: list[int], k: int) -> list[int]:
    return words[k:] + words[:k]


BASE = [0x3F800000, 0xBF800000, 0x00000000, 0x80000000,
        0x7FC00000, 0xFF800000, 0x3F000000, 0x42800000]
ALT = [0x00000001, 0x80000001, 0x7FFFFFFF, 0xFFFFFFFF,
       0x00000002, 0x80000002, 0x40400000, 0xC0400000]
IDX = [0x00000000, 0x00000001, 0x00000002, 0x00000003,
       0x80000000, 0x80000003, 0x00000007, 0xFFFFFFFE]

SIGN_PAIRS = [
    (0x00000000, 0x00000000), (0x00000000, 0x80000000),
    (0x80000000, 0x00000000), (0x80000000, 0x80000000),
    (0x00000001, 0x80000001), (0x80000001, 0x00000001),
    (0x80000003, 0x80000005), (0x7FFFFFFF, 0xFFFFFFFF),
]

IMM_PERM = [0x00, 0x1B, 0xE4, 0x4E, 0x93, 0xB6, 0x5A, 0xFF]
IMM_BLEND = [0x00, 0x55, 0xAA, 0xFF, 0x03, 0x0C, 0x81, 0x7E]
IMM_PERM2 = [0x00, 0x01, 0x03, 0x08, 0x10, 0x20, 0x30, 0x88,
             0x04, 0x0C, 0x14, 0x24, 0x80, 0x90, 0xA0, 0xC0]
DIRTY = 0xDEADBEEF5A5A5A5A_5A5A5A5A5A5A5A5A_5A5A5A5A5A5A5A5A_5A5A5A5A5A5A5A5A


def build_rows() -> list[dict[str, str]]:
    rows: list[dict[str, str]] = []

    def add(op: str, l: int, a: int, b: int, imm: int) -> None:
        exp, flags = ref_eval(op, a, b, imm, l)
        rows.append({
            "op": f"{op}_l{l}",
            "a": f"{a:064x}",
            "b": f"{b:064x}",
            "imm": f"{imm:02x}",
            "expect": f"{exp:064x}",
            "flags": flags,
        })

    for l in (0, 1):
        va = [vec32(rotate(BASE, k)) for k in range(8)]
        vb = [vec32(rotate(ALT, k)) for k in range(8)]
        vi = [vec32(rotate(IDX, k)) for k in range(8)]
        for imm in IMM_PERM:
            for k in range(8):
                add("vpermilps_imm", l, DIRTY, va[k], imm)
                add("vpermilpd_imm", l, 0, va[k], imm)
        for k in range(8):
            add("vpermilps_reg", l, va[k], vi[k], 0)
            add("vpermilps_reg", l, vb[k], vi[(k + 3) % 8], 0)
            add("vpermilpd_reg", l, va[k], vi[k], 0)
            add("vpermilpd_reg", l, vb[k], vi[(k + 3) % 8], 0)
        for k in range(8):
            add("vblendps", l, va[k], vb[(k + 1) % 8], IMM_BLEND[k])
            add("vblendpd", l, va[k], vb[(k + 1) % 8], IMM_BLEND[k])
        # VTEST：纯符号位组合（精确覆盖 CF/ZF 四种组合与 128/256 宽度差异）
        for a0, b0 in SIGN_PAIRS:
            a = pack_lanes([a0, a0 | 1, 0, 0x80000004, a0, 0x80000001, 0, 0x80000008], 32)
            b = pack_lanes([b0, 0, b0 | 2, 0x80000014, 0, b0, 0x80000016, b0], 32)
            add("vtestps", l, a, b, 0)
        for a0, b0 in SIGN_PAIRS:
            a = pack_lanes([a0, 0x0000000100000000, a0 | 1, 0x8000000000000000], 64)
            b = pack_lanes([b0, 0x8000000000000000, 0x0000000100000000, b0 | 2], 64)
            add("vtestpd", l, a, b, 0)
        if l == 0:
            for k in range(8):
                add("vbroadcastss", 0, 0, va[k], 0)
    for k in range(8):
        add("vbroadcastss", 1, 0, vec32(rotate(ALT, k)), 0)
        add("vbroadcastsd", 1, 0, vec32(rotate(BASE, k)), 0)
        add("vbroadcastf128", 1, 0, vec32(rotate(ALT, k)), 0)
        add("vperm2f128", 1, vec32(rotate(BASE, k)), vec32(rotate(ALT, k)), IMM_PERM2[k])
        add("vperm2f128", 1, vec32(rotate(BASE, k)), vec32(rotate(ALT, k)), IMM_PERM2[k + 8])
        add("vinsertf128", 1, vec32(rotate(BASE, k)), vec32(rotate(ALT, k)), k & 1)
        add("vextractf128", 1, vec32(rotate(BASE, k)), 0xDEADBEEF5A5A5A5A, k & 1)
    return rows


def canonical(rows: list[dict[str, str]]) -> str:
    return "".join(
        f"{r['op']}|{r['a']}|{r['b']}|{r['imm']}|{r['expect']}|{r['flags']}\n"
        for r in rows
    )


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
    d = tempfile.mkdtemp(prefix="fvect9_")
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
        op_full = r["op"]
        op, l_s = op_full.rsplit("_l", 1)
        l = int(l_s)
        a = int(r["a"], 16)
        b = int(r["b"], 16)
        imm = int(r["imm"], 16)
        code, mode, mlen = encode_row(op, l, imm)
        if mode == "extract":
            y0, y1, y2, y3 = 0xDEADBEEF, a, b, 0
        elif mode == "vvvv1_rm2":
            y0, y1, y2, y3 = 0, a, b, 0
        else:
            y0, y1, y2, y3 = a, b, 0, 0
        state = b"".join(v.to_bytes(32, "little") for v in (y0, y1, y2, y3)) + (0x202).to_bytes(8, "little")
        if mode == "mem":
            assert mlen is not None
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
        flags = f"{(fl >> 0) & 1},{(fl >> 6) & 1}" if r["flags"] != "-" else "-"
        # 检查 OF/SF/AF/PF 均为 0
        other_flags = (fl >> 2) & 1 or (fl >> 4) & 1 or (fl >> 7) & 1 or (fl >> 11) & 1
        if (tag != "OK" or got != int(r["expect"], 16) or flags != r["flags"] or other_flags):
            bad += 1
            if bad <= 10:
                print("MISMATCH", r["op"], r["a"][:16], r["b"][:16], r["imm"],
                      tag, "exp", r["expect"][:32], "got", f"{got:064x}"[:32],
                      "efl", r["flags"], "fl", flags, "other", other_flags,
                      file=sys.stderr)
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
            "format": "op|a|b|imm|expect|flags（256 位十六进制；VEX.128 仅低 128 位有效且高半清零；flags 为 CF,ZF 或 -）",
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
