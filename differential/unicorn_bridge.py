#!/usr/bin/env python3
"""PANOPT 外部 CPU 后端离线桥：Unicorn 2.x → PFBT v1。

定位（不要误读）：
- 这是**离线对照工具**，不是 SDK 主产物。它不参与 Cargo workspace，
  不被 `cargo test` 依赖，不链接进 `rlib` / `cdylib` / CLI / Python 包。
- 依赖 `pip install unicorn`（**GPL-2.0**，官方 COPYING 确认）。运行时以独立进程读取
  `panopt cpu-diff --emit-cases` 的 case 定义，执行后输出 PFBT v1 到 stdout，
  再由 `panopt cpu-diff --foreign <file>` 导入并与内置解释器对照。
- Unicorn 是真 x86-64 CPU 模拟器：真实 RFLAGS、RDTSC、CPUID 与子集解释器
  必然不同。默认走**语义档**对照；严格档只用于同实现回归。

用法：
  PANOPT_BIN=/path/to/panopt python3 differential/unicorn_bridge.py \
      --out /tmp/unicorn.pfbt
  PANOPT_BIN=/path/to/panopt panopt cpu-diff --foreign /tmp/unicorn.pfbt
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
from pathlib import Path

from unicorn import (
    Uc, UC_ARCH_X86, UC_MODE_64, UC_PROT_ALL, UC_HOOK_CODE, UcError,
    UC_ERR_INSN_INVALID,
)
from unicorn.x86_const import (
    UC_X86_REG_RAX, UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_RBX,
    UC_X86_REG_RSP, UC_X86_REG_RBP, UC_X86_REG_RSI, UC_X86_REG_RDI,
    UC_X86_REG_R8, UC_X86_REG_R9, UC_X86_REG_R10, UC_X86_REG_R11,
    UC_X86_REG_R12, UC_X86_REG_R13, UC_X86_REG_R14, UC_X86_REG_R15,
    UC_X86_REG_RIP, UC_X86_REG_RFLAGS, UC_X86_REG_XMM0,
)
# 0.32.0：XMM0..XMM15 在 Unicorn 中编号连续（122..137）。
XMM_REGS = [UC_X86_REG_XMM0 + i for i in range(16)]

SCHEMA = "PFBT1"
BACKEND = "unicorn-x86_64"

# 0.57.0 / 0.58.0：Unicorn 2.1.4 对 VEX FMA3（0F38 map 的 VFMADD/VFMSUB/VFNMSUB/VFNMADD
# 与 VFMADDSUB/VFMSUBADD）一律报 UC_ERR_INSN_INVALID（实测：vfmadd132ps/ss/pd/sd 与
# vfmaddsub/fmsubadd 全部 INSN_INVALID）。这不是编码错误，是**真后端能力缺失**：
# Unicorn 的 x86 译码器不认 VEX.FMA。
# 0.59.0：Unicorn 2.1.4 的 x87 控制字 PC/RC 不生效（PC=24/53/64 结果相同，ADR 0056
# 实测），且 PFBT v1 没有 x87 状态字段（ST/TOP/控制字/状态字）→ x87 case 不能作为
# 真后端差分对象；本桥显式跳过 x87_fpu_subset。0.60.0 的 x87_fpu_cmp（比较/条件码/
# FILD/FIST/FISTTP）同属 x87 子集，沿用同一跳过。
# 0.61.0：Unicorn 2.1.4 的 VEX.128 译码有大量语义缺陷（实测，distinct 操作数：
#   VADDSS 高半/低 lane 结果错（把 vvvv 高位丢失）、VMULPS/VDIVPS/VMINPS 返回 0、
#   VANDPS 低 lane 错、VCMPPS 误判、VPSHUFB/VSHUFPS 结果错、VCVT* 部分错），
#   且 PFBT v1 无 YMM 高位字段（ymm= 缺省全 0）→ 三个 AVX case 不能作为 Unicorn
#   真后端差分对象，本桥显式跳过。
# 0.62.0：VEX.256（YMM）再看真后端——Unicorn 2.1.4 虽然导出 UC_X86_REG_YMM0..15，
# 但 `reg_read(YMMn)` 返回的是 256 位垃圾/未定义高位（实测 sse2_pshufb 的 ymm_hi[0]
# 读出 0x55b5... 这类堆地址，VEX.128 本应把 YMM 高半清零的语义读不出来），且 PFBT v1
# 无 YMM 高位字段 → avx_vex256_fp 也不能作为 Unicorn 真后端差分对象，本桥显式跳过。
# 0.63.0：FMA3 的 YMM 形态（fma3_ymm_packed = VEX.256 的 VFMADD132PS / VFMADDSUB213PD）
# 同属 VEX FMA3 → Unicorn 2.1.4 报 UC_ERR_INSN_INVALID，本桥显式跳过；期望值由新增的
# PANOPT-FVECT8（2016 行，Python fractions 独立复算 + 宿主 libm 抽样 + 真机同编码汇编
# 2016/2016 全等）与 float_vectors_fma256 测试保证。
# 0.64.0：VEX 0F38/0F3A 浮点洗牌/广播/混合/测试（avx_vex_perm_ext）在 Unicorn 2.1.4
# 上执行 2 步即在 vpermilps ymm3,ymm0,ymm2 后停住（rip=0x10000a，与解释器 32 步
# 产生 6 处差异），不能作真后端差分；正确性由 PANOPT-FVECT9（448 行，独立 Python
# 逐 lane 模型 + 真机精确编码探针 448/448 全等）与 float_vectors_avx_perm 测试保证。
# 本桥把这 11 个 case 显式跳过（不写进 PFBT），并在 stderr 打出跳过清单；
# FMA3 / x87 / AVX 的正确性由 FVECT3..FVECT9 期望值表（Python 独立复算 + libm /
# 真机探针交叉验证）与 Rust 逐位测试保证（ADR 0056..0064 已登记「FMA3 / x87 / AVX
# 无 Unicorn 真后端」）。
# 跳过清单是白名单：只允许这里列出的 case 名被跳过，其它 case 缺失会由
# `cpu-diff --foreign` 的 cases 计数断言（110）暴露出来。
UNICORN_UNSUPPORTED_CASES = frozenset(
    {
        "vex_fma3_scalar",
        "vex_fma3_packed",
        "vex_fma3_addsub",
        "x87_fpu_subset",
        "x87_fpu_cmp",
        "avx_vex128_fp",
        "avx_vex128_int",
        "avx_vex128_convert",
        "avx_vex256_fp",
        # 0.63.0：FMA3 的 YMM 形态（VEX.256 打包）同属 VEX FMA3 → Unicorn 2.1.4 报
        # UC_ERR_INSN_INVALID；正确性由 PANOPT-FVECT8（2016 行）+ 真机同编码汇编复核。
        "fma3_ymm_packed",
        # 0.64.0：VEX 0F38/0F3A 浮点洗牌/广播/混合/测试 → Unicorn 2.1.4 执行 2 步即停，
        # 与解释器 6 处差异；正确性由 PANOPT-FVECT9（448 行）+ 真机精确编码复核。
        "avx_vex_perm_ext",
        # 0.65.0：AVX2 256 位整数洗牌/广播/混合 → Unicorn 2.1.4 同样执行 2 步即停，
        # 与解释器 6 处差异；正确性由 PANOPT-FVECT10（552 行）+ 真机精确编码复核。
        "avx2_int_perm",
        # 0.66.0：AVX2 256 位变量移位 → Unicorn 2.1.4 同样执行 2 步即停；
        # 正确性由 PANOPT-FVECT11（480 行）+ 真机精确编码复核。
        "avx2_varshift",
        # 0.67.0：AVX2 256 位 gather → Unicorn 2.1.4 不支持 VSIB gather；
        # 正确性由 PANOPT-FVECT12（384 行）+ 真机精确编码复核。
        "avx2_gather",
        # 0.68.0：AVX2 256 位掩码加载/存储 → Unicorn 2.1.4 不支持；
        # 正确性由 PANOPT-FVECT13（288 行）+ 真机精确编码复核。
        "avx2_maskmov",
        # 0.69.0：AVX2 窄到宽符号/零扩展搬移 → Unicorn 2.1.4 不支持；
        # 正确性由 PANOPT-FVECT14（576 行）+ 真机精确编码复核。
        "avx2_extend",
        # 0.70.0：AVX2 整数乘加/水平减法/符号/绝对值/舍入乘法 → Unicorn 2.1.4 不支持；
        # 正确性由 PANOPT-FVECT15（624 行）+ 真机精确编码复核。
        "avx2_intmul",
        # 0.71.0：AVX2/SSE4.1 有符号/无符号整数极值 → Unicorn 2.1.4 不支持；
        # 正确性由 PANOPT-FVECT16（384 行）+ 真机精确编码复核。
        "avx2_minmax",
        # 0.72.0：EVEX/AVX-512 128/256 位打包浮点算术 → Unicorn 2.1.4 不支持；
        # 正确性由 PANOPT-FVECT17（576 行）+ 真机精确编码复核。
        "avx512_fp_arith",
        # 0.73.0：EVEX 标量 SS/SD + 内存源广播 {1toN} → Unicorn 2.1.4 不支持；
        # 正确性由 PANOPT-FVECT18（864 行）+ 真机精确编码复核。
        "avx512_fp_scalar_bcast",
        # 0.74.0：EVEX 写掩码 {k1..k7} / 归零 {z} + KMOVW/KMOVD/KMOVQ → Unicorn 2.1.4 不支持；
        # 正确性由 PANOPT-FVECT19（2016 行）+ 真机精确编码复核。
        "avx512_fp_mask_kmov",
        # 0.75.0：AVX-512 opmask 逻辑/测试指令族 → Unicorn 2.1.4 不支持 VEX K 逻辑；
        # 正确性由 PANOPT-FVECT20（672 行）+ 真机精确编码复核。
        "avx512_opmask_logic",
        # 0.76.0：AVX-512 opmask 加/交错/移位族 → Unicorn 2.1.4 不支持 VEX K 算术；
        # 正确性由 PANOPT-FVECT21（576 行）+ 真机精确编码复核。
        "avx512_opmask_arith",
        # 0.77.0：AVX-512BW 字节 opmask 形态族 → Unicorn 2.1.4 不支持 VEX K 字节形态；
        # 正确性由 PANOPT-FVECT22（600 行）+ 真机精确编码复核。
        "avx512_opmask_byte",
        "avx512_zmm_fp_arith",
        # 0.79.0：EVEX.256/512 标量 SS/SD → Unicorn 2.1.4 不支持 EVEX；
        # 正确性由 PANOPT-FVECT24（600 行）+ 真机精确编码探针锚定。
        "avx512_scalar_512",
        # 0.80.0：EVEX 扩展寄存器 xmm/ymm/zmm16..31 → Unicorn 2.1.4 不支持 EVEX；
        # 正确性由 PANOPT-FVECT25（600 行）+ 真机精确编码探针锚定。
        "avx512_ext_regs",
        # 0.81.0：EVEX VSQRT* 与 {er}/{sae} 静态舍入 → Unicorn 2.1.4 不支持 EVEX；
        # 正确性由 PANOPT-FVECT26（600 行）+ 真机精确编码探针锚定。
        "avx512_sqrt_er",
        # 0.82.0：EVEX map=0F38 VSCALEF* 与 {er}/{sae} 静态舍入 → Unicorn 2.1.4 不支持 EVEX；
        # 正确性由 PANOPT-FVECT27（600 行）+ 真机精确编码探针锚定。
        "avx512_scalef_er",
    }
)
REGS = [
    UC_X86_REG_RAX, UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_RBX,
    UC_X86_REG_RSP, UC_X86_REG_RBP, UC_X86_REG_RSI, UC_X86_REG_RDI,
    UC_X86_REG_R8, UC_X86_REG_R9, UC_X86_REG_R10, UC_X86_REG_R11,
    UC_X86_REG_R12, UC_X86_REG_R13, UC_X86_REG_R14, UC_X86_REG_R15,
]
PAGE_SIZE = 0x1000
FNV_BASIS = 0xCBF29CE484222325
FNV_PRIME = 0x100000001B3
MAX_STEPS = 256


def fnv1a(data: bytes) -> int:
    h = FNV_BASIS
    for b in data:
        h ^= b
        h = (h * FNV_PRIME) & 0xFFFFFFFFFFFFFFFF
    return h


def hx(v: int) -> str:
    return f"0x{v:x}"


def parse_addr(s) -> int:
    return int(str(s), 16) if isinstance(s, str) and s.startswith("0x") else int(s)


def emit_cases(panopt_bin: str) -> list[dict]:
    proc = subprocess.run(
        [panopt_bin, "cpu-diff", "--emit-cases"],
        capture_output=True,
        text=True,
        check=True,
    )
    return json.loads(proc.stdout)


def snapshot(uc: Uc, layout: dict) -> str:
    regs = ",".join(f"{uc.reg_read(r) & 0xFFFFFFFFFFFFFFFF:016x}" for r in REGS)
    # 0.32.0：Unicorn 的 XMM 读取返回完整 128 位 int，按 32 位 hex 输出，
    # 与 PFBT v1 的 xmm= 字段一一对应（小端寄存器的整数值即 u128）。
    xmm = ",".join(f"{uc.reg_read(r) & 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF:032x}" for r in XMM_REGS)
    rip = uc.reg_read(UC_X86_REG_RIP)
    flags = uc.reg_read(UC_X86_REG_RFLAGS)
    pages = []
    for tag, base, prot in [
        ("code", layout["code_addr"], 5),
        ("data", layout["data_addr"], 6),
        ("stack", layout["stack_addr"], 6),
    ]:
        data = uc.mem_read(base, PAGE_SIZE)
        pages.append(
            f"{base:#x}:{prot}:{tag}:{fnv1a(bytes(data)):016x}:0:0:0"
        )
    return (
        f"regs={regs} xmm={xmm} rip={hx(rip)} flags={hx(flags)} halted=0 rdtsc={hx(0)} "
        f"cpuid=00000000,00000000,00000000,00000000 "
        f"pages={','.join(pages)} heap={hx(0)} mapped={hx(PAGE_SIZE * 3)} "
        f"wx= smc="
    )


def run_case(case: dict, max_steps: int) -> str:
    uc = Uc(UC_ARCH_X86, UC_MODE_64)
    layout = {
        "code_addr": parse_addr(case["code_addr"]),
        "data_addr": parse_addr(case["data_addr"]),
        "stack_addr": parse_addr(case["stack_addr"]),
    }
    stack_size = parse_addr(case["stack_size"])
    code = bytes.fromhex(case["code"])
    data = bytes.fromhex(case["data"])

    for base in (layout["code_addr"], layout["data_addr"], layout["stack_addr"]):
        uc.mem_map(base, PAGE_SIZE, UC_PROT_ALL)
    uc.mem_write(layout["code_addr"], code)
    if data:
        uc.mem_write(layout["data_addr"], data)

    ret_slot = layout["stack_addr"] + stack_size - 8
    ret_addr = layout["code_addr"] + max(0, len(code) - 1)
    uc.mem_write(ret_slot, ret_addr.to_bytes(8, "little"))

    uc.reg_write(UC_X86_REG_RIP, layout["code_addr"])
    uc.reg_write(UC_X86_REG_RSP, ret_slot)
    for idx_hex, val_hex in case.get("init_regs", []):
        idx = int(idx_hex, 0)
        if 0 <= idx < len(REGS):
            uc.reg_write(REGS[idx], parse_addr(val_hex))

    lines = [SCHEMA, f"BACKEND {BACKEND}", f"CASE {case['name']}", f"INIT {snapshot(uc, layout)}"]
    end = "step_limit"
    for step in range(1, max_steps + 1):
        rip = uc.reg_read(UC_X86_REG_RIP)
        op = bytes(uc.mem_read(rip, 2))
        step_kind = "ok"

        if op[0] == 0xF4:  # HLT：真 CPU 会停在这里，解释器把 RIP 前进一格。
            uc.reg_write(UC_X86_REG_RIP, rip + 1)
            step_kind = "halt"
            end = "halt"
        elif op[0] == 0xCC:  # PANOPT ABI 桩：CC <u32 id>，模拟 ret 语义。
            api_id = int.from_bytes(bytes(uc.mem_read(rip + 1, 4)), "little")
            ret = int.from_bytes(bytes(uc.mem_read(uc.reg_read(UC_X86_REG_RSP), 8)), "little")
            uc.reg_write(UC_X86_REG_RSP, uc.reg_read(UC_X86_REG_RSP) + 8)
            uc.reg_write(UC_X86_REG_RIP, ret)
            step_kind = f"api:{api_id}"
            end = f"api_call:{api_id}"
        elif op == b"\x0f\x05":  # syscall：编号取自 RAX，RIP 前进 2。
            number = uc.reg_read(UC_X86_REG_RAX)
            uc.reg_write(UC_X86_REG_RIP, rip + 2)
            step_kind = f"syscall:{number}"
            end = f"syscall:{number}"
        elif op == b"\x0f\x0b":  # UD2：解释器保持 RIP 不动并报 Fault。
            step_kind = "fault:UD2"
            end = "fault:UD2"
        else:
            try:
                uc.emu_start(rip, 0, count=1)
                # 前缀指令（REP/REPE/REPNE=0xf2/0xf3、操作数尺寸=0x66、REX=0x40..0x4f）
                # 在 Unicorn 里可能要多次 emu_start(count=1) 才让 RIP 越过整条指令：
                # 第一次只译码前缀并执行数据搬移但 RIP 不动，第二次才推进 RIP。
                # 内置解释器把「前缀 + opcode」当一条 step，两者 step 边界要对齐，
                # 故驱动层继续喂指令直到 RIP 前进（或达到小上限防止死循环）。
                # 这是驱动层的 step 粒度归一化，不改变 CPU 执行的寄存器/内存结果。
                if op[0] in (0xF2, 0xF3, 0x66) or 0x40 <= op[0] <= 0x4F:
                    for _ in range(8):
                        if uc.reg_read(UC_X86_REG_RIP) != rip:
                            break
                        uc.emu_start(uc.reg_read(UC_X86_REG_RIP), 0, count=1)
            except UcError as exc:
                # 0.51.0：真实 x86 对非法编码/非法前缀组合报 #UD（可重启）。
                # Unicorn 把「非法指令」统一报成 UC_ERR_INSN_INVALID；PFBT 语义档
                # 只比较「是否 Fault」这一事实，但把原因归一化成 x86 的 #UD
                # 才能和解释器的显式 Fault("0F 2E 带 F2/F3 前缀非法（真机 #UD）")对齐。
                if exc.errno == UC_ERR_INSN_INVALID:
                    step_kind = "fault:UD"
                else:
                    step_kind = f"fault:{str(exc).replace(' ', '_')}"
                end = "fault:UD"
                lines.append(f"STATE {step} {step_kind} {snapshot(uc, layout)}")
                break

        lines.append(f"STATE {step} {step_kind} {snapshot(uc, layout)}")
        if step_kind != "ok":
            break

    lines.append(f"END {end}")
    return "\n".join(lines) + "\n"


def main() -> int:
    ap = argparse.ArgumentParser(description="Unicorn → PFBT v1 离线桥")
    ap.add_argument("--out", help="输出 PFBT 文件；缺省写 stdout")
    ap.add_argument("--max-steps", type=int, default=MAX_STEPS)
    args = ap.parse_args()

    panopt = os.environ.get("PANOPT_BIN") or str(
        Path(__file__).resolve().parent.parent / "target" / "debug" / "panopt"
    )
    cases = emit_cases(panopt)
    skipped = sorted(c["name"] for c in cases if c["name"] in UNICORN_UNSUPPORTED_CASES)
    runnable = [c for c in cases if c["name"] not in UNICORN_UNSUPPORTED_CASES]
    text = "".join(
        part if i == 0 else part.replace(f"{SCHEMA}\n", "", 1)
        for i, part in enumerate(run_case(c, args.max_steps) for c in runnable)
    )
    if args.out:
        Path(args.out).write_text(text, encoding="utf-8")
        print(
            f"wrote {args.out}: {len(runnable)} cases, {len(text)} bytes "
            f"(skipped {len(skipped)} unicorn-unsupported: {', '.join(skipped)})",
            file=sys.stderr,
        )
    else:
        sys.stdout.write(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
