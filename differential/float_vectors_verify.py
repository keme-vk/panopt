#!/usr/bin/env python3
"""PANOPT 浮点期望值表的独立交叉验证探针（可选工具）。

用途：用 Unicorn 2.x 真后端执行 f32/f64 加减乘除向量，验证 float_vectors.json
的期望位模式与真 x86-64 执行一致。这是**额外信心**，不是期望值来源——
期望值权威来自 TestFloat（BSD），本探针依赖 unicorn（GPL-2.0）仅用于离线验证，
不进 SDK 主产物、不被 cargo test 依赖。

用法：
  python3 differential/float_vectors_verify.py --table differential/float_vectors.json
"""

from __future__ import annotations

import argparse
import json
import struct
import sys
from pathlib import Path

from unicorn import Uc, UC_ARCH_X86, UC_MODE_64, UC_PROT_ALL
from unicorn.x86_const import UC_X86_REG_XMM0

CODE_ADDR = 0x1000
A_ADDR = 0x1100
B_ADDR = 0x1110
# movss xmm0,[abs A]; addss/subss/mulss/divss xmm0,[abs B]; hlt
OP2 = {
    "f32_add": "f30f58042510110000",
    "f32_sub": "f30f5c042510110000",
    "f32_mul": "f30f59042510110000",
    "f32_div": "f30f5e042510110000",
}
# movsd xmm0,[abs A]; addsd/subsd/mulsd/divsd xmm0,[abs B]; hlt
OP8 = {
    "f64_add": "f20f58042510110000",
    "f64_sub": "f20f5c042510110000",
    "f64_mul": "f20f59042510110000",
    "f64_div": "f20f5e042510110000",
}
MOVSS = "f30f10042500110000"
MOVSD = "f20f10042500110000"
HLT = "f4"


def run_binop(op: str, a_bits: int, b_bits: int) -> int:
    uc = Uc(UC_ARCH_X86, UC_MODE_64)
    uc.mem_map(CODE_ADDR & ~0xFFF, 0x2000, UC_PROT_ALL)
    is64 = op.startswith("f64_")
    pack = "<Q" if is64 else "<I"
    uc.mem_write(A_ADDR, struct.pack(pack, a_bits))
    uc.mem_write(B_ADDR, struct.pack(pack, b_bits))
    mov = MOVSD if is64 else MOVSS
    oper = (OP8 if is64 else OP2)[op]
    code = bytes.fromhex(mov + oper + HLT)
    uc.mem_write(CODE_ADDR, code)
    uc.emu_start(CODE_ADDR, CODE_ADDR + len(code), count=20)
    mask = 0xFFFF_FFFF_FFFF_FFFF if is64 else 0xFFFF_FFFF
    return uc.reg_read(UC_X86_REG_XMM0) & mask


def main() -> int:
    ap = argparse.ArgumentParser(description="用 Unicorn 验证期望值表")
    ap.add_argument("--table", required=True)
    ap.add_argument("--limit", type=int, default=50, help="每运算验证条数（0=全部）")
    args = ap.parse_args()

    obj = json.loads(Path(args.table).read_text(encoding="utf-8"))
    ops = obj.get("ops", [])
    checked = matched = 0
    diffs: list[tuple] = []
    for op in list(OP2) + list(OP8):
        rows = [e for e in ops if e["op"] == op and e["b"]]
        if args.limit:
            rows = rows[: args.limit]
        for e in rows:
            width = 16 if op.startswith("f64_") else 8
            got = run_binop(op, int(e["a"], 16), int(e["b"], 16))
            want = int(e["expect"], 16)
            checked += 1
            if got == want:
                matched += 1
            elif len(diffs) < 10:
                diffs.append((op, e["a"], e["b"], e["expect"], f"{got:0{width}x}", e["source"]))
    print(f"checked={checked} matched={matched} diffs={checked - matched}")
    for d in diffs:
        print("  DIFF", *d)
    return 0 if matched == checked else 1


if __name__ == "__main__":
    raise SystemExit(main())
