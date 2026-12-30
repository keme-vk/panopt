//! 0.27.0 / WP3.7：x86 指令覆盖门禁。
//!
//! 0.26.0 及之前，解释器只覆盖合成 PoC 用到的子集；真实样本的函数尾声
//! （`leave; ret`）、内存搬运（`rep movsb`）、条件物化（`setcc` / `cmovcc`）
//! 全部落到 `Step::Fault("未实现 opcode …")`，被上层降级为 `incomplete`。
//!
//! 本文件钉死每条补齐指令的**语义**（不是只断言「不 fault」）：
//! 寄存器 / 内存 / flags / RIP 都按 x86-64 规范断言。
//!
//! 刻意不构造真实恶意样本 —— 全部是纯 std 合成字节。

use panopt_core::budget::{Budget, BudgetMeter};
use panopt_core::memprot::Prot;
use panopt_cpu::x86::{RAX, RBP, RBX, RCX, RDI, RDX, RSI, RSP};
use panopt_cpu::{Cpu, GuestMemory, Step};

const ZF: u64 = 1 << 6;
const SF: u64 = 1 << 7;
const CF: u64 = 1 << 0;
const PF: u64 = 1 << 2;
const AF: u64 = 1 << 4;

fn setup(code: &[u8]) -> (Cpu, GuestMemory) {
    let mut mem = GuestMemory::new(0x1000_0000, 0x1000_0000);
    mem.map(0x1000, 0x4000, Prot::RWX, "code").unwrap();
    mem.write(0x1000, code).unwrap();
    mem.map(0x8000, 0x1000, Prot::RW, "stack").unwrap();
    mem.map(0x9000, 0x1000, Prot::RW, "src").unwrap();
    mem.map(0x9100, 0x1000, Prot::RW, "dst").unwrap();
    let mut c = Cpu::new();
    c.rip = 0x1000;
    c.regs[RSP] = 0x8800;
    c.regs[RBP] = 0x8800;
    c.regs[RSI] = 0x9000;
    c.regs[RDI] = 0x9100;
    (c, mem)
}

fn run_with(
    code: &[u8],
    init: impl FnOnce(&mut Cpu, &mut GuestMemory),
) -> (Cpu, GuestMemory, Step) {
    let (mut c, mut m) = setup(code);
    init(&mut c, &mut m);
    let mut meter = BudgetMeter::new(Budget {
        fuel: 1_000_000,
        wall_ms: 10_000,
        mem_bytes: 1 << 20,
    });
    let (_, s) = c.run(&mut m, &mut meter, 100_000);
    (c, m, s)
}

fn run(code: &[u8]) -> (Cpu, GuestMemory, Step) {
    run_with(code, |_, _| {})
}

fn halted(step: &Step, label: &str) {
    assert_eq!(*step, Step::Halt, "{label} 未正常停机: {step:?}");
}

// ---------------------------------------------------------------- 控制流 / 尾声
#[test]
fn leave_restores_rsp_then_rbp() {
    let (c, _, s) = run_with(&[0xc9, 0xf4], |_, m| {
        m.write_u64(0x8800, 0xdead_beef).unwrap()
    });
    halted(&s, "leave");
    assert_eq!(c.regs[RSP], 0x8808, "leave 必须先 MOV RSP,RBP 再 POP RBP");
    assert_eq!(c.regs[RBP], 0xdead_beef, "leave 必须恢复保存的 RBP");
}

#[test]
fn leave_ret_returns_to_sentinel_instead_of_faulting() {
    // 0.26.0 的 ret 哨兵 + 0.27.0 的 leave：真实函数尾声的完整形态。
    // 返回地址指向已映射代码区里的 HLT（0x1006），不是凭空编造的地址。
    let code = [0x48, 0x89, 0xec, 0xc9, 0xc3, 0xf4]; // mov rbp,rsp; leave; ret; hlt
    let (c, _, s) = run_with(&code, |_, m| {
        m.write_u64(0x8808, 0x1005).unwrap(); // 返回地址 → code 末尾的 hlt
        m.write_u64(0x8800, 0xdead).unwrap(); // 保存的 RBP
    });
    assert_eq!(s, Step::Halt, "leave; ret 必须正常返回到 hlt，不得 fault");
    assert_eq!(c.rip, 0x1006, "ret 必须弹回栈顶返回地址");
    assert_eq!(c.regs[RBP], 0xdead);
}

#[test]
fn loop_decrements_rcx_and_branches() {
    // mov rcx,3; dec eax; loop -3; hlt  →  dec 执行 3 次
    let code = [0x48, 0xc7, 0xc1, 3, 0, 0, 0, 0xff, 0xc8, 0xe2, 0xfc, 0xf4];
    let (c, _, s) = run(&code);
    halted(&s, "loop");
    assert_eq!(c.regs[RCX], 0, "loop 必须递减 RCX 到零");
    assert_eq!(
        c.regs[RAX] & 0xffff_ffff,
        0xffff_fffd,
        "循环体必须执行 3 次"
    );
}

#[test]
fn loope_and_loopne_respect_zero_flag() {
    // xor eax,eax (ZF=1); mov rcx,3; loope -2; hlt → ZF=1 时循环 3 次
    let loope = [
        0x31, 0xc0, 0x48, 0xc7, 0xc1, 3, 0, 0, 0, 0xff, 0xc8, 0xe1, 0xfc, 0xf4,
    ];
    let (c, _, s) = run(&loope);
    halted(&s, "loope");
    // x86 真实语义：dec 1→0 置 ZF=1（继续），dec 0→-1 清 ZF（退出）。
    // 所以第 2 次迭代后 loope 就停 —— 这正是「ZF 影响循环」的证据。
    assert_eq!(c.regs[RCX], 2, "loope 必须在 ZF 被 dec 清掉时退出");
    assert_eq!(c.regs[RAX] & 0xffff_ffff, 0xffff_ffff);

    // mov eax,1 (ZF=0); mov rcx,3; loope -2; hlt → 第一次就退出
    let loope_skip = [
        0xb8, 1, 0, 0, 0, 0x48, 0xc7, 0xc1, 3, 0, 0, 0, 0xff, 0xc8, 0xe1, 0xfc, 0xf4,
    ];
    let (c, _, s) = run(&loope_skip);
    halted(&s, "loope_skip");
    // mov eax,1 → dec 1→0 置 ZF=1，loope 继续一次；dec 0→-1 清 ZF 后退出。
    assert_eq!(c.regs[RCX], 1, "loope 应在 ZF 被 dec 清掉时退出");
    assert_eq!(c.regs[RAX] & 0xffff_ffff, 0xffff_ffff, "循环体执行两次");

    // mov eax,1 (ZF=0); mov rcx,3; loopne -2; hlt → ZF=0 时循环 3 次
    let loopne = [
        0xb8, 1, 0, 0, 0, 0x48, 0xc7, 0xc1, 3, 0, 0, 0, 0xff, 0xc8, 0xe0, 0xfc, 0xf4,
    ];
    let (c, _, s) = run(&loopne);
    halted(&s, "loopne");
    // mov eax,1 → dec 1→0 置 ZF=1 → loopne(ZF=0) 第一次迭代后就退出。
    assert_eq!(c.regs[RCX], 2, "loopne 必须在 ZF=1 时退出");
    assert_eq!(c.regs[RAX] & 0xffff_ffff, 0, "循环体只执行一次");
}

// ---------------------------------------------------------------- 标志位
#[test]
fn pushf_popf_round_trip_modeled_flags() {
    // xor eax,eax (ZF=1); pushf; pop rax; and rax,ZF → 断言 ZF 被保存
    let code = [0x31, 0xc0, 0x9c, 0x58, 0xf4];
    let (c, _, s) = run(&code);
    halted(&s, "pushf");
    assert_ne!(c.regs[RAX] & ZF, 0, "pushf 必须把 ZF 压入栈");

    // push imm8(0x40=ZF); popf; hlt → ZF 应被设置
    let code2 = [0x6a, 0x40, 0x9d, 0xf4];
    let (c, _, s) = run(&code2);
    halted(&s, "popf");
    assert_ne!(c.flags & ZF, 0, "popf 必须恢复 ZF");
}

// ---------------------------------------------------------------- 字符串指令
#[test]
fn rep_movsb_copies_bytes_and_advances_pointers() {
    let code = [0xf3, 0xa4, 0xf4]; // rep movsb
    let (c, m, s) = run_with(&code, |c, m| {
        c.regs[RCX] = 3;
        m.write(0x9000, b"ABC").unwrap();
    });
    halted(&s, "rep movsb");
    assert_eq!(
        m.read_u64(0x9100).unwrap() & 0x00ff_ffff,
        0x0043_4241,
        "副本必须是 ABC"
    );
    assert_eq!(c.regs[RSI], 0x9003, "RSI 前进 3");
    assert_eq!(c.regs[RDI], 0x9103, "RDI 前进 3");
    assert_eq!(c.regs[RCX], 0, "REP 必须耗尽 RCX");
}

#[test]
fn rep_movsw_movsd_movsq_respect_operand_width() {
    // 66 f3 a5 = rep movsw（16 位）
    let (c, m, s) = run_with(&[0x66, 0xf3, 0xa5, 0xf4], |c, m| {
        c.regs[RCX] = 2;
        m.write(0x9000, &[0x11, 0x22, 0x33, 0x44]).unwrap();
    });
    halted(&s, "rep movsw");
    assert_eq!(m.read_u32(0x9100).unwrap(), 0x4433_2211);
    assert_eq!(c.regs[RSI], 0x9004);
    assert_eq!(c.regs[RDI], 0x9104);

    // f3 a5 = rep movsd（32 位）
    let (c, m, s) = run_with(&[0xf3, 0xa5, 0xf4], |c, m| {
        c.regs[RCX] = 1;
        m.write(0x9000, &[1, 2, 3, 4]).unwrap();
    });
    halted(&s, "rep movsd");
    assert_eq!(m.read_u32(0x9100).unwrap(), 0x0403_0201);
    assert_eq!(c.regs[RSI], 0x9004);

    // f3 48 a5 = rep movsq（64 位）
    let (c, m, s) = run_with(&[0xf3, 0x48, 0xa5, 0xf4], |c, m| {
        c.regs[RCX] = 1;
        m.write_u64(0x9000, 0x1122_3344_5566_7788).unwrap();
    });
    halted(&s, "rep movsq");
    assert_eq!(m.read_u64(0x9100).unwrap(), 0x1122_3344_5566_7788);
    assert_eq!(c.regs[RSI], 0x9008);
}

#[test]
fn rep_stosb_fills_memory_with_al() {
    let code = [0xb0, 0x41, 0xf3, 0xaa, 0xf4]; // mov al,'A'; rep stosb
    let (c, m, s) = run_with(&code, |c, _| c.regs[RCX] = 4);
    halted(&s, "rep stosb");
    assert_eq!(m.read_u32(0x9100).unwrap(), 0x4141_4141);
    assert_eq!(c.regs[RDI], 0x9104);
    assert_eq!(c.regs[RCX], 0);
}

#[test]
fn lodsb_loads_into_al_and_advances_rsi() {
    let code = [0xac, 0xf4];
    let (c, _, s) = run_with(&code, |_, m| m.write(0x9000, &[0x5a]).unwrap());
    halted(&s, "lodsb");
    assert_eq!(c.regs[RAX] & 0xff, 0x5a);
    assert_eq!(c.regs[RSI], 0x9001);
}

#[test]
fn repe_cmpsb_stops_at_first_mismatch() {
    // repz cmpsb：前两字节相等，第三字节不等 → 应停在第 3 次比较
    let code = [0xf3, 0xa6, 0xf4];
    let (c, _, s) = run_with(&code, |c, m| {
        c.regs[RCX] = 5;
        m.write(0x9000, b"ABX").unwrap();
        m.write(0x9100, b"ABY").unwrap();
    });
    halted(&s, "repe cmpsb");
    assert_eq!(c.regs[RCX], 2, "应在第 3 字节不等时停止（5-3=2）");
    assert_eq!(c.regs[RSI], 0x9003);
    assert_eq!(c.regs[RDI], 0x9103);
}

#[test]
fn repne_cmpsb_stops_at_first_match() {
    let code = [0xf2, 0xa6, 0xf4]; // repnz cmpsb
    let (c, _, s) = run_with(&code, |c, m| {
        c.regs[RCX] = 5;
        m.write(0x9000, b"XXM").unwrap();
        m.write(0x9100, b"YYM").unwrap();
    });
    halted(&s, "repne cmpsb");
    assert_eq!(c.regs[RCX], 2, "应在第 3 字节相等时停止");
    assert_ne!(c.flags & ZF, 0, "相等时 ZF=1");
}

#[test]
fn rep_with_huge_rcx_stays_within_budget() {
    // 不允许单条 step 内跑 4 GiB 迭代 —— 必须分 step、受 fuel 约束。
    let code = [0xf3, 0xaa, 0xf4]; // rep stosb
    let (c, _, s) = run_with(&code, |c, _| c.regs[RCX] = u64::MAX);
    assert!(
        matches!(s, Step::Fault(_)) || matches!(s, Step::Halt),
        "超大 REP 必须被预算/步数收口: {s:?}"
    );
    assert!(c.regs[RCX] > 0, "预算耗尽时不得把 RCX 偷偷清零");
}

// ---------------------------------------------------------------- 数据移动
#[test]
fn xchg_swaps_register_and_register() {
    let (c, _, s) = run_with(&[0x87, 0xd8, 0xf4], |c, _| {
        c.regs[RAX] = 1;
        c.regs[RBX] = 2;
    }); // xchg eax,ebx
    halted(&s, "xchg");
    assert_eq!(c.regs[RAX], 2);
    assert_eq!(c.regs[RBX], 1);
}

#[test]
fn movsxd_and_movsx_sign_extend() {
    let (c, _, s) = run_with(&[0x48, 0x63, 0xc3, 0xf4], |c, _| {
        c.regs[RBX] = 0x0000_0000_ffff_fffe;
    }); // movsxd rax,ebx
    halted(&s, "movsxd");
    assert_eq!(
        c.regs[RAX], 0xffff_ffff_ffff_fffe,
        "符号扩展必须填满高 32 位"
    );

    let (c, _, s) = run_with(&[0x0f, 0xbe, 0xc3, 0xf4], |c, _| {
        c.regs[RBX] = 0x80;
    }); // movsx eax,bl
    halted(&s, "movsx");
    assert_eq!(c.regs[RAX], 0xffff_ff80);
}

#[test]
fn bswap_reverses_byte_order() {
    let (c, _, s) = run_with(&[0x48, 0x0f, 0xc8, 0xf4], |c, _| {
        c.regs[RAX] = 0x1122_3344_5566_7788;
    }); // bswap rax
    halted(&s, "bswap");
    assert_eq!(c.regs[RAX], 0x8877_6655_4433_2211);
}

// ---------------------------------------------------------------- 乘除
#[test]
fn imul_immediate_forms() {
    let (c, _, s) = run_with(&[0x6b, 0xc3, 3, 0xf4], |c, _| {
        c.regs[RBX] = 7;
    }); // imul eax,ebx,3
    halted(&s, "imul imm8");
    assert_eq!(c.regs[RAX], 21);

    let (c, _, s) = run_with(&[0x69, 0xc3, 5, 0, 0, 0, 0xf4], |c, _| {
        c.regs[RBX] = 7;
    }); // imul eax,ebx,5
    halted(&s, "imul imm32");
    assert_eq!(c.regs[RAX], 35);
}

#[test]
fn mul_div_sets_dx_ax_and_divide_by_zero_fails_closed() {
    let (c, _, s) = run_with(&[0xf7, 0xe3, 0xf4], |c, _| {
        c.regs[RAX] = 6;
        c.regs[RBX] = 7;
    }); // mul ebx → edx:eax = 42
    halted(&s, "mul");
    assert_eq!(c.regs[RAX], 42);
    assert_eq!(c.regs[RDX], 0);

    let (c, _, s) = run_with(&[0xf7, 0xf3, 0xf4], |c, _| {
        c.regs[RAX] = 42;
        c.regs[RDX] = 0;
        c.regs[RBX] = 7;
    }); // div ebx → eax=6, edx=0
    halted(&s, "div");
    assert_eq!(c.regs[RAX], 6);
    assert_eq!(c.regs[RDX], 0);

    let (_, _, s) = run_with(&[0xf7, 0xf3, 0xf4], |c, _| {
        c.regs[RAX] = 42;
        c.regs[RBX] = 0;
    }); // div 0
    assert!(
        matches!(s, Step::Fault(_)),
        "除零必须 fail-closed 而非 panic: {s:?}"
    );
}

#[test]
fn idiv_signed_rounds_toward_zero() {
    let (c, _, s) = run_with(&[0xf7, 0xfb, 0xf4], |c, _| {
        c.regs[RAX] = (-7i64) as u64;
        c.regs[RDX] = u64::MAX; // sign extend
        c.regs[RBX] = 2;
    }); // idiv ebx → eax=-3, edx=-1
    halted(&s, "idiv");
    assert_eq!(c.regs[RAX] & 0xffff_ffff, (-3i64) as u64 & 0xffff_ffff);
    assert_eq!(c.regs[RDX] & 0xffff_ffff, (-1i64) as u64 & 0xffff_ffff);
}

#[test]
fn test_r8_imm8_sets_zero_flag() {
    let (c, _, s) = run_with(&[0xf6, 0xc0, 0x01, 0xf4], |c, _| {
        c.regs[RAX] = 0;
    }); // test al,1
    halted(&s, "f6 test");
    assert_ne!(c.flags & ZF, 0, "test al,1 且 al=0 时 ZF=1");
}

// ---------------------------------------------------------------- 条件物化 / 位操作
#[test]
fn setcc_materializes_condition_without_branch() {
    let (c, _, s) = run(&[0x31, 0xc0, 0x0f, 0x94, 0xc0, 0xf4]); // xor eax,eax; sete al
    halted(&s, "sete");
    assert_eq!(c.regs[RAX] & 0xff, 1, "ZF=1 时 sete 必须写 1");

    let (c, _, s) = run(&[0xb8, 1, 0, 0, 0, 0x0f, 0x94, 0xc0, 0xf4]); // mov eax,1; sete al
    halted(&s, "sete_false");
    assert_eq!(c.regs[RAX] & 0xff, 0, "ZF=0 时 sete 必须写 0");

    let (c, _, s) = run(&[0x31, 0xc0, 0x0f, 0x95, 0xc3, 0xf4]); // xor eax,eax; setne bl
    halted(&s, "setne");
    assert_eq!(c.regs[RBX] & 0xff, 0, "ZF=1 时 setne 必须写 0");
}

#[test]
fn cmovcc_respects_condition() {
    // xor eax,eax (ZF=1); mov ebx,7; cmovne eax,ebx → 不移动
    let code = [0x31, 0xc0, 0xbb, 7, 0, 0, 0, 0x0f, 0x45, 0xc3, 0xf4];
    let (c, _, s) = run(&code);
    halted(&s, "cmovne_skip");
    assert_eq!(c.regs[RAX], 0, "ZF=1 时 cmovne 不得移动");

    let code = [0x31, 0xc0, 0xbb, 7, 0, 0, 0, 0x0f, 0x44, 0xc3, 0xf4];
    let (c, _, s) = run(&code);
    halted(&s, "cmove_move");
    assert_eq!(c.regs[RAX], 7, "ZF=1 时 cmove 必须移动");
}

#[test]
fn bt_bts_btr_btc_set_carry_and_mutate() {
    // mov eax,1; mov ebx,0; bt eax,ebx → CF=1
    let code = [0xb8, 1, 0, 0, 0, 0xbb, 0, 0, 0, 0, 0x0f, 0xa3, 0xd8, 0xf4];
    let (c, _, s) = run(&code);
    halted(&s, "bt");
    assert_ne!(c.flags & CF, 0, "bt 必须把被测位写入 CF");

    // bts eax,ebx：置位并把原值写入 CF
    let code = [0x0f, 0xab, 0xd8, 0xf4];
    let (c, _, s) = run_with(&code, |c, _| {
        c.regs[RAX] = 0;
        c.regs[RBX] = 5;
    });
    halted(&s, "bts");
    assert_eq!(c.regs[RAX], 1 << 5, "bts 必须置位");
    assert_eq!(c.flags & CF, 0, "bts 的 CF 必须是原值(0)");

    // btr eax,ebx：清位
    let code = [0x0f, 0xb3, 0xd8, 0xf4];
    let (c, _, s) = run_with(&code, |c, _| {
        c.regs[RAX] = 1 << 5;
        c.regs[RBX] = 5;
    });
    halted(&s, "btr");
    assert_eq!(c.regs[RAX], 0);
    assert_ne!(c.flags & CF, 0, "btr 的 CF 必须是原值(1)");

    // btc eax,ebx：取反
    let code = [0x0f, 0xbb, 0xd8, 0xf4];
    let (c, _, s) = run_with(&code, |c, _| {
        c.regs[RAX] = 1 << 5;
        c.regs[RBX] = 5;
    });
    halted(&s, "btc");
    assert_eq!(c.regs[RAX], 0);
    assert_ne!(c.flags & CF, 0);
}

#[test]
fn bsf_bsr_find_set_bits() {
    let (c, _, s) = run_with(&[0x0f, 0xbc, 0xc3, 0xf4], |c, _| {
        c.regs[RBX] = 0b10_1100;
    }); // bsf eax,ebx → 2
    halted(&s, "bsf");
    assert_eq!(c.regs[RAX], 2);

    let (c, _, s) = run_with(&[0x0f, 0xbd, 0xc3, 0xf4], |c, _| {
        c.regs[RBX] = 0b10_1100;
    }); // bsr eax,ebx → 5
    halted(&s, "bsr");
    assert_eq!(c.regs[RAX], 5);
}

#[test]
fn zero_flags_does_not_leak_into_next_sample() {
    // 确定性：相同字节两次执行必须逐寄存器相同（L3 golden 要求）。
    let code = [0x31, 0xc0, 0x0f, 0x94, 0xc0, 0xf4];
    let (a, _, sa) = run(&code);
    let (b, _, sb) = run(&code);
    halted(&sa, "det_a");
    halted(&sb, "det_b");
    assert_eq!(a.regs, b.regs);
    assert_eq!(a.flags, b.flags);
    assert_eq!(a.rip, b.rip);
}

#[test]
fn sf_flag_is_set_by_negative_result() {
    let (c, _, s) = run_with(&[0x2b, 0xc3, 0xf4], |c, _| {
        c.regs[RAX] = 1;
        c.regs[RBX] = 2;
    }); // sub eax,ebx → -1
    halted(&s, "sub");
    assert_ne!(c.flags & SF, 0);
}

// ---------------------------------------------------------------- 未实现 opcode 报表
#[test]
fn unsupported_opcodes_reports_only_what_was_actually_hit() {
    // 用一条仍**未实现**的 opcode（0xd4 = AAM）构造 fault。
    let (c, _, s) = run(&[0xd4, 0xf4]);
    assert!(matches!(s, Step::Fault(_)), "AAM 仍未实现，应 fault");
    assert!(
        c.unsupported_opcodes.contains(&0xd4),
        "报表必须记录实际命中的未实现 opcode: {:?}",
        c.unsupported_opcodes
    );

    // 已实现的 opcode（leave / setcc / rep movsb）绝不进报表。
    let (c, _, s) = run_with(&[0xc9, 0x0f, 0x94, 0xc0, 0xf3, 0xa4, 0xf4], |c, _| {
        c.regs[RCX] = 2;
    });
    halted(&s, "已实现 opcode 组合");
    assert!(
        c.unsupported_opcodes.is_empty(),
        "已实现 opcode 不得进报表: {:?}",
        c.unsupported_opcodes
    );
}

#[test]
fn two_byte_unsupported_opcode_uses_0f00_encoding() {
    // 0f 0b = UD2（已实现为主动触发的 fault，但不计入未实现报表）。
    let (c, _, _) = run(&[0x0f, 0x0b, 0xf4]);
    assert!(
        !c.unsupported_opcodes.contains(&0x0f0b),
        "UD2 是显式未定义指令，不是「解释器未实现」"
    );

    // 选一个真正未实现的 0F 双字节 opcode：0f 0c 未定义。
    let (c, _, s) = run(&[0x0f, 0x0c, 0xf4]);
    assert!(matches!(s, Step::Fault(_)));
    assert!(
        c.unsupported_opcodes.contains(&0x0f0c),
        "双字节未实现 opcode 必须编码为 0x0f00|op2: {:?}",
        c.unsupported_opcodes
    );
}

// ---------------------------------------------------------------- 0.29.0：ALU 标志语义修复
const OF: u64 = 1 << 11;

#[test]
fn add_signed_overflow_sets_of_and_seto_materializes() {
    // mov al,0x7f; add al,0x01 → al=0x80，OF=1（正+正得负）；seto dl 物化 OF。
    // 0.28.0 及之前 alu_apply 清 OF 却从不置位，seto 恒 0。
    let code = [
        0xb0, 0x7f, // mov al, 0x7f
        0x04, 0x01, // add al, 0x01
        0x0f, 0x90, 0xc2, // seto dl
        0xf4,
    ];
    let (c, _, s) = run(&code);
    halted(&s, "add overflow");
    assert_eq!(c.regs[RAX] & 0xff, 0x80, "0x7f+1 必须截断为 0x80");
    assert_ne!(c.flags & OF, 0, "有符号溢出必须置 OF");
    assert_eq!(c.regs[RDX] & 0xff, 1, "seto 必须物化 OF=1");
}

#[test]
fn add_no_overflow_keeps_of_clear() {
    // mov al,0x10; add al,0x01 → 无溢出，seto dl=0。
    let code = [0xb0, 0x10, 0x04, 0x01, 0x0f, 0x90, 0xc2, 0xf4];
    let (c, _, s) = run(&code);
    halted(&s, "add no overflow");
    assert_eq!(c.flags & OF, 0, "无符号溢出不得置 OF");
    assert_eq!(c.regs[RDX] & 0xff, 0, "seto 必须为 0");
}

#[test]
fn sub_signed_overflow_sets_of() {
    // mov al,0x80(-128); sub al,0x01 → 0x7f(+127)，OF=1（负-正得正）。
    let code = [0xb0, 0x80, 0x2c, 0x01, 0x0f, 0x90, 0xc2, 0xf4];
    let (c, _, s) = run(&code);
    halted(&s, "sub overflow");
    assert_eq!(c.regs[RAX] & 0xff, 0x7f);
    assert_ne!(c.flags & OF, 0, "0x80-1 有符号溢出必须置 OF");
}

#[test]
fn sbb_with_carry_in_borrows_extra_one() {
    // 先造 CF=1：mov al,1; sub al,2 → al=0xff（1<2 借位）。
    // mov al,5 不改 flags；sbb al,5 → 5-5-CF(1) = 0xff 且 CF 仍=1。
    // 0.28.0 只判 a<b，此处 a==b(5==5) 会错丢 CF；0.29.0 判 a<b+CF。
    let code = [
        0xb0, 0x01, 0x2c, 0x02, // mov al,1; sub al,2 → CF=1
        0xb0, 0x05, // mov al,5（MOV 不改 flags，CF 仍=1）
        0x1c, 0x05, // sbb al,5 → 5-5-1 = 0xff
        0x0f, 0x92, 0xc2, // setb dl：物化 CF
        0xf4,
    ];
    let (c, _, s) = run(&code);
    halted(&s, "sbb");
    assert_eq!(c.regs[RAX] & 0xff, 0xff, "5-5-CF(1) 必须为 0xff");
    assert_ne!(c.flags & CF, 0, "a==b 且 CF=1 时 SBB 必须继续置 CF");
    assert_eq!(c.regs[RDX] & 0xff, 1, "setb 必须物化 CF=1");

    // 反证：清 CF 后同样 sbb al,5 → 5-5-0 = 0，CF=0。
    let code2 = [
        0xb0, 0x05, 0x38, 0xc0, // mov al,5; cmp al,al → CF=0, ZF=1
        0x1c, 0x05, // sbb al,5 → 0
        0xf4,
    ];
    let (c2, _, s2) = run(&code2);
    halted(&s2, "sbb no carry");
    assert_eq!(c2.regs[RAX] & 0xff, 0, "CF=0 时 5-5 应为 0");
    assert_eq!(c2.flags & CF, 0, "CF=0 时 SBB 不得置 CF");
}

#[test]
fn parity_flag_sets_on_even_low_byte_and_setp_materializes() {
    // mov al,3; add al,0 → al=0x03（低字节 2 个 1，偶数）→ PF=1。
    let code = [0xb0, 0x03, 0x04, 0x00, 0x0f, 0x9a, 0xc2, 0xf4]; // setp dl
    let (c, _, s) = run(&code);
    halted(&s, "parity even");
    assert_ne!(c.flags & PF, 0, "0x03 低字节偶数个 1 必须置 PF");
    assert_eq!(c.regs[RDX] & 0xff, 1, "setp 必须物化 PF=1");

    // mov al,7; add al,0 → 0x07（3 个 1，奇数）→ PF=0，setnp dl=1。
    let code2 = [0xb0, 0x07, 0x04, 0x00, 0x0f, 0x9b, 0xc2, 0xf4];
    let (c2, _, s2) = run(&code2);
    halted(&s2, "parity odd");
    assert_eq!(c2.flags & PF, 0, "0x07 低字节奇数个 1 不得置 PF");
    assert_eq!(c2.regs[RDX] & 0xff, 1, "setnp 必须物化 PF=0");
}

#[test]
fn aux_carry_sets_on_low_nibble_overflow() {
    // mov al,0x0f; add al,1 → 0x10，低 4 位 0xf+1 进位 → AF=1
    let code = [0xb0, 0x0f, 0x04, 0x01, 0xf4];
    let (c, _, s) = run(&code);
    halted(&s, "aux carry");
    assert_eq!(c.regs[RAX] & 0xff, 0x10);
    assert_ne!(c.flags & AF, 0, "低 4 位进位必须置 AF");

    // mov al,0x10; add al,1 → AF=0
    let code2 = [0xb0, 0x10, 0x04, 0x01, 0xf4];
    let (c2, _, s2) = run(&code2);
    halted(&s2, "no aux carry");
    assert_eq!(c2.flags & AF, 0, "低 4 位无进位不得置 AF");
}

#[test]
fn logic_ops_clear_carry_overflow_aux() {
    // sub al,al 之前先制造 CF/OF/AF：mov al,0x7f; add al,1 → OF=1,CF=0,AF=1
    // xor al,al → 逻辑运算清 CF/OF/AF，ZF=1
    let code = [0xb0, 0x7f, 0x04, 0x01, 0x30, 0xc0, 0xf4];
    let (c, _, s) = run(&code);
    halted(&s, "logic flags");
    assert_ne!(c.flags & ZF, 0, "xor al,al 必须置 ZF");
    assert_eq!(c.flags & CF, 0, "逻辑运算必须清 CF");
    assert_eq!(c.flags & OF, 0, "逻辑运算必须清 OF");
    assert_eq!(c.flags & AF, 0, "逻辑运算必须清 AF");
}

#[test]
fn cmp_does_not_write_back_but_sets_flags() {
    // mov al,5; cmp al,5 → ZF=1, al 仍 5
    let code = [0xb0, 0x05, 0x3c, 0x05, 0xf4];
    let (c, _, s) = run(&code);
    halted(&s, "cmp");
    assert_eq!(c.regs[RAX] & 0xff, 5, "CMP 不得写回目标");
    assert_ne!(c.flags & ZF, 0, "相等比较必须置 ZF");
}

// ---- 0.30.0 / WP3.7：LAHF / SAHF，给无 SETcc 的 AF/PF 一个可差分物化通道 ----

#[test]
fn lahf_materializes_aux_carry_and_parity_into_ah() {
    // mov al,0x0f; add al,1 → al=0x10，AF=1、PF=0、CF/OF/ZF/SF=0
    // lahf → AH = SF:ZF:0:AF:0:PF:1:CF = 0b0001_0010 = 0x12
    let code = [0xb0, 0x0f, 0x04, 0x01, 0x9f, 0xf4];
    let (c, _, s) = run(&code);
    halted(&s, "lahf aux carry");
    assert_ne!(c.flags & AF, 0, "低 4 位进位必须置 AF");
    assert_eq!(c.flags & PF, 0, "0x10 低字节奇数个 1，PF 必须为 0");
    assert_eq!(
        c.regs[RAX] & 0xffff,
        0x1210,
        "LAHF 必须把 AF 物化进 AH，且 bit1 恒 1"
    );

    // 反证：低 4 位无进位时 AH 的 AF 位为 0。
    let code2 = [0xb0, 0x10, 0x04, 0x01, 0x9f, 0xf4];
    let (c2, _, s2) = run(&code2);
    halted(&s2, "lahf no aux carry");
    // 0x11 低字节两位 1 → PF=1，故 AH=0x06（AF 位为 0）。
    assert_eq!(
        c2.regs[RAX] & 0xffff,
        0x0611,
        "无 AF 时 AH 的 AF 位必须为 0"
    );
}

#[test]
fn lahf_materializes_aux_borrow_and_even_parity() {
    // mov al,0; sub al,1 → al=0xff，AF=1（半借位）、CF=1、SF=1、PF=1（8 个 1 偶校验）
    // lahf → AH = 0x80|0x10|0x04|0x02|0x01 = 0x97
    let code = [0xb0, 0x00, 0x2c, 0x01, 0x9f, 0xf4];
    let (c, _, s) = run(&code);
    halted(&s, "lahf aux borrow");
    assert_ne!(c.flags & AF, 0, "低 4 位借位必须置 AF");
    assert_ne!(c.flags & PF, 0, "0xff 低字节偶校验必须置 PF");
    assert_eq!(
        c.regs[RAX] & 0xffff,
        0x97ff,
        "LAHF 必须同时物化 SF/AF/PF/CF"
    );
}

#[test]
fn sahf_restores_aux_from_ah() {
    // lahf 得到 AH=0x12（AF=1），改写 AH=0x02（AF=0）后 sahf 必须清掉 AF。
    let code = [
        0xb0, 0x0f, 0x04, 0x01, // mov al,0x0f; add al,1 → AF=1
        0x9f, // lahf → AH=0x12
        0xb4, 0x02, // mov ah,0x02 → AF 位清零
        0x9e, // sahf → flags 的 AF 被清
        0x9f, 0xf4, // lahf 回读
    ];
    let (c, _, s) = run(&code);
    halted(&s, "sahf clears aux");
    assert_eq!(c.flags & AF, 0, "SAHF 必须按 AH 清掉 AF");
    assert_eq!(c.flags & CF, 0, "SAHF 必须按 AH 清掉 CF");
    assert_eq!(
        c.regs[RAX] & 0xffff,
        0x0210,
        "SAHF 不改 AL，回读 AH 应为 0x02"
    );

    // 反向：AH=0x12 → sahf 应置 AF，且随后 lahf 回读仍为 0x12。
    let code2 = [0xb4, 0x12, 0x9e, 0x9f, 0xf4];
    let (c2, _, s2) = run(&code2);
    halted(&s2, "sahf sets aux");
    assert_ne!(c2.flags & AF, 0, "SAHF 必须按 AH 置 AF");
    assert_eq!(c2.regs[RAX] & 0xff00, 0x1200);
}

#[test]
fn pushf_popf_roundtrip_preserves_aux_and_parity() {
    // 先造 AF=1/PF=0，pushf 保存，改 AL 后 popf 恢复，lahf 物化验证。
    let code = [
        0xb0, 0x0f, 0x04, 0x01, // al=0x10, AF=1
        0x9c, // pushf
        0xb0, 0x00, // mov al,0（mov 不动 flags）
        0x9d, // popf
        0x9f, 0xf4, // lahf
    ];
    let (c, _, s) = run(&code);
    halted(&s, "pushf/popf roundtrip");
    assert_ne!(c.flags & AF, 0, "popf 必须恢复 AF");
    assert_eq!(c.regs[RAX] & 0xffff, 0x1200, "popf 后 LAHF 应回读到 0x12");
}

// ---- 0.31.0 / WP3.7：ENTER imm16,imm8 —— 函数序言栈帧 ----

#[test]
fn enter_level0_creates_frame_and_leave_restores() {
    // enter 0x10,0 等价于 push rbp; mov rbp,rsp; sub rsp,0x10（不压 frameTemp）
    let code = [0xc8, 0x10, 0x00, 0x00, 0xf4];
    let (c, m, s) = run(&code);
    halted(&s, "enter level0");
    assert_eq!(c.regs[RBP], 0x87f8, "RBP 应指向保存的旧 RBP");
    assert_eq!(c.regs[RSP], 0x87e8, "RSP = RBP - frameSize");
    assert_eq!(m.read_u64(0x87f8).unwrap(), 0x8800, "栈上应保存旧 RBP");

    let code2 = [0xc8, 0x00, 0x00, 0x00, 0xf4];
    let (c2, _, s2) = run(&code2);
    halted(&s2, "enter level0 zero frame");
    assert_eq!(c2.regs[RSP], 0x87f8, "0 层只压一个 RBP，不压 frameTemp");

    let code3 = [0xc8, 0x30, 0x00, 0x00, 0xc9, 0xf4]; // enter; leave
    let (c3, _, s3) = run(&code3);
    halted(&s3, "enter/leave");
    assert_eq!(c3.regs[RSP], 0x8800, "leave 必须恢复 RSP");
    assert_eq!(c3.regs[RBP], 0x8800, "leave 必须恢复 RBP");
}

#[test]
fn enter_level1_pushes_frame_temp() {
    // nesting=1：push RBP → push frameTemp，RBP 指向 frameTemp 槽。
    let code = [0xc8, 0x20, 0x00, 0x01, 0xf4];
    let (c, m, s) = run(&code);
    halted(&s, "enter level1");
    assert_eq!(c.regs[RBP], 0x87f8, "RBP 应指向 frameTemp 槽");
    assert_eq!(c.regs[RSP], 0x87d0, "RSP = 0x8800 - 8 - 8 - 0x20");
    assert_eq!(m.read_u64(0x87f8).unwrap(), 0x8800, "先压旧 RBP");
    assert_eq!(m.read_u64(0x87f0).unwrap(), 0x87f8, "再压 frameTemp");
}

#[test]
fn enter_level2_copies_outer_frame() {
    // nesting=2：额外把 [旧RBP-8] 复制到新帧，用于嵌套过程访问外层局部量。
    let code = [0xc8, 0x10, 0x00, 0x02, 0xf4];
    // 真实嵌套布局：调用者已建帧，RBP=0x8900 且 [RBP-8] 是外层帧内容。
    let (c, m, s) = run_with(&code, |c, m| {
        c.regs[RBP] = 0x8900;
        m.write_u64(0x88f8, 0xdead_beef).unwrap();
    });
    halted(&s, "enter level2");
    assert_eq!(c.regs[RBP], 0x87f8, "RBP 回写最后一次 frameTemp");
    assert_eq!(c.regs[RSP], 0x87d8, "RSP = 0x8800 - 8 - 8 - 8 - 0x10");
    assert_eq!(
        m.read_u64(0x87f0).unwrap(),
        0xdead_beef,
        "必须复制外层帧内容"
    );
    assert_eq!(m.read_u64(0x87e8).unwrap(), 0x87f8, "必须压 frameTemp");
}

#[test]
fn enter_masks_nesting_level_to_low_five_bits() {
    // imm8 高 3 位忽略：0x21 与 0x01 等价（规范里 nesting level 取低 5 位）。
    let (ca, _, sa) = run(&[0xc8, 0x20, 0x00, 0x01, 0xf4]);
    let (cb, _, sb) = run(&[0xc8, 0x20, 0x00, 0x21, 0xf4]);
    halted(&sa, "enter nesting 1");
    halted(&sb, "enter nesting masked");
    assert_eq!(ca.regs[RSP], cb.regs[RSP]);
    assert_eq!(ca.regs[RBP], cb.regs[RBP]);
}

// ---- 0.32.0 / WP3.7：SSE2 最小可用子集 ----

#[test]
fn movdqa_loads_memory_then_copies_register() {
    // 0F 6F /r：先从 [RDX] 小端加载 16 字节到 XMM0，再寄存器间复制到 XMM1。
    let code = [0x0f, 0x6f, 0x02, 0x0f, 0x6f, 0xc8, 0xf4];
    let payload: u128 = 0x0123_4567_89ab_cdef_dead_beef_1213_1415;
    let (c, _, s) = run_with(&code, |c, m| {
        c.regs[RDX] = 0x9000;
        m.write(0x9000, &payload.to_le_bytes()).unwrap();
    });
    halted(&s, "movdqa");
    assert_eq!(c.xmm[0], payload, "XMM0 必须按小端加载 16 字节");
    assert_eq!(c.xmm[1], payload, "XMM1 必须等于 XMM0");
}

#[test]
fn pxor_xors_lanes_bitwise() {
    let code = [0x0f, 0xef, 0xc1, 0xf4]; // PXOR xmm0, xmm1
    let (c, _, s) = run_with(&code, |c, _| {
        c.xmm[0] = 0xffff_0000_ffff_0000_ffff_0000_ffff_0000;
        c.xmm[1] = 0x0f0f_0f0f_0f0f_0f0f_0f0f_0f0f_0f0f_0f0f;
    });
    halted(&s, "pxor");
    assert_eq!(
        c.xmm[0], 0xf0f0_0f0f_f0f0_0f0f_f0f0_0f0f_f0f0_0f0f,
        "PXOR 必须逐位异或整个 128 位"
    );
    assert_eq!(c.xmm[1], 0x0f0f_0f0f_0f0f_0f0f_0f0f_0f0f_0f0f_0f0f);
}

#[test]
fn paddd_does_not_carry_across_32bit_lanes() {
    // 关键反证：若误用 u128 整体加，lane0 的进位会污染 lane1。
    // 0.32.0 真后端差分纠正：PADDD 是 0F FE；0F FD 是 16 位的 PADDW。
    let code = [0x0f, 0xfe, 0xc1, 0xf4]; // PADDD xmm0, xmm1
    let (c, _, s) = run_with(&code, |c, _| {
        // lane0: ffffffff+1=0（丢弃进位）；lane1: 0+0=0；
        // lane2: 80000000+80000000=0；lane3: f+1=10。
        c.xmm[0] = 0x0000_000f_8000_0000_0000_0000_ffff_ffff;
        c.xmm[1] = 0x0000_0001_8000_0000_0000_0000_0000_0001;
    });
    halted(&s, "paddd");
    assert_eq!(
        c.xmm[0], 0x0000_0010_0000_0000_0000_0000_0000_0000,
        "每个 32 位 lane 独立 wrapping 加，不得跨 lane 进位"
    );
}

#[test]
fn paddw_uses_16bit_lanes_not_32bit() {
    // 0F FD 是 PADDW（8×16 位），不是 PADDD。真后端差分曾在此捕获误实现。
    // word0: ffff+1→0000（丢弃进位）；word1: ffff+0→ffff（不被 word0 进位污染）。
    let code = [0x0f, 0xfd, 0xc1, 0xf4]; // PADDW xmm0, xmm1
    let (c, _, s) = run_with(&code, |c, _| {
        c.xmm[0] = 0x0000_0000_0000_0000_0000_0000_ffff_ffff;
        c.xmm[1] = 0x0000_0000_0000_0000_0000_0000_0000_0001;
    });
    halted(&s, "paddw");
    assert_eq!(
        c.xmm[0], 0x0000_0000_0000_0000_0000_0000_ffff_0000,
        "PADDW 按 16 位 lane wrapping 加：低 word 进位不得进入相邻 word"
    );
}

#[test]
fn movd_materializes_low32_to_gpr() {
    // 66 0F 7E /r：把 XMM0 低 32 位物化到 EAX，供语义档逐位比较。
    let code = [0x66, 0x0f, 0x7e, 0xc0, 0xf4];
    let (c, _, s) = run_with(&code, |c, _| {
        c.xmm[0] = 0x1122_3344_5566_7788_99aa_bbcc_ddee_ff00;
    });
    halted(&s, "movd");
    assert_eq!(
        c.regs[RAX] & 0xffff_ffff,
        0xddee_ff00,
        "EAX 应得 XMM0 低 32 位"
    );
    assert_eq!(c.regs[RAX] >> 32, 0, "写 32 位寄存器须零扩展高半部");
}

// ---- 0.33.0 / WP3.7：SSE2 整数逻辑、减法与相等比较 ----

#[test]
fn pand_and_pandn_and_por_are_bitwise() {
    let (c, _, s) = run_with(&[0x66, 0x0f, 0xdb, 0xc1, 0xf4], |c, _| {
        c.xmm[0] = 0xffff_0000_ffff_0000_ffff_0000_ffff_0000;
        c.xmm[1] = 0x0f0f_0f0f_0f0f_0f0f_0f0f_0f0f_0f0f_0f0f;
    });
    halted(&s, "pand");
    assert_eq!(c.xmm[0], 0x0f0f_0000_0f0f_0000_0f0f_0000_0f0f_0000);

    let (c, _, s) = run_with(&[0x66, 0x0f, 0xdf, 0xc1, 0xf4], |c, _| {
        c.xmm[0] = 0xffff_0000_ffff_0000_ffff_0000_ffff_0000;
        c.xmm[1] = 0x0f0f_0f0f_0f0f_0f0f_0f0f_0f0f_0f0f_0f0f;
    });
    halted(&s, "pandn");
    assert_eq!(c.xmm[0], 0x0000_0f0f_0000_0f0f_0000_0f0f_0000_0f0f);

    let (c, _, s) = run_with(&[0x66, 0x0f, 0xeb, 0xc1, 0xf4], |c, _| {
        c.xmm[0] = 0xff00_ff00_ff00_ff00_ff00_ff00_ff00_ff00;
        c.xmm[1] = 0x0f0f_0f0f_0f0f_0f0f_0f0f_0f0f_0f0f_0f0f;
    });
    halted(&s, "por");
    assert_eq!(c.xmm[0], 0xff0f_ff0f_ff0f_ff0f_ff0f_ff0f_ff0f_ff0f);
}

#[test]
fn psubw_does_not_borrow_across_16bit_lanes() {
    let code = [0x66, 0x0f, 0xf9, 0xc1, 0xf4]; // PSUBW xmm0, xmm1
    let (c, _, s) = run_with(&code, |c, _| {
        // lane0: 0000-0001→ffff；lane1: 0001-0000→0001（不得被 lane0 借位污染）。
        c.xmm[0] = 0x0000_0000_0000_0000_0002_ffff_0001_0000;
        c.xmm[1] = 0x0000_0000_0000_0000_0001_ffff_0000_0001;
    });
    halted(&s, "psubw");
    assert_eq!(
        c.xmm[0], 0x0000_0000_0000_0000_0001_0000_0001_ffff,
        "PSUBW 必须按 16 位 lane 独立 wrapping 减"
    );
}

#[test]
fn psubd_does_not_borrow_across_32bit_lanes() {
    let code = [0x66, 0x0f, 0xfa, 0xc1, 0xf4]; // PSUBD xmm0, xmm1
    let (c, _, s) = run_with(&code, |c, _| {
        // lane0: 0-1→ffffffff；lane1: 1-0→1；lane2: 80000000-1→7fffffff。
        c.xmm[0] = 0xffff_ffff_8000_0000_0000_0001_0000_0000;
        c.xmm[1] = 0xffff_ffff_0000_0001_0000_0000_0000_0001;
    });
    halted(&s, "psubd");
    assert_eq!(
        c.xmm[0], 0x0000_0000_7fff_ffff_0000_0001_ffff_ffff,
        "PSUBD 必须按 32 位 lane 独立 wrapping 减"
    );
}

#[test]
fn pcmpeqd_emits_all_ones_only_on_equal_lanes() {
    let code = [0x66, 0x0f, 0x76, 0xc1, 0xf4]; // PCMPEQD xmm0, xmm1
    let (c, _, s) = run_with(&code, |c, _| {
        c.xmm[0] = 0xffff_ffff_0000_0000_0000_0001_0000_0001;
        c.xmm[1] = 0xffff_ffff_0000_0000_0000_0002_0000_0001;
    });
    halted(&s, "pcmpeqd");
    assert_eq!(
        c.xmm[0], 0xffff_ffff_ffff_ffff_0000_0000_ffff_ffff,
        "相等 lane 写全 1，不等 lane 写全 0"
    );
}

// ---- 0.34.0 / WP3.7：SSE2 64 位整数加减与 16/32/64 位移位 ----

#[test]
fn paddq_wraps_without_carrying_into_high_qword() {
    let code = [0x66, 0x0f, 0xd4, 0xc1, 0xf4]; // PADDQ xmm0, xmm1
    let (c, _, s) = run_with(&code, |c, _| {
        c.xmm[0] = 0x0000_000f_8000_0000_0000_0001_ffff_ffff;
        c.xmm[1] = 0x0000_0001_0000_0000_0000_0000_0000_0001;
    });
    halted(&s, "paddq");
    assert_eq!(
        c.xmm[0], 0x0000_0010_8000_0000_0000_0002_0000_0000,
        "PADDQ 必须按 64 位 lane wrapping 加，低 lane 进位不得污染高 lane"
    );
}

#[test]
fn psubq_does_not_borrow_across_qwords() {
    let code = [0x66, 0x0f, 0xfb, 0xc1, 0xf4]; // PSUBQ xmm0, xmm1
    let (c, _, s) = run_with(&code, |c, _| {
        c.xmm[0] = 0x0000_0000_0000_0002_0000_0000_0000_0001;
        c.xmm[1] = 0x0000_0000_0000_0001_0000_0000_0000_0003;
    });
    halted(&s, "psubq");
    assert_eq!(
        c.xmm[0], 0x0000_0000_0000_0001_ffff_ffff_ffff_fffe,
        "PSUBQ 必须按 64 位 lane wrapping 减，低 lane 借位不得传播到高 lane"
    );
}

#[test]
fn word_shifts_saturate_counts_and_preserve_sign() {
    let values = 0x0020_0001_0002_8000_0010_7fff_0001_ffff;
    let counts = 0x0004_000f_0003_0011_0000_0010_0002_0001;

    let (c, _, s) = run_with(&[0x66, 0x0f, 0xf1, 0xc1, 0xf4], |c, _| {
        c.xmm[0] = values;
        c.xmm[1] = counts;
    });
    halted(&s, "psllw");
    assert_eq!(c.xmm[0], 0x0200_8000_0010_0000_0010_0000_0004_fffe);

    let (c, _, s) = run_with(&[0x66, 0x0f, 0xd1, 0xc1, 0xf4], |c, _| {
        c.xmm[0] = values;
        c.xmm[1] = counts;
    });
    halted(&s, "psrlw");
    assert_eq!(c.xmm[0], 0x0002_0000_0000_0000_0010_0000_0000_7fff);

    let (c, _, s) = run_with(&[0x66, 0x0f, 0xe1, 0xc1, 0xf4], |c, _| {
        c.xmm[0] = values;
        c.xmm[1] = counts;
    });
    halted(&s, "psraw");
    assert_eq!(
        c.xmm[0], 0x0002_0000_0000_ffff_0010_0000_0000_ffff,
        "PSRAW 的 count 超界时按符号位饱和，不得按逻辑右移归零"
    );
}

#[test]
fn dword_shifts_do_not_cross_lanes() {
    let values = 0x0000_0010_7fff_ffff_0000_0001_ffff_ffff;
    let counts = 0x0000_0000_0000_0020_0000_0002_0000_0001;

    let (c, _, s) = run_with(&[0x66, 0x0f, 0xf2, 0xc1, 0xf4], |c, _| {
        c.xmm[0] = values;
        c.xmm[1] = counts;
    });
    halted(&s, "pslld");
    assert_eq!(c.xmm[0], 0x0000_0010_0000_0000_0000_0004_ffff_fffe);

    let (c, _, s) = run_with(&[0x66, 0x0f, 0xd2, 0xc1, 0xf4], |c, _| {
        c.xmm[0] = values;
        c.xmm[1] = counts;
    });
    halted(&s, "psrld");
    assert_eq!(c.xmm[0], 0x0000_0010_0000_0000_0000_0000_7fff_ffff);

    let (c, _, s) = run_with(&[0x66, 0x0f, 0xe2, 0xc1, 0xf4], |c, _| {
        c.xmm[0] = values;
        c.xmm[1] = counts;
    });
    halted(&s, "psrad");
    assert_eq!(c.xmm[0], 0x0000_0010_0000_0000_0000_0000_ffff_ffff);
}

#[test]
fn qword_shifts_operate_on_64bit_lanes() {
    let values = 0x0000_0010_7fff_ffff_0000_0001_ffff_ffff;
    let counts = 0x0000_0000_0000_0004_0000_0000_0000_0001;

    let (c, _, s) = run_with(&[0x66, 0x0f, 0xf3, 0xc1, 0xf4], |c, _| {
        c.xmm[0] = values;
        c.xmm[1] = counts;
    });
    halted(&s, "psllq");
    assert_eq!(c.xmm[0], 0x0000_0107_ffff_fff0_0000_0003_ffff_fffe);

    let (c, _, s) = run_with(&[0x66, 0x0f, 0xd3, 0xc1, 0xf4], |c, _| {
        c.xmm[0] = values;
        c.xmm[1] = counts;
    });
    halted(&s, "psrlq");
    assert_eq!(c.xmm[0], 0x0000_0001_07ff_ffff_0000_0000_ffff_ffff);
}

// 0.34.0：立即数形式（66 0F 71/72/73 /sub ib）。真后端对寄存器计数形式有
// quirk，因此差分 case 用这一组编码；解释器同时保留两种形式以防误改语义。
#[test]
fn imm_word_shifts_use_subfield_and_imm8() {
    let values = 0x0020_0001_0002_8000_0010_7fff_0001_ffff;

    let (c, _, s) = run_with(&[0x66, 0x0f, 0x71, 0xf0, 0x01, 0xf4], |c, _| {
        c.xmm[0] = values;
    });
    halted(&s, "psllw imm");
    assert_eq!(c.xmm[0], 0x0040_0002_0004_0000_0020_fffe_0002_fffe);

    let (c, _, s) = run_with(&[0x66, 0x0f, 0x71, 0xd0, 0x01, 0xf4], |c, _| {
        c.xmm[0] = values;
    });
    halted(&s, "psrlw imm");
    assert_eq!(c.xmm[0], 0x0010_0000_0001_4000_0008_3fff_0000_7fff);

    let (c, _, s) = run_with(&[0x66, 0x0f, 0x71, 0xe0, 0x01, 0xf4], |c, _| {
        c.xmm[0] = values;
    });
    halted(&s, "psraw imm");
    assert_eq!(c.xmm[0], 0x0010_0000_0001_c000_0008_3fff_0000_ffff);
}

#[test]
fn imm_dword_shifts_use_subfield_and_imm8() {
    let values = 0x0000_0010_7fff_ffff_0000_0001_ffff_ffff;

    let (c, _, s) = run_with(&[0x66, 0x0f, 0x72, 0xf0, 0x02, 0xf4], |c, _| {
        c.xmm[0] = values;
    });
    halted(&s, "pslld imm");
    assert_eq!(c.xmm[0], 0x0000_0040_ffff_fffc_0000_0004_ffff_fffc);

    let (c, _, s) = run_with(&[0x66, 0x0f, 0x72, 0xd0, 0x02, 0xf4], |c, _| {
        c.xmm[0] = values;
    });
    halted(&s, "psrld imm");
    assert_eq!(c.xmm[0], 0x0000_0004_1fff_ffff_0000_0000_3fff_ffff);

    let (c, _, s) = run_with(&[0x66, 0x0f, 0x72, 0xe0, 0x02, 0xf4], |c, _| {
        c.xmm[0] = values;
    });
    halted(&s, "psrad imm");
    assert_eq!(c.xmm[0], 0x0000_0004_1fff_ffff_0000_0000_ffff_ffff);
}

#[test]
fn imm_qword_shifts_use_subfield_and_imm8() {
    let values = 0x0000_0010_7fff_ffff_0000_0001_ffff_ffff;

    let (c, _, s) = run_with(&[0x66, 0x0f, 0x73, 0xf0, 0x04, 0xf4], |c, _| {
        c.xmm[0] = values;
    });
    halted(&s, "psllq imm");
    assert_eq!(c.xmm[0], 0x0000_0107_ffff_fff0_0000_001f_ffff_fff0);

    let (c, _, s) = run_with(&[0x66, 0x0f, 0x73, 0xd0, 0x04, 0xf4], |c, _| {
        c.xmm[0] = values;
    });
    halted(&s, "psrlq imm");
    assert_eq!(c.xmm[0], 0x0000_0001_07ff_ffff_0000_0000_1fff_ffff);
}

// ---- 0.35.0 / WP3.7：SSE2 饱和整数加减 ----
// 期望值由独立 Python 语义计算器推导，不从解释器输出抄写。

#[test]
fn addsb_addsw_saturate_signed_8_and_16_bit_lanes() {
    let a = 0x0001_7e80_01ff_7f00_807f_7e01_ff00_807f;
    let b = 0x7f7f_7f7f_7f7f_7f7f_7f7f_7f7f_7f7f_7f7f;

    let (c, _, s) = run_with(&[0x66, 0x0f, 0xec, 0xc1, 0xf4], |c, _| {
        c.xmm[0] = a;
        c.xmm[1] = b;
    });
    halted(&s, "paddsb");
    assert_eq!(
        c.xmm[0], 0x7f7f_7fff_7f7e_7f7f_ff7f_7f7f_7e7f_ff7f,
        "PADDSB 必须按 8 位有符号 lane 饱和加，正向溢出钉在 0x7f"
    );

    let (c, _, s) = run_with(&[0x66, 0x0f, 0xed, 0xc1, 0xf4], |c, _| {
        c.xmm[0] = a;
        c.xmm[1] = b;
    });
    halted(&s, "paddsw");
    assert_eq!(
        c.xmm[0], 0x7f80_7fff_7fff_7fff_fffe_7fff_7e7f_fffe,
        "PADDSW 必须按 16 位有符号 lane 饱和加"
    );
}

#[test]
fn paddusb_paddusw_saturate_unsigned_8_and_16_bit_lanes() {
    let a = 0x0001_7e80_01ff_7f00_807f_7e01_ff00_807f;
    let b = 0x7f7f_7f7f_7f7f_7f7f_7f7f_7f7f_7f7f_7f7f;

    let (c, _, s) = run_with(&[0x66, 0x0f, 0xdc, 0xc1, 0xf4], |c, _| {
        c.xmm[0] = a;
        c.xmm[1] = b;
    });
    halted(&s, "paddusb");
    assert_eq!(
        c.xmm[0], 0x7f80_fdff_80ff_fe7f_fffe_fd80_ff7f_fffe,
        "PADDUSB 必须按 8 位无符号 lane 饱和加到 0xff"
    );

    let (c, _, s) = run_with(&[0x66, 0x0f, 0xdd, 0xc1, 0xf4], |c, _| {
        c.xmm[0] = a;
        c.xmm[1] = b;
    });
    halted(&s, "paddusw");
    assert_eq!(
        c.xmm[0], 0x7f80_fdff_817e_fe7f_fffe_fd80_ffff_fffe,
        "PADDUSW 必须按 16 位无符号 lane 饱和加到 0xffff"
    );
}

#[test]
fn psubsb_psubsw_saturate_signed_8_and_16_bit_lanes() {
    let a = 0x0080_7f01_0080_ff7f_7f00_8001_ff7f_0080;
    let b = 0x0101_0101_0101_0101_0101_0101_0101_0101;

    let (c, _, s) = run_with(&[0x66, 0x0f, 0xe8, 0xc1, 0xf4], |c, _| {
        c.xmm[0] = a;
        c.xmm[1] = b;
    });
    halted(&s, "psubsb");
    assert_eq!(
        c.xmm[0], 0xff80_7e00_ff80_fe7e_7eff_8000_fe7e_ff80,
        "PSUBSB 必须按 8 位有符号 lane 饱和减，负向钉在 0x80"
    );

    let (c, _, s) = run_with(&[0x66, 0x0f, 0xe9, 0xc1, 0xf4], |c, _| {
        c.xmm[0] = a;
        c.xmm[1] = b;
    });
    halted(&s, "psubsw");
    assert_eq!(
        c.xmm[0], 0xff7f_7e00_ff7f_fe7e_7dff_8000_fe7e_ff7f,
        "PSUBSW 必须按 16 位有符号 lane 饱和减"
    );
}

#[test]
fn psubusb_psubusw_saturate_unsigned_8_and_16_bit_lanes() {
    let a = 0x0080_7f01_0080_ff7f_7f00_8001_ff7f_0080;
    let b = 0x0101_0101_0101_0101_0101_0101_0101_0101;

    let (c, _, s) = run_with(&[0x66, 0x0f, 0xd8, 0xc1, 0xf4], |c, _| {
        c.xmm[0] = a;
        c.xmm[1] = b;
    });
    halted(&s, "psubusb");
    assert_eq!(
        c.xmm[0], 0x007f_7e00_007f_fe7e_7e00_7f00_fe7e_007f,
        "PSUBUSB 必须按 8 位无符号 lane 饱和减到 0"
    );

    let (c, _, s) = run_with(&[0x66, 0x0f, 0xd9, 0xc1, 0xf4], |c, _| {
        c.xmm[0] = a;
        c.xmm[1] = b;
    });
    halted(&s, "psubusw");
    assert_eq!(
        c.xmm[0], 0x0000_7e00_0000_fe7e_7dff_7f00_fe7e_0000,
        "PSUBUSW 必须按 16 位无符号 lane 饱和减到 0"
    );
}

#[test]
fn saturating_add_does_not_propagate_across_8bit_lanes() {
    // lane0 = 0x7f + 0x7f 触发正饱和到 0x7f；lane1 及更高位保持原值 0x55。
    let a = 0x5555_5555_5555_5555_5555_5555_5555_007f;
    let b = 0x0000_0000_0000_0000_0000_0000_0000_7f7f;

    let (c, _, s) = run_with(&[0x66, 0x0f, 0xec, 0xc1, 0xf4], |c, _| {
        c.xmm[0] = a;
        c.xmm[1] = b;
    });
    halted(&s, "paddsb cross lane");
    assert_eq!(
        c.xmm[0], 0x5555_5555_5555_5555_5555_5555_5555_7f7f,
        "lane0 的饱和不得传播到 lane1 及更高 lane"
    );
}

// ---- 0.36.0 / WP3.7：SSE2 整数乘法与 min/max 比较 ----
// 期望值由独立 Python 语义计算器推导（/tmp/calc_036_opcode.py），与差分 case
// 使用同一组字节常量，便于两处互相印证。

#[test]
fn pmullw_pmulhw_multiply_low_and_high_signed_16bit_lanes() {
    // A/B 取自差分常量 SSE_MUL_AB；有符号 lane 含 -2、-32768、32767 等。
    let a = 0x0000_0001_7fff_0010_8000_0003_fffe_0002;
    let b = 0x0008_0007_0006_0005_0002_fffd_0003_0004;

    let (c, _, s) = run_with(&[0x66, 0x0f, 0xd5, 0xc1, 0xf4], |c, _| {
        c.xmm[0] = a;
        c.xmm[1] = b;
    });
    halted(&s, "pmullw");
    assert_eq!(
        c.xmm[0], 0x0000_0007_fffa_0050_0000_fff7_fffa_0008,
        "PMULLW 必须逐 16 位有符号 lane 相乘并取低 16 位（含 wrap）"
    );

    let (c, _, s) = run_with(&[0x66, 0x0f, 0xe5, 0xc1, 0xf4], |c, _| {
        c.xmm[0] = a;
        c.xmm[1] = b;
    });
    halted(&s, "pmulhw");
    assert_eq!(
        c.xmm[0], 0x0000_0000_0002_0000_ffff_ffff_ffff_0000,
        "PMULHW 必须逐 16 位有符号 lane 相乘并取高 16 位（负数算术右移）"
    );
}

#[test]
fn pminub_pmaxub_unsigned_min_max_8bit_lanes() {
    // A/B 取自差分常量 SSE_MINMAX_U_AB。
    let a = 0x0ff0_8778_bc34_ed12_aa55_fe01_807f_ff00;
    let b = 0x12ed_34bc_7887_f00f_55aa_fd02_7f80_00ff;

    let (c, _, s) = run_with(&[0x66, 0x0f, 0xda, 0xc1, 0xf4], |c, _| {
        c.xmm[0] = a;
        c.xmm[1] = b;
    });
    halted(&s, "pminub");
    assert_eq!(
        c.xmm[0], 0x0fed_3478_7834_ed0f_5555_fd01_7f7f_0000,
        "PMINUB 必须逐 8 位无符号 lane 取最小值"
    );

    let (c, _, s) = run_with(&[0x66, 0x0f, 0xde, 0xc1, 0xf4], |c, _| {
        c.xmm[0] = a;
        c.xmm[1] = b;
    });
    halted(&s, "pmaxub");
    assert_eq!(
        c.xmm[0], 0x12f0_87bc_bc87_f012_aaaa_fe02_8080_ffff,
        "PMAXUB 必须逐 8 位无符号 lane 取最大值"
    );
}

#[test]
fn pminsw_pmaxsw_signed_min_max_16bit_lanes() {
    // A/B 取自差分常量 SSE_MINMAX_S_AB；0x8000 有符号为 -32768，须小于 0x0001。
    let a = 0x8000_0001_7fff_0010_8000_0003_fffe_0002;
    let b = 0x0008_0007_0006_0005_0002_fffd_0003_0004;

    let (c, _, s) = run_with(&[0x66, 0x0f, 0xea, 0xc1, 0xf4], |c, _| {
        c.xmm[0] = a;
        c.xmm[1] = b;
    });
    halted(&s, "pminsw");
    assert_eq!(
        c.xmm[0], 0x8000_0001_0006_0005_8000_fffd_fffe_0002,
        "PMINSW 必须逐 16 位有符号 lane 取最小值（0x8000 < 0x0001）"
    );

    let (c, _, s) = run_with(&[0x66, 0x0f, 0xee, 0xc1, 0xf4], |c, _| {
        c.xmm[0] = a;
        c.xmm[1] = b;
    });
    halted(&s, "pmaxsw");
    assert_eq!(
        c.xmm[0], 0x0008_0007_7fff_0010_0002_0003_0003_0004,
        "PMAXSW 必须逐 16 位有符号 lane 取最大值"
    );
}

#[test]
fn packsswb_saturates_signed_words_to_bytes_with_two_sources() {
    // A/B 取自差分常量 SSE_PACK16_AB；期望值由独立语义计算器推导，
    // 并经 Unicorn 2.1.4 真后端逐位印证（见 ADR 0035）。
    let a = 0x0000_0100_7fff_0010_8000_0003_fffe_0002;
    let b = 0xff9c_0101_0080_0018_ffff_00ff_0001_ff80;
    let (c, _, s) = run_with(&[0x66, 0x0f, 0x63, 0xc1, 0xf4], |c, _| {
        c.xmm[0] = a;
        c.xmm[1] = b;
    });
    halted(&s, "packsswb");
    assert_eq!(
        c.xmm[0], 0x9c7f_7f18_ff7f_0180_007f_7f10_8003_fe02,
        "PACKSSWB：低半来自目的 reg、高半来自源 rm，16 位有符号饱和到 8 位"
    );
}

#[test]
fn packuswb_clamps_signed_words_to_unsigned_bytes() {
    let a = 0x0000_0100_7fff_0010_8000_0003_fffe_0002;
    let b = 0xff9c_0101_0080_0018_ffff_00ff_0001_ff80;
    let (c, _, s) = run_with(&[0x66, 0x0f, 0x67, 0xc1, 0xf4], |c, _| {
        c.xmm[0] = a;
        c.xmm[1] = b;
    });
    halted(&s, "packuswb");
    assert_eq!(
        c.xmm[0], 0x00ff_8018_00ff_0100_00ff_ff10_0003_0002,
        "PACKUSWB：16 位按有符号解释后钳到无符号 [0,255]，负数归零"
    );
}

#[test]
fn packssdw_saturates_signed_dwords_to_words() {
    let a = 0x7fff_ffff_0000_8000_ffff_fffe_0000_0002;
    let b = 0xffff_ffff_0000_ffff_0000_0001_ffff_8000;
    let (c, _, s) = run_with(&[0x66, 0x0f, 0x6b, 0xc1, 0xf4], |c, _| {
        c.xmm[0] = a;
        c.xmm[1] = b;
    });
    halted(&s, "packssdw");
    assert_eq!(
        c.xmm[0], 0xffff_7fff_0001_8000_7fff_7fff_fffe_0002,
        "PACKSSDW：4 个 32 位有符号 lane 饱和到 16 位，低半 reg / 高半 rm"
    );
}

// ---------------------------------------------------------------- 0.38.0 PUNPCK 交错
// A/B 取自差分常量 SSE_PUNPCK_AB；期望值由独立语义计算器推导，并经
// Unicorn 2.1.4 真后端逐位印证（见 ADR 0036）。
const PUNPCK_A: u128 = 0x0f0e0d0c0b0a09080706050403020100;
const PUNPCK_B: u128 = 0x1f1e1d1c1b1a19181716151413121110;

#[test]
fn punpck_low_bw_wd_interleaves_low_half() {
    let (c, _, s) = run_with(&[0x66, 0x0f, 0x60, 0xc1, 0xf4], |c, _| {
        c.xmm[0] = PUNPCK_A;
        c.xmm[1] = PUNPCK_B;
    });
    halted(&s, "punpcklbw");
    assert_eq!(
        c.xmm[0], 0x17071606150514041303120211011000,
        "PUNPCKLBW：低 8 字节逐字节交错，目的 reg 元素在前、源 rm 在后"
    );

    let (c, _, s) = run_with(&[0x66, 0x0f, 0x61, 0xc1, 0xf4], |c, _| {
        c.xmm[0] = PUNPCK_A;
        c.xmm[1] = PUNPCK_B;
    });
    halted(&s, "punpcklwd");
    assert_eq!(
        c.xmm[0], 0x17160706151405041312030211100100,
        "PUNPCKLWD：低 4 个 16 位 lane 交错"
    );
}

#[test]
fn punpck_low_dq_qdq_interleaves_low_half() {
    let (c, _, s) = run_with(&[0x66, 0x0f, 0x62, 0xc1, 0xf4], |c, _| {
        c.xmm[0] = PUNPCK_A;
        c.xmm[1] = PUNPCK_B;
    });
    halted(&s, "punpckldq");
    assert_eq!(
        c.xmm[0], 0x17161514070605041312111003020100,
        "PUNPCKLDQ：低 2 个 32 位 lane 交错"
    );

    let (c, _, s) = run_with(&[0x66, 0x0f, 0x6c, 0xc1, 0xf4], |c, _| {
        c.xmm[0] = PUNPCK_A;
        c.xmm[1] = PUNPCK_B;
    });
    halted(&s, "punpcklqdq");
    assert_eq!(
        c.xmm[0], 0x17161514131211100706050403020100,
        "PUNPCKLQDQ：低 1 个 64 位 lane 交错"
    );
}

#[test]
fn punpck_high_bw_wd_interleaves_high_half() {
    let (c, _, s) = run_with(&[0x66, 0x0f, 0x68, 0xc1, 0xf4], |c, _| {
        c.xmm[0] = PUNPCK_A;
        c.xmm[1] = PUNPCK_B;
    });
    halted(&s, "punpckhbw");
    assert_eq!(
        c.xmm[0], 0x1f0f1e0e1d0d1c0c1b0b1a0a19091808,
        "PUNPCKHBW：高 8 字节逐字节交错，目的 reg 元素在前、源 rm 在后"
    );

    let (c, _, s) = run_with(&[0x66, 0x0f, 0x69, 0xc1, 0xf4], |c, _| {
        c.xmm[0] = PUNPCK_A;
        c.xmm[1] = PUNPCK_B;
    });
    halted(&s, "punpckhwd");
    assert_eq!(
        c.xmm[0], 0x1f1e0f0e1d1c0d0c1b1a0b0a19180908,
        "PUNPCKHWD：高 4 个 16 位 lane 交错"
    );
}

#[test]
fn punpck_high_dq_qdq_interleaves_high_half() {
    let (c, _, s) = run_with(&[0x66, 0x0f, 0x6a, 0xc1, 0xf4], |c, _| {
        c.xmm[0] = PUNPCK_A;
        c.xmm[1] = PUNPCK_B;
    });
    halted(&s, "punpckhdq");
    assert_eq!(
        c.xmm[0], 0x1f1e1d1c0f0e0d0c1b1a19180b0a0908,
        "PUNPCKHDQ：高 2 个 32 位 lane 交错"
    );

    let (c, _, s) = run_with(&[0x66, 0x0f, 0x6d, 0xc1, 0xf4], |c, _| {
        c.xmm[0] = PUNPCK_A;
        c.xmm[1] = PUNPCK_B;
    });
    halted(&s, "punpckhqdq");
    assert_eq!(
        c.xmm[0], 0x1f1e1d1c1b1a19180f0e0d0c0b0a0908,
        "PUNPCKHQDQ：高 1 个 64 位 lane 交错"
    );
}

// ---------------------------------------------------------------- 0.39.0 PMULUDQ + 洗牌
// A/B 取自差分常量 SSE_SHUFFLE_AB；期望值由独立 Python 语义计算器推导，
// 并经 Unicorn 2.1.4 真后端逐位印证（见 ADR 0037）。
const SHUF_A: u128 = 0x0f0e0d0c0b0a09080706050403020100;
const SHUF_B: u128 = 0x1f1e1d1c1b1a19181716151413121110;
/// PMULUDQ 专用输入：4 个 dword 取 3/2/1/0 与 8/7/6/5，使 lane0=3*8=0x18、lane1=1*6=6。
const MULUDQ_A: u128 = 0x0000_0000_0000_0001_0000_0002_0000_0003;
const MULUDQ_B: u128 = 0x0000_0000_0000_0006_0000_0007_0000_0008;
/// PSHUFB 掩码：index 依次 0..15，第 12 字节 bit7 置位 → 该字节清零。
const PSHUFB_MASK: u128 = 0x0f0e0d800b0a09080706050403020100;

#[test]
fn pmuludq_multiplies_low_dwords_unsigned() {
    let (c, _, s) = run_with(&[0x66, 0x0f, 0xf4, 0xc1, 0xf4], |c, _| {
        c.xmm[0] = MULUDQ_A;
        c.xmm[1] = MULUDQ_B;
    });
    halted(&s, "pmuludq");
    assert_eq!(
        c.xmm[0], 0x0000_0000_0000_0006_0000_0000_0000_0018,
        "PMULUDQ：每 64 位 lane 取两源低 32 位无符号乘，lane0=3*8、lane1=1*6"
    );
}

#[test]
fn pshufd_selects_dwords_from_rm_by_imm8() {
    // imm=0x1B（3,2,1,0 反序）
    let (c, _, s) = run_with(&[0x66, 0x0f, 0x70, 0xc1, 0x1b, 0xf4], |c, _| {
        c.xmm[0] = SHUF_A;
        c.xmm[1] = SHUF_B;
    });
    halted(&s, "pshufd");
    assert_eq!(
        c.xmm[0], 0x13121110_17161514_1b1a1918_1f1e1d1c,
        "PSHUFD imm=0x1B：4 个 dword 取源 rm 的 3/2/1/0 号 lane（源是 rm，不是 reg）"
    );

    // imm=0x00（4 个 lane 全取源 lane0）
    let (c, _, s) = run_with(&[0x66, 0x0f, 0x70, 0xc1, 0x00, 0xf4], |c, _| {
        c.xmm[0] = SHUF_A;
        c.xmm[1] = SHUF_B;
    });
    halted(&s, "pshufd_imm0");
    assert_eq!(
        c.xmm[0], 0x13121110_13121110_13121110_13121110,
        "PSHUFD imm=0x00：4 个 lane 全取源 lane0"
    );

    // imm=0xE4（恒等：3,2,1,0 → 选原顺序 0,1,2,3? 0xE4=11_10_01_00 → lane i 选 i）
    let (c, _, s) = run_with(&[0x66, 0x0f, 0x70, 0xc1, 0xe4, 0xf4], |c, _| {
        c.xmm[0] = SHUF_A;
        c.xmm[1] = SHUF_B;
    });
    halted(&s, "pshufd_imme4");
    assert_eq!(
        c.xmm[0], 0x1f1e1d1c_1b1a1918_17161514_13121110,
        "PSHUFD imm=0xE4：恒等选择（lane i 选源 lane i）"
    );
}

#[test]
fn shufps_takes_low_half_from_dst_high_half_from_src() {
    // imm=0x1B：低 2 dword 取 dst（3,2），高 2 dword 取 src（1,0）
    let (c, _, s) = run_with(&[0x0f, 0xc6, 0xc1, 0x1b, 0xf4], |c, _| {
        c.xmm[0] = SHUF_A;
        c.xmm[1] = SHUF_B;
    });
    halted(&s, "shufps");
    assert_eq!(
        c.xmm[0], 0x13121110_17161514_0b0a0908_0f0e0d0c,
        "SHUFPS imm=0x1B：低 2 dword 来自目的 reg（3,2）、高 2 dword 来自源 rm（1,0）"
    );

    // imm=0xE4：低 2 取 dst 的 0,1；高 2 取 src 的 2,3
    let (c, _, s) = run_with(&[0x0f, 0xc6, 0xc1, 0xe4, 0xf4], |c, _| {
        c.xmm[0] = SHUF_A;
        c.xmm[1] = SHUF_B;
    });
    halted(&s, "shufps_e4");
    assert_eq!(
        c.xmm[0], 0x1f1e1d1c_1b1a1918_07060504_03020100,
        "SHUFPS imm=0xE4：低 2 dword 取 dst 的 0,1、高 2 dword 取 src 的 2,3"
    );
}

#[test]
fn pshufb_masks_bytes_and_clears_when_bit7_set() {
    let (c, _, s) = run_with(&[0x66, 0x0f, 0x38, 0x00, 0xc1, 0xf4], |c, _| {
        c.xmm[0] = SHUF_A;
        c.xmm[1] = PSHUFB_MASK;
    });
    halted(&s, "pshufb");
    assert_eq!(
        c.xmm[0], 0x0f0e0d00_0b0a09080706050403020100,
        "PSHUFB：逐字节查表，mask 第 12 字节 bit7 置位 → 该字节清零"
    );

    // 恒等掩码：结果等于目的 reg（被查表源）
    let (c, _, s) = run_with(&[0x66, 0x0f, 0x38, 0x00, 0xc1, 0xf4], |c, _| {
        c.xmm[0] = SHUF_A;
        c.xmm[1] = 0x0f0e0d0c_0b0a0908_07060504_03020100;
    });
    halted(&s, "pshufb_identity");
    assert_eq!(
        c.xmm[0], SHUF_A,
        "PSHUFB 恒等掩码：结果等于目的 reg（mask 是源 rm，被查表的是目的 reg）"
    );
}

// ---------------------------------------------------------------- 0.41.0 PSHUFLW / PSHUFHW
// 与 PSHUFD 同族：源是 rm（xmm1=SHUF_B），粒度是 16 位 word，且只洗一半。
// 期望值由独立 Python 计算器推导并经 Unicorn 2.1.4 逐位印证（ADR 0040）。

#[test]
fn pshuflw_shuffles_low_words_and_keeps_high_words_from_rm() {
    // imm=0x1B：word0←源 word3、word1←word2、word2←word1、word3←word0；
    // 高 4 word 原样取源 rm 的 word4..7。
    let (c, _, s) = run_with(&[0xf2, 0x0f, 0x70, 0xc1, 0x1b, 0xf4], |c, _| {
        c.xmm[0] = SHUF_A;
        c.xmm[1] = SHUF_B;
    });
    halted(&s, "pshuflw");
    assert_eq!(
        c.xmm[0], 0x1f1e_1d1c_1b1a_1918_1110_1312_1514_1716,
        "PSHUFLW imm=0x1B：低 4 word 按 imm 选源 rm，高 4 word 取源 rm 原位"
    );

    // imm=0xE4：恒等（低 4 word 选源 word0..3）→ 结果等于源 rm
    let (c, _, s) = run_with(&[0xf2, 0x0f, 0x70, 0xc1, 0xe4, 0xf4], |c, _| {
        c.xmm[0] = SHUF_A;
        c.xmm[1] = SHUF_B;
    });
    halted(&s, "pshuflw_e4");
    assert_eq!(
        c.xmm[0], SHUF_B,
        "PSHUFLW imm=0xE4：恒等选择，结果等于源 rm"
    );

    // imm=0x00：低 4 word 全取源 word0
    let (c, _, s) = run_with(&[0xf2, 0x0f, 0x70, 0xc1, 0x00, 0xf4], |c, _| {
        c.xmm[0] = SHUF_A;
        c.xmm[1] = SHUF_B;
    });
    halted(&s, "pshuflw_imm0");
    assert_eq!(
        c.xmm[0], 0x1f1e_1d1c_1b1a_1918_1110_1110_1110_1110,
        "PSHUFLW imm=0x00：低 4 word 全取源 word0"
    );
}

#[test]
fn pshufhw_shuffles_high_words_and_keeps_low_words_from_rm() {
    // imm=0x1B：低 4 word 原样取源 rm 的 word0..3；
    // 高 4 word 按 imm 选源 word7/6/5/4。
    let (c, _, s) = run_with(&[0xf3, 0x0f, 0x70, 0xc1, 0x1b, 0xf4], |c, _| {
        c.xmm[0] = SHUF_A;
        c.xmm[1] = SHUF_B;
    });
    halted(&s, "pshufhw");
    assert_eq!(
        c.xmm[0], 0x1918_1b1a_1d1c_1f1e_1716_1514_1312_1110,
        "PSHUFHW imm=0x1B：低 4 word 取源 rm 原位，高 4 word 按 imm 选源 rm"
    );

    // imm=0xE4：恒等 → 结果等于源 rm
    let (c, _, s) = run_with(&[0xf3, 0x0f, 0x70, 0xc1, 0xe4, 0xf4], |c, _| {
        c.xmm[0] = SHUF_A;
        c.xmm[1] = SHUF_B;
    });
    halted(&s, "pshufhw_e4");
    assert_eq!(
        c.xmm[0], SHUF_B,
        "PSHUFHW imm=0xE4：恒等选择，结果等于源 rm"
    );

    // imm=0x00：高 4 word 全取源 word4
    let (c, _, s) = run_with(&[0xf3, 0x0f, 0x70, 0xc1, 0x00, 0xf4], |c, _| {
        c.xmm[0] = SHUF_A;
        c.xmm[1] = SHUF_B;
    });
    halted(&s, "pshufhw_imm0");
    assert_eq!(
        c.xmm[0], 0x1918_1918_1918_1918_1716_1514_1312_1110,
        "PSHUFHW imm=0x00：高 4 word 全取源 word4"
    );
}

/// 0.41.0：无前缀 0F 70 是 MMX PSHUFW，XMM 子集没有 MMX 状态 → 必须显式
/// Fault，不能静默按 PSHUFD 执行（否则非法样本会被"跑通"）。
#[test]
fn pshufw_without_prefix_faults_instead_of_acting_as_pshufd() {
    let (_c, _, s) = run_with(&[0x0f, 0x70, 0xc1, 0x1b, 0xf4], |c, _| {
        c.xmm[0] = SHUF_A;
        c.xmm[1] = SHUF_B;
    });
    assert!(
        matches!(s, Step::Fault(_)),
        "无前缀 0F 70（MMX PSHUFW）在 XMM 子集必须 Fault，实际: {s:?}"
    );
}

// ---------------------------------------------------------------- 0.42.0 SSE2 字节/字补齐
// 8 个 opcode 的语义由独立 Python 计算器推导并经 Unicorn 2.1.4 逐位印证（ADR 0041）。
// A/B 含符号边界（0x80/0x7f/0xff），确保 PCMPGT* 与无符号比较不同、PADDB/PSUBB 有回绕。
const B042_A: u128 = 0xfffe_8000_7fff_00ff_0002_0001_ffff_8001;
const B042_B: u128 = 0x0001_7fff_8000_0100_0001_0002_0001_7fff;

fn run_042(op: u8) -> (Cpu, Step) {
    let (c, _, s) = run_with(&[0x66, 0x0f, op, 0xc1, 0xf4], |c, _| {
        c.xmm[0] = B042_A;
        c.xmm[1] = B042_B;
    });
    halted(&s, "042");
    (c, s)
}

#[test]
fn paddb_wraps_within_each_byte_without_carrying() {
    let (c, _) = run_042(0xfc);
    assert_eq!(c.xmm[0], 0xffff_ffff_ffff_01ff_0003_0003_ff00_ff00);
}

#[test]
fn psubb_borrows_within_each_byte_only() {
    let (c, _) = run_042(0xf8);
    assert_eq!(c.xmm[0], 0xfffd_0101_ffff_ffff_0001_00ff_fffe_0102);
}

#[test]
fn pcmpeqb_marks_only_equal_bytes() {
    let (c, _) = run_042(0x74);
    assert_eq!(c.xmm[0], 0x0000_0000_0000_0000_ff00_ff00_0000_0000);
}

#[test]
fn pcmpeqw_marks_equal_words_and_not_equal_ones() {
    let (c, _, s) = run_with(&[0x66, 0x0f, 0x75, 0xc1, 0xf4], |c, _| {
        c.xmm[0] = 0x1111_2222_3333_4444_5555_6666_7777_8888;
        c.xmm[1] = 0x9999_2222_aaaa_4444_bbbb_cccc_dddd_8888;
    });
    halted(&s, "pcmpeqw");
    assert_eq!(c.xmm[0], 0x0000_ffff_0000_ffff_0000_0000_0000_ffff);
}

#[test]
fn pcmpgt_byte_word_dword_are_signed_not_unsigned() {
    let (cb, _) = run_042(0x64);
    assert_eq!(cb.xmm[0], 0x0000_00ff_ff00_0000_00ff_0000_0000_00ff);
    let (cw, _) = run_042(0x65);
    assert_eq!(cw.xmm[0], 0x0000_0000_ffff_0000_ffff_0000_0000_0000);
    let (cd, _) = run_042(0x66);
    assert_eq!(cd.xmm[0], 0x0000_0000_ffff_ffff_ffff_ffff_0000_0000);
}

#[test]
fn pmulhuw_takes_unsigned_high_half_unlike_pmullhw() {
    let (c, _) = run_042(0xe4);
    assert_eq!(c.xmm[0], 0x0000_3fff_3fff_0000_0000_0000_0000_3fff);
    // 同一组输入的有符号 PMULHW 必须给出**不同**结果，否则就是把 PMULHUW 误写成 PMULHW。
    let (c2, _, s2) = run_with(&[0x66, 0x0f, 0xe5, 0xc1, 0xf4], |c, _| {
        c.xmm[0] = B042_A;
        c.xmm[1] = B042_B;
    });
    halted(&s2, "pmulhw");
    assert_eq!(c2.xmm[0], 0xffff_c000_c000_0000_0000_0000_ffff_c000);
    assert_ne!(c.xmm[0], c2.xmm[0]);
}

// ---------------------------------------------------------------- 0.43.0 SSE2 归约与平均
const C043_A: u128 = 0xffff_8000_00ff_7fff_8000_0001_ffff_00ff;
const C043_B: u128 = 0x7fff_0001_ff80_00ff_0001_7fff_00ff_ff01;

fn run_043(op: u8) -> (Cpu, Step) {
    let (c, _, s) = run_with(&[0x66, 0x0f, op, 0xc1, 0xf4], |c, _| {
        c.xmm[0] = C043_A;
        c.xmm[1] = C043_B;
    });
    halted(&s, "043");
    (c, s)
}

#[test]
fn pmaddwd_multiplies_signed_words_and_sums_pairs() {
    let (c, _) = run_043(0xf5);
    assert_eq!(c.xmm[0], 0xffff_0001_007e_ff81_ffff_ffff_ffff_0100);
}

#[test]
fn psadbw_sums_absolute_byte_differences_per_64bit_half() {
    let (c, _) = run_043(0xf6);
    assert_eq!(c.xmm[0], 0x0000_0000_0000_02fe_0000_0000_0000_04fa);
}

#[test]
fn pavg_rounds_up_by_one_bit_and_keeps_255() {
    let (cb, _) = run_043(0xe0);
    assert_eq!(cb.xmm[0], 0xbfff_4001_80c0_40ff_4001_4080_80ff_8080);
    let (cw, _) = run_043(0xe3);
    assert_eq!(cw.xmm[0], 0xbfff_4001_8040_407f_4001_4000_807f_8000);
    // (0xff + 0xff + 1) >> 1 必须仍是 0xff；写成 (a+b)>>1 会变 0x80。
    let (c, _, s) = run_with(&[0x66, 0x0f, 0xe0, 0xc1, 0xf4], |c, _| {
        c.xmm[0] = u128::MAX;
        c.xmm[1] = u128::MAX;
    });
    halted(&s, "pavg_max");
    assert_eq!(c.xmm[0], u128::MAX);
}

// ---------------------------------------------------------------- 0.44.0 SSE2 XMM↔GPR / 清表
// 全部期望值来自 Unicorn 2.1.4 探针（/tmp/probe_044.py，23/23 OK）+ 独立 Python 计算器。
const D044_A: u128 = 0x8877_6655_4433_2211_ffee_ddcc_bbaa_9988;
const D044_B: u128 = 0x0123_4567_89ab_cdef_0011_2233_4455_6677;

#[test]
fn shufpd_imm_selects_qword_from_dst_and_src_separately() {
    // 低 64 取目的 reg 的 q[imm0]、高 64 取源 rm 的 q[imm1]。
    for (imm, exp) in [
        (
            0u8,
            ((D044_B & 0xffff_ffff_ffff_ffff) << 64) | (D044_A & 0xffff_ffff_ffff_ffff),
        ), // 低=q(A,0) 高=q(B,0)
        (
            1,
            (D044_B & 0xffff_ffff_ffff_ffff) << 64 | ((D044_A >> 64) & 0xffff_ffff_ffff_ffff),
        ),
        (2, (D044_B >> 64) << 64 | (D044_A & 0xffff_ffff_ffff_ffff)),
        (
            3,
            (D044_B >> 64) << 64 | ((D044_A >> 64) & 0xffff_ffff_ffff_ffff),
        ),
    ] {
        let (c, _, s) = run_with(&[0x66, 0x0f, 0xc6, 0xc1, imm, 0xf4], |c, _| {
            c.xmm[0] = D044_A;
            c.xmm[1] = D044_B;
        });
        halted(&s, "shufpd");
        assert_eq!(c.xmm[0], exp, "SHUFPD imm={imm}");
    }
    // SHUFPS（无前缀）走完全不同的规则 —— 同输入结果必须不同。
    let (c2, _, s2) = run_with(&[0x0f, 0xc6, 0xc1, 0x00, 0xf4], |c, _| {
        c.xmm[0] = D044_A;
        c.xmm[1] = D044_B;
    });
    halted(&s2, "shufps");
    assert_ne!(c2.xmm[0], D044_A & 0xffff_ffff_ffff_ffff);
}

#[test]
fn pslldq_psrldq_shift_whole_register_by_bytes() {
    // PSLLDQ /7：整寄存器左移 imm 字节；PSRLDQ /3：右移。
    for (imm, exp_l, exp_r) in [
        (0u8, D044_A, D044_A),
        (1, D044_A << 8, D044_A >> 8),
        (3, D044_A << 24, D044_A >> 24),
        (15, D044_A << 120, D044_A >> 120),
        (16, 0, 0), // imm>=16 归零
    ] {
        let (cl, _, sl) = run_with(&[0x66, 0x0f, 0x73, 0xf8, imm, 0xf4], |c, _| {
            c.xmm[0] = D044_A;
        });
        halted(&sl, "pslldq");
        assert_eq!(cl.xmm[0], exp_l, "PSLLDQ imm={imm}");
        let (cr, _, sr) = run_with(&[0x66, 0x0f, 0x73, 0xd8, imm, 0xf4], |c, _| {
            c.xmm[0] = D044_A;
        });
        halted(&sr, "psrldq");
        assert_eq!(cr.xmm[0], exp_r, "PSRLDQ imm={imm}");
    }
}

#[test]
fn pmovmskb_movmskps_pd_extract_sign_bits_to_gpr() {
    // PMOVMSKB：16 字节 bit7 → eax 低 16 位（0x80ff）。
    let (c, _, s) = run_with(&[0x66, 0x0f, 0xd7, 0xc0, 0xf4], |c, _| {
        c.xmm[0] = D044_A;
        c.regs[RAX] = u64::MAX;
    });
    halted(&s, "pmovmskb");
    assert_eq!(c.regs[RAX], 0x80ff, "PMOVMSKB 须清高 32 位");
    // MOVMSKPS：4 dword 符号位 → 0b1011 = 0xb。
    let (c, _, s) = run_with(&[0x0f, 0x50, 0xc0, 0xf4], |c, _| {
        c.xmm[0] = D044_A;
        c.regs[RAX] = u64::MAX;
    });
    halted(&s, "movmskps");
    assert_eq!(c.regs[RAX], 0xb, "MOVMSKPS 无前缀");
    // MOVMSKPD：2 qword 符号位 → 0b11 = 0x3。
    let (c, _, s) = run_with(&[0x66, 0x0f, 0x50, 0xc0, 0xf4], |c, _| {
        c.xmm[0] = D044_A;
        c.regs[RAX] = u64::MAX;
    });
    halted(&s, "movmskpd");
    assert_eq!(c.regs[RAX], 0x3, "MOVMSKPD 66 前缀");
}

#[test]
fn pextrw_pinsrw_move_single_word_between_xmm_and_gpr() {
    // PEXTRW imm=0/1/7：取 xmm0 的 word[imm] → eax（清高 32 位）。
    for (imm, exp) in [(0u8, 0x9988u64), (1, 0xbbaa), (7, 0x8877)] {
        let (c, _, s) = run_with(&[0x66, 0x0f, 0xc5, 0xc0, imm, 0xf4], |c, _| {
            c.xmm[0] = D044_A;
            c.regs[RAX] = u64::MAX;
        });
        halted(&s, "pextrw");
        assert_eq!(c.regs[RAX], exp, "PEXTRW imm={imm}");
    }
    // PINSRW：eax 低 16 位插入 word[imm]，其余 lane 不变。
    for (imm, word_idx) in [(0u8, 0u32), (3, 3), (7, 7)] {
        let (c, _, s) = run_with(&[0x66, 0x0f, 0xc4, 0xc0, imm, 0xf4], |c, _| {
            c.xmm[0] = D044_A;
            c.regs[RAX] = 0x1234;
        });
        halted(&s, "pinsrw");
        let exp = (D044_A & !(0xffffu128 << (16 * word_idx))) | (0x1234u128 << (16 * word_idx));
        assert_eq!(c.xmm[0], exp, "PINSRW imm={imm}");
    }
}

#[test]
fn mmx_forms_of_0f_c4_c5_fault_explicitly() {
    // 无前缀 0F C4/C5 是 MMX PINSRW/PEXTRW，本子集无 MMX 状态 → 必须 Fault，
    // 不静默当成 XMM 形式（同 0.41.0 的 0F 70 PSHUFW 教训）。
    let (_, _, s4) = run_with(&[0x0f, 0xc4, 0xc0, 0x00, 0xf4], |_, _| {});
    assert!(
        matches!(s4, Step::Fault(_)),
        "0F C4 无前缀必须 Fault: {s4:?}"
    );
    let (_, _, s5) = run_with(&[0x0f, 0xc5, 0xc0, 0x00, 0xf4], |_, _| {});
    assert!(
        matches!(s5, Step::Fault(_)),
        "0F C5 无前缀必须 Fault: {s5:?}"
    );
}

// ---------------------------------------------------------------- 0.45.0 审计锚点（确定性 / fail-closed / fuel）
#[test]
fn audit_mmx_forms_fault_without_polluting_unsupported_report() {
    // fail-closed 分类：MMX 形式（无前缀 0F 70/C4/C5）是「明确排除的非法形式」，
    // 不是「解释器未实现」——必须 Fault，但绝不写进 unsupported_opcodes 报表。
    // 若未来被误改成 insert，本断言守住「未实现 ≠ 非法」的语义边界。
    for (code, label) in [
        (&[0x0f, 0x70, 0xc0, 0x00, 0xf4][..], "0F 70 PSHUFW"),
        (&[0x0f, 0xc4, 0xc0, 0x00, 0xf4][..], "0F C4 PINSRW"),
        (&[0x0f, 0xc5, 0xc0, 0x00, 0xf4][..], "0F C5 PEXTRW"),
    ] {
        let (c, _, s) = run(code);
        assert!(
            matches!(s, Step::Fault(_)),
            "{label} 无前缀必须 Fault: {s:?}"
        );
        assert!(
            c.unsupported_opcodes.is_empty(),
            "{label} 是 MMX 非法形式，不得进未实现报表: {:?}",
            c.unsupported_opcodes
        );
    }
    // 对照：真·未实现 opcode 仍然进报表（守住另一半语义）。
    let (c, _, _) = run(&[0xd4, 0xf4]);
    assert!(c.unsupported_opcodes.contains(&0xd4));
}

fn run_metered(code: &[u8], fuel: u64, init: impl FnOnce(&mut Cpu)) -> (Cpu, u64, Step) {
    let (mut c, mut m) = setup(code);
    init(&mut c);
    let mut meter = BudgetMeter::new(Budget {
        fuel,
        wall_ms: 10_000,
        mem_bytes: 1 << 20,
    });
    let (_, s) = c.run(&mut m, &mut meter, 100_000);
    (c, meter.usage().fuel_used, s)
}

#[test]
fn audit_every_sse_step_charges_exactly_one_fuel() {
    // fuel 记账核对：SSE 指令与普通指令同样在 run() 里逐 step 扣 1，
    // 内存操作数不额外计费，REP 逐元素仍逐 step 扣。若出现「单步不扣」路径即为缺陷。
    let (_, used_nop, s0) = run_metered(&[0x90, 0xf4], 100, |_| {});
    assert_eq!(s0, Step::Halt);
    // nop + hlt = 2 条指令 → 2 fuel（tick 在 step 前，fuel_used 累计到 2）。
    assert_eq!(used_nop, 2, "普通指令每 step 扣 1 fuel");

    // 一条 SSE lane 运算 + hlt：同样 2 fuel，不因 128 位操作数多扣。
    let (_, used_sse, s1) = run_metered(&[0x66, 0x0f, 0xfe, 0xc1, 0xf4], 100, |c| {
        c.xmm[0] = 1;
        c.xmm[1] = 2;
    });
    assert_eq!(s1, Step::Halt);
    assert_eq!(used_sse, 2, "SSE 128 位指令不得额外计费");

    // REP MOVSB：3 元素 + rep 前缀重放 + hlt，逐元素扣 fuel 且总 fuel 与步数一致。
    let (_, used_rep, s2) = run_metered(&[0xf3, 0xa4, 0xf4], 100, |c| {
        c.regs[RCX] = 3;
    });
    assert_eq!(s2, Step::Halt);
    assert!(
        used_rep >= 4,
        "REP 逐元素扣 fuel，3 元素至少 3+1(hlt) 步: {used_rep}"
    );

    // fuel=1 时连第一条都跑不动 → fail-closed（budget_exhausted），不静默放行。
    let (_, used_tiny, s3) = run_metered(&[0x90, 0xf4], 1, |_| {});
    assert!(
        matches!(s3, Step::Fault(ref e) if e == "budget_exhausted"),
        "fuel 耗尽必须 fail-closed: {s3:?}"
    );
    assert_eq!(used_tiny, 1);
}

// ---------------------------------------------------------------- 0.48.0 / SSE 标量浮点

/// 用带初值的辅助函数精确验证每条标量浮点指令。
fn run_scalar(code: &[u8], xmm0: u128, xmm1: u128) -> Cpu {
    let (mut c, mut m) = setup(code);
    c.xmm[0] = xmm0;
    c.xmm[1] = xmm1;
    let mut meter = BudgetMeter::new(Budget {
        fuel: 100,
        wall_ms: 10_000,
        mem_bytes: 1 << 20,
    });
    c.run(&mut m, &mut meter, 100);
    c
}

#[test]
fn sse_scalar_float_ss_bit_patterns() {
    let a = 0x3f80_0000u128; // 1.0f
    let b = 0x4000_0000u128; // 2.0f
    let hi = 0xdead_beef_dead_beef_dead_beef_u128 << 32; // 高 96 位哨兵
                                                         // addss xmm0,xmm1 = f3 0f 58 c1
    let c = run_scalar(&[0xf3, 0x0f, 0x58, 0xc1, 0xf4], a | hi, b);
    assert_eq!(c.xmm[0] as u32, 0x4040_0000, "1.0+2.0=3.0 (f32)");
    assert_eq!(c.xmm[0] >> 32, hi >> 32, "标量运算必须保留高 96 位");
    // subss: 1.0-2.0 = -1.0 = bf800000
    let c = run_scalar(&[0xf3, 0x0f, 0x5c, 0xc1, 0xf4], a | hi, b);
    assert_eq!(c.xmm[0] as u32, 0xbf80_0000);
    assert_eq!(c.xmm[0] >> 32, hi >> 32);
    // mulss: 1.0*2.0 = 2.0
    let c = run_scalar(&[0xf3, 0x0f, 0x59, 0xc1, 0xf4], a | hi, b);
    assert_eq!(c.xmm[0] as u32, 0x4000_0000);
    // divss: 1.0/2.0 = 0.5 = 3f000000
    let c = run_scalar(&[0xf3, 0x0f, 0x5e, 0xc1, 0xf4], a | hi, b);
    assert_eq!(c.xmm[0] as u32, 0x3f00_0000);
    // sqrtss xmm0,xmm1 = sqrt(4.0)=2.0。目的旧值故意放 9.0，反证 SQRT 是单源
    // 运算（0.49.0 修正 0.48.0 误用目的旧值的缺陷）。
    let c = run_scalar(
        &[0xf3, 0x0f, 0x51, 0xc1, 0xf4],
        0x4110_0000u128 | hi,
        0x4080_0000u128,
    );
    assert_eq!(
        c.xmm[0] as u32, 0x4000_0000,
        "sqrtss 必须取源 xmm1 而非目的旧值"
    );
    assert_eq!(c.xmm[0] >> 32, hi >> 32);
}

#[test]
fn sse_scalar_float_sd_bit_patterns() {
    let a = 0x3ff0_0000_0000_0000u128; // 1.0f64
    let b = 0x4000_0000_0000_0000u128; // 2.0f64
    let hi = 0xdead_beef_dead_beef_u128 << 64; // 高 64 位哨兵
                                               // addsd xmm0,xmm1 = f2 0f 58 c1
    let c = run_scalar(&[0xf2, 0x0f, 0x58, 0xc1, 0xf4], a | hi, b);
    assert_eq!(c.xmm[0] as u64, 0x4008_0000_0000_0000, "1.0+2.0=3.0 (f64)");
    assert_eq!(c.xmm[0] >> 64, hi >> 64, "标量双精度必须保留高 64 位");
    // subsd: -1.0
    let c = run_scalar(&[0xf2, 0x0f, 0x5c, 0xc1, 0xf4], a | hi, b);
    assert_eq!(c.xmm[0] as u64, 0xbff0_0000_0000_0000);
    // sqrtsd xmm0,xmm1 = sqrt(4.0)=2.0；目的旧值 9.0，反证单源语义。
    let c = run_scalar(
        &[0xf2, 0x0f, 0x51, 0xc1, 0xf4],
        0x4022_0000_0000_0000u128 | hi,
        0x4010_0000_0000_0000u128,
    );
    assert_eq!(
        c.xmm[0] as u64, b as u64,
        "sqrtsd 必须取源 xmm1 而非目的旧值"
    );
    assert_eq!(c.xmm[0] >> 64, hi >> 64);
}

/// 0.49.0 / REG-013 锚点：SQRTSS/SQRTSD 是**单源**运算（结果只取源 rm，
/// 不读目的寄存器旧值）。0.48.0 误用目的旧值，被 `xmm,xmm` 同寄存器测试掩盖；
/// 本测试故意让目的旧值（9.0）≠ 源（4.0），若能通过则证明修复有效。
#[test]
fn reg_013_scalar_sqrt_is_single_source() {
    let hi = 0xdead_beef_dead_beef_dead_beef_u128 << 32;
    // sqrtss xmm0,xmm1：dest 旧值 9.0，源 4.0 → 2.0
    let c = run_scalar(
        &[0xf3, 0x0f, 0x51, 0xc1, 0xf4],
        0x4110_0000u128 | hi,
        0x4080_0000u128,
    );
    assert_eq!(c.xmm[0] as u32, 0x4000_0000, "SQRTSS 必须取源而非目的旧值");
    assert_eq!(c.xmm[0] >> 32, hi >> 32, "SQRTSS 保留高 96 位");
    // sqrtsd xmm0,xmm1：dest 旧值 9.0，源 4.0 → 2.0
    let hi64 = 0xdead_beef_dead_beefu128 << 64;
    let c = run_scalar(
        &[0xf2, 0x0f, 0x51, 0xc1, 0xf4],
        0x4022_0000_0000_0000u128 | hi64,
        0x4010_0000_0000_0000u128,
    );
    assert_eq!(
        c.xmm[0] as u64, 0x4000_0000_0000_0000,
        "SQRTSD 必须取源而非目的旧值"
    );
    assert_eq!(c.xmm[0] >> 64, hi64 >> 64, "SQRTSD 保留高 64 位");
}

#[test]
fn sse_scalar_float_mov_high_bits_semantics() {
    // movss reg←reg：高 96 位保留，低 32 位取源低 32 位
    let hi = 0xdead_beef_dead_beef_dead_beef_u128 << 32;
    let c = run_scalar(
        &[0xf3, 0x0f, 0x10, 0xc1, 0xf4],
        hi | 0x1111_1111,
        0x4000_0000u128,
    );
    assert_eq!(c.xmm[0] as u32, 0x4000_0000, "movss reg,reg 取源低 32 位");
    assert_eq!(c.xmm[0] >> 32, hi >> 32, "movss reg,reg 保留高 96 位");
    // movsd reg←reg：高 64 位保留
    let hi64 = 0xdead_beef_dead_beef_u128 << 64;
    let c = run_scalar(
        &[0xf2, 0x0f, 0x10, 0xc1, 0xf4],
        hi64 | 0x1111,
        0x4000_0000_0000_0000u128,
    );
    assert_eq!(c.xmm[0] as u64, 0x4000_0000_0000_0000);
    assert_eq!(c.xmm[0] >> 64, hi64 >> 64);
}

#[test]
fn sse_scalar_float_no_prefix_faults_not_silently_executed() {
    // 0.49.0：无前缀 0F 58 是 ADDPS（打包 4×f32），不是标量 ADDSS。这里钉死
    // 两者语义差异：打包必须改满 4 个 lane，标量只改低 lane。
    let ones = 0x3f80_0000u128 * 0x0000_0001_0000_0001_0000_0001_0000_0001u128;
    let twos = 0x4000_0000u128 * 0x0000_0001_0000_0001_0000_0001_0000_0001u128;
    let c = run_scalar(&[0x0f, 0x58, 0xc1, 0xf4], ones, twos);
    assert_eq!(
        c.xmm[0],
        0x4040_0000u128 * 0x0000_0001_0000_0001_0000_0001_0000_0001u128,
        "无前缀 0F 58 必须按 ADDPS 改满 4 个 lane"
    );
    let c = run_scalar(&[0xf3, 0x0f, 0x58, 0xc1, 0xf4], ones, twos);
    assert_eq!(
        c.xmm[0],
        (ones & !0xffff_ffffu128) | 0x4040_0000,
        "F3 0F 58 是 ADDSS，只改低 32 位"
    );
    // 0.54.0：无前缀 0F 10 已是 MOVUPS（整 16 字节拷贝），不再 Fault。
    let (c, _, s) = run_with(&[0x0f, 0x10, 0xc1, 0xf4], |c, _| {
        c.xmm[0] = 0x1111_2222_3333_4444_5555_6666_7777_8888;
        c.xmm[1] = 0x9999_aaaa_bbbb_cccc_dddd_eeee_ffff_0000;
    });
    halted(&s, "无前缀 0F 10 是 MOVUPS");
    assert_eq!(
        c.xmm[0], 0x9999_aaaa_bbbb_cccc_dddd_eeee_ffff_0000,
        "MOVUPS 整 16 字节拷贝"
    );
}

// ---- 0.49.0 / SSE 打包浮点 ----

fn f32x4(v: [u32; 4]) -> u128 {
    (v[0] as u128) | ((v[1] as u128) << 32) | ((v[2] as u128) << 64) | ((v[3] as u128) << 96)
}

fn f64x2(a: u64, b: u64) -> u128 {
    a as u128 | ((b as u128) << 64)
}

#[test]
fn sse_packed_float_ps_bit_patterns() {
    let a = f32x4([0x3f80_0000, 0x4000_0000, 0x4040_0000, 0x4080_0000]); // 1,2,3,4
    let b = f32x4([0x4000_0000, 0x4000_0000, 0x3f80_0000, 0x3f80_0000]); // 2,2,1,1
                                                                         // addps xmm0,xmm1 = 0f 58 c1 → 3,4,4,5
    let c = run_scalar(&[0x0f, 0x58, 0xc1, 0xf4], a, b);
    assert_eq!(
        c.xmm[0],
        f32x4([0x4040_0000, 0x4080_0000, 0x4080_0000, 0x40a0_0000])
    );
    // subps = 0f 5c c1 → -1,0,2,3
    let c = run_scalar(&[0x0f, 0x5c, 0xc1, 0xf4], a, b);
    assert_eq!(
        c.xmm[0],
        f32x4([0xbf80_0000, 0x0000_0000, 0x4000_0000, 0x4040_0000])
    );
    // mulps = 0f 59 c1 → 2,4,3,4
    let c = run_scalar(&[0x0f, 0x59, 0xc1, 0xf4], a, b);
    assert_eq!(
        c.xmm[0],
        f32x4([0x4000_0000, 0x4080_0000, 0x4040_0000, 0x4080_0000])
    );
    // divps = 0f 5e c1 → 0.5,1,3,4
    let c = run_scalar(&[0x0f, 0x5e, 0xc1, 0xf4], a, b);
    assert_eq!(
        c.xmm[0],
        f32x4([0x3f00_0000, 0x3f80_0000, 0x4040_0000, 0x4080_0000])
    );
    // sqrtps xmm0,xmm1 = 0f 51 c1 → sqrt(2,2,1,1)；目的旧值必须被忽略
    let junk = f32x4([0xdead_beef, 0xdead_beef, 0xdead_beef, 0xdead_beef]);
    let c = run_scalar(&[0x0f, 0x51, 0xc1, 0xf4], junk, b);
    assert_eq!(
        c.xmm[0],
        f32x4([0x3fb5_04f3, 0x3fb5_04f3, 0x3f80_0000, 0x3f80_0000]),
        "sqrtps 是单源运算，忽略目的旧值"
    );
    // 高 lane 独立性：仅低 lane 参与 NaN 运算，不得污染其他 lane
    let n = f32x4([0x7f80_0000, 0x3f80_0000, 0x7f80_0000, 0x3f80_0000]); // +inf,1,+inf,1
    let m = f32x4([0xff80_0000, 0x4000_0000, 0xff80_0000, 0x4000_0000]); // -inf,2,-inf,2
    let c = run_scalar(&[0x0f, 0x58, 0xc1, 0xf4], n, m);
    assert_eq!(
        c.xmm[0],
        f32x4([0xffc0_0000, 0x4040_0000, 0xffc0_0000, 0x4040_0000]),
        "inf+(-inf) lane 得 indefinite，其他 lane 独立"
    );
}

#[test]
fn sse_packed_float_pd_bit_patterns() {
    let a = f64x2(0x3ff0_0000_0000_0000, 0x4000_0000_0000_0000); // 1,2
    let b = f64x2(0x4008_0000_0000_0000, 0x3ff0_0000_0000_0000); // 3,1
                                                                 // addpd xmm0,xmm1 = 66 0f 58 c1 → 4,3
    let c = run_scalar(&[0x66, 0x0f, 0x58, 0xc1, 0xf4], a, b);
    assert_eq!(
        c.xmm[0],
        f64x2(0x4010_0000_0000_0000, 0x4008_0000_0000_0000)
    );
    // subpd = 66 0f 5c c1 → -2,1
    let c = run_scalar(&[0x66, 0x0f, 0x5c, 0xc1, 0xf4], a, b);
    assert_eq!(
        c.xmm[0],
        f64x2(0xc000_0000_0000_0000, 0x3ff0_0000_0000_0000)
    );
    // mulpd = 66 0f 59 c1 → 3,2
    let c = run_scalar(&[0x66, 0x0f, 0x59, 0xc1, 0xf4], a, b);
    assert_eq!(
        c.xmm[0],
        f64x2(0x4008_0000_0000_0000, 0x4000_0000_0000_0000)
    );
    // divpd = 66 0f 5e c1 → 1/3, 2
    let c = run_scalar(&[0x66, 0x0f, 0x5e, 0xc1, 0xf4], a, b);
    assert_eq!(
        c.xmm[0],
        f64x2(0x3fd5_5555_5555_5555, 0x4000_0000_0000_0000)
    );
    // sqrtpd xmm0,xmm1 = 66 0f 51 c1 → sqrt(3),1；忽略目的旧值
    let junk = f64x2(0xdead_beef_dead_beef, 0xdead_beef_dead_beef);
    let c = run_scalar(&[0x66, 0x0f, 0x51, 0xc1, 0xf4], junk, b);
    assert_eq!(
        c.xmm[0],
        f64x2(0x3ffb_b67a_e858_4caa, 0x3ff0_0000_0000_0000),
        "sqrtpd 是单源运算，忽略目的旧值"
    );
}

#[test]
fn sse_packed_float_memory_operand_and_nan_rules() {
    let (mut c, mut m) = setup(&[0x0f, 0x58, 0x02, 0xf4]); // addps xmm0,[rdx]
    c.xmm[0] = f32x4([0x3f80_0000; 4]);
    c.regs[RDX] = 0x2000;
    let src = f32x4([0x4000_0000, 0x4000_0000, 0x4000_0000, 0x4000_0000]);
    m.write(0x2000, &src.to_le_bytes()).unwrap();
    let mut meter = BudgetMeter::new(Budget {
        fuel: 100,
        wall_ms: 10_000,
        mem_bytes: 1 << 20,
    });
    c.run(&mut m, &mut meter, 100);
    assert_eq!(c.xmm[0], f32x4([0x4040_0000; 4]), "m128 源 addps");

    // NaN 传播（真机 SSE 规则）：源1 NaN 优先并 quiet；只有源2 NaN 时取源2。
    let qnan1 = f32x4([0x7fc0_0001, 0x3f80_0000, 0x7fc0_0001, 0x3f80_0000]);
    let b = f32x4([0x7f80_0001, 0x3f80_0000, 0x7f80_0001, 0x3f80_0000]); // SNaN 源2
    let c = run_scalar(&[0x0f, 0x58, 0xc1, 0xf4], qnan1, b);
    assert_eq!(
        c.xmm[0],
        f32x4([0x7fc0_0001, 0x4000_0000, 0x7fc0_0001, 0x4000_0000]),
        "源1 QNaN 胜过源2 SNaN；普通 lane 正常相加"
    );
    // 只有源2是 SNaN → 返回 quiet(源2)
    let c = run_scalar(
        &[0x0f, 0x58, 0xc1, 0xf4],
        f32x4([0x3f80_0000; 4]),
        f32x4([0x7f80_0001; 4]),
    );
    assert_eq!(c.xmm[0], f32x4([0x7fc0_0001; 4]), "SNaN 源2 必须被 quiet");
}

// ---- 0.49.0 / 期望值表端到端回归（TestFloat 3e 权威表 2016 条）----

struct FloatVec {
    op: String,
    a: String,
    b: Option<String>,
    expect: String,
}

fn json_field(obj: &str, key: &str) -> Option<String> {
    let needle = format!("\"{key}\":");
    let j = obj.find(&needle)? + needle.len();
    let r = obj[j..].trim_start();
    let r = r.strip_prefix('"')?;
    let e = r.find('"')?;
    Some(r[..e].to_string())
}

fn load_float_vectors() -> Vec<FloatVec> {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../differential/float_vectors.json"
    );
    let text = std::fs::read_to_string(path).expect("float_vectors.json 必须在册");
    let mut out = Vec::new();
    let mut rest = text.as_str();
    while let Some(i) = rest.find("\"op\":") {
        let start = rest[..i].rfind('{').unwrap_or(0);
        let end = rest[i..].find('}').map(|p| i + p + 1).unwrap_or(rest.len());
        let obj = &rest[start..end];
        out.push(FloatVec {
            op: json_field(obj, "op").unwrap_or_default(),
            a: json_field(obj, "a").unwrap_or_default(),
            b: json_field(obj, "b"),
            expect: json_field(obj, "expect").unwrap_or_default(),
        });
        rest = &rest[end..];
    }
    out
}

fn rep32(v: u32) -> u128 {
    (v as u128) | ((v as u128) << 32) | ((v as u128) << 64) | ((v as u128) << 96)
}

fn rep64(v: u64) -> u128 {
    (v as u128) | ((v as u128) << 64)
}

#[test]
fn sse_packed_float_matches_testfloat_vectors() {
    let vecs = load_float_vectors();
    assert_eq!(vecs.len(), 2016, "期望值表条数");
    let ops = [
        ("add", 0x58u8),
        ("sub", 0x5cu8),
        ("mul", 0x59u8),
        ("div", 0x5eu8),
        ("sqrt", 0x51u8),
    ];
    let mut checked = 0usize;
    for v in &vecs {
        let (ty, name) = v.op.split_once('_').expect("op 名格式 f32_add");
        let is32 = ty == "f32";
        let opcode = ops.iter().find(|(n, _)| *n == name).expect("已知运算名").1;
        let code: Vec<u8> = if is32 {
            vec![0x0f, opcode, 0xc1, 0xf4]
        } else {
            vec![0x66, 0x0f, opcode, 0xc1, 0xf4]
        };
        let unary = name == "sqrt";
        if is32 {
            let a = u32::from_str_radix(&v.a, 16).unwrap();
            let b =
                v.b.as_deref()
                    .map(|s| u32::from_str_radix(s, 16).unwrap())
                    .unwrap_or(a);
            let e = u32::from_str_radix(&v.expect, 16).unwrap();
            let (lhs, rhs) = if unary {
                (rep32(0xdead_beef), rep32(a))
            } else {
                (rep32(a), rep32(b))
            };
            let c = run_scalar(&code, lhs, rhs);
            assert_eq!(
                c.xmm[0],
                rep32(e),
                "{} a={} b={:?} 期望 {:08x}，实际 {:032x}",
                v.op,
                v.a,
                v.b,
                e,
                c.xmm[0]
            );
        } else {
            let a = u64::from_str_radix(&v.a, 16).unwrap();
            let b =
                v.b.as_deref()
                    .map(|s| u64::from_str_radix(s, 16).unwrap())
                    .unwrap_or(a);
            let e = u64::from_str_radix(&v.expect, 16).unwrap();
            let (lhs, rhs) = if unary {
                (rep64(0xdead_beef_dead_beef), rep64(a))
            } else {
                (rep64(a), rep64(b))
            };
            let c = run_scalar(&code, lhs, rhs);
            assert_eq!(
                c.xmm[0],
                rep64(e),
                "{} a={} b={:?} 期望 {:016x}，实际 {:032x}",
                v.op,
                v.a,
                v.b,
                e,
                c.xmm[0]
            );
        }
        checked += 1;
    }
    assert_eq!(checked, 2016, "全部期望值表向量都必须被执行器消费");
}

#[test]
fn sse_scalar_float_matches_testfloat_vectors() {
    let vecs = load_float_vectors();
    let ops = [
        ("add", 0x58u8),
        ("sub", 0x5cu8),
        ("mul", 0x59u8),
        ("div", 0x5eu8),
        ("sqrt", 0x51u8),
    ];
    let mut checked = 0usize;
    for v in &vecs {
        let (ty, name) = v.op.split_once('_').expect("op 名格式 f32_add");
        let is32 = ty == "f32";
        let pfx = if is32 { 0xf3u8 } else { 0xf2u8 };
        let opcode = ops.iter().find(|(n, _)| *n == name).unwrap().1;
        let code = vec![pfx, 0x0f, opcode, 0xc1, 0xf4];
        let unary = name == "sqrt";
        if is32 {
            let a = u32::from_str_radix(&v.a, 16).unwrap();
            let b =
                v.b.as_deref()
                    .map(|s| u32::from_str_radix(s, 16).unwrap())
                    .unwrap_or(a);
            let e = u32::from_str_radix(&v.expect, 16).unwrap();
            let hi = 0xdead_beef_0000_0000_0000_0000u128; // 高 96 位哨兵
            let (lhs_low, rhs_low) = if unary { (0x1234_5678, a) } else { (a, b) };
            let c = run_scalar(&code, hi | lhs_low as u128, rhs_low as u128);
            assert_eq!(
                c.xmm[0] as u32, e,
                "{} a={} b={:?} 标量期望 {:08x}",
                v.op, v.a, v.b, e
            );
            assert_eq!(c.xmm[0] >> 32, hi >> 32, "标量运算必须保留高 96 位");
        } else {
            let a = u64::from_str_radix(&v.a, 16).unwrap();
            let b =
                v.b.as_deref()
                    .map(|s| u64::from_str_radix(s, 16).unwrap())
                    .unwrap_or(a);
            let e = u64::from_str_radix(&v.expect, 16).unwrap();
            let hi = 0xdead_beef_dead_beefu128 << 64;
            let (lhs_low, rhs_low) = if unary {
                (0x1234_5678_9abc_def0u64, a)
            } else {
                (a, b)
            };
            let c = run_scalar(&code, hi | lhs_low as u128, rhs_low as u128);
            assert_eq!(
                c.xmm[0] as u64, e,
                "{} a={} b={:?} 标量期望 {:016x}",
                v.op, v.a, v.b, e
            );
            assert_eq!(c.xmm[0] >> 64, hi >> 64, "标量双精度必须保留高 64 位");
        }
        checked += 1;
    }
    assert_eq!(checked, 2016);
}

// ---- 0.50.0 / SSE 浮点位逻辑与极值（MIN/MAX）----

#[test]
fn sse_fp_logic_ps_pd_bitwise() {
    // 0x54 AND / 0x56 OR / 0x57 XOR：整 128 位按位，NaN 按位传递、不 quiet。
    // a lane0 = 0x7f800001（SNaN，quiet 位为 0）—— 逻辑运算后必须原样保留。
    let a = f32x4([0x7f80_0001, 0xff00_ff00, 0xffff_ffff, 0x0000_0000]);
    let b = f32x4([0xffff_ffff, 0x0f0f_0f0f, 0x8000_0000, 0xffff_ffff]);
    // andps = 0f 54 c1
    let c = run_scalar(&[0x0f, 0x54, 0xc1, 0xf4], a, b);
    assert_eq!(
        c.xmm[0],
        f32x4([0x7f80_0001, 0x0f00_0f00, 0x8000_0000, 0x0000_0000]),
        "andps 必须纯按位；SNaN 不得被 quiet"
    );
    // andpd = 66 0f 54 c1：同一操作数、同为按位，结果应逐位相同。
    let c = run_scalar(&[0x66, 0x0f, 0x54, 0xc1, 0xf4], a, b);
    assert_eq!(c.xmm[0], a & b, "andpd 与 andps 同为 128 位按位");
    // orps = 0f 56 c1
    let c = run_scalar(&[0x0f, 0x56, 0xc1, 0xf4], a, b);
    assert_eq!(c.xmm[0], a | b, "orps 按位或");
    // orpd = 66 0f 56 c1
    let c = run_scalar(&[0x66, 0x0f, 0x56, 0xc1, 0xf4], a, b);
    assert_eq!(c.xmm[0], a | b);
    // xorps = 0f 57 c1；xorpd = 66 0f 57 c1
    let c = run_scalar(&[0x0f, 0x57, 0xc1, 0xf4], a, b);
    assert_eq!(c.xmm[0], a ^ b, "xorps 按位异或");
    let c = run_scalar(&[0x66, 0x0f, 0x57, 0xc1, 0xf4], a, b);
    assert_eq!(c.xmm[0], a ^ b);
    // XOR 自身必为全 0（证明按位，不是浮点比较）
    let c = run_scalar(&[0x0f, 0x57, 0xc1, 0xf4], a, a);
    assert_eq!(c.xmm[0], 0, "xorps xmm0,xmm0 = 全 0");
}

#[test]
fn sse_fp_logic_andn_direction() {
    // ANDNPS/ANDNPD = ~dest & src（源是 rm）。方向写反（~src & dest）会出错。
    let a = f32x4([0x1122_3344, 0x5566_7788, 0x99aa_bbcc, 0xddee_ff00]);
    let b = f32x4([0x00ff_00ff, 0x0f0f_0f0f, 0xffff_ffff, 0x0000_0000]);
    let expect = !a & b;
    let c = run_scalar(&[0x0f, 0x55, 0xc1, 0xf4], a, b);
    assert_eq!(c.xmm[0], expect, "andnps 必须是 ~dest & src");
    assert_ne!(c.xmm[0], !b & a, "不得写成 ~src & dest");
    // andnpd = 66 0f 55 c1
    let c = run_scalar(&[0x66, 0x0f, 0x55, 0xc1, 0xf4], a, b);
    assert_eq!(c.xmm[0], expect);
    // 与整数 PANDN 同语义（整 128 位掩码）
}

#[test]
fn sse_fp_logic_f2_f3_prefix_faults() {
    // 真机探针（0.50.0）：0F 54-57 带 F2/F3 前缀（含 66+F3）全部 #UD。
    // 解释器必须显式 Fault，不能静默当无前缀 PS 执行。
    for code in [
        &[0xf3u8, 0x0f, 0x54, 0xc1][..],
        &[0xf2, 0x0f, 0x55, 0xc1][..],
        &[0xf3, 0x0f, 0x56, 0xc1][..],
        &[0xf2, 0x0f, 0x57, 0xc1][..],
        &[0x66, 0xf3, 0x0f, 0x54, 0xc1][..],
        &[0x66, 0xf2, 0x0f, 0x57, 0xc1][..],
    ] {
        let (_, _, s) = run(code);
        assert!(
            matches!(s, Step::Fault(ref e) if e.contains("前缀")),
            "{code:02x?} 必须按非法前缀 Fault: {s:?}"
        );
    }
}

#[test]
fn sse_fp_minmax_ps_rules() {
    // MINPS/MAXPS：lane 独立；任一源 NaN 或两源同为 ±0 → 返回源2 原样位模式；
    // 否则取较小/较大值；等值也返回源2。
    // lane0: min(1,2)=1；lane1: a=QNaN → 源2(1)；lane2: -0/+0 → 源2(+0)；
    // lane3: 2==2 → 源2(2)。
    let a = f32x4([0x3f80_0000, 0x7fc0_0001, 0x8000_0000, 0x4000_0000]);
    let b = f32x4([0x4000_0000, 0x3f80_0000, 0x0000_0000, 0x4000_0000]);
    let c = run_scalar(&[0x0f, 0x5d, 0xc1, 0xf4], a, b);
    assert_eq!(
        c.xmm[0],
        f32x4([0x3f80_0000, 0x3f80_0000, 0x0000_0000, 0x4000_0000]),
        "minps NaN/±0 返回源2，等值返回源2"
    );
    // SNaN 作为源2：原样返回（不 quiet）——真机探针确认，区别于 fp_lane 的 quiet。
    let a = f32x4([0x3f80_0000, 0x7fc0_0005, 0x0000_0000, 0x4000_0000]);
    let b = f32x4([0x7f80_0002, 0x7fc0_0001, 0x0000_0000, 0x7f80_0003]);
    let c = run_scalar(&[0x0f, 0x5d, 0xc1, 0xf4], a, b);
    assert_eq!(
        c.xmm[0],
        f32x4([0x7f80_0002, 0x7fc0_0001, 0x0000_0000, 0x7f80_0003]),
        "minps 的 NaN 源返回源2 原样位模式（含 SNaN 不 quiet）"
    );
    // MAXPS：lane0 max(1,2)=2(源2)；lane1 a=NaN → 源2(1)；lane2 ±0 → 源2(+0)；
    // lane3 max(2,1)=2(源1)。
    let a = f32x4([0x3f80_0000, 0x7fc0_0001, 0x8000_0000, 0x4000_0000]);
    let b = f32x4([0x4000_0000, 0x3f80_0000, 0x0000_0000, 0x3f80_0000]);
    let c = run_scalar(&[0x0f, 0x5f, 0xc1, 0xf4], a, b);
    assert_eq!(
        c.xmm[0],
        f32x4([0x4000_0000, 0x3f80_0000, 0x0000_0000, 0x4000_0000]),
        "maxps NaN/±0 返回源2"
    );
}

#[test]
fn sse_fp_minmax_pd_rules() {
    // MINPD = 66 0f 5d；MAXPD = 66 0f 5f（2×f64）。
    let a = f64x2(0x3ff0_0000_0000_0000, 0x7ff8_0000_0000_0001); // 1.0, QNaN
    let b = f64x2(0x4000_0000_0000_0000, 0x3ff0_0000_0000_0000); // 2.0, 1.0
    let c = run_scalar(&[0x66, 0x0f, 0x5d, 0xc1, 0xf4], a, b);
    assert_eq!(
        c.xmm[0],
        f64x2(0x3ff0_0000_0000_0000, 0x3ff0_0000_0000_0000),
        "minpd：正常取小 + NaN 返回源2"
    );
    // maxpd：±0 返回源2（+0）；SNaN 作为源2 原样返回。
    let a = f64x2(0x8000_0000_0000_0000, 0x3ff0_0000_0000_0000); // -0, 1.0
    let b = f64x2(0x0000_0000_0000_0000, 0x7ff0_0000_0000_0002); // +0, SNaN
    let c = run_scalar(&[0x66, 0x0f, 0x5f, 0xc1, 0xf4], a, b);
    assert_eq!(
        c.xmm[0],
        f64x2(0x0000_0000_0000_0000, 0x7ff0_0000_0000_0002),
        "maxpd：±0 返回源2，SNaN 源2 原样返回"
    );
}

#[test]
fn sse_fp_minmax_scalar_ss_rules() {
    let hi = 0xdead_beef_dead_beef_dead_beef_u128 << 32; // 高 96 位哨兵
                                                         // minss xmm0,xmm1：min(1,2)=1，高 96 保留
    let c = run_scalar(
        &[0xf3, 0x0f, 0x5d, 0xc1, 0xf4],
        0x3f80_0000u128 | hi,
        0x4000_0000u128,
    );
    assert_eq!(c.xmm[0] as u32, 0x3f80_0000);
    assert_eq!(c.xmm[0] >> 32, hi >> 32, "minss 必须保留高 96 位");
    // maxss：max(1,2)=2
    let c = run_scalar(
        &[0xf3, 0x0f, 0x5f, 0xc1, 0xf4],
        0x3f80_0000u128 | hi,
        0x4000_0000u128,
    );
    assert_eq!(c.xmm[0] as u32, 0x4000_0000);
    assert_eq!(c.xmm[0] >> 32, hi >> 32);
    // minss：a=NaN → 返回源2=1.0
    let c = run_scalar(
        &[0xf3, 0x0f, 0x5d, 0xc1, 0xf4],
        0x7fc0_0001u128 | hi,
        0x3f80_0000u128,
    );
    assert_eq!(c.xmm[0] as u32, 0x3f80_0000, "minss 源1 NaN → 源2");
    // minss：b=SNaN → 原样返回源2（不 quiet）
    let c = run_scalar(
        &[0xf3, 0x0f, 0x5d, 0xc1, 0xf4],
        0x3f80_0000u128 | hi,
        0x7f80_0002u128,
    );
    assert_eq!(c.xmm[0] as u32, 0x7f80_0002, "minss 源2 SNaN 原样返回");
    // minss(-0,+0) = 源2(+0)；maxss(+0,-0) = 源2(-0)
    let c = run_scalar(
        &[0xf3, 0x0f, 0x5d, 0xc1, 0xf4],
        0x8000_0000u128 | hi,
        0x0000_0000u128,
    );
    assert_eq!(c.xmm[0] as u32, 0x0000_0000);
    let c = run_scalar(&[0xf3, 0x0f, 0x5f, 0xc1, 0xf4], hi, 0x8000_0000u128);
    assert_eq!(c.xmm[0] as u32, 0x8000_0000);
}

#[test]
fn sse_fp_minmax_scalar_sd_rules() {
    let hi = 0xdead_beef_dead_beef_u128 << 64; // 高 64 位哨兵
                                               // minsd xmm0,xmm1：min(1,2)=1，高 64 保留
    let c = run_scalar(
        &[0xf2, 0x0f, 0x5d, 0xc1, 0xf4],
        0x3ff0_0000_0000_0000u128 | hi,
        0x4000_0000_0000_0000u128,
    );
    assert_eq!(c.xmm[0] as u64, 0x3ff0_0000_0000_0000);
    assert_eq!(c.xmm[0] >> 64, hi >> 64, "minsd 必须保留高 64 位");
    // maxsd：max(1,2)=2
    let c = run_scalar(
        &[0xf2, 0x0f, 0x5f, 0xc1, 0xf4],
        0x3ff0_0000_0000_0000u128 | hi,
        0x4000_0000_0000_0000u128,
    );
    assert_eq!(c.xmm[0] as u64, 0x4000_0000_0000_0000);
    assert_eq!(c.xmm[0] >> 64, hi >> 64);
    // minsd：a=NaN → 源2；b=SNaN → 原样返回
    let c = run_scalar(
        &[0xf2, 0x0f, 0x5d, 0xc1, 0xf4],
        0x7ff8_0000_0000_0001u128 | hi,
        0x3ff0_0000_0000_0000u128,
    );
    assert_eq!(c.xmm[0] as u64, 0x3ff0_0000_0000_0000);
    let c = run_scalar(
        &[0xf2, 0x0f, 0x5d, 0xc1, 0xf4],
        0x3ff0_0000_0000_0000u128 | hi,
        0x7ff0_0000_0000_0002u128,
    );
    assert_eq!(c.xmm[0] as u64, 0x7ff0_0000_0000_0002);
    // ±0 返回源2
    let c = run_scalar(
        &[0xf2, 0x0f, 0x5f, 0xc1, 0xf4],
        hi,
        0x8000_0000_0000_0000u128,
    );
    assert_eq!(c.xmm[0] as u64, 0x8000_0000_0000_0000);
}

#[test]
fn sse_fp_minmax_mem_operand() {
    // minps xmm0,[rbx] = 0f 5d 03；minss xmm0,[rbx] = f3 0f 5d 03。
    // 验证 m128 与 m32 源读取（标量只读 4 字节）。
    let (c, _, s) = run_with(&[0x0f, 0x5d, 0x03, 0xf4], |c, m| {
        c.regs[RBX] = 0x9000;
        c.xmm[0] = f32x4([0x3f80_0000, 0x4000_0000, 0x4040_0000, 0x4080_0000]);
        m.write(
            0x9000,
            &f32x4([0x4000_0000, 0x3f80_0000, 0x4040_0000, 0x0000_0000]).to_le_bytes(),
        )
        .unwrap();
    });
    halted(&s, "minps mem");
    assert_eq!(
        c.xmm[0],
        f32x4([0x3f80_0000, 0x3f80_0000, 0x4040_0000, 0x0000_0000]),
        "minps 必须按数据顺序读 16 字节"
    );
    // minss xmm0,[rbx]：只读低 4 字节，高 96 位保留；内存后 12 字节是噪声
    let sentinel = 0xdead_beef_dead_beef_dead_beefu128 << 32;
    let (c, _, s) = run_with(&[0xf3, 0x0f, 0x5d, 0x03, 0xf4], |c, m| {
        c.regs[RBX] = 0x9000;
        c.xmm[0] = 0x3f80_0000u128 | sentinel;
        m.write(
            0x9000,
            &f32x4([0x4000_0000, 0x1111_1111, 0x2222_2222, 0x3333_3333]).to_le_bytes(),
        )
        .unwrap();
    });
    halted(&s, "minss mem");
    assert_eq!(c.xmm[0] as u32, 0x3f80_0000, "minss 内存源读 4 字节");
    assert_eq!(c.xmm[0] >> 32, sentinel >> 32, "minss 保留高 96 位");
}

// ---- 0.51.0 / WP3.7：SSE 浮点比较（CMPPS/PD/SS/SD 8 谓词、UCOMI/COMI 写 EFLAGS）----

/// 跑一条 CMP 并返回目的 XMM0（reg-reg 形式 xmm0, xmm1）。
fn run_cmp(code: &[u8], xmm0: u128, xmm1: u128) -> (Cpu, GuestMemory, Step) {
    run_with(code, |c, _| {
        c.xmm[0] = xmm0;
        c.xmm[1] = xmm1;
    })
}

#[test]
fn sse_cmp_ps_predicates_all_eight() {
    // cmpps imm8 低 3 位：0 EQ 1 LT 2 LE 3 UNORD 4 NEQ 5 NLT 6 NLE 7 ORD
    // a=1.0,b=2.0：只有 EQ 假、GT 相关假；LT/LE/NLT/NLE/ORD/NEQ 真？按表：LT=1（真）、LE=1、UNORD=0、NEQ=1、NLT=0、NLE=0、ORD=1。
    let a = rep32(0x3f80_0000);
    let b = rep32(0x4000_0000);
    let mut got = [0u32; 8];
    for (p, g) in got.iter_mut().enumerate() {
        let (c, _, s) = run_cmp(&[0x0f, 0xc2, 0xc1, p as u8, 0xf4], a, b);
        halted(&s, "cmpps 谓词");
        *g = c.xmm[0] as u32;
    }
    assert_eq!(
        got,
        [
            0,
            0xffff_ffff,
            0xffff_ffff,
            0,
            0xffff_ffff,
            0,
            0,
            0xffff_ffff
        ]
    );
}

#[test]
fn sse_cmp_ps_nan_makes_ordered_predicates_false() {
    // NaN 源1/源2：EQ/LT/LE/ORD 假，UNORD/NEQ/NLT/NLE 真
    let nans = [0x7fc0_0001u32, 0x7f80_0001u32]; // QNaN / SNaN
    for n in nans {
        for (src, x, y) in [
            (0, rep32(n), rep32(0x3f80_0000)),
            (1, rep32(0x3f80_0000), rep32(n)),
        ] {
            let expect = [
                0,
                0,
                0,
                0xffff_ffff,
                0xffff_ffff,
                0xffff_ffff,
                0xffff_ffff,
                0,
            ];
            for (p, e) in expect.iter().enumerate() {
                let (c, _, s) = run_cmp(&[0x0f, 0xc2, 0xc1, p as u8, 0xf4], x, y);
                halted(&s, "cmpps NaN");
                assert_eq!(c.xmm[0] as u32, *e, "src{src} NaN 谓词 {p}");
            }
        }
    }
}

#[test]
fn sse_cmp_ps_zero_equal_in_all_lanes() {
    // -0 == +0（IEEE 比较相等），EQ/LE/ORD/NEQ?：EQ 真、LT 假、LE 真
    let a = rep32(0x8000_0000);
    let b = rep32(0x0000_0000);
    for p in 0..8u8 {
        let (c, _, s) = run_cmp(&[0x0f, 0xc2, 0xc1, p, 0xf4], a, b);
        halted(&s, "cmpps ±0");
        let want = matches!(p, 0 | 2 | 5 | 7);
        assert_eq!(
            c.xmm[0] as u32,
            if want { 0xffff_ffff } else { 0 },
            "±0 谓词 {p}"
        );
    }
}

#[test]
fn sse_cmp_packed_writes_full_lanes() {
    // 4 lanes 混合：1<2 真、2<1 假、NaN 假、-0==+0 假（LT）
    let (c, _, s) = run_cmp(
        &[0x0f, 0xc2, 0xc1, 0x01, 0xf4],
        f32x4([0x3f80_0000, 0x4000_0000, 0x7fc0_0001, 0x8000_0000]),
        f32x4([0x4000_0000, 0x3f80_0000, 0x3f80_0000, 0x0000_0000]),
    );
    halted(&s, "cmpps lane");
    assert_eq!(
        c.xmm[0],
        f32x4([0xffff_ffff, 0, 0, 0]),
        "CMPPS 每 lane 全 1/全 0"
    );
}

#[test]
fn sse_cmp_scalar_ss_keeps_high_96() {
    let hi = 0xdead_beef_dead_beef_dead_beefu128 << 32;
    // cmpltss xmm0,xmm1：1<2 真 → 低 32 全 1，高 96 保留
    let (c, _, s) = run_cmp(
        &[0xf3, 0x0f, 0xc2, 0xc1, 0x01, 0xf4],
        hi,
        rep32(0x4000_0000),
    );
    halted(&s, "cmpltss");
    assert_eq!(c.xmm[0] as u32, 0xffff_ffff);
    assert_eq!(c.xmm[0] >> 32, hi >> 32, "CMPSS 必须保留高 96 位");
    // cmpeqss 假 → 低 32 清零，高位仍保留
    let (c, _, s) = run_cmp(
        &[0xf3, 0x0f, 0xc2, 0xc1, 0x00, 0xf4],
        hi,
        rep32(0x4000_0000),
    );
    halted(&s, "cmpeqss 假");
    assert_eq!(c.xmm[0] as u32, 0);
    assert_eq!(c.xmm[0] >> 32, hi >> 32);
}

#[test]
fn sse_cmp_scalar_sd_rules() {
    // 1.0 < 2.0（f64），保留高 64 位
    let hi = 0x1122_3344_5566_7788u128 << 64;
    let (c, _, s) = run_cmp(
        &[0xf2, 0x0f, 0xc2, 0xc1, 0x01, 0xf4],
        hi | 0x3ff0_0000_0000_0000u128,
        rep64(0x4000_0000_0000_0000),
    );
    halted(&s, "cmpltsd");
    assert_eq!(c.xmm[0] as u64, u64::MAX);
    assert_eq!(c.xmm[0] >> 64, hi >> 64, "CMPSD 必须保留高 64 位");
    // NaN → 所有有序谓词假
    let (c, _, s) = run_cmp(
        &[0xf2, 0x0f, 0xc2, 0xc1, 0x02, 0xf4],
        hi | 0x7ff0_0000_0000_0001u128,
        rep64(0x4000_0000_0000_0000),
    );
    halted(&s, "cmplesd NaN");
    assert_eq!(c.xmm[0] as u64, 0);
    assert_eq!(c.xmm[0] >> 64, hi >> 64);
}

#[test]
fn sse_cmp_pd_and_imm_high_bits() {
    let a = rep64(0x3ff0_0000_0000_0000);
    let b = rep64(0x4000_0000_0000_0000);
    let (c, _, s) = run_cmp(&[0x66, 0x0f, 0xc2, 0xc1, 0x01, 0xf4], a, b);
    halted(&s, "cmpltpd");
    assert_eq!(c.xmm[0], rep64(u64::MAX));
    // imm8 高位被忽略：0xf9 == LT 谓词；真机探针 0xf8–0xff 不 #UD
    for imm in [0x01u8, 0x09, 0x11, 0xf9, 0xff] {
        let (c, _, s) = run_cmp(
            &[0x0f, 0xc2, 0xc1, imm, 0xf4],
            rep32(0x3f80_0000),
            rep32(0x4000_0000),
        );
        halted(&s, "cmpps imm 高位");
        assert_eq!(c.xmm[0] as u32, 0xffff_ffff, "imm={imm:#x} 高位应被忽略");
    }
}

#[test]
fn sse_cmp_mem_operand_m128_m32_m64() {
    // cmpps xmm0,[rbx] = 0f c2 03 imm；cmpltps 1<2 → lane 全 1
    let (c, _, s) = run_with(&[0x0f, 0xc2, 0x03, 0x01, 0xf4], |c, m| {
        c.regs[RBX] = 0x9000;
        c.xmm[0] = rep32(0x3f80_0000);
        m.write(0x9000, &rep32(0x4000_0000).to_le_bytes()).unwrap();
    });
    halted(&s, "cmpps mem");
    assert_eq!(c.xmm[0], rep32(0xffff_ffff));
    // cmpss xmm0,dword [rbx]：只读 4 字节，高 96 位保留
    let hi = 0xaaaa_bbbb_cccc_ddddu128 << 32;
    let (c, _, s) = run_with(&[0xf3, 0x0f, 0xc2, 0x03, 0x01, 0xf4], |c, m| {
        c.regs[RBX] = 0x9000;
        c.xmm[0] = hi | 0x4000_0000u128; // 2.0f
        m.write(
            0x9000,
            &f32x4([0x4080_0000, 0x1111_1111, 0x2222_2222, 0x3333_3333]).to_le_bytes(), // 4.0f + 噪声
        )
        .unwrap();
    });
    halted(&s, "cmpss mem");
    assert_eq!(c.xmm[0] as u32, 0xffff_ffff, "cmpss mem 读 4 字节");
    assert_eq!(c.xmm[0] >> 32, hi >> 32, "cmpss mem 保留高 96 位");
    // cmpltsd xmm0,qword [rbx]：读 8 字节，高 64 保留
    let hi64 = 0x0123_4567_89ab_cdefu128 << 64;
    let (c, _, s) = run_with(&[0xf2, 0x0f, 0xc2, 0x03, 0x01, 0xf4], |c, m| {
        c.regs[RBX] = 0x9000;
        c.xmm[0] = hi64 | 0x3ff0_0000_0000_0000u128;
        m.write(0x9000, &rep64(0x4000_0000_0000_0000).to_le_bytes())
            .unwrap();
    });
    halted(&s, "cmpltsd mem");
    assert_eq!(c.xmm[0] as u64, u64::MAX);
    assert_eq!(c.xmm[0] >> 64, hi64 >> 64);
}

#[test]
fn sse_ucomiss_sets_flags_unordered() {
    // 无序（QNaN 源1）：ZF=PF=CF=1，OF=SF=AF=0
    let (c, _, s) = run_cmp(
        &[0x0f, 0x2e, 0xc1, 0xf4],
        rep32(0x7fc0_0001),
        rep32(0x3f80_0000),
    );
    halted(&s, "ucomiss NaN");
    assert!(c.flag(ZF) && c.flag(PF) && c.flag(CF));
    assert!(
        !c.flag(SF) && !c.flag(AF) && (c.flags & (1 << 11)) == 0,
        "OF 必须为 0"
    );
    // 大于（2 > 1）：ZF=PF=CF=0
    let (c, _, s) = run_cmp(
        &[0x0f, 0x2e, 0xc1, 0xf4],
        rep32(0x4000_0000),
        rep32(0x3f80_0000),
    );
    halted(&s, "ucomiss >");
    assert!(!c.flag(ZF) && !c.flag(PF) && !c.flag(CF));
    // 小于（1 < 2）：CF=1，ZF=PF=0
    let (c, _, s) = run_cmp(
        &[0x0f, 0x2e, 0xc1, 0xf4],
        rep32(0x3f80_0000),
        rep32(0x4000_0000),
    );
    halted(&s, "ucomiss <");
    assert!(c.flag(CF) && !c.flag(ZF) && !c.flag(PF));
    // 等于（-0 == +0）：ZF=1，PF=CF=0
    let (c, _, s) = run_cmp(
        &[0x0f, 0x2e, 0xc1, 0xf4],
        rep32(0x8000_0000),
        rep32(0x0000_0000),
    );
    halted(&s, "ucomiss -0+0");
    assert!(c.flag(ZF) && !c.flag(PF) && !c.flag(CF));
}

#[test]
fn sse_ucomisd_and_comiss_comisd_match_ucome() {
    // UCOMISD（66 0F 2E）：1 < 2 → CF=1
    let (c, _, s) = run_cmp(
        &[0x66, 0x0f, 0x2e, 0xc1, 0xf4],
        rep64(0x3ff0_0000_0000_0000),
        rep64(0x4000_0000_0000_0000),
    );
    halted(&s, "ucomisd <");
    assert!(c.flag(CF) && !c.flag(ZF));
    // 无序 SNaN：UCOMISD 同样 111
    let (c, _, s) = run_cmp(
        &[0x66, 0x0f, 0x2e, 0xc1, 0xf4],
        rep64(0x7ff0_0000_0000_0001),
        rep64(0x3ff0_0000_0000_0000),
    );
    halted(&s, "ucomisd SNaN");
    assert!(c.flag(ZF) && c.flag(PF) && c.flag(CF));
    // COMISS（0F 2F）与 UCOMISS 同行为（无异常模型，文档明示）：1<2 → CF=1
    let (c, _, s) = run_cmp(
        &[0x0f, 0x2f, 0xc1, 0xf4],
        rep32(0x3f80_0000),
        rep32(0x4000_0000),
    );
    halted(&s, "comiss <");
    assert!(c.flag(CF) && !c.flag(ZF) && !c.flag(PF));
    // COMISD（66 0F 2F）：等于 → ZF=1
    let (c, _, s) = run_cmp(
        &[0x66, 0x0f, 0x2f, 0xc1, 0xf4],
        rep64(0x3ff0_0000_0000_0000),
        rep64(0x3ff0_0000_0000_0000),
    );
    halted(&s, "comisd ==");
    assert!(c.flag(ZF) && !c.flag(CF));
}

#[test]
fn sse_ucomi_clears_of_sf_af_and_keeps_other_flags() {
    // 预置 OF/SF/AF/DF：UCOMI（2>1 大于）写 ZF=PF=CF=0，清 OF/SF/AF，DF 不动
    let (mut c, mut mem) = setup(&[0x0f, 0x2e, 0xc1, 0xf4]);
    c.flags = (1 << 11) | SF | AF | (1 << 10) | ZF | PF | CF;
    c.xmm[0] = rep32(0x4000_0000);
    c.xmm[1] = rep32(0x3f80_0000);
    let mut meter = BudgetMeter::new(Budget {
        fuel: 100,
        wall_ms: 10_000,
        mem_bytes: 1 << 20,
    });
    let (_, s2) = c.run(&mut mem, &mut meter, 100);
    halted(&s2, "ucomi 清标志");
    assert_eq!(
        c.flags & (ZF | PF | CF | SF | AF | (1 << 11) | (1 << 10)),
        1 << 10,
        "只保留 DF，OF/SF/AF 清零、ZF/PF/CF=0"
    );
}

#[test]
fn sse_ucomi_negative_forms_fault() {
    // 真机探针 #UD：0F 2E/2F 带 F3/F2（含 66 叠加）→ 显式 Fault；0F 5D/5F 非法前缀同规。
    let cases: &[&[u8]] = &[
        &[0xf3, 0x0f, 0x2e, 0xc1, 0xf4],
        &[0xf2, 0x0f, 0x2e, 0xc1, 0xf4],
        &[0x66, 0xf3, 0x0f, 0x2e, 0xc1, 0xf4],
        &[0x66, 0xf2, 0x0f, 0x2f, 0xc1, 0xf4],
        &[0xf3, 0x0f, 0x2f, 0xc1, 0xf4],
    ];
    for code in cases {
        let (_, _, s) = run(code);
        assert!(
            matches!(&s, Step::Fault(m) if m.contains("0F 2E") || m.contains("0F 2F")),
            "非法前缀必须显式 Fault: {code:x?} got {s:?}"
        );
    }
}

#[test]
fn sse_ucomi_writes_nothing_to_xmm_or_gpr() {
    // UCOMI 只写 EFLAGS：XMM 值与 GPR 值必须保持
    let (c, _, s) = run_with(&[0x0f, 0x2e, 0xc1, 0xf4], |c, _| {
        c.xmm[0] = rep32(0x7fc0_0001);
        c.xmm[1] = rep32(0x4000_0000);
        c.regs[RAX] = 0x1234_5678_9abc_def0;
    });
    halted(&s, "ucomi 不写 XMM");
    assert_eq!(c.xmm[0], rep32(0x7fc0_0001));
    assert_eq!(c.xmm[1], rep32(0x4000_0000));
    assert_eq!(c.regs[RAX], 0x1234_5678_9abc_def0);
}

// ---- 0.52.0 / WP3.7：SSE 打包/格式转换（CVT* 无整数源组：0F 5A / 5B / E6）----

#[test]
fn sse_cvt_ps2pd_packs_two_lanes() {
    // CVTPS2PD xmm0,xmm1（0F 5A C1）：低 64 位两位 f32 → 两位 f64，写满 128 位
    let (c, _, s) = run_with(&[0x0f, 0x5a, 0xc1, 0xf4], |c, _| {
        c.xmm[0] = 0xdead_beef_dead_beef_dead_beef_dead_beefu128;
        c.xmm[1] = 0x4000_0000_3f80_0000u128; // 1.0f, 2.0f
    });
    halted(&s, "cvtps2pd");
    assert_eq!(
        c.xmm[0],
        (0x3ff0_0000_0000_0000u128) | (0x4000_0000_0000_0000u128 << 64),
        "CVTPS2PD 写满 128 位（高 64 来自转换，非目的旧值）"
    );
}

#[test]
fn sse_cvt_pd2ps_zeroes_high_64() {
    // CVTPD2PS xmm0,xmm1（66 0F 5A C1）：2×f64 → 2×f32 写低 64，高 64 清零
    let (c, _, s) = run_with(&[0x66, 0x0f, 0x5a, 0xc1, 0xf4], |c, _| {
        c.xmm[0] = rep64(0xdead_beef_dead_beef);
        c.xmm[1] = 0x4000_0000_0000_0000u128 | (0x3ff0_0000_0000_0000u128 << 64);
    });
    halted(&s, "cvtpd2ps");
    assert_eq!(
        c.xmm[0],
        (0x4000_0000u128) | (0x3f80_0000u128 << 32),
        "CVTPD2PS 低 64 两位结果、高 64 清零"
    );
}

#[test]
fn sse_cvt_scalar_ss2sd_sd2ss_keep_high() {
    let hi = 0xdead_beef_dead_beef_dead_beefu128 << 32;
    // CVTSS2SD xmm0,xmm1（F3 0F 5A C1）：低 64 写 f64、高 64 保留
    let (c, _, s) = run_with(&[0xf3, 0x0f, 0x5a, 0xc1, 0xf4], |c, _| {
        c.xmm[0] = hi;
        c.xmm[1] = 0x3f80_0000;
    });
    halted(&s, "cvtss2sd");
    assert_eq!(c.xmm[0] as u64, 0x3ff0_0000_0000_0000, "CVTSS2SD 低 64");
    assert_eq!(c.xmm[0] >> 64, hi >> 64, "CVTSS2SD 高 64 保留");
    // CVTSD2SS xmm0,xmm1（F2 0F 5A C1）：低 32 写 f32、高 96 保留
    let (c, _, s) = run_with(&[0xf2, 0x0f, 0x5a, 0xc1, 0xf4], |c, _| {
        c.xmm[0] = hi | 0x3ff0_0000_0000_0000u128;
        c.xmm[1] = 0x3ff0_0000_0000_0000u128;
    });
    halted(&s, "cvtsd2ss");
    assert_eq!(c.xmm[0] as u32, 0x3f80_0000, "CVTSD2SS 低 32");
    assert_eq!(
        c.xmm[0] >> 32,
        (hi | 0x3ff0_0000_0000_0000u128) >> 32,
        "CVTSD2SS 高 96 保留"
    );
}

#[test]
fn sse_cvt_nan_quiet_and_payload_shift() {
    // CVTSS2SD SNaN 0x7f800001 → 0x7ff8000020000000（quiet，payload<<29）
    let (c, _, s) = run_with(&[0xf3, 0x0f, 0x5a, 0xc1, 0xf4], |c, _| {
        c.xmm[1] = 0x7f80_0001;
    });
    halted(&s, "cvtss2sd SNaN");
    assert_eq!(
        c.xmm[0] as u64, 0x7ff8_0000_2000_0000,
        "SNaN→f64 quiet + payload<<29"
    );
    // CVTSD2SS SNaN 0x7ff0000000000001 → 0x7fc00001（quiet，位不变 on high payload）
    let (c, _, s) = run_with(&[0xf2, 0x0f, 0x5a, 0xc1, 0xf4], |c, _| {
        c.xmm[1] = 0x7ff0_0000_0000_0001;
    });
    halted(&s, "cvtsd2ss SNaN");
    assert_eq!(
        c.xmm[0] as u32, 0x7fc0_0000,
        "SNaN→f32 quiet 且 payload 全落空 → 0x7fc00000"
    );
    // CVTPD2PS：两个源 NaN → 各自 quiet
    let (c, _, s) = run_with(&[0x66, 0x0f, 0x5a, 0xc1, 0xf4], |c, _| {
        c.xmm[1] = 0x7ff8_0000_2000_0000u128 | (0x7ff0_0000_0000_0001u128 << 64);
    });
    halted(&s, "cvtpd2ps NaN");
    assert_eq!(
        c.xmm[0],
        0x7fc0_0001u128 | (0x7fc0_0000u128 << 32),
        "CVTPD2PS 低 lane qNaN+1、高 lane SNaN→0x7fc00000"
    );
}

#[test]
fn sse_cvt_ps2dq_rne_vs_trunc() {
    // 2.5 → RNE 2、3.5 → 4；截断 2.5 → 2、3.5 → 3
    let a = f32x4([0x4060_0000, 0x4020_0000, 0xbfc0_0000, 0x4f00_0000]); // 3.5, 2.5, -1.5, 2^31
    let (c, _, s) = run_with(&[0x66, 0x0f, 0x5b, 0xc1, 0xf4], |c, _| {
        c.xmm[1] = a;
    });
    halted(&s, "cvtps2dq");
    let w = c.xmm[0];
    assert_eq!((w & 0xffff_ffff) as u32, 4, "CVTPS2DQ 3.5→4");
    assert_eq!(
        ((w >> 32) & 0xffff_ffff) as u32,
        2,
        "CVTPS2DQ 2.5→2（偶数）"
    );
    assert_eq!(
        ((w >> 64) & 0xffff_ffff) as u32,
        (-2i32) as u32,
        "CVTPS2DQ -1.5→-2（偶数）"
    );
    assert_eq!(
        ((w >> 96) & 0xffff_ffff) as u32,
        0x8000_0000,
        "2^31 越界→80000000"
    );
    let (c, _, s) = run_with(&[0xf3, 0x0f, 0x5b, 0xc1, 0xf4], |c, _| {
        c.xmm[1] = a;
    });
    halted(&s, "cvttps2dq");
    let w = c.xmm[0];
    assert_eq!((w & 0xffff_ffff) as u32, 3, "CVTTPS2DQ 3.5→3");
    assert_eq!(((w >> 32) & 0xffff_ffff) as u32, 2, "CVTTPS2DQ 2.5→2");
    assert_eq!(
        ((w >> 64) & 0xffff_ffff) as u32,
        (-1i32) as u32,
        "CVTTPS2DQ -1.5→-1"
    );
    assert_eq!(
        ((w >> 96) & 0xffff_ffff) as u32,
        0x8000_0000,
        "越界同 80000000"
    );
}

#[test]
fn sse_cvt_dq2ps_and_trunc_vs_rne_negative() {
    // CVTDQ2PS（0F 5B）：i32 [-1, 1, 0x7fffffff, 0x80000000]
    let (c, _, s) = run_with(&[0x0f, 0x5b, 0xc1, 0xf4], |c, _| {
        c.xmm[1] = f32x4([0xffff_ffff, 1, 0x7fff_ffff, 0x8000_0000]);
    });
    halted(&s, "cvtdq2ps");
    assert_eq!(c.xmm[0] as u32, 0xbf80_0000, "-1→-1.0f");
    assert_eq!(
        ((c.xmm[0] >> 32) & 0xffff_ffff) as u32,
        0x3f80_0000,
        "1→1.0f"
    );
    assert_eq!(
        ((c.xmm[0] >> 64) & 0xffff_ffff) as u32,
        0x4f00_0000,
        "0x7fffffff RNE → 2^31 (0x4f000000)"
    );
    assert_eq!(
        ((c.xmm[0] >> 96) & 0xffff_ffff) as u32,
        0xcf00_0000,
        "-2^31 → -2^31f"
    );
}

#[test]
fn sse_cvt_dq2pd_and_pd2dq_trunc() {
    // CVTDQ2PD xmm0,xmm1（F3 0F E6）：低 64 位两位 i32 → 2×f64
    let (c, _, s) = run_with(&[0xf3, 0x0f, 0xe6, 0xc1, 0xf4], |c, _| {
        c.xmm[0] = rep64(0xdead_beef_dead_beef);
        c.xmm[1] = 0xffff_ffff_0000_0001u128; // 1, -1（低 64）
    });
    halted(&s, "cvtdq2pd");
    assert_eq!(
        c.xmm[0],
        0x3ff0_0000_0000_0000u128 | (0xbff0_0000_0000_0000u128 << 64),
        "CVTDQ2PD 写满 128 位（1.0, -1.0）"
    );
    // CVTTPD2DQ xmm0,xmm1（66 0F E6）：2.5→2、-2.5→-2，高 64 清零
    let (c, _, s) = run_with(&[0x66, 0x0f, 0xe6, 0xc1, 0xf4], |c, _| {
        c.xmm[0] = rep64(0xdead_beef_dead_beef);
        c.xmm[1] = 0x4004_0000_0000_0000u128 | (0xc004_0000_0000_0000u128 << 64);
    });
    halted(&s, "cvttpd2dq");
    assert_eq!(
        c.xmm[0],
        2u128 | ((((-2i64) as u32 as u64) as u128) << 32),
        "CVTTPD2DQ 低 64 两位截断结果、高 64 清零"
    );
    // CVTPD2DQ（F2 0F E6）：2.5→2、3.5→4（RNE）
    let (c, _, s) = run_with(&[0xf2, 0x0f, 0xe6, 0xc1, 0xf4], |c, _| {
        c.xmm[1] = 0x400c_0000_0000_0000u128 | (0x4004_0000_0000_0000u128 << 64);
    });
    halted(&s, "cvtpd2dq");
    assert_eq!(
        c.xmm[0],
        4u128 | (2u128 << 32),
        "CVTPD2DQ 3.5→4、2.5→2（RNE）"
    );
}

#[test]
fn sse_cvt_invalid_prefix_faults() {
    // F2 0F 5B 与无前缀 0F E6 真机 #UD；带 66 叠加的 F2 0F 5B 同 #UD
    let cases: &[&[u8]] = &[
        &[0xf2, 0x0f, 0x5b, 0xc1, 0xf4],
        &[0x0f, 0xe6, 0xc1, 0xf4],
        &[0x66, 0xf2, 0x0f, 0x5b, 0xc1, 0xf4],
    ];
    for code in cases {
        let (_, _, s) = run(code);
        assert!(
            matches!(&s, Step::Fault(m) if m.contains("0F 5B") || m.contains("0F E6")),
            "非法前缀必须显式 Fault: {code:x?} got {s:?}"
        );
    }
}

#[test]
fn sse_cvt_mem_operand_sources() {
    // 内存源：CVTPS2PD xmm0,[rbx] 读 m64（8 字节），高位来自转换
    let (c, _, s) = run_with(&[0x0f, 0x5a, 0x03, 0xf4], |c, m| {
        c.regs[RBX] = 0x9000;
        c.xmm[0] = rep64(0xdead_beef_dead_beef);
        m.write(0x9000, &0x4000_0000_3f80_0000u64.to_le_bytes())
            .unwrap();
    });
    halted(&s, "cvtps2pd mem");
    assert_eq!(
        c.xmm[0],
        0x3ff0_0000_0000_0000u128 | (0x4000_0000_0000_0000u128 << 64),
        "CVTPS2PD mem m64"
    );
    // CVTPD2PS xmm0,[rbx] 读 m128
    let (c, _, s) = run_with(&[0x66, 0x0f, 0x5a, 0x03, 0xf4], |c, m| {
        c.regs[RBX] = 0x9000;
        c.xmm[0] = rep64(0xdead_beef_dead_beef);
        let src = 0x4000_0000_0000_0000u128 | (0x3ff0_0000_0000_0000u128 << 64);
        m.write(0x9000, &src.to_le_bytes()).unwrap();
    });
    halted(&s, "cvtpd2ps mem");
    assert_eq!(
        c.xmm[0],
        0x4000_0000u128 | (0x3f80_0000u128 << 32),
        "CVTPD2PS mem m128 高 64 清零"
    );
    // CVTSS2SD xmm0,dword [rbx] 读 m32，高 64 保留
    let hi = 0xdead_beef_dead_beefu128 << 64;
    let (c, _, s) = run_with(&[0xf3, 0x0f, 0x5a, 0x03, 0xf4], |c, m| {
        c.regs[RBX] = 0x9000;
        c.xmm[0] = hi;
        m.write(0x9000, &0x3f80_0000u32.to_le_bytes()).unwrap();
    });
    halted(&s, "cvtss2sd mem");
    assert_eq!(c.xmm[0] as u64, 0x3ff0_0000_0000_0000, "CVTSS2SD mem m32");
    assert_eq!(c.xmm[0] >> 64, hi >> 64, "CVTSS2SD mem 高 64 保留");
    // CVTSD2SS xmm0,qword [rbx] 读 m64，高 96 保留
    let hi32 = 0xdead_beef_dead_beef_dead_beefu128 << 32;
    let (c, _, s) = run_with(&[0xf2, 0x0f, 0x5a, 0x03, 0xf4], |c, m| {
        c.regs[RBX] = 0x9000;
        c.xmm[0] = hi32;
        m.write(0x9000, &0x3ff0_0000_0000_0000u64.to_le_bytes())
            .unwrap();
    });
    halted(&s, "cvtsd2ss mem");
    assert_eq!(c.xmm[0] as u32, 0x3f80_0000, "CVTSD2SS mem m64");
    assert_eq!(c.xmm[0] >> 32, hi32 >> 32, "CVTSD2SS mem 高 96 保留");
}

// ---- 0.53.0 / WP3.7：标量↔整数转换（F3/F2 0F 2A / 2C / 2D，含 REX.W）----

#[test]
fn sse_cvtsi2ss_r32_sign_and_high_preserve() {
    // CVTSI2SS xmm0, ecx（F3 0F 2A C1）：rm=ecx 是 GPR，reg=xmm0 是目的 XMM
    let hi = 0xdead_beef_cafe_babe_0123_4567u128 << 32;
    let (c, _, s) = run_with(&[0xf3, 0x0f, 0x2a, 0xc1, 0xf4], |c, _| {
        c.xmm[0] = hi;
        c.regs[RCX] = 0x1234_5678_8000_0000; // 低 32 位 = -2^31
    });
    halted(&s, "cvtsi2ss r32");
    assert_eq!(c.xmm[0] as u32, 0xcf00_0000, "-2^31 → -2^31f");
    assert_eq!(c.xmm[0] >> 32, hi >> 32, "CVTSI2SS 只写低 32，高 96 保留");
    // -7 → -7.0f (0xc0e00000)
    let (c, _, s) = run_with(&[0xf3, 0x0f, 0x2a, 0xc1, 0xf4], |c, _| {
        c.regs[RCX] = 0xffff_fff9;
    });
    halted(&s, "cvtsi2ss -7");
    assert_eq!(c.xmm[0] as u32, 0xc0e0_0000);
}

#[test]
fn sse_cvtsi2sd_r32_sign_and_high_preserve() {
    // CVTSI2SD xmm0, ecx（F2 0F 2A C1）：i32 → f64，写低 64、高 64 保留
    let hi = 0xdead_beef_cafe_babeu128 << 64;
    let (c, _, s) = run_with(&[0xf2, 0x0f, 0x2a, 0xc1, 0xf4], |c, _| {
        c.xmm[0] = hi;
        c.regs[RCX] = 0x7fff_ffff;
    });
    halted(&s, "cvtsi2sd i32::MAX");
    assert_eq!(c.xmm[0] as u64, 0x41df_ffff_ffc0_0000, "i32::MAX → f64");
    assert_eq!(c.xmm[0] >> 64, hi >> 64, "CVTSI2SD 高 64 保留");
    let (c, _, s) = run_with(&[0xf2, 0x0f, 0x2a, 0xc1, 0xf4], |c, _| {
        c.regs[RCX] = 0xffff_ffff;
    });
    halted(&s, "cvtsi2sd -1");
    assert_eq!(c.xmm[0] as u64, 0xbff0_0000_0000_0000, "-1 → -1.0d");
}

#[test]
fn sse_cvtsi2ss_r64_rexw_rounding() {
    // REX.W + F3 0F 2A：CVTSI2SS xmm0, rcx（64 位有符号源）
    let hi = 0xdead_beef_cafe_babe_0123_4567u128 << 32;
    let (c, _, s) = run_with(&[0xf3, 0x48, 0x0f, 0x2a, 0xc1, 0xf4], |c, _| {
        c.xmm[0] = hi;
        c.regs[RCX] = 0x7fff_ffff_ffff_ffff; // i64::MAX → 舍入到 2^63
    });
    halted(&s, "cvtsi2ss r64 max");
    assert_eq!(c.xmm[0] as u32, 0x5f00_0000, "i64::MAX→f32 RNE→2^63");
    assert_eq!(c.xmm[0] >> 32, hi >> 32, "REX.W CVTSI2SS 高 96 保留");
    let (c, _, s) = run_with(&[0xf3, 0x48, 0x0f, 0x2a, 0xc1, 0xf4], |c, _| {
        c.regs[RCX] = 0x8000_0000_0000_0000; // i64::MIN
    });
    halted(&s, "cvtsi2ss r64 min");
    assert_eq!(c.xmm[0] as u32, 0xdf00_0000, "-2^63 → -2^63f");
}

#[test]
fn sse_cvtsi2sd_r64_rexw_rounding() {
    // REX.W + F2 0F 2A：CVTSI2SD xmm0, rcx
    let hi = 0xdead_beef_cafe_babeu128 << 64;
    let (c, _, s) = run_with(&[0xf2, 0x48, 0x0f, 0x2a, 0xc1, 0xf4], |c, _| {
        c.xmm[0] = hi;
        c.regs[RCX] = 0x7fff_ffff_ffff_ffff;
    });
    halted(&s, "cvtsi2sd r64 max");
    assert_eq!(
        c.xmm[0] as u64, 0x43e0_0000_0000_0000,
        "i64::MAX→f64 RNE→2^63"
    );
    assert_eq!(c.xmm[0] >> 64, hi >> 64, "REX.W CVTSI2SD 高 64 保留");
    // 2^53+1 ties-to-even → 2^53；2^53+3 ties-to-even → 2^53+4
    let (c, _, s) = run_with(&[0xf2, 0x48, 0x0f, 0x2a, 0xc1, 0xf4], |c, _| {
        c.regs[RCX] = 0x0020_0000_0000_0001;
    });
    halted(&s, "cvtsi2sd tie even");
    assert_eq!(c.xmm[0] as u64, 0x4340_0000_0000_0000, "2^53+1→2^53");
    let (c, _, s) = run_with(&[0xf2, 0x48, 0x0f, 0x2a, 0xc1, 0xf4], |c, _| {
        c.regs[RCX] = 0x0020_0000_0000_0003;
    });
    halted(&s, "cvtsi2sd tie up");
    assert_eq!(c.xmm[0] as u64, 0x4340_0000_0000_0002, "2^53+3→2^53+4");
}

#[test]
fn sse_cvtss2si_rne_ties_and_reg014() {
    // CVTSS2SI eax, xmm1（F3 0F 2D C1）：RNE ties-to-even + (0.5,0.75) 进位（REG-014）
    for (bits, expect) in [
        (0x4020_0000u32, 2i64), // 2.5 → 2
        (0x4060_0000, 4),       // 3.5 → 4
        (0xc020_0000, -2),      // -2.5 → -2
        (0x3f20_0000, 1),       // 0.625 → 1（REG-014）
        (0x3f00_0000, 0),       // 0.5 → 0（ties-to-even）
        (0xbf20_0000, -1),      // -0.625 → -1
        (0x3f40_0000, 1),       // 0.75 → 1
    ] {
        let (c, _, s) = run_with(&[0xf3, 0x0f, 0x2d, 0xc1, 0xf4], |c, _| {
            c.xmm[1] = bits as u128;
        });
        halted(&s, "cvtss2si rne");
        assert_eq!(c.regs[RAX] as u32, expect as u32, "CVTSS2SI {bits:08x}");
    }
}

#[test]
fn sse_cvtss2si_r32_zero_extends_and_boundaries() {
    // r32 目标清零高 32：RAX 初值高 32 为哨兵
    let (c, _, s) = run_with(&[0xf3, 0x0f, 0x2d, 0xc1, 0xf4], |c, _| {
        c.regs[RAX] = 0xdead_beef_dead_beef;
        c.xmm[1] = 0x4f00_0000; // 2^31 越界
    });
    halted(&s, "cvtss2si 2^31");
    assert_eq!(
        c.regs[RAX], 0x0000_0000_8000_0000,
        "越界→80000000 且高 32 清零"
    );
    for (bits, expect) in [
        (0xcf00_0000u32, 0x8000_0000u32), // -2^31 精确（位模式同 indefinite）
        (0x4eff_ffff, 0x7fff_ff80),       // 2^31-128 最大可表示
        (0x7fc0_0001, 0x8000_0000),       // QNaN
        (0x7f80_0001, 0x8000_0000),       // SNaN
        (0x7f80_0000, 0x8000_0000),       // +inf
        (0xff80_0000, 0x8000_0000),       // -inf
    ] {
        let (c, _, s) = run_with(&[0xf3, 0x0f, 0x2d, 0xc1, 0xf4], |c, _| {
            c.regs[RAX] = 0x1_0000_0000; // 高 32 哨兵
            c.xmm[1] = bits as u128;
        });
        halted(&s, "cvtss2si boundary");
        assert_eq!(c.regs[RAX], expect as u64, "CVTSS2SI {bits:08x} 高 32 清零");
    }
}

#[test]
fn sse_cvttss2si_r32_and_r64_trunc() {
    // CVTTSS2SI eax, xmm1（F3 0F 2C C1）：向零截断
    for (bits, expect) in [
        (0x4030_0000u32, 2i64),        // 2.75 → 2
        (0xc030_0000, -2),             // -2.75 → -2
        (0x4060_0000, 3),              // 3.5 → 3（与 RNE 的 4 对照）
        (0x3f20_0000, 0),              // 0.625 → 0
        (0x4f00_0000, 0x8000_0000i64), // 2^31 越界
    ] {
        let (c, _, s) = run_with(&[0xf3, 0x0f, 0x2c, 0xc1, 0xf4], |c, _| {
            c.regs[RAX] = 0xffff_ffff_ffff_ffff;
            c.xmm[1] = bits as u128;
        });
        halted(&s, "cvttss2si r32");
        assert_eq!(c.regs[RAX], expect as u32 as u64, "CVTTSS2SI {bits:08x}");
    }
    // REX.W：CVTTSS2SI rax, xmm1（F3 48 0F 2C C1）
    for (bits, expect) in [
        (0x4f80_0000u32, 0x0000_0001_0000_0000u64), // 2^32
        (0xdf00_0000, 0x8000_0000_0000_0000),       // -2^63 exact
        (0x5f00_0000, 0x8000_0000_0000_0000),       // 2^63 越界→indefinite
        (0x7fc0_0001, 0x8000_0000_0000_0000),       // NaN
        (0xbf20_0000, 0),                           // -0.625 截断向零 → 0
    ] {
        let (c, _, s) = run_with(&[0xf3, 0x48, 0x0f, 0x2c, 0xc1, 0xf4], |c, _| {
            c.xmm[1] = bits as u128;
        });
        halted(&s, "cvttss2si r64");
        assert_eq!(c.regs[RAX], expect, "CVTTSS2SI r64 {bits:08x}");
    }
}

#[test]
fn sse_cvtss2si_r64_rexw_wide_and_rounding() {
    // CVTSS2SI rax, xmm1（F3 48 0F 2D C1）
    for (bits, expect) in [
        (0x4f80_0000u32, 0x0000_0001_0000_0000u64), // 2^32
        (0x4f00_0000, 0x0000_0000_8000_0000),       // 2^31 在 r64 下合法
        (0xcf00_0000, 0xffff_ffff_8000_0000),       // -2^31 符号扩展为完整 64 位
        (0xdf00_0000, 0x8000_0000_0000_0000),       // -2^63
        (0x5f00_0000, 0x8000_0000_0000_0000),       // 2^63 越界
        (0xbf20_0000, 0xffff_ffff_ffff_ffff),       // -0.625 RNE → -1
        (0x4020_0000, 2),                           // 2.5 → 2
        (0x4060_0000, 4),                           // 3.5 → 4
    ] {
        let (c, _, s) = run_with(&[0xf3, 0x48, 0x0f, 0x2d, 0xc1, 0xf4], |c, _| {
            c.xmm[1] = bits as u128;
        });
        halted(&s, "cvtss2si r64");
        assert_eq!(c.regs[RAX], expect, "CVTSS2SI r64 {bits:08x}");
    }
}

#[test]
fn sse_cvtsd2si_r32_and_r64_rexw() {
    // CVTSD2SI eax, xmm1（F2 0F 2D C1）
    for (bits, expect) in [
        (0x4004_0000_0000_0000u64, 2i64),     // 2.5 → 2
        (0x400c_0000_0000_0000, 4),           // 3.5 → 4
        (0xc004_0000_0000_0000, -2),          // -2.5 → -2
        (0x3fe8_0000_0000_0000, 1),           // 0.75 → 1（REG-014）
        (0x3fe0_0000_0000_0000, 0),           // 0.5 → 0
        (0x41e0_0000_0000_0000, 0x8000_0000), // 2^31 越界
        (0x7ff8_0000_0000_0001, 0x8000_0000), // QNaN
    ] {
        let (c, _, s) = run_with(&[0xf2, 0x0f, 0x2d, 0xc1, 0xf4], |c, _| {
            c.regs[RAX] = 0x1_0000_0000;
            c.xmm[1] = bits as u128;
        });
        halted(&s, "cvtsd2si r32");
        assert_eq!(c.regs[RAX], expect as u32 as u64, "CVTSD2SI {bits:016x}");
    }
    // REX.W：CVTSD2SI rax, xmm1（F2 48 0F 2D C1）
    for (bits, expect) in [
        (0x41f0_0000_0010_0000u64, 0x0000_0001_0000_0001), // 2^32+1 精确
        (0x43df_ffff_ffff_ffff, 0x7fff_ffff_ffff_fc00),    // 2^63-1024 最大可表示
        (0x43e0_0000_0000_0000, 0x8000_0000_0000_0000),    // 2^63 越界
        (0xc3e0_0000_0000_0000, 0x8000_0000_0000_0000),    // -2^63
        (0x7ff8_0000_0000_0001, 0x8000_0000_0000_0000),    // NaN
        (0x3fe8_0000_0000_0000, 1),                        // 0.75 → 1
    ] {
        let (c, _, s) = run_with(&[0xf2, 0x48, 0x0f, 0x2d, 0xc1, 0xf4], |c, _| {
            c.xmm[1] = bits as u128;
        });
        halted(&s, "cvtsd2si r64");
        assert_eq!(c.regs[RAX], expect, "CVTSD2SI r64 {bits:016x}");
    }
}

#[test]
fn sse_cvttsd2si_r32_and_r64_trunc() {
    // CVTTSD2SI eax, xmm1（F2 0F 2C C1）
    for (bits, expect) in [
        (0x4006_0000_0000_0000u64, 2i64), // 2.75 → 2
        (0xc006_0000_0000_0000, -2),      // -2.75 → -2
        (0x400c_0000_0000_0000, 3),       // 3.5 → 3（对照 RNE 的 4）
        (0x3fe8_0000_0000_0000, 0),       // 0.75 → 0
    ] {
        let (c, _, s) = run_with(&[0xf2, 0x0f, 0x2c, 0xc1, 0xf4], |c, _| {
            c.regs[RAX] = 0x1_0000_0000;
            c.xmm[1] = bits as u128;
        });
        halted(&s, "cvttsd2si r32");
        assert_eq!(c.regs[RAX], expect as u32 as u64, "CVTTSD2SI {bits:016x}");
    }
    // REX.W：CVTTSD2SI rax, xmm1（F2 48 0F 2C C1）
    // -2^40-1.5：截断 -1099511627777；RNE（上面 2D）为 -1099511627778（偶数）
    let (c, _, s) = run_with(&[0xf2, 0x48, 0x0f, 0x2c, 0xc1, 0xf4], |c, _| {
        c.xmm[1] = 0xc270_0000_0000_1800u128;
    });
    halted(&s, "cvttsd2si r64 trunc");
    assert_eq!(c.regs[RAX], 0xffff_feff_ffff_ffff, "CVTTSD2SI r64 向零截断");
    let (c, _, s) = run_with(&[0xf2, 0x48, 0x0f, 0x2d, 0xc1, 0xf4], |c, _| {
        c.xmm[1] = 0xc270_0000_0000_1800u128;
    });
    halted(&s, "cvtsd2si r64 tie even");
    assert_eq!(
        c.regs[RAX], 0xffff_feff_ffff_fffe,
        "CVTSD2SI r64 RNE ties-to-even"
    );
}

#[test]
fn sse_cvt_gpr_rm_and_reg_roles_not_swapped() {
    // 2A：rm=ebx 是 GPR 源，不能误读 xmm3（设成 1.0f 作诱饵）
    let (c, _, s) = run_with(&[0xf3, 0x0f, 0x2a, 0xc3, 0xf4], |c, _| {
        c.regs[RBX] = 7;
        c.xmm[3] = 0x3f80_0000; // 1.0f 诱饵
    });
    halted(&s, "cvtsi2ss rm=gpr");
    assert_eq!(c.xmm[0] as u32, 0x40e0_0000, "源必须是 EBX=7 而非 XMM3");
    // 2C：reg=eax 是 GPR 目的，rm=xmm2 是源，不能误读 xmm1
    let (c, _, s) = run_with(&[0xf3, 0x0f, 0x2d, 0xc2, 0xf4], |c, _| {
        c.xmm[1] = 0x3fc0_0000; // 1.5f 诱饵
        c.xmm[2] = 0x4060_0000; // 3.5f → RNE 4
    });
    halted(&s, "cvtss2si rm=xmm");
    assert_eq!(c.regs[RAX], 4, "源必须是 XMM2=3.5f 而非 XMM1");
}

#[test]
fn sse_cvt_mem_sources_widths() {
    // CVTSI2SS xmm0, dword [rbx]（F3 0F 2A 03）：只读 4 字节（高 4 字节是 2.0f 诱饵）
    let hi = 0xdead_beef_cafe_babe_0123_4567u128 << 32;
    let (c, _, s) = run_with(&[0xf3, 0x0f, 0x2a, 0x03, 0xf4], |c, m| {
        c.regs[RBX] = 0x9000;
        c.xmm[0] = hi;
        m.write(0x9000, &0x4000_0000_8000_0000u64.to_le_bytes())
            .unwrap();
    });
    halted(&s, "cvtsi2ss mem32");
    assert_eq!(c.xmm[0] as u32, 0xcf00_0000, "只读低 4 字节 -2^31");
    assert_eq!(c.xmm[0] >> 32, hi >> 32, "mem 形式高 96 保留");
    // CVTSI2SD xmm0, qword [rbx]（F2 48 0F 2A 03）：读完整 8 字节
    let (c, _, s) = run_with(&[0xf2, 0x48, 0x0f, 0x2a, 0x03, 0xf4], |c, m| {
        c.regs[RBX] = 0x9000;
        c.xmm[0] = hi;
        m.write(0x9000, &0x7fff_ffff_ffff_ffffu64.to_le_bytes())
            .unwrap();
    });
    halted(&s, "cvtsi2sd mem64");
    assert_eq!(c.xmm[0] as u64, 0x43e0_0000_0000_0000);
    assert_eq!(c.xmm[0] >> 64, hi >> 64, "mem64 高 64 保留");
    // CVTSS2SI eax, dword [rbx]（F3 0F 2D 03）：高 4 字节放 NaN 诱饵，只读低 4 字节
    let (c, _, s) = run_with(&[0xf3, 0x0f, 0x2d, 0x03, 0xf4], |c, m| {
        c.regs[RBX] = 0x9000;
        m.write(0x9000, &0x7fc0_0000_4020_0000u64.to_le_bytes())
            .unwrap(); // 2.5f, NaN
    });
    halted(&s, "cvtss2si mem32");
    assert_eq!(c.regs[RAX], 2, "只读低 4 字节 2.5f");
    // CVTTSD2SI rax, qword [rbx]（F2 48 0F 2C 03）
    let (c, _, s) = run_with(&[0xf2, 0x48, 0x0f, 0x2c, 0x03, 0xf4], |c, m| {
        c.regs[RBX] = 0x9000;
        m.write(0x9000, &0xc270_0000_0000_1800u64.to_le_bytes())
            .unwrap();
    });
    halted(&s, "cvttsd2si mem64");
    assert_eq!(c.regs[RAX], 0xffff_feff_ffff_ffff);
}

#[test]
fn sse_cvt_mmx_without_mandatory_prefix_faults() {
    // 无 F3/F2 的 0F 2A 是 MMX CVTPI2PS/PD；0F 2C/2D 是 MMX CVT(T)PS2PI/PD2PI。
    // 真机有效但本子集无 MMX 状态 → 显式 Fault，不静默误执行。
    let cases: &[&[u8]] = &[
        &[0x0f, 0x2a, 0xc1, 0xf4],
        &[0x66, 0x0f, 0x2a, 0xc1, 0xf4],
        &[0x0f, 0x2c, 0xc1, 0xf4],
        &[0x66, 0x0f, 0x2c, 0xc1, 0xf4],
        &[0x0f, 0x2d, 0xc1, 0xf4],
        &[0x66, 0x0f, 0x2d, 0xc1, 0xf4],
    ];
    for code in cases {
        let (_, _, s) = run(code);
        assert!(
            matches!(&s, Step::Fault(m) if m.contains("MMX")),
            "MMX 形式必须显式 Fault: {code:x?} got {s:?}"
        );
    }
}

#[test]
fn sse_cvt_legacy_prefix_interaction() {
    // 66 与 F3/F2 叠加时 66 被忽略；F2/F3 同现时最后一个生效（真机探针确认）。
    let (c, _, s) = run_with(&[0x66, 0xf3, 0x0f, 0x2a, 0xc1, 0xf4], |c, _| {
        c.regs[RCX] = 7;
    });
    halted(&s, "66+f3 cvtsi2ss");
    assert_eq!(c.xmm[0] as u32, 0x40e0_0000, "66 被忽略 → CVTSI2SS");
    // F3 F2 0F 2D → F2 生效 = CVTSD2SI（读低 64 位 f64 2.5 → 2）
    let (c, _, s) = run_with(&[0xf3, 0xf2, 0x0f, 0x2d, 0xc1, 0xf4], |c, _| {
        c.xmm[1] = 0x4004_0000_0000_0000;
    });
    halted(&s, "f3+f2 takes last");
    assert_eq!(c.regs[RAX], 2, "F3 F2 顺序最后 F2 → CVTSD2SI(2.5d)=2");
    // F2 F3 0F 2D → F3 生效 = CVTSS2SI（读低 32 位 f32 3.5 → 4）
    let (c, _, s) = run_with(&[0xf2, 0xf3, 0x0f, 0x2d, 0xc1, 0xf4], |c, _| {
        c.xmm[1] = 0x4060_0000; // 3.5f
    });
    halted(&s, "f2+f3 takes last");
    assert_eq!(c.regs[RAX], 4, "F2 F3 顺序最后 F3 → CVTSS2SI(3.5f)=4");
    // 66 F2 0F 2C → 66 忽略 = CVTTSD2SI（-2.75d → -2）
    let (c, _, s) = run_with(&[0x66, 0xf2, 0x0f, 0x2c, 0xc1, 0xf4], |c, _| {
        c.xmm[1] = 0xc006_0000_0000_0000u128;
    });
    halted(&s, "66+f2 cvttsd2si");
    assert_eq!(c.regs[RAX] as u32 as i32, -2, "66 被忽略 → CVTTSD2SI");
}

#[test]
fn reg_014_rne_half_to_one_range_is_one_for_both_f32_and_f64() {
    // REG-014 锚点：|x| ∈ (0.5, 1.0) 时 RNE 必须到 ±1（只有恰 ±0.5 才 ties-to-even 到 0）。
    // 0.52.0 的 e == -1 分支把整个区间误判成 0；修复后 Rust 与 Python 参考一致。
    for (bits, expect) in [
        (0x3f20_0000u32, 1i64), // 0.625f → 1
        (0x3f00_0000, 0),       // 0.5f → 0（偶）
        (0x3f40_0000, 1),       // 0.75f → 1
        (0xbf20_0000, -1),      // -0.625f → -1
        (0xbf00_0000, 0),       // -0.5f → 0（偶）
    ] {
        let (c, _, s) = run_with(&[0xf3, 0x0f, 0x2d, 0xc1, 0xf4], |c, _| {
            c.xmm[1] = bits as u128;
        });
        halted(&s, "cvtss2si rne reg_014 f32");
        assert_eq!(
            c.regs[RAX] as u32 as i32 as i64, expect,
            "CVTSS2SI {bits:08x}"
        );
    }
    for (bits, expect) in [
        (0x3fe4_0000_0000_0000u64, 1i64), // 0.625d → 1
        (0x3fe0_0000_0000_0000, 0),       // 0.5d → 0（偶）
        (0x3fe8_0000_0000_0000, 1),       // 0.75d → 1
        (0xbfe4_0000_0000_0000, -1),      // -0.625d → -1
    ] {
        let (c, _, s) = run_with(&[0xf2, 0x0f, 0x2d, 0xc1, 0xf4], |c, _| {
            c.xmm[1] = bits as u128;
        });
        halted(&s, "cvtsd2si rne reg_014 f64");
        assert_eq!(
            c.regs[RAX] as u32 as i32 as i64, expect,
            "CVTSD2SI {bits:016x}"
        );
    }
}

// ---- 0.54.0 / WP3.7：SSE 浮点加载 / 存储（0F 10/11 四路 + 0F 28/29 两路）----
// 真机探针（2026-12-20）：0F 10/11 无前缀 MOVUPS、66 MOVUPD、F3 MOVSS、F2 MOVSD，
// F2/F3 优先于 66（同现最后一个生效）；0F 28/29 只允许无前缀 MOVAPS / 66 MOVAPD，
// 带 F2/F3 为 #UD。研究子集不做对齐检查，按线性内存读写。

const XMM_SRC_16: u128 = 0x9999_aaaa_bbbb_cccc_dddd_eeee_ffff_0000;

#[test]
fn sse_movups_load_16_bytes_from_mem() {
    let (c, _, s) = run_with(&[0x0f, 0x10, 0x06, 0xf4], |_, m| {
        m.write(0x9000, &XMM_SRC_16.to_le_bytes()).unwrap();
    });
    halted(&s, "MOVUPS load");
    assert_eq!(c.xmm[0], XMM_SRC_16, "MOVUPS xmm0, [rsi] 读满 16 字节");
}

#[test]
fn sse_movups_store_writes_16_bytes_to_mem() {
    let (_, m, s) = run_with(&[0x0f, 0x11, 0x06, 0xf4], |c, _| {
        c.xmm[0] = XMM_SRC_16;
    });
    halted(&s, "MOVUPS store");
    let mut buf = [0u8; 16];
    m.read(0x9000, &mut buf).unwrap();
    assert_eq!(
        u128::from_le_bytes(buf),
        XMM_SRC_16,
        "MOVUPS [rsi], xmm0 写满 16 字节"
    );
    // 相邻 17 字节外的内存不被改动（哨兵）
    let mut sentinel = [0u8; 16];
    m.read(0x9010, &mut sentinel).unwrap();
    assert_eq!(sentinel, [0u8; 16], "MOVUPS store 不越界写");
}

#[test]
fn sse_movups_reg_reg_copies_full_xmm() {
    let (c, _, s) = run_with(&[0x0f, 0x10, 0xc1, 0xf4], |c, _| {
        c.xmm[0] = 0x1111_1111_1111_1111_1111_1111_1111_1111;
        c.xmm[1] = XMM_SRC_16;
    });
    halted(&s, "MOVUPS reg-reg");
    assert_eq!(c.xmm[0], XMM_SRC_16, "MOVUPS xmm0,xmm1 全 16 字节拷贝");
}

#[test]
fn sse_movupd_66_prefix_mem_and_reg() {
    let (c, _, s) = run_with(&[0x66, 0x0f, 0x10, 0x06, 0xf4], |_, m| {
        m.write(0x9000, &XMM_SRC_16.to_le_bytes()).unwrap();
    });
    halted(&s, "MOVUPD load");
    assert_eq!(c.xmm[0], XMM_SRC_16);
    let (_, m, s) = run_with(&[0x66, 0x0f, 0x11, 0x06, 0xf4], |c, _| {
        c.xmm[0] = XMM_SRC_16;
    });
    halted(&s, "MOVUPD store");
    let mut buf = [0u8; 16];
    m.read(0x9000, &mut buf).unwrap();
    assert_eq!(u128::from_le_bytes(buf), XMM_SRC_16);
}

#[test]
fn sse_movaps_movapd_load_and_store_16_bytes() {
    for pre in [&[][..], &[0x66][..]] {
        let mut code = pre.to_vec();
        code.extend_from_slice(&[0x0f, 0x28, 0x06, 0xf4]);
        let (c, _, s) = run_with(&code, |_, m| {
            m.write(0x9000, &XMM_SRC_16.to_le_bytes()).unwrap();
        });
        halted(&s, "MOVAPS/MOVAPD load");
        assert_eq!(c.xmm[0], XMM_SRC_16, "前缀 {pre:?} 整 16 字节 load");

        let mut code2 = pre.to_vec();
        code2.extend_from_slice(&[0x0f, 0x29, 0x06, 0xf4]);
        let (_, m, s) = run_with(&code2, |c, _| {
            c.xmm[0] = XMM_SRC_16;
        });
        halted(&s, "MOVAPS/MOVAPD store");
        let mut buf = [0u8; 16];
        m.read(0x9000, &mut buf).unwrap();
        assert_eq!(
            u128::from_le_bytes(buf),
            XMM_SRC_16,
            "前缀 {pre:?} 整 16 字节 store"
        );
    }
}

#[test]
fn sse_movaps_movapd_f2_f3_prefix_is_ud() {
    for pre in [
        &[0xf3][..],
        &[0xf2][..],
        &[0x66, 0xf3][..],
        &[0xf3, 0x66][..],
        &[0x66, 0xf2][..],
        &[0xf2, 0x66][..],
        &[0xf3, 0xf2][..],
        &[0xf2, 0xf3][..],
    ] {
        for op in [0x28u8, 0x29u8] {
            let mut code = pre.to_vec();
            code.extend_from_slice(&[0x0f, op, 0x06, 0xf4]);
            let (_, _, s) = run(&code);
            assert!(
                matches!(s, Step::Fault(_)),
                "前缀 {pre:?} + 0F {op:02X} 必须 Fault（真机 #UD）: {s:?}"
            );
        }
    }
}

#[test]
fn sse_movss_movsd_mem_load_clears_upper_bits() {
    // F3 0F 10 mem → 低 32 = 内存，高 96 清零
    let (c, _, s) = run_with(&[0xf3, 0x0f, 0x10, 0x06, 0xf4], |_, m| {
        m.write(0x9000, &[0x78, 0x56, 0x34, 0x12, 0xde, 0xad, 0xbe, 0xef])
            .unwrap();
    });
    halted(&s, "MOVSS mem load");
    assert_eq!(c.xmm[0], 0x1234_5678, "MOVSS mem→reg 低 32 且高位清零");

    // F2 0F 10 mem → 低 64 = 内存，高 64 清零
    let (c, _, s) = run_with(&[0xf2, 0x0f, 0x10, 0x06, 0xf4], |_, m| {
        m.write(0x9000, &[0x78, 0x56, 0x34, 0x12, 0xde, 0xad, 0xbe, 0xef])
            .unwrap();
    });
    halted(&s, "MOVSD mem load");
    assert_eq!(
        c.xmm[0], 0xefbe_adde_1234_5678u128,
        "MOVSD mem→reg 低 64 且高位清零"
    );
}

#[test]
fn sse_movss_movsd_reg_reg_preserves_upper_bits() {
    let old0 = 0x1122_3344_5566_7788_99aa_bbcc_ddee_ff00u128;
    let (c, _, s) = run_with(&[0xf3, 0x0f, 0x10, 0xc1, 0xf4], |c, _| {
        c.xmm[0] = old0;
        c.xmm[1] = XMM_SRC_16;
    });
    halted(&s, "MOVSS reg-reg");
    assert_eq!(
        c.xmm[0],
        (old0 & !0xffff_ffffu128) | (XMM_SRC_16 as u32 as u128),
        "MOVSS reg-reg 只写低 32、高 96 保留"
    );
    let (c, _, s) = run_with(&[0xf2, 0x0f, 0x10, 0xc1, 0xf4], |c, _| {
        c.xmm[0] = old0;
        c.xmm[1] = XMM_SRC_16;
    });
    halted(&s, "MOVSD reg-reg");
    assert_eq!(
        c.xmm[0],
        (old0 & !0xffff_ffff_ffff_ffffu128) | (XMM_SRC_16 as u64 as u128),
        "MOVSD reg-reg 只写低 64、高 64 保留"
    );
}

#[test]
fn sse_movss_movsd_store_writes_only_4_or_8_bytes() {
    // 前置哨兵填满；store 后检查只有 4/8 字节被写
    for (pre, n) in [(0xf3u8, 4usize), (0xf2u8, 8usize)] {
        let (_, m, s) = run_with(&[pre, 0x0f, 0x11, 0x06, 0xf4], |c, m| {
            c.xmm[0] = XMM_SRC_16;
            m.write(0x9000, &[0xA5u8; 16]).unwrap();
        });
        halted(&s, "MOVSS/MOVSD store mem");
        let mut buf = [0u8; 16];
        m.read(0x9000, &mut buf).unwrap();
        let expect: Vec<u8> = XMM_SRC_16.to_le_bytes()[..n].to_vec();
        assert_eq!(&buf[..n], &expect[..], "前缀 {pre:02x} 只写 {n} 字节");
        assert!(
            buf[n..].iter().all(|&b| b == 0xA5),
            "前缀 {pre:02x} 不得触碰相邻内存: {buf:02x?}"
        );
    }
}

#[test]
fn sse_movss_movsd_store_reg_reg_preserves_upper_bits() {
    let old1 = 0xfeed_face_0000_1111_2222_3333_4444_5555u128;
    let (c, _, s) = run_with(&[0xf3, 0x0f, 0x11, 0xc1, 0xf4], |c, _| {
        c.xmm[0] = XMM_SRC_16;
        c.xmm[1] = old1;
    });
    halted(&s, "MOVSS store reg-reg");
    assert_eq!(
        c.xmm[1],
        (old1 & !0xffff_ffffu128) | (XMM_SRC_16 as u32 as u128),
        "MOVSS xmm1←xmm0 只改低 32、高 96 保留"
    );
    let (c, _, s) = run_with(&[0xf2, 0x0f, 0x11, 0xc1, 0xf4], |c, _| {
        c.xmm[0] = XMM_SRC_16;
        c.xmm[1] = old1;
    });
    halted(&s, "MOVSD store reg-reg");
    assert_eq!(
        c.xmm[1],
        (old1 & !0xffff_ffff_ffff_ffffu128) | (XMM_SRC_16 as u64 as u128),
        "MOVSD xmm1←xmm0 只改低 64、高 64 保留"
    );
}

#[test]
fn sse_movusp_prefix_precedence_f3_f2_over_66() {
    // 真机探针：66+F3 → MOVSS（低 32），66+F2 → MOVSD（低 64），与顺序无关。
    let (c, _, s) = run_with(&[0x66, 0xf3, 0x0f, 0x10, 0x06, 0xf4], |_, m| {
        m.write(0x9000, &XMM_SRC_16.to_le_bytes()).unwrap();
    });
    halted(&s, "66+F3 MOVSS");
    assert_eq!(
        c.xmm[0], XMM_SRC_16 as u32 as u128,
        "66 F3 0F 10 走 MOVSS（高 96 清零）"
    );
    let (c, _, s) = run_with(&[0xf3, 0x66, 0x0f, 0x10, 0x06, 0xf4], |_, m| {
        m.write(0x9000, &XMM_SRC_16.to_le_bytes()).unwrap();
    });
    halted(&s, "F3+66 MOVSS");
    assert_eq!(c.xmm[0], XMM_SRC_16 as u32 as u128, "F3 66 0F 10 走 MOVSS");
    let (c, _, s) = run_with(&[0x66, 0xf2, 0x0f, 0x10, 0x06, 0xf4], |_, m| {
        m.write(0x9000, &XMM_SRC_16.to_le_bytes()).unwrap();
    });
    halted(&s, "66+F2 MOVSD");
    assert_eq!(
        c.xmm[0], XMM_SRC_16 as u64 as u128,
        "66 F2 0F 10 走 MOVSD（高 64 清零）"
    );
    // F3+F2 同现 → 最后一个生效
    let (c, _, s) = run_with(&[0xf3, 0xf2, 0x0f, 0x10, 0x06, 0xf4], |_, m| {
        m.write(0x9000, &XMM_SRC_16.to_le_bytes()).unwrap();
    });
    halted(&s, "F3+F2 → SD");
    assert_eq!(
        c.xmm[0], XMM_SRC_16 as u64 as u128,
        "F3 F2 → 最后一个 F2（MOVSD）"
    );
    let (c, _, s) = run_with(&[0xf2, 0xf3, 0x0f, 0x10, 0x06, 0xf4], |_, m| {
        m.write(0x9000, &XMM_SRC_16.to_le_bytes()).unwrap();
    });
    halted(&s, "F2+F3 → SS");
    assert_eq!(
        c.xmm[0], XMM_SRC_16 as u32 as u128,
        "F2 F3 → 最后一个 F3（MOVSS）"
    );
}

#[test]
fn sse_mov_11_four_way_dispatch_not_confused() {
    // 四种前缀写 mem 的结果宽度不同：16B / 16B / 4B / 8B
    let payload = XMM_SRC_16;
    for (pre, n) in [
        (&[][..], 16usize),
        (&[0x66][..], 16usize),
        (&[0xf3][..], 4usize),
        (&[0xf2][..], 8usize),
    ] {
        let mut code = pre.to_vec();
        code.extend_from_slice(&[0x0f, 0x11, 0x06, 0xf4]);
        let (_, m, s) = run_with(&code, |c, m| {
            c.xmm[0] = payload;
            m.write(0x9000, &[0x5Au8; 16]).unwrap();
        });
        halted(&s, "0F 11 四路");
        let mut buf = [0u8; 16];
        m.read(0x9000, &mut buf).unwrap();
        let want = payload.to_le_bytes();
        assert_eq!(&buf[..n], &want[..n], "前缀 {pre:?} 写 {n} 字节");
        assert!(
            buf[n..].iter().all(|&b| b == 0x5A),
            "前缀 {pre:?} 越界写: {buf:02x?}"
        );
    }
}

// ---- 0.55.0 / WP3.7：SSE 搬移 / 解包 / 重复（0F 12/13/14/15/16/17）----
// 真机探针（2026-12-20，本机 gcc 内联汇编 + mmap 可执行页 + fork 子进程）确认：
//   0F 12/16：mem 无前缀/66 = MOVLPS/MOVHPS/MOVLPD/MOVHPD（8 字节半宽）；
//             F2 0F 12 = MOVDDUP；F3 0F 12/16 = MOVSLDUP/MOVSHDUP（m128，需 16 对齐）；
//             reg 无前缀 = MOVHLPS/MOVLHPS；F2 0F 12 reg = MOVDDUP；
//             F3 reg = MOVSLDUP/SHDUP；66+reg → #UD。
//   0F 13/17：仅 mem + 无前缀/66 合法，F2/F3 或 reg → #UD。
//   0F 14/15：无前缀 UNPCKLPS/KHPS、66 UNPCKLPD/KHPD，F2/F3 → #UD。
//   F2/F3 优先于 66 且与顺序无关；F2/F3 同现时最后一个生效。
const XMM_A_16: u128 = 0x8899_aabb_ccdd_eeff_7766_5544_3322_1100;
const XMM_B_16: u128 = 0x1021_3243_5465_7687_98a9_bacb_dced_feed;

#[test]
fn sse_movlps_movhps_mem_load_half_width() {
    // 0F 12 /r mem：低 64 ← m64，高 64 保留；0F 16 /r mem：高 64 ← m64，低保留。
    let m64 = 0xdead_beef_cafe_babeu64;
    let (c, _, s) = run_with(&[0x0f, 0x12, 0x06, 0xf4], |_, m| {
        m.write_u64(0x9000, m64).unwrap();
    });
    halted(&s, "MOVLPS load");
    assert_eq!(c.xmm[0] as u64, m64, "MOVLPS 低 64 ← m64");
    let (c, _, s) = run_with(&[0x0f, 0x16, 0x06, 0xf4], |_, m| {
        m.write_u64(0x9000, m64).unwrap();
    });
    halted(&s, "MOVHPS load");
    assert_eq!((c.xmm[0] >> 64) as u64, m64, "MOVHPS 高 64 ← m64");
}

#[test]
fn sse_movlps_movhps_load_preserves_other_half() {
    // 未写的一半必须保留目的 XMM 旧值。
    let old = 0x1111_2222_3333_4444_5555_6666_7777_8888u128;
    let (c, _, s) = run_with(&[0x0f, 0x12, 0x06, 0xf4], |c, m| {
        c.xmm[0] = old;
        m.write_u64(0x9000, 0xa1a2_a3a4_a5a6_a7a8).unwrap();
    });
    halted(&s, "MOVLPS 高保留");
    assert_eq!(c.xmm[0] >> 64, old >> 64, "MOVLPS 只改低 64，高 64 保留");
    let (c, _, s) = run_with(&[0x0f, 0x16, 0x06, 0xf4], |c, m| {
        c.xmm[0] = old;
        m.write_u64(0x9000, 0xb1b2_b3b4_b5b6_b7b8).unwrap();
    });
    halted(&s, "MOVHPS 低保留");
    assert_eq!(
        c.xmm[0] & 0xffff_ffff_ffff_ffff,
        old & 0xffff_ffff_ffff_ffff
    );
    assert_eq!((c.xmm[0] >> 64) as u64, 0xb1b2_b3b4_b5b6_b7b8);
}

#[test]
fn sse_movhlps_movlhps_reg_reg_exchange_halves() {
    // 0F 12 /r reg-reg = MOVHLPS（低 ← 源高），0F 16 /r reg-reg = MOVLHPS（高 ← 源低）。
    let (c, _, s) = run_with(&[0x0f, 0x12, 0xc1, 0xf4], |c, _| {
        c.xmm[0] = XMM_A_16;
        c.xmm[1] = XMM_B_16;
    });
    halted(&s, "MOVHLPS");
    assert_eq!(
        c.xmm[0],
        (XMM_A_16 & !0xffff_ffff_ffff_ffff) | (XMM_B_16 >> 64),
        "MOVHLPS 低 64 ← 源高 64，高保留"
    );
    let (c, _, s) = run_with(&[0x0f, 0x16, 0xc1, 0xf4], |c, _| {
        c.xmm[0] = XMM_A_16;
        c.xmm[1] = XMM_B_16;
    });
    halted(&s, "MOVLHPS");
    assert_eq!(
        c.xmm[0],
        (XMM_A_16 & 0xffff_ffff_ffff_ffff) | ((XMM_B_16 & 0xffff_ffff_ffff_ffff) << 64),
        "MOVLHPS 高 64 ← 源低 64，低保留"
    );
}

#[test]
fn sse_movlpd_movhpd_prefix_66_mem_only() {
    let m64 = 0x0123_4567_89ab_cdefu64;
    let (c, _, s) = run_with(&[0x66, 0x0f, 0x12, 0x06, 0xf4], |c, m| {
        c.xmm[0] = XMM_A_16;
        m.write_u64(0x9000, m64).unwrap();
    });
    halted(&s, "MOVLPD load");
    assert_eq!(c.xmm[0] as u64, m64);
    assert_eq!(c.xmm[0] >> 64, XMM_A_16 >> 64);
    let (c, _, s) = run_with(&[0x66, 0x0f, 0x16, 0x06, 0xf4], |c, m| {
        c.xmm[0] = XMM_A_16;
        m.write_u64(0x9000, m64).unwrap();
    });
    halted(&s, "MOVHPD load");
    assert_eq!((c.xmm[0] >> 64) as u64, m64);
    assert_eq!(
        c.xmm[0] & 0xffff_ffff_ffff_ffff,
        XMM_A_16 & 0xffff_ffff_ffff_ffff
    );
    // 66 + reg-reg 非法
    for op in [0x12u8, 0x16u8] {
        let (_, _, s) = run(&[0x66, 0x0f, op, 0xc1, 0xf4]);
        assert!(
            matches!(s, Step::Fault(_)),
            "66 0F {op:02x} reg-reg 必须 #UD"
        );
    }
}

#[test]
fn sse_movlps_movhps_store_writes_only_8_bytes() {
    for (op, hi) in [(0x13u8, false), (0x17u8, true)] {
        for pre in [None, Some(0x66u8)] {
            let mut code = vec![];
            if let Some(p) = pre {
                code.push(p);
            }
            code.extend_from_slice(&[0x0f, op, 0x06, 0xf4]);
            let (_, m, s) = run_with(&code, |c, m| {
                c.xmm[0] = XMM_A_16;
                m.write(0x9000, &[0xA5u8; 16]).unwrap();
            });
            halted(&s, "MOVLPx/MOVHPx store");
            let mut buf = [0u8; 16];
            m.read(0x9000, &mut buf).unwrap();
            let expect = if hi {
                (XMM_A_16 >> 64) as u64
            } else {
                XMM_A_16 as u64
            };
            assert_eq!(&buf[..8], &expect.to_le_bytes()[..], "只写 8 字节低半");
            assert!(buf[8..].iter().all(|&b| b == 0xA5), "不得越界写后 8 字节");
        }
    }
}

#[test]
fn sse_movlps_movhps_store_reg_form_and_f2_f3_fault() {
    // 0F 13/17 只有 mem 形式；reg-reg 与 F2/F3 前缀都必须 #UD。
    for op in [0x13u8, 0x17u8] {
        let (_, _, s) = run(&[0x0f, op, 0xc1, 0xf4]);
        assert!(matches!(s, Step::Fault(_)), "0F {op:02x} reg-reg 必须 #UD");
        for pre in [0xf2u8, 0xf3u8] {
            let (_, _, s) = run(&[pre, 0x0f, op, 0x06, 0xf4]);
            assert!(
                matches!(s, Step::Fault(_)),
                "{pre:02x} 0F {op:02x} 必须 #UD"
            );
        }
    }
}

#[test]
fn sse_movddup_reg_and_mem_duplicates_low_64() {
    // F2 0F 12：reg → 源低 64 两份；mem → m64 两份。
    let (c, _, s) = run_with(&[0xf2, 0x0f, 0x12, 0xc1, 0xf4], |c, _| {
        c.xmm[0] = XMM_A_16;
        c.xmm[1] = XMM_B_16;
    });
    halted(&s, "MOVDDUP reg");
    let v = XMM_B_16 & 0xffff_ffff_ffff_ffff;
    assert_eq!(c.xmm[0], v | (v << 64));
    let (c, _, s) = run_with(&[0xf2, 0x0f, 0x12, 0x06, 0xf4], |c, m| {
        c.xmm[0] = XMM_A_16;
        m.write_u64(0x9000, 0x0123_4567_89ab_cdef).unwrap();
    });
    halted(&s, "MOVDDUP mem");
    let v = 0x0123_4567_89ab_cdefu128;
    assert_eq!(c.xmm[0], v | (v << 64));
}

#[test]
fn sse_movsldup_reg_and_mem_lanes() {
    // F3 0F 12 = MOVSLDUP：dst[0,1]=源 lane0，dst[2,3]=源 lane2。
    let (c, _, s) = run_with(&[0xf3, 0x0f, 0x12, 0xc1, 0xf4], |c, _| {
        c.xmm[0] = XMM_A_16;
        c.xmm[1] = XMM_B_16;
    });
    halted(&s, "MOVSLDUP reg");
    let l0 = XMM_B_16 & 0xffff_ffff;
    let l2 = (XMM_B_16 >> 64) & 0xffff_ffff;
    assert_eq!(c.xmm[0], l0 | (l0 << 32) | (l2 << 64) | (l2 << 96));
    // mem（16 对齐）
    let src: u128 = 0x0f0e_0d0c_0b0a_0908_0706_0504_0302_0100;
    let (c, _, s) = run_with(&[0xf3, 0x0f, 0x12, 0x06, 0xf4], |_, m| {
        m.write(0x9000, &src.to_le_bytes()).unwrap();
    });
    halted(&s, "MOVSLDUP mem");
    let l0 = src & 0xffff_ffff;
    let l2 = (src >> 64) & 0xffff_ffff;
    assert_eq!(c.xmm[0], l0 | (l0 << 32) | (l2 << 64) | (l2 << 96));
}

#[test]
fn sse_movshdup_reg_and_mem_lanes() {
    // F3 0F 16 = MOVSHDUP：dst[0,1]=源 lane1，dst[2,3]=源 lane3。
    let (c, _, s) = run_with(&[0xf3, 0x0f, 0x16, 0xc1, 0xf4], |c, _| {
        c.xmm[0] = XMM_A_16;
        c.xmm[1] = XMM_B_16;
    });
    halted(&s, "MOVSHDUP reg");
    let l1 = (XMM_B_16 >> 32) & 0xffff_ffff;
    let l3 = (XMM_B_16 >> 96) & 0xffff_ffff;
    assert_eq!(c.xmm[0], l1 | (l1 << 32) | (l3 << 64) | (l3 << 96));
    let src: u128 = 0x1f1e_1d1c_1b1a_1918_1716_1514_1312_1110;
    let (c, _, s) = run_with(&[0xf3, 0x0f, 0x16, 0x06, 0xf4], |_, m| {
        m.write(0x9000, &src.to_le_bytes()).unwrap();
    });
    halted(&s, "MOVSHDUP mem");
    let l1 = (src >> 32) & 0xffff_ffff;
    let l3 = (src >> 96) & 0xffff_ffff;
    assert_eq!(c.xmm[0], l1 | (l1 << 32) | (l3 << 64) | (l3 << 96));
}

#[test]
fn sse_movsldup_movshdup_unaligned_mem_gp_fault() {
    // 真机：F3 0F 12/16 的 mem 源须 16 字节对齐，非对齐 → SIGSEGV（#GP）。
    for op in [0x12u8, 0x16u8] {
        let (c, _, s) = run_with(&[0xf3, 0x0f, op, 0x46, 0x01, 0xf4], |_, m| {
            m.write(0x9001, &[0u8; 16]).unwrap();
        });
        assert!(
            matches!(s, Step::Fault(_)),
            "F3 0F {op:02x} 非对齐必须 fault"
        );
        assert_eq!(c.pending_exception.as_deref(), Some("#GP"));
    }
    // 反证：对齐地址（0x9000）不触发异常。
    let (c, _, s) = run_with(&[0xf3, 0x0f, 0x12, 0x06, 0xf4], |_, m| {
        m.write(0x9000, &XMM_A_16.to_le_bytes()).unwrap();
    });
    halted(&s, "F3 0F 12 对齐地址");
    assert_eq!(c.pending_exception, None);
}

#[test]
fn sse_dup_single_source_ignores_destination_old_value() {
    // REG-013 同类陷阱：MOVDDUP/MOVSLDUP/MOVSHDUP 是单源——结果不得混入目的旧值。
    // 目的 XMM0 旧值全 F 与源 XMM1 不同，若误读目的就会不同。
    for (pre, op) in [(0xf2u8, 0x12u8), (0xf3, 0x12), (0xf3, 0x16)] {
        let (c, _, s) = run_with(&[pre, 0x0f, op, 0xc1, 0xf4], |c, _| {
            c.xmm[0] = u128::MAX;
            c.xmm[1] = 0x0102_0304_0506_0708_090a_0b0c_0d0e_0f10;
        });
        halted(&s, "dup 单源");
        assert!(
            c.xmm[0] != u128::MAX,
            "{pre:02x} 0F {op:02x} 结果混入了目的旧值"
        );
    }
}

#[test]
fn sse_unpck_ps_pd_reg_and_mem() {
    let (c, _, s) = run_with(&[0x0f, 0x14, 0xc1, 0xf4], |c, _| {
        c.xmm[0] = XMM_A_16;
        c.xmm[1] = XMM_B_16;
    });
    halted(&s, "UNPCKLPS reg");
    let a = [
        XMM_A_16 as u32,
        (XMM_A_16 >> 32) as u32,
        (XMM_A_16 >> 64) as u32,
        (XMM_A_16 >> 96) as u32,
    ];
    let b = [
        XMM_B_16 as u32,
        (XMM_B_16 >> 32) as u32,
        (XMM_B_16 >> 64) as u32,
        (XMM_B_16 >> 96) as u32,
    ];
    let expect =
        (a[0] as u128) | ((b[0] as u128) << 32) | ((a[1] as u128) << 64) | ((b[1] as u128) << 96);
    assert_eq!(c.xmm[0], expect, "UNPCKLPS reg");

    let (c, _, s) = run_with(&[0x0f, 0x15, 0xc1, 0xf4], |c, _| {
        c.xmm[0] = XMM_A_16;
        c.xmm[1] = XMM_B_16;
    });
    halted(&s, "UNPCKHPS reg");
    let expect =
        (a[2] as u128) | ((b[2] as u128) << 32) | ((a[3] as u128) << 64) | ((b[3] as u128) << 96);
    assert_eq!(c.xmm[0], expect, "UNPCKHPS reg");

    let (c, _, s) = run_with(&[0x66, 0x0f, 0x14, 0xc1, 0xf4], |c, _| {
        c.xmm[0] = XMM_A_16;
        c.xmm[1] = XMM_B_16;
    });
    halted(&s, "UNPCKLPD reg");
    assert_eq!(
        c.xmm[0],
        (XMM_A_16 & 0xffff_ffff_ffff_ffff) | ((XMM_B_16 & 0xffff_ffff_ffff_ffff) << 64),
        "UNPCKLPD reg"
    );
    let (c, _, s) = run_with(&[0x66, 0x0f, 0x15, 0xc1, 0xf4], |c, _| {
        c.xmm[0] = XMM_A_16;
        c.xmm[1] = XMM_B_16;
    });
    halted(&s, "UNPCKHPD reg");
    assert_eq!(
        c.xmm[0],
        ((XMM_A_16 >> 64) & 0xffff_ffff_ffff_ffff)
            | (((XMM_B_16 >> 64) & 0xffff_ffff_ffff_ffff) << 64),
        "UNPCKHPD reg"
    );
    // mem 形式：源来自内存（m128）
    let src: u128 = 0x5555_6666_7777_8888_1111_2222_3333_4444;
    let (c, _, s) = run_with(&[0x66, 0x0f, 0x14, 0x06, 0xf4], |c, m| {
        c.xmm[0] = XMM_A_16;
        m.write(0x9000, &src.to_le_bytes()).unwrap();
    });
    halted(&s, "UNPCKLPD mem");
    assert_eq!(
        c.xmm[0],
        (XMM_A_16 & 0xffff_ffff_ffff_ffff) | ((src & 0xffff_ffff_ffff_ffff) << 64)
    );
}

#[test]
fn sse_unpck_f2_f3_prefix_faults() {
    for op in [0x14u8, 0x15u8] {
        for pre in [0xf2u8, 0xf3u8] {
            let (_, _, s) = run(&[pre, 0x0f, op, 0xc1, 0xf4]);
            assert!(
                matches!(s, Step::Fault(_)),
                "{pre:02x} 0F {op:02x} 必须 #UD"
            );
        }
    }
}

#[test]
fn sse_mov12_mov16_prefix_priority_f2_f3_over_66() {
    // F2/F3 优先于 66：66 F3 0F 12 reg → MOVSLDUP；66 F2 0F 12 reg → MOVDDUP；
    // F3 F2 0F 12 reg → 最后 F2 → MOVDDUP；F2 F3 0F 12 reg → MOVSLDUP。
    let base = |pre: &[u8], op: u8| {
        let mut code = pre.to_vec();
        code.extend_from_slice(&[0x0f, op, 0xc1, 0xf4]);
        run_with(&code, |c, _| {
            c.xmm[0] = XMM_A_16;
            c.xmm[1] = XMM_B_16;
        })
    };
    let (c, _, s) = base(&[0x66, 0xf3], 0x12);
    halted(&s, "66+F3 MOVSLDUP");
    let l0 = XMM_B_16 & 0xffff_ffff;
    let l2 = (XMM_B_16 >> 64) & 0xffff_ffff;
    assert_eq!(c.xmm[0], l0 | (l0 << 32) | (l2 << 64) | (l2 << 96));

    let (c, _, s) = base(&[0x66, 0xf2], 0x12);
    halted(&s, "66+F2 MOVDDUP");
    let v = XMM_B_16 & 0xffff_ffff_ffff_ffff;
    assert_eq!(c.xmm[0], v | (v << 64));

    let (c, _, s) = base(&[0xf3, 0xf2], 0x12);
    halted(&s, "F3+F2 MOVDDUP");
    assert_eq!(c.xmm[0], v | (v << 64));

    let (c, _, s) = base(&[0xf2, 0xf3], 0x12);
    halted(&s, "F2+F3 MOVSLDUP");
    assert_eq!(c.xmm[0], l0 | (l0 << 32) | (l2 << 64) | (l2 << 96));

    // 66 与 F2 叠加的 0F 16 reg 仍非法（F2 优先但该组合 #UD）
    let (_, _, s) = base(&[0x66, 0xf2], 0x16);
    assert!(matches!(s, Step::Fault(_)), "66+F2 0F 16 reg 必须 #UD");
    // F2 F3 0F 16 = F3（最后生效）→ MOVSHDUP 合法
    let (c, _, s) = base(&[0xf2, 0xf3], 0x16);
    halted(&s, "F2+F3 MOVSHDUP");
    let l1 = (XMM_B_16 >> 32) & 0xffff_ffff;
    let l3 = (XMM_B_16 >> 96) & 0xffff_ffff;
    assert_eq!(c.xmm[0], l1 | (l1 << 32) | (l3 << 64) | (l3 << 96));
}

// ---------------------------------------------------------------- 0.56.0 审计锚点：0.55 负例分支 + 未实现报表边界

#[test]
fn audit_sse_fp_shuffle_negative_branches_fail_closed() {
    // 0.45.0 审计口径落到 0.55.0 新路径：
    //   (1) ModRM 截断（0F 12/16/13/17/14/15 只有 opcode 没有 ModRM）；
    //   (2) mem 源指向未映射地址 → Fault，不 panic、不改目的；
    //   (3) 0F 13/17 store 目标未映射 → Fault；
    //   (4) 非 16 倍数 RIP-relative 地址不得被当成对齐地址（0x9000+0x7000 仍对齐，
    //       这里直接断言 seq[0x9001] 走 #GP 分支已被上方对齐测试覆盖）。
    for op in [0x12u8, 0x16, 0x13, 0x17, 0x14, 0x15] {
        let (c, _, s) = run(&[0x0f, op]);
        assert!(
            matches!(s, Step::Fault(_)),
            "0F {op:02x} 缺 ModRM 必须 Fault: {s:?}"
        );
        assert_eq!(c.pending_exception, None, "截断不是对齐违例");
    }
    // 源未映射：MOVSLDUP/MOVSHDUP 读取未映射地址不得 panic，必须 Fault。
    for op in [0x12u8, 0x16] {
        // 编码 f3 0f <op> 1b = [rbx]，rbx 指向未映射地址 0xa000_0000。
        let (_, _, s) = run_with(&[0xf3, 0x0f, op, 0x1b, 0xf4], |c, _| {
            c.regs[RBX] = 0xa000_0000;
        });
        assert!(
            matches!(s, Step::Fault(_)),
            "F3 0F {op:02x} 未映射源必须 Fault"
        );
    }
    // store 目未映射：0F 13 [rbx]，rbx 未映射。
    let (_, _, s) = run_with(&[0x0f, 0x13, 0x1b, 0xf4], |c, _| {
        c.regs[RBX] = 0xa000_0000;
    });
    assert!(matches!(s, Step::Fault(_)), "0F 13 未映射目标必须 Fault");
    // UNPCK 源未映射：[rbx] 未映射。
    for op in [0x14u8, 0x15] {
        let (_, _, s) = run_with(&[0x0f, op, 0x1b, 0xf4], |c, _| {
            c.regs[RBX] = 0xa000_0000;
        });
        assert!(
            matches!(s, Step::Fault(_)),
            "0F {op:02x} 未映射源必须 Fault"
        );
    }
    // 未映射地址也不能留下 half-applied 写在目的寄存器（不能静默部分成功）。
    let (c, _, s) = run_with(&[0xf3, 0x0f, 0x12, 0x1b, 0xf4], |c, _| {
        c.xmm[0] = XMM_A_16;
        c.regs[RBX] = 0xa000_0000;
    });
    assert!(matches!(s, Step::Fault(_)));
    assert_eq!(c.xmm[0], XMM_A_16, "Fault 时目的 XMM 不得被改动");
}

#[test]
fn audit_sse_fp_shuffle_illegal_forms_do_not_pollute_unsupported_report() {
    // 0F 12/13/14/15/16/17 的非法组合（#UD）都是「显式 Fault」，不是「解释器未实现」：
    // 绝不能写进 unsupported_opcodes 报表（否则未实现报表会被误读成缺指令）。
    let forms: &[&[u8]] = &[
        &[0x66, 0x0f, 0x12, 0xc1], // 66+reg → #UD
        &[0x66, 0x0f, 0x16, 0xc1], // 66+reg → #UD
        &[0xf2, 0x0f, 0x16, 0xc1], // MOVSHDUP 无 F2 形式 → #UD
        &[0xf2, 0x0f, 0x16, 0x06], // 同上 mem
        &[0xf2, 0x0f, 0x13, 0x06], // F2 0F 13 → #UD
        &[0xf3, 0x0f, 0x17, 0x06], // F3 0F 17 → #UD
        &[0x0f, 0x13, 0xc1],       // 0F 13 reg-reg → #UD
        &[0x0f, 0x17, 0xc1],       // 0F 17 reg-reg → #UD
        &[0xf2, 0x0f, 0x14, 0xc1], // F2 UNPCK → #UD
        &[0xf3, 0x0f, 0x15, 0xc1], // F3 UNPCK → #UD
    ];
    for f in forms {
        let (c, _, s) = run(f);
        assert!(matches!(s, Step::Fault(_)), "非法形式必须 Fault: {f:02x?}");
        assert!(
            c.unsupported_opcodes.is_empty(),
            "非法形式不得进未实现报表: {f:02x?} → {:?}",
            c.unsupported_opcodes
        );
    }
    // 对照：真正的未实现 opcode 仍会进报表（0xD4 AAM）。
    let (c, _, _) = run(&[0xd4, 0x0a]);
    assert!(
        c.unsupported_opcodes.contains(&0xd4),
        "未实现 opcode 仍须进报表"
    );
}

// ---------------------------------------------------------------- 0.57.0 FMA3（VEX）
//
// 编码（gcc 汇编器逐条确认，见 ADR 0057）：
//   C4 E2 69 99 C1 = vfmadd132ss xmm0, xmm2(vvvv), xmm1(rm)  → xmm0 = xmm0*xmm1 + xmm2
//   byte2 = W vvvv L pp：W=1 → 双精度（E9），pp=01 → 66，L=0 → 128 位。
//   132：dst ← dst×rm + vvvv；213：vvvv×dst + rm；231：vvvv×rm + dst。

fn fma_code(op: u8, w: bool, vvvv: u8) -> [u8; 6] {
    // 3 字节 VEX：C4 E2(W=0)| + byte2
    let byte2 = ((w as u8) << 7) | (((!vvvv) & 0xf) << 3) | 0b001; // L=0, pp=01(66)
    [0xC4, 0xE2, byte2, op, 0xC1, 0xF4] // ModRM C1：reg=0(dst xmm0), rm=1(rm xmm1)
}

fn f32s(v: f32) -> u128 {
    v.to_bits() as u128
}

#[test]
fn vex_fma3_vfmadd132ss_single_rounding_and_high_preserved() {
    // 2.0 * 3.0 + 5.0 = 11.0（132：dst*rm + vvvv）
    let code = fma_code(0x99, false, 2); // vvvv=2 → xmm2
    let (c, _, s) = run_with(&code, |c, _| {
        c.xmm[0] = f32s(2.0) | (0xdead_beefu128 << 64);
        c.xmm[1] = f32s(3.0);
        c.xmm[2] = f32s(5.0);
    });
    halted(&s, "vfmadd132ss");
    assert_eq!(c.xmm[0] as u32, 11.0f32.to_bits(), "2*3+5=11");
    assert_eq!(
        c.xmm[0] >> 32,
        (0xdead_beefu128 << 64) >> 32,
        "标量 SS 高 96 保留"
    );
}

#[test]
fn vex_fma3_orders_213_231() {
    // 213: dst = vvvv × dst + rm → 5*2+3 = 13
    let code = fma_code(0xA9, false, 2);
    let (c, _, s) = run_with(&code, |c, _| {
        c.xmm[0] = f32s(2.0);
        c.xmm[1] = f32s(3.0);
        c.xmm[2] = f32s(5.0);
    });
    halted(&s, "vfmadd213ss");
    assert_eq!(c.xmm[0] as u32, 13.0f32.to_bits());
    // 231: dst = vvvv × rm + dst → 5*3+2 = 17
    let code = fma_code(0xB9, false, 2);
    let (c, _, s) = run_with(&code, |c, _| {
        c.xmm[0] = f32s(2.0);
        c.xmm[1] = f32s(3.0);
        c.xmm[2] = f32s(5.0);
    });
    halted(&s, "vfmadd231ss");
    assert_eq!(c.xmm[0] as u32, 17.0f32.to_bits());
}

#[test]
fn vex_fma3_sub_nmadd_nmsub_semantics() {
    // $vfmsub132ss(2,3,5) = 2*3-5 = 1 → op 0x9B
    let code = fma_code(0x9B, false, 2);
    let (c, _, s) = run_with(&code, |c, _| {
        c.xmm[0] = f32s(2.0);
        c.xmm[1] = f32s(3.0);
        c.xmm[2] = f32s(5.0);
    });
    halted(&s, "vfmsub132ss");
    assert_eq!(c.xmm[0] as u32, 1.0f32.to_bits());
    // $vfnmadd132ss(2,3,5) = -(2*3)+5 = -1 → 0x9D
    let code = fma_code(0x9D, false, 2);
    let (c, _, s) = run_with(&code, |c, _| {
        c.xmm[0] = f32s(2.0);
        c.xmm[1] = f32s(3.0);
        c.xmm[2] = f32s(5.0);
    });
    halted(&s, "vfnmadd132ss");
    assert_eq!(c.xmm[0] as u32, (-1.0f32).to_bits());
    // $vfnmsub132ss(2,3,5) = -(2*3)-5 = -11 → 0x9F
    let code = fma_code(0x9F, false, 2);
    let (c, _, s) = run_with(&code, |c, _| {
        c.xmm[0] = f32s(2.0);
        c.xmm[1] = f32s(3.0);
        c.xmm[2] = f32s(5.0);
    });
    halted(&s, "vfnmsub132ss");
    assert_eq!(c.xmm[0] as u32, (-11.0f32).to_bits());
}

#[test]
fn vex_fma3_single_rounding_differs_from_mul_then_add() {
    // 关键：FMA 只做一次舍入，而 FMA 与非 FMA 的差别只有在“乘积本身必须舍入”时才显现。
    // 取 f32 尾数最低位：a = b = 1 + 2^-23，c = -(1 + 2^-22)（全部精确可表示）
    //   精确 a*b = 1 + 2^-22 + 2^-46，加 c 后精确值 = 2^-46，单舍入 → 2^-46 (0x28800000)
    //   非 FMA：先 fl32(a*b) = 1 + 2^-22（RNE 舍掉 2^-46），再 +c → 0（0）
    // 只有真正单舍入得 2^-46，两步舍入得 0 —— 二者在此可区分。
    let a = f32::from_bits(0x3f80_0001); // 1 + 2^-23
    let c = f32::from_bits(0xbf80_0002); // -(1 + 2^-22)
    let (acc, _, s1) = run_with(&fma_code(0x99, false, 2), |c_, _| {
        c_.xmm[0] = f32s(a);
        c_.xmm[1] = f32s(a);
        c_.xmm[2] = f32s(c);
    });
    halted(&s1, "fma 132");
    let expect = f32::from_bits(0x2880_0000); // 2^-46
    assert_eq!(
        expect.to_bits(),
        (2.0f32).powi(-46).to_bits(),
        "常量核对：2^-46"
    );
    assert_eq!(
        acc.xmm[0] as u32,
        expect.to_bits(),
        "a=b=(1+2^-23) c=-(1+2^-22)：FMA 单舍入得 2^-46"
    );
    // 对照：先 MULSS 再 ADDSS（两步舍入）→ 0
    let (non, _, s2) = run_with(
        &[0xf3, 0x0f, 0x59, 0xc1, 0xf3, 0x0f, 0x58, 0xc2, 0xf4],
        |c_, _| {
            c_.xmm[0] = f32s(a);
            c_.xmm[1] = f32s(a);
            c_.xmm[2] = f32s(c);
        },
    );
    halted(&s2, "mulss+addss");
    assert_ne!(non.xmm[0] as u32, expect.to_bits());
    assert_eq!(
        non.xmm[0] as u32, 0,
        "非 FMA 两步舍入为 0（c 完全抵消了被舍入的乘积）"
    );
}

#[test]
fn vex_fma3_packed_ps_pd_lanes() {
    // 打包 PS：c4 e2 69 98 c1（132）→ 4 lane 各自 dst*rm + vvvv
    let mk4 = |v: [f32; 4]| -> u128 {
        v.iter()
            .enumerate()
            .fold(0u128, |a, (i, x)| a | (x.to_bits() as u128) << (i * 32))
    };
    let (c, _, s) = run_with(&fma_code(0x98, false, 2), |c_, _| {
        c_.xmm[0] = mk4([2.0, 3.0, 4.0, 5.0]);
        c_.xmm[1] = mk4([1.0, 2.0, 3.0, 4.0]);
        c_.xmm[2] = mk4([0.5, 0.5, 0.5, 0.5]);
    });
    halted(&s, "vfmadd132ps");
    assert_eq!(c.xmm[0], mk4([2.5, 6.5, 12.5, 20.5]));
    // 打包 PD（W=1）：2 lane
    let mk2 = |v: [f64; 2]| -> u128 { (v[0].to_bits() as u128) | ((v[1].to_bits() as u128) << 64) };
    let (c, _, s) = run_with(&fma_code(0x98, true, 2), |c_, _| {
        c_.xmm[0] = mk2([2.0, 3.0]);
        c_.xmm[1] = mk2([1.0, 2.0]);
        c_.xmm[2] = mk2([0.5, 0.5]);
    });
    halted(&s, "vfmadd132pd");
    assert_eq!(c.xmm[0], mk2([2.5, 6.5]));
}

#[test]
fn vex_fma3_sd_scalar_high64_preserved() {
    // vfmadd132sd W=1：2.0*3.0+5.0 = 11.0；高 64 保留
    let (c, _, s) = run_with(&fma_code(0x99, true, 2), |c_, _| {
        c_.xmm[0] = 2.0f64.to_bits() as u128 | (0xdead_beef_dead_beefu128 << 64);
        c_.xmm[1] = 3.0f64.to_bits() as u128;
        c_.xmm[2] = 5.0f64.to_bits() as u128;
    });
    halted(&s, "vfmadd132sd");
    assert_eq!(c.xmm[0] as u64, 11.0f64.to_bits());
    assert_eq!(c.xmm[0] >> 64, 0xdead_beef_dead_beefu128, "SD 高 64 保留");
}

#[test]
fn vex_fma3_nan_quiet_propagation_order() {
    // 0.57.0 原注「dst → vvvv → rm」在多 NaN 冲突时不准确；0.58.0 REG-015 真机复测：
    // 按语义操作数 (a→b→c)：132=dst→rm→vvvv、213=vvvv→dst→rm、231=vvvv→rm→dst。
    // 下面三条各只有一个 NaN，因此仍然成立；多 NaN 冲突见 reg_015_*。
    // 1) dst QNaN（payload 1）→ 返回 quiet(dst)
    let q1 = 0x7fc0_0001u32;
    let (c, _, s) = run_with(&fma_code(0x99, false, 2), |c_, _| {
        c_.xmm[0] = q1 as u128;
        c_.xmm[1] = f32s(1.0);
        c_.xmm[2] = f32s(2.0);
    });
    halted(&s, "nan dst");
    assert_eq!(c.xmm[0] as u32, q1, "dst QNaN → 原样");
    // 2) dst 正常，vvvv 是 SNaN（payload 3）→ quiet(vvvv)
    let s3 = 0x7f80_0003u32;
    let (c, _, s) = run_with(&fma_code(0x99, false, 2), |c_, _| {
        c_.xmm[0] = f32s(1.0);
        c_.xmm[1] = f32s(2.0);
        c_.xmm[2] = s3 as u128;
    });
    halted(&s, "nan vvvv");
    assert_eq!(c.xmm[0] as u32, s3 | 0x0040_0000, "SNaN vvvv → quiet");
    // 3) dst/vvvv 正常，rm 是 QNaN（payload 2）→ quiet(rm)
    let q2 = 0x7fc0_0002u32;
    let (c, _, s) = run_with(&fma_code(0x99, false, 2), |c_, _| {
        c_.xmm[0] = f32s(1.0);
        c_.xmm[1] = q2 as u128;
        c_.xmm[2] = f32s(2.0);
    });
    halted(&s, "nan rm");
    assert_eq!(c.xmm[0] as u32, q2, "rm QNaN → 原样");
}

#[test]
fn vex_fma3_invalid_zero_times_inf_gives_qnan() {
    // 0 × inf → invalid → QNaN（0xFFC00000 按 SSE 的 indefinite 位模式；本实现由内核
    // 给出 0x7FC00000? 以实际为准 —— 驱动断言按实现固定下来）
    let (c, _, s) = run_with(&fma_code(0x99, false, 2), |c_, _| {
        c_.xmm[0] = f32s(0.0);
        c_.xmm[1] = f32s(f32::INFINITY);
        c_.xmm[2] = f32s(1.0);
    });
    halted(&s, "0*inf");
    let v = c.xmm[0] as u32;
    assert!(
        (v & 0x7fff_ffff) > 0x7f80_0000,
        "0×inf 必须得到 NaN，实际 {v:08x}"
    );
}

#[test]
fn vex_fma3_rejects_unsupported_vex_forms() {
    // 0.63.0：L=1 的打包 FMA3（256 位 YMM）已支持；**标量形态 + L=1 仍 #UD** → Fault + 报表
    let code = [0xC4, 0xE2, 0x6D, 0x99, 0xC1, 0xF4]; // 0x99 标量 + L=1
    let (c, _, s) = run(&code);
    assert!(matches!(s, Step::Fault(_)), "标量 FMA3 + L=1 必须 Fault");
    assert!(c.unsupported_opcodes.contains(&0x0f99), "未实现 VEX 进报表");
    // 非 FMA 的 0F38 opcode（未实现的 VEX.0F38 0x2B；0.70.0 起 0x08 已由 VPSIGNB 实现）→ Fault + 报表
    let code = [0xC4, 0xE2, 0x69, 0x2B, 0xC1, 0xF4];
    let (c, _, s) = run(&code);
    assert!(matches!(s, Step::Fault(_)), "VEX 0F38 0x2B 未实现");
    assert!(
        c.unsupported_opcodes.contains(&0x0f2b),
        "未实现 0F38 VEX 进报表"
    );
    // 非 FMA 的 0F map：C4 E1 69 58 C1 = VADDPS（0.61.0 AVX 子集要执行，不再 Fault）；
    // 这里只保留「VEX 前 66 前缀」的 #UD 检查（下面）。
    // VEX 前有 66/F3 前缀 → Fault（#UD）
    let code = [0x66, 0xC4, 0xE2, 0x69, 0x98, 0xC1, 0xF4];
    let (_, _, s) = run(&code);
    assert!(matches!(s, Step::Fault(_)), "VEX 前 66 前缀必须 Fault");
    // 0x96 的 L=1（VFMADDSUB 256 位）0.63.0 起可执行（不再 Fault）：
    // 1×1 偶减/奇加 2 → [-1, 3, -1, 3, ...]
    let code = [0xC4, 0xE2, 0x6D, 0x96, 0xC1, 0xF4];
    let bcast = |v: f32| -> u128 {
        let l = v.to_bits() as u128;
        l | (l << 32) | (l << 64) | (l << 96)
    };
    let (c, _, s) = run_with(&code, |c_, _| {
        c_.xmm[0] = bcast(1.0); // dst（4 lane 同值）
        c_.xmm[1] = bcast(1.0); // rm
        c_.xmm[2] = bcast(2.0); // vvvv（vvvv=2 → 第三操作数在 xmm2）
    });
    assert_eq!(s, Step::Halt, "L=1 VFMADDSUB 自 0.63.0 起执行");
    assert_eq!(c.xmm[0] as u32, (-1.0f32).to_bits(), "132 偶 lane 减");
    assert_eq!((c.xmm[0] >> 32) as u32, 3.0f32.to_bits(), "132 奇 lane 加");
}

#[test]
fn vex_fma3_2byte_vex_c5_not_accepted_for_fma3_map() {
    // 2 字节 VEX（C5）隐含 0F map（mmmmm=1），不是 0F38 → FMA3 不会以 2 字节形式出现；
    // 强行用 C5 编码应 Fault（未实现），不能误当 FMA 执行。
    let code = [0xC5, 0xE9, 0x99, 0xC1, 0xF4];
    let (c, _, s) = run_with(&code, |c_, _| {
        c_.xmm[0] = f32s(2.0);
        c_.xmm[1] = f32s(3.0);
        c_.xmm[2] = f32s(5.0);
    });
    assert!(matches!(s, Step::Fault(_)), "C5 形式的 FMA 不存在");
    assert_eq!(c.xmm[0] as u32, 2.0f32.to_bits(), "Fault 时不得改写目的");
}

#[test]
fn vex_fma3_memory_operand_rm() {
    // vfmadd132ss xmm0, xmm2(vvvv), [rdx]（rm=mem）：C4 E2 69 99 02
    // 2.0 * mem + 5.0 = 11.0
    let (c, _, s) = run_with(&[0xC4, 0xE2, 0x69, 0x99, 0x02, 0xF4], |c_, m| {
        c_.xmm[0] = f32s(2.0);
        c_.xmm[2] = f32s(5.0);
        m.write(0x9100, &3.0f32.to_le_bytes()).unwrap();
        c_.regs[RDX] = 0x9100;
    });
    halted(&s, "fma mem");
    assert_eq!(c.xmm[0] as u32, 11.0f32.to_bits());
}

#[test]
fn vex_fma3_unmapped_memory_operand_faults_without_partial_write() {
    // rm 内存未映射 → Fault，目的 XMM 不得被改动
    let orig = f32s(2.0);
    let (c, _, s) = run_with(&[0xC4, 0xE2, 0x69, 0x99, 0x02, 0xF4], |c_, _| {
        c_.xmm[0] = orig;
        c_.xmm[2] = f32s(5.0);
        c_.regs[RDX] = 0xa000_0000;
    });
    assert!(matches!(s, Step::Fault(_)));
    assert_eq!(c.xmm[0], orig, "Fault 时目的 XMM 不得部分写入");
}

// ---------------------------------------------------------------- 0.58.0 FMA3 addsub / REG-015 / REG-016
//
// 编码同 0.57.0 的 3 字节 VEX：低 nibble 6 = VFMADDSUB、7 = VFMSUBADD（仅打包 PS/PD）。
// 真机探针（2026-12-23）：VFMADDSUB 偶 lane 减 / 奇 lane 加；VFMSUBADD 相反。
// 驱动约定 fma_code(op, w, vvvv=2) → ModRM C1：dst = xmm0，rm = xmm1，vvvv = xmm2。

#[test]
fn vex_fma3_addsub_132_lane_pattern() {
    let a32 = || {
        f32x4([
            1.0f32.to_bits(),
            2.0f32.to_bits(),
            3.0f32.to_bits(),
            4.0f32.to_bits(),
        ])
    };
    let rm32 = || {
        f32x4([
            100.0f32.to_bits(),
            200.0f32.to_bits(),
            300.0f32.to_bits(),
            400.0f32.to_bits(),
        ])
    };
    let vv32 = || {
        f32x4([
            10.0f32.to_bits(),
            20.0f32.to_bits(),
            30.0f32.to_bits(),
            40.0f32.to_bits(),
        ])
    };
    // VFMADDSUB132PS：dst×rm ± vvvv = [100,400,900,1600] ± [10,20,30,40]
    // 偶减 / 奇加 → [90, 420, 870, 1640]
    let (c, _, s) = run_with(&fma_code(0x96, false, 2), |c_, _| {
        c_.xmm[0] = a32();
        c_.xmm[1] = rm32();
        c_.xmm[2] = vv32();
    });
    halted(&s, "vfmaddsub132ps");
    assert_eq!(
        c.xmm[0],
        f32x4([
            90.0f32.to_bits(),
            420.0f32.to_bits(),
            870.0f32.to_bits(),
            1640.0f32.to_bits()
        ]),
        "VFMADDSUB132PS 偶减奇加"
    );
    // VFMSUBADD132PS：偶加 / 奇减 → [110, 380, 930, 1560]
    let (c, _, s) = run_with(&fma_code(0x97, false, 2), |c_, _| {
        c_.xmm[0] = a32();
        c_.xmm[1] = rm32();
        c_.xmm[2] = vv32();
    });
    halted(&s, "vfmsubadd132ps");
    assert_eq!(
        c.xmm[0],
        f32x4([
            110.0f32.to_bits(),
            380.0f32.to_bits(),
            930.0f32.to_bits(),
            1560.0f32.to_bits()
        ]),
        "VFMSUBADD132PS 偶加奇减"
    );
    // PD（W=1，2 lane）：[1,2]×[100,200] ± [10,20] → fmaddsub [90,420] / fmsubadd [110,380]
    let (c, _, s) = run_with(&fma_code(0x96, true, 2), |c_, _| {
        c_.xmm[0] = f64x2(1.0f64.to_bits(), 2.0f64.to_bits());
        c_.xmm[1] = f64x2(100.0f64.to_bits(), 200.0f64.to_bits());
        c_.xmm[2] = f64x2(10.0f64.to_bits(), 20.0f64.to_bits());
    });
    halted(&s, "vfmaddsub132pd");
    assert_eq!(
        c.xmm[0],
        f64x2(90.0f64.to_bits(), 420.0f64.to_bits()),
        "VFMADDSUB132PD"
    );
    let (c, _, s) = run_with(&fma_code(0x97, true, 2), |c_, _| {
        c_.xmm[0] = f64x2(1.0f64.to_bits(), 2.0f64.to_bits());
        c_.xmm[1] = f64x2(100.0f64.to_bits(), 200.0f64.to_bits());
        c_.xmm[2] = f64x2(10.0f64.to_bits(), 20.0f64.to_bits());
    });
    halted(&s, "vfmsubadd132pd");
    assert_eq!(
        c.xmm[0],
        f64x2(110.0f64.to_bits(), 380.0f64.to_bits()),
        "VFMSUBADD132PD"
    );
}

#[test]
fn vex_fma3_addsub_orders_213_231() {
    let rm32 = || {
        f32x4([
            100.0f32.to_bits(),
            200.0f32.to_bits(),
            300.0f32.to_bits(),
            400.0f32.to_bits(),
        ])
    };
    let vv32 = || {
        f32x4([
            10.0f32.to_bits(),
            20.0f32.to_bits(),
            30.0f32.to_bits(),
            40.0f32.to_bits(),
        ])
    };
    let dst32 = || {
        f32x4([
            1.0f32.to_bits(),
            2.0f32.to_bits(),
            3.0f32.to_bits(),
            4.0f32.to_bits(),
        ])
    };
    // 213：vvvv×dst ± rm = [10,40,90,160] ± [100,200,300,400] → fmaddsub [-90,240,-210,560]
    let (c, _, s) = run_with(&fma_code(0xA6, false, 2), |c_, _| {
        c_.xmm[0] = dst32();
        c_.xmm[1] = rm32();
        c_.xmm[2] = vv32();
    });
    halted(&s, "vfmaddsub213ps");
    assert_eq!(
        c.xmm[0],
        f32x4([
            (-90.0f32).to_bits(),
            240.0f32.to_bits(),
            (-210.0f32).to_bits(),
            560.0f32.to_bits()
        ]),
        "VFMADDSUB213PS"
    );
    let (c, _, s) = run_with(&fma_code(0xA7, false, 2), |c_, _| {
        c_.xmm[0] = dst32();
        c_.xmm[1] = rm32();
        c_.xmm[2] = vv32();
    });
    halted(&s, "vfmsubadd213ps");
    assert_eq!(
        c.xmm[0],
        f32x4([
            110.0f32.to_bits(),
            (-160.0f32).to_bits(),
            390.0f32.to_bits(),
            (-240.0f32).to_bits()
        ]),
        "VFMSUBADD213PS"
    );
    // 231：vvvv×rm ± dst = [1000,2000,3000,4000] ± [1,2,3,4] → fmaddsub [999,4002,8997,16004]
    let (c, _, s) = run_with(&fma_code(0xB6, false, 2), |c_, _| {
        c_.xmm[0] = dst32();
        c_.xmm[1] = rm32();
        c_.xmm[2] = vv32();
    });
    halted(&s, "vfmaddsub231ps");
    assert_eq!(
        c.xmm[0],
        f32x4([
            999.0f32.to_bits(),
            4002.0f32.to_bits(),
            8997.0f32.to_bits(),
            16004.0f32.to_bits()
        ]),
        "VFMADDSUB231PS"
    );
    let (c, _, s) = run_with(&fma_code(0xB7, false, 2), |c_, _| {
        c_.xmm[0] = dst32();
        c_.xmm[1] = rm32();
        c_.xmm[2] = vv32();
    });
    halted(&s, "vfmsubadd231ps");
    assert_eq!(
        c.xmm[0],
        f32x4([
            1001.0f32.to_bits(),
            3998.0f32.to_bits(),
            9003.0f32.to_bits(),
            15996.0f32.to_bits()
        ]),
        "VFMSUBADD231PS"
    );
}

#[test]
fn vex_fma3_addsub_memory_operand_rm() {
    // VFMADDSUB132PS xmm0, xmm2(vvvv), [rdx]：C4 E2 69 96 02
    let (c, _, s) = run_with(&[0xC4, 0xE2, 0x69, 0x96, 0x02, 0xF4], |c_, m| {
        c_.xmm[0] = f32x4([
            1.0f32.to_bits(),
            2.0f32.to_bits(),
            3.0f32.to_bits(),
            4.0f32.to_bits(),
        ]);
        c_.xmm[2] = f32x4([
            10.0f32.to_bits(),
            20.0f32.to_bits(),
            30.0f32.to_bits(),
            40.0f32.to_bits(),
        ]);
        let mem = f32x4([
            100.0f32.to_bits(),
            200.0f32.to_bits(),
            300.0f32.to_bits(),
            400.0f32.to_bits(),
        ]);
        m.write(0x9100, &mem.to_le_bytes()).unwrap();
        c_.regs[RDX] = 0x9100;
    });
    halted(&s, "addsub mem");
    assert_eq!(
        c.xmm[0],
        f32x4([
            90.0f32.to_bits(),
            420.0f32.to_bits(),
            870.0f32.to_bits(),
            1640.0f32.to_bits()
        ]),
        "内存 rm 的 VFMADDSUB132PS"
    );
}

#[test]
fn reg_015_fma3_nan_priority_follows_operand_order() {
    // 0.57.0（REG-015）：固定按 dst→vvvv→rm 扫 NaN；真机按语义操作数 (a→b→c)。
    let q1 = 0x7fc0_0001u32;
    let q2 = 0x7fc0_0002u32;
    let one = 1.0f32.to_bits();
    // 132 packed：dst=1、rm=q2、vvvv=q1 → 语义 (dst, rm, vvvv) → q2（旧实现取 q1）
    let (c, _, s) = run_with(&fma_code(0x96, false, 2), |c_, _| {
        c_.xmm[0] = f32x4([one; 4]);
        c_.xmm[1] = f32x4([q2; 4]);
        c_.xmm[2] = f32x4([q1; 4]);
    });
    halted(&s, "reg015 132 packed");
    assert_eq!(c.xmm[0], f32x4([q2; 4]), "132 应先取 rm(q2) 再 vvvv(q1)");
    // 213 packed：dst=q2、rm=1、vvvv=q1 → 语义 (vvvv, dst, rm) → q1（旧实现先 dst → q2）
    let (c, _, s) = run_with(&fma_code(0xA6, false, 2), |c_, _| {
        c_.xmm[0] = f32x4([q2; 4]);
        c_.xmm[1] = f32x4([one; 4]);
        c_.xmm[2] = f32x4([q1; 4]);
    });
    halted(&s, "reg015 213 packed");
    assert_eq!(c.xmm[0], f32x4([q1; 4]), "213 应先取 vvvv(q1)");
    // 231 packed：dst=q1、rm=q2、vvvv=1 → 语义 (vvvv, rm, dst) → q2（旧实现先 dst → q1）
    let (c, _, s) = run_with(&fma_code(0xB6, false, 2), |c_, _| {
        c_.xmm[0] = f32x4([q1; 4]);
        c_.xmm[1] = f32x4([q2; 4]);
        c_.xmm[2] = f32x4([one; 4]);
    });
    halted(&s, "reg015 231 packed");
    assert_eq!(c.xmm[0], f32x4([q2; 4]), "231 应先取 rm(q2)");
    // 标量 132SS：dst=1、rm=q2、vvvv=q1 → q2，且高 96 位保留
    let high = (0xdead_beefu128 << 64) | (0x1234_5678u128 << 32);
    let (c, _, s) = run_with(&fma_code(0x99, false, 2), |c_, _| {
        c_.xmm[0] = high | one as u128;
        c_.xmm[1] = q2 as u128;
        c_.xmm[2] = q1 as u128;
    });
    halted(&s, "reg015 132ss");
    assert_eq!(c.xmm[0] as u32, q2, "SS 132 应取 rm(q2)");
    assert_eq!(c.xmm[0] >> 32, high >> 32, "SS 高 96 位保留");
    // 标量 231SS：dst=q1、rm=q2、vvvv=1 → 语义 (vvvv, rm, dst) → q2
    let (c, _, s) = run_with(&fma_code(0xBB, false, 2), |c_, _| {
        c_.xmm[0] = q1 as u128;
        c_.xmm[1] = q2 as u128;
        c_.xmm[2] = one as u128;
    });
    halted(&s, "reg015 231ss");
    assert_eq!(c.xmm[0] as u32, q2, "SS 231 应取 rm(q2)");
    // 标量 SD 132：dst=1.0、rm=q2、vvvv=q1 → q2
    let qd1 = 0x7ff8_0000_0000_0001u64;
    let qd2 = 0x7ff8_0000_0000_0002u64;
    let (c, _, s) = run_with(&fma_code(0x99, true, 2), |c_, _| {
        c_.xmm[0] = 1.0f64.to_bits() as u128;
        c_.xmm[1] = qd2 as u128;
        c_.xmm[2] = qd1 as u128;
    });
    halted(&s, "reg015 132sd");
    assert_eq!(c.xmm[0] as u64, qd2, "SD 132 应取 rm(qd2)");
}

#[test]
fn reg_016_fma3_invalid_operations_yield_x86_indefinite() {
    // 0.57.0（REG-016）：0×inf / inf−inf 返回正 QNaN（0x7FC00000 / 0x7FF8…）；
    // 真机（0.58.0 探针）与 SSE fp32_result/fp64_result 均为负 indefinite。
    let (c, _, s) = run_with(&fma_code(0x99, false, 2), |c_, _| {
        c_.xmm[0] = 0u128; // dst = +0
        c_.xmm[1] = f32s(f32::INFINITY); // rm
        c_.xmm[2] = f32s(1.0); // vvvv
    });
    halted(&s, "reg016 ss 0*inf");
    assert_eq!(c.xmm[0] as u32, 0xffc0_0000, "SS 0×inf → 负 indefinite");
    let (c, _, s) = run_with(&fma_code(0x99, true, 2), |c_, _| {
        c_.xmm[0] = 0u128;
        c_.xmm[1] = f64x2(f64::INFINITY.to_bits(), 0);
        c_.xmm[2] = f64x2(1.0f64.to_bits(), 0);
    });
    halted(&s, "reg016 sd 0*inf");
    assert_eq!(
        c.xmm[0] as u64, 0xfff8_0000_0000_0000u64,
        "SD 0×inf → 负 indefinite"
    );
    // inf − inf（132：dst=inf × rm=1 + vvvv=-inf）
    let (c, _, s) = run_with(&fma_code(0x99, false, 2), |c_, _| {
        c_.xmm[0] = f32s(f32::INFINITY);
        c_.xmm[1] = f32s(1.0);
        c_.xmm[2] = f32s(f32::NEG_INFINITY);
    });
    halted(&s, "reg016 ss inf-inf");
    assert_eq!(c.xmm[0] as u32, 0xffc0_0000, "SS inf−inf → 负 indefinite");
    // 打包 lane 独立：lane0/2 = 0×inf → 负 indefinite；lane1/3 = 1×4+1 = 5
    let (c, _, s) = run_with(&fma_code(0x96, false, 2), |c_, _| {
        c_.xmm[0] = f32x4([
            0.0f32.to_bits(),
            1.0f32.to_bits(),
            0.0f32.to_bits(),
            1.0f32.to_bits(),
        ]);
        c_.xmm[1] = f32x4([
            f32::INFINITY.to_bits(),
            4.0f32.to_bits(),
            f32::INFINITY.to_bits(),
            4.0f32.to_bits(),
        ]);
        c_.xmm[2] = f32x4([1.0f32.to_bits(); 4]);
    });
    halted(&s, "reg016 packed");
    assert_eq!(
        c.xmm[0],
        f32x4([0xffc0_0000, 5.0f32.to_bits(), 0xffc0_0000, 5.0f32.to_bits()]),
        "打包 lane 独立 indefinite / 正常值"
    );
}

// ---- 0.59.0 / WP3.7：x87（D8..DF）最小子集 ----
//
// 数值正确性由 FVECT5（differential/float_vectors_x87.json）与真机探针逐行锚定；
// 这里钉死指令编码、栈行为、控制字/状态字语义、未实现形态的登记约定，
// 防止后续改动破坏已落地的子集语义。

/// 80 位扩展浮点常量：sign=bit79，exp=bits78..64（偏置 16383），mant=bits63..0（bit63 为显式 j）。
fn x87_val(exp: u16, mant: u64) -> u128 {
    ((exp as u128) << 64) | mant as u128
}

/// 取 x87 栈顶 ST(0)。
fn x87_top(c: &Cpu) -> u128 {
    c.x87_st[(c.x87_top & 7) as usize]
}

/// 执行 FINIT; FLD m80 [rdi](=a); FLD m80 [rsi](=b); <op>; HLT，返回 CPU 与停机结果。
fn run_x87_pair(op: &[u8], a: u128, b: u128) -> (Cpu, Step) {
    let mut code = vec![0xdb, 0xe3]; // FINIT
    code.extend_from_slice(&[0xdb, 0x2f]); // FLD m80 [rdi] → ST(1)
    code.extend_from_slice(&[0xdb, 0x2e]); // FLD m80 [rsi] → ST(0)
    code.extend_from_slice(op);
    code.push(0xf4);
    let (c, _, s) = run_with(&code, |c_, m_| {
        c_.regs[RDI] = 0x9100;
        c_.regs[RSI] = 0x9000;
        m_.write(0x9100, &a.to_le_bytes()[..10]).unwrap();
        m_.write(0x9000, &b.to_le_bytes()[..10]).unwrap();
    });
    (c, s)
}

/// 执行 FINIT; FLD m80 [rsi](=a); <op>; HLT（内存操作数在 [rdi]），返回 CPU 与停机结果。
fn run_x87_mem_arith(op: &[u8], a: u128, mem: &[u8]) -> (Cpu, Step) {
    let mut code = vec![0xdb, 0xe3, 0xdb, 0x2e]; // FINIT; FLD m80 [rsi]
    code.extend_from_slice(op);
    code.push(0xf4);
    let (c, _, s) = run_with(&code, |c_, m_| {
        c_.regs[RDI] = 0x9100;
        c_.regs[RSI] = 0x9000;
        m_.write(0x9100, mem).unwrap();
        m_.write(0x9000, &a.to_le_bytes()[..10]).unwrap();
    });
    (c, s)
}

/// 执行 FINIT; FLDCW [rdi+0x10](=cw); FLD m80 [rsi](=a); <op>; HLT，返回 CPU/内存/停机结果。
fn run_x87_mem_op_cw(op: &[u8], a: u128, cw: u16) -> (Cpu, GuestMemory, Step) {
    let mut code = vec![0xdb, 0xe3, 0xd9, 0x6f, 0x10, 0xdb, 0x2e];
    code.extend_from_slice(op);
    code.push(0xf4);
    run_with(&code, move |c_, m_| {
        c_.regs[RDI] = 0x9100;
        c_.regs[RSI] = 0x9000;
        m_.write(0x9100, &[0u8; 16]).unwrap();
        m_.write(0x9110, &cw.to_le_bytes()).unwrap();
        m_.write(0x9000, &a.to_le_bytes()[..10]).unwrap();
    })
}

/// 同上但控制字取默认 0x037F（与 FINIT 相同）。
fn run_x87_mem_op(op: &[u8], a: u128) -> (Cpu, GuestMemory, Step) {
    run_x87_mem_op_cw(op, a, 0x037f)
}

#[test]
fn x87_finit_fldcw_fnstcw_control_word_mask() {
    let (c, m, s) = run_with(
        &[
            0xdb, 0xe3, // FINIT
            0xd9, 0x2f, // FLDCW [rdi] = 0xFFFF
            0xd9, 0x7f, 0x02, // FNSTCW [rdi+2]
            0xdd, 0x7f, 0x04, // FNSTSW [rdi+4]
            0xdf, 0xe0, // FNSTSW AX
            0xf4,
        ],
        |c_, m_| {
            c_.regs[RDI] = 0x9100;
            m_.write(0x9100, &[0xff, 0xff]).unwrap();
        },
    );
    halted(&s, "x87 cw 掩码");
    assert_eq!(
        c.x87_cw, 0x1f7f,
        "真机实测：FLDCW 掩码 (v & 0x1F7F) | 0x0040"
    );
    let mut b = [0u8; 2];
    m.read(0x9102, &mut b).unwrap();
    assert_eq!(u16::from_le_bytes(b), 0x1f7f, "FNSTCW 写回掩码后的控制字");
    m.read(0x9104, &mut b).unwrap();
    assert_eq!(u16::from_le_bytes(b), 0, "FNSTCW/FSTP 皆不动状态字");
    assert_eq!(c.regs[RAX] & 0xffff, 0, "FNSTSW AX 写低 16 位");
    assert_eq!(c.regs[RAX] >> 16, 0, "FNSTSW AX 保留高 48 位（初值 0）");
    assert_eq!(c.x87_tag, 0xffff, "FINIT 后 8 槽全空");
    assert_eq!(c.x87_top, 0);
}

#[test]
fn x87_finit_resets_control_word_status_word_stack_and_tags() {
    let setup_code: [u8; 12] = [
        0xd9, 0x6f, 0x00, // FLDCW [rdi] = 0x077F
        0xd9, 0x47, 0x08, // FLD m32 [rdi+8]
        0xdd, 0x47, 0x10, // FLD m64 [rdi+16]
        0xdb, 0x6f, 0x20, // FLD m80 [rdi+32]
    ];
    let init = |c_: &mut Cpu, m_: &mut GuestMemory| {
        c_.regs[RDI] = 0x9100;
        m_.write(0x9100, &0x077fu16.to_le_bytes()).unwrap();
        m_.write(0x9108, &1.5f32.to_le_bytes()).unwrap();
        m_.write(0x9110, &2.5f64.to_le_bytes()).unwrap();
        let m80 = [0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xe0, 0x00, 0x40]; // 3.5
        m_.write(0x9120, &m80).unwrap();
    };
    let mut code = setup_code.to_vec();
    code.push(0xf4);
    let (c, _, s) = run_with(&code, init);
    halted(&s, "x87 三次 FLD");
    assert_eq!(c.x87_top, 5, "TOP: 0 → 7 → 6 → 5");
    assert_eq!(c.x87_sw, 0x2800, "状态字只含 TOP（5<<11）");
    assert_eq!(
        c.x87_tag, 0x03ff,
        "槽 5..7 为 normal（tag 0），槽 0..4 空（tag 3）"
    );

    let mut code = setup_code.to_vec();
    code.extend_from_slice(&[0xdb, 0xe3, 0xf4]); // FINIT; HLT
    let (c, _, s) = run_with(&code, init);
    halted(&s, "FINIT 复位");
    assert_eq!(c.x87_cw, 0x037f, "FINIT 控制字回到 0x037F");
    assert_eq!(c.x87_sw, 0, "状态字清 0");
    assert_eq!(c.x87_top, 0);
    assert_eq!(c.x87_tag, 0xffff, "8 个数据槽全部标记为空");
    assert_eq!(c.x87_st, [0u128; 8], "数据槽清空");
}

#[test]
fn x87_fld_fstp_m32_m64_m80_roundtrip_and_stack_order() {
    let (c, m, s) = run_with(
        &[
            0xdb, 0xe3, // FINIT
            0xd9, 0x47, 0x00, // FLD m32 [rdi] = 1.5
            0xdd, 0x47, 0x08, // FLD m64 [rdi+8] = 2.5
            0xdb, 0x6f, 0x10, // FLD m80 [rdi+16] = 3.5
            0xd9, 0x5f, 0x20, // FSTP m32 [rdi+0x20]
            0xdd, 0x5f, 0x30, // FSTP m64 [rdi+0x30]
            0xdb, 0x7f, 0x40, // FSTP m80 [rdi+0x40]
            0xdf, 0xe0, // FNSTSW AX
            0xf4,
        ],
        |c_, m_| {
            c_.regs[RDI] = 0x9100;
            m_.write(0x9100, &1.5f32.to_le_bytes()).unwrap();
            m_.write(0x9108, &2.5f64.to_le_bytes()).unwrap();
            let m80 = [0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xe0, 0x00, 0x40];
            m_.write(0x9110, &m80).unwrap();
        },
    );
    halted(&s, "x87 m32/m64/m80 往返");
    let mut b4 = [0u8; 4];
    m.read(0x9120, &mut b4).unwrap();
    assert_eq!(u32::from_le_bytes(b4), 3.5f32.to_bits(), "栈顶 3.5 落 m32");
    let mut b8 = [0u8; 8];
    m.read(0x9130, &mut b8).unwrap();
    assert_eq!(u64::from_le_bytes(b8), 2.5f64.to_bits(), "次栈 2.5 落 m64");
    let mut b10 = [0u8; 10];
    m.read(0x9140, &mut b10).unwrap();
    assert_eq!(
        b10,
        [0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xc0, 0xff, 0x3f],
        "栈底 1.5 落 m80（exp 0x3FFF）"
    );
    assert_eq!(c.x87_top, 0, "三次 FSTP 弹空后 TOP 回 0");
    assert_eq!(c.x87_tag, 0xffff);
    assert_eq!(c.regs[RAX] & 0xffff, 0, "三次 FSTP 后状态字为 0");
}

#[test]
fn x87_fld_fxch_fstp_register_forms() {
    let (c, _, s) = run_with(
        &[
            0xdb, 0xe3, // FINIT
            0xd9, 0x07, // FLD m32 [rdi] = 1.5 → top 7
            0xd9, 0x47, 0x04, // FLD m32 [rdi+4] = 2.0 → top 6
            0xd9, 0xc1, // FLD ST(1) 复制 1.5 → top 5
            0xd9, 0xc9, // FXCH ST(1) → ST0=2.0, ST1=1.5
            0xdd, 0xd9, // FSTP ST(1)：ST1←2.0 后弹栈 → top 6
            0xdf, 0xe0, // FNSTSW AX
            0xf4,
        ],
        |c_, m_| {
            c_.regs[RDI] = 0x9100;
            m_.write(0x9100, &1.5f32.to_le_bytes()).unwrap();
            m_.write(0x9104, &2.0f32.to_le_bytes()).unwrap();
        },
    );
    halted(&s, "x87 寄存器形态");
    assert_eq!(c.x87_top, 6);
    assert_eq!(c.x87_sw, 0x3000, "TOP=6（0x3000）、C1 被清零、无异常位");
    assert_eq!(c.regs[RAX] & 0xffff, 0x3000, "FNSTSW AX 与状态字一致");
    assert_eq!(
        c.x87_st[6],
        x87_val(0x4000, 0x8000_0000_0000_0000),
        "ST(0)=2.0"
    );
    assert_eq!(
        c.x87_st[7],
        x87_val(0x3fff, 0xc000_0000_0000_0000),
        "ST(1)=1.5"
    );
    assert_eq!(c.x87_tag, 0x0fff, "槽 5 空（tag 3），槽 6/7 有效（tag 0）");
}

#[test]
fn x87_arith_register_forms_d8_dc_de() {
    let six = x87_val(0x4001, 0xc000_0000_0000_0000);
    let three = x87_val(0x4000, 0xc000_0000_0000_0000);
    let nine = x87_val(0x4002, 0x9000_0000_0000_0000);
    let eighteen = x87_val(0x4003, 0x9000_0000_0000_0000);
    let neg_three = three | (1u128 << 79);
    let half = x87_val(0x3ffe, 0x8000_0000_0000_0000);
    let two = x87_val(0x4000, 0x8000_0000_0000_0000);

    // D8 /r：ST(0) op ST(1) → ST(0)，不弹栈（前两次 FLD 后 top=6）。
    for (modrm, want, name) in [
        (0xc1u8, nine, "FADD ST0,ST1 = 3+6"),
        (0xc9, eighteen, "FMUL ST0,ST1 = 3×6"),
        (0xe1, neg_three, "FSUB ST0,ST1 = 3−6"),
        (0xe9, three, "FSUBR ST0,ST1 = 6−3"),
        (0xf1, half, "FDIV ST0,ST1 = 3/6"),
        (0xf9, two, "FDIVR ST0,ST1 = 6/3"),
    ] {
        let (c, s) = run_x87_pair(&[0xd8, modrm], six, three);
        halted(&s, name);
        assert_eq!(c.x87_top, 6, "{name} 不弹栈");
        assert_eq!(x87_top(&c), want, "{name}");
    }

    // DC /r：ST(1) op ST(0) → ST(1)，不弹栈；ST(0) 保持 3.0。
    for (modrm, want, name) in [
        (0xc1u8, nine, "DC FADD ST1,ST0 = 6+3"),
        (0xc9, eighteen, "DC FMUL ST1,ST0 = 6×3"),
        (0xe1, neg_three, "DC FSUBR ST1,ST0 = 3−6"),
        (0xe9, three, "DC FSUB ST1,ST0 = 6−3"),
        (0xf1, half, "DC FDIVR ST1,ST0 = 3/6"),
        (0xf9, two, "DC FDIV ST1,ST0 = 6/3"),
    ] {
        let (c, s) = run_x87_pair(&[0xdc, modrm], six, three);
        halted(&s, name);
        assert_eq!(c.x87_top, 6, "{name} 不弹栈");
        assert_eq!(c.x87_st[6], three, "{name} 的 ST(0) 不变");
        assert_eq!(c.x87_st[7], want, "{name}");
    }

    // DE /r：同 DC 结果后弹栈；弹栈后结果即新 ST(0)（top=7）。
    for (modrm, want, name) in [
        (0xc1u8, nine, "DE FADDP = 6+3"),
        (0xc9, eighteen, "DE FMULP = 6×3"),
        (0xe1, neg_three, "DE FSUBRP = 3−6"),
        (0xe9, three, "DE FSUBP = 6−3"),
        (0xf1, half, "DE FDIVRP = 3/6"),
        (0xf9, two, "DE FDIVP = 6/3"),
    ] {
        let (c, s) = run_x87_pair(&[0xde, modrm], six, three);
        halted(&s, name);
        assert_eq!(c.x87_top, 7, "{name} 弹栈一次");
        assert_eq!(x87_top(&c), want, "{name}");
        assert_eq!(c.x87_tag, 0x3fff, "{name}：被弹槽 6 置空（tag 3）");
    }
}

#[test]
fn x87_arith_memory_forms_d8_m32_and_dc_m64() {
    let six = x87_val(0x4001, 0xc000_0000_0000_0000);
    let three = x87_val(0x4000, 0xc000_0000_0000_0000);
    let nine = x87_val(0x4002, 0x9000_0000_0000_0000);
    let eighteen = x87_val(0x4003, 0x9000_0000_0000_0000);
    let neg_three = three | (1u128 << 79);
    let half = x87_val(0x3ffe, 0x8000_0000_0000_0000);
    let two = x87_val(0x4000, 0x8000_0000_0000_0000);
    let m32 = 3.0f32.to_le_bytes();
    let m64 = 3.0f64.to_le_bytes();

    // D8 /r m32：ST(0) op m32 → ST(0)。
    for (modrm, want, name) in [
        (0x07u8, nine, "D8 FADD m32"),
        (0x0f, eighteen, "D8 FMUL m32"),
        (0x27, three, "D8 FSUB m32 = 6−3"),
        (0x2f, neg_three, "D8 FSUBR m32 = 3−6"),
        (0x37, two, "D8 FDIV m32 = 6/3"),
        (0x3f, half, "D8 FDIVR m32 = 3/6"),
    ] {
        let (c, s) = run_x87_mem_arith(&[0xd8, modrm], six, &m32);
        halted(&s, name);
        assert_eq!(c.x87_top, 7, "{name} 不改变 TOP");
        assert_eq!(x87_top(&c), want, "{name}");
    }

    // DC /r m64：ST(0) op m64 → ST(0)。
    for (modrm, want, name) in [
        (0x07u8, nine, "DC FADD m64"),
        (0x0f, eighteen, "DC FMUL m64"),
        (0x27, three, "DC FSUB m64 = 3−6"),
        (0x2f, neg_three, "DC FSUBR m64 = 6−3"),
        (0x37, two, "DC FDIV m64 = 6/3"),
        (0x3f, half, "DC FDIVR m64 = 3/6"),
    ] {
        let (c, s) = run_x87_mem_arith(&[0xdc, modrm], six, &m64);
        halted(&s, name);
        assert_eq!(c.x87_top, 7, "{name} 不改变 TOP");
        assert_eq!(x87_top(&c), want, "{name}");
    }
}

#[test]
fn x87_compare_memory_and_register_forms() {
    let one = x87_val(0x3fff, 0x8000_0000_0000_0000);
    let two = x87_val(0x4000, 0x8000_0000_0000_0000);
    let qnan = x87_val(0x7fff, 0xc000_0000_0000_0001);
    let m32_two = 2.0f32.to_le_bytes();
    let m32_one = 1.0f32.to_le_bytes();
    let m64_two = 2.0f64.to_le_bytes();

    // D8 /2 FCOM m32：ST0 vs m32，不改 ST0，比较位重写（C1 清 0）。
    let (c, s) = run_x87_mem_arith(&[0xd8, 0x17], one, &m32_two);
    halted(&s, "D8 FCOM m32");
    assert_eq!(c.x87_sw, 0x3900, "FCOM m32 1.0<2.0 → C0（TOP=7，C1=0）");
    assert_eq!(x87_top(&c), one, "FCOM 不改 ST0");
    let (c, s) = run_x87_mem_arith(&[0xd8, 0x17], two, &m32_two);
    halted(&s, "D8 FCOM m32 相等");
    assert_eq!(c.x87_sw, 0x7800, "相等 → C3");
    let (c, s) = run_x87_mem_arith(&[0xd8, 0x17], two, &m32_one);
    halted(&s, "D8 FCOM m32 大于");
    assert_eq!(c.x87_sw, 0x3800, "大于 → C 位全 0（仅 TOP=7）");

    // D8 /3 FCOMP m32：比较后弹栈一次（TOP 7 → 0）。
    let (c, s) = run_x87_mem_arith(&[0xd8, 0x1f], one, &m32_two);
    halted(&s, "D8 FCOMP m32");
    assert_eq!(c.x87_sw, 0x0100, "FCOMP m32 → C0 且弹栈（TOP=0）");
    assert_eq!(c.x87_top, 0, "FCOMP 弹栈一次");

    // DC /2、/3：m64 形态同样语义。
    let (c, s) = run_x87_mem_arith(&[0xdc, 0x17], one, &m64_two);
    halted(&s, "DC FCOM m64");
    assert_eq!(c.x87_sw, 0x3900, "FCOM m64 小于 → C0");
    let (c, s) = run_x87_mem_arith(&[0xdc, 0x1f], one, &m64_two);
    halted(&s, "DC FCOMP m64");
    assert_eq!(c.x87_sw, 0x0100, "FCOMP m64 小于 → C0 且弹栈");
    assert_eq!(c.x87_top, 0, "FCOMP m64 弹栈一次");

    // 寄存器形态：run_x87_pair(a,b) 压入 ST1=a、ST0=b（TOP=6，状态字基值 0x3000）。
    let (c, s) = run_x87_pair(&[0xd8, 0xd1], two, one);
    halted(&s, "D8 FCOM ST0,ST1");
    assert_eq!(c.x87_sw, 0x3100, "FCOM ST0=1.0 < ST1=2.0 → C0，TOP 不变");
    assert_eq!(c.x87_top, 6, "FCOM ST(i) 不弹栈");
    let (c, s) = run_x87_pair(&[0xd8, 0xd9], two, one);
    halted(&s, "D8 FCOMP ST0,ST1");
    assert_eq!(c.x87_sw, 0x3900, "FCOMP ST(i) → C0 且弹栈（TOP=7）");
    assert_eq!(x87_top(&c), two, "弹栈后 ST0 为原 ST1");
    let (c, s) = run_x87_pair(&[0xdc, 0xd1], two, one);
    halted(&s, "DC FCOM ST0,ST1");
    assert_eq!(c.x87_sw, 0x3100, "DC FCOM 与 D8 同语义");
    let (c, s) = run_x87_pair(&[0xdc, 0xd9], two, one);
    halted(&s, "DC FCOMP ST0,ST1");
    assert_eq!(c.x87_sw, 0x3900, "DC FCOMP 弹栈");
    let (c, s) = run_x87_pair(&[0xdd, 0xe1], two, one);
    halted(&s, "DD FUCOM ST0,ST1");
    assert_eq!(c.x87_sw, 0x3100, "FUCOM 小于 → C0");
    let (c, s) = run_x87_pair(&[0xdd, 0xe9], two, one);
    halted(&s, "DD FUCOMP ST0,ST1");
    assert_eq!(c.x87_sw, 0x3900, "FUCOMP 小于 → C0 且弹栈");
    assert_eq!(x87_top(&c), two, "FUCOMP 弹栈后 ST0 为原 ST1");

    // 双弹栈：FCOMPP / FUCOMPP 弹两次（TOP 6 → 0）。
    let (c, s) = run_x87_pair(&[0xde, 0xd9], two, one);
    halted(&s, "DE FCOMPP");
    assert_eq!(c.x87_top, 0, "FCOMPP 弹栈两次");
    assert_eq!(c.x87_sw, 0x0100, "FCOMPP 1.0<2.0 → C0");
    let (c, s) = run_x87_pair(&[0xda, 0xe9], two, one);
    halted(&s, "DA FUCOMPP");
    assert_eq!(c.x87_top, 0, "FUCOMPP 弹栈两次");
    assert_eq!(c.x87_sw, 0x0100, "FUCOMPP 小于 → C0");

    // NaN：FCOM 对 QNaN 置 IE，FUCOM 静默（无序 = C3|C2|C0）。
    let (c, s) = run_x87_pair(&[0xd8, 0xd1], one, qnan);
    halted(&s, "FCOM QNaN");
    assert_eq!(c.x87_sw, 0x7501, "FCOM QNaN → 无序 + IE");
    let (c, s) = run_x87_pair(&[0xdd, 0xe1], one, qnan);
    halted(&s, "FUCOM QNaN");
    assert_eq!(c.x87_sw, 0x7500, "FUCOM QNaN → 无序且静默");
}

#[test]
fn x87_ftst_fxam_and_comi_family() {
    let one = x87_val(0x3fff, 0x8000_0000_0000_0000);
    let two = x87_val(0x4000, 0x8000_0000_0000_0000);
    let pos_half = x87_val(0x3fff, 0xc000_0000_0000_0000);
    let neg_half = pos_half | (1u128 << 79);
    let zero = 0u128;
    let inf = x87_val(0x7fff, 0x8000_0000_0000_0000);
    let qnan = x87_val(0x7fff, 0xc000_0000_0000_0001);
    let snan = x87_val(0x7fff, 0x8000_0000_0000_0001);
    let denorm = x87_val(0, 1);
    let unnorm = x87_val(7, 0x4000_0000_0000_0000);

    // FTST（D9 E4）：ST0 与 +0.0 比较，重写 C 位（C1=0）。
    for (v, want, name) in [
        (pos_half, 0x3800u16, "FTST 1.5>0 → C 位全 0"),
        (neg_half, 0x3900, "FTST -1.5<0 → C0"),
        (zero, 0x7800, "FTST 0=0 → C3"),
        (qnan, 0x7d01, "FTST QNaN → 无序 + IE"),
    ] {
        let (c, _, s) = run_x87_mem_op(&[0xd9, 0xe4], v);
        halted(&s, name);
        assert_eq!(c.x87_sw, want, "{name}");
        assert_eq!(x87_top(&c), v, "FTST 不改 ST0");
    }
    // 空栈 FTST → Fault 且 IE|SF。
    let (c, _, s) = run(&[0xd9, 0xe4, 0xf4]);
    assert!(matches!(s, Step::Fault(_)), "空栈 FTST 应 Fault");
    assert_eq!(c.x87_sw & 0x41, 0x41, "空栈 FTST 置 IE|SF");

    // FXAM（D9 E5）：分类编码 + C1=符号。
    for (v, want, name) in [
        (pos_half, 0x3c00u16, "FXAM 正规正 → C2"),
        (neg_half, 0x3e00, "FXAM 正规负 → C2|C1"),
        (zero, 0x7800, "FXAM 零 → C3"),
        (inf, 0x3d00, "FXAM 无穷 → C2|C0"),
        (qnan, 0x3900, "FXAM QNaN → C0"),
        (snan, 0x3900, "FXAM SNaN → C0"),
        (denorm, 0x7c00, "FXAM 次正规 → C3|C2"),
        (unnorm, 0x3800, "FXAM unnormal → 全 0"),
    ] {
        let (c, _, s) = run_x87_mem_op(&[0xd9, 0xe5], v);
        halted(&s, name);
        assert_eq!(c.x87_sw, want, "{name}");
        assert_eq!(x87_top(&c), v, "FXAM 不改 ST0");
    }
    // FXAM 空栈合法：编码 0101（C3|C0），不 Fault、不置 IE。
    let (c, _, s) = run_with(&[0xdb, 0xe3, 0xd9, 0xe5, 0xf4], |_, _| {});
    halted(&s, "FXAM 空栈合法");
    assert_eq!(c.x87_sw, 0x4100, "空栈 FXAM → C3|C0，且不置 IE");

    // FCOMI/FUCOMI：写 EFLAGS 的 CF/PF/ZF，不改 x87 C 位、不弹栈。
    for (op, a, b, want_flags, want_sw, name) in [
        (
            &[0xdb, 0xf1][..],
            two,
            one,
            0x01u64,
            0x3000u16,
            "FCOMI 小于 → CF",
        ),
        (&[0xdb, 0xf1][..], one, one, 0x40, 0x3000, "FCOMI 等于 → ZF"),
        (
            &[0xdb, 0xf1][..],
            one,
            two,
            0x00,
            0x3000,
            "FCOMI 大于 → 全 0",
        ),
        (
            &[0xdb, 0xe9][..],
            two,
            one,
            0x01,
            0x3000,
            "FUCOMI 小于 → CF",
        ),
        (
            &[0xdb, 0xf1][..],
            one,
            qnan,
            0x45,
            0x3001,
            "FCOMI QNaN → CF|PF|ZF + IE",
        ),
        (
            &[0xdb, 0xe9][..],
            one,
            qnan,
            0x45,
            0x3000,
            "FUCOMI QNaN → CF|PF|ZF 静默",
        ),
        (
            &[0xdb, 0xe9][..],
            one,
            snan,
            0x45,
            0x3001,
            "FUCOMI SNaN → CF|PF|ZF + IE",
        ),
        (
            &[0xdb, 0xf1][..],
            one,
            denorm,
            0x01,
            0x3002,
            "FCOMI 次正规 → CF + DE",
        ),
    ] {
        let (c, s) = run_x87_pair(op, a, b);
        halted(&s, name);
        assert_eq!(c.flags & 0x45, want_flags, "{name}: EFLAGS CF/PF/ZF 应匹配");
        assert_eq!(c.x87_sw, want_sw, "{name}: 状态字（不改 C 位）");
        assert_eq!(c.x87_top, 6, "{name}: 不弹栈");
    }
    // FCOMIP/FUCOMIP：同 COMI 语义但弹栈一次。
    let (c, s) = run_x87_pair(&[0xdf, 0xf1], two, one);
    halted(&s, "FCOMIP");
    assert_eq!(c.flags & 0x45, 0x01, "FCOMIP 小于 → CF");
    assert_eq!(c.x87_top, 7, "FCOMIP 弹栈一次");
    assert_eq!(c.x87_sw, 0x3800, "FCOMIP 状态字只剩 TOP");
    let (c, s) = run_x87_pair(&[0xdf, 0xe9], one, one);
    halted(&s, "FUCOMIP");
    assert_eq!(c.flags & 0x45, 0x40, "FUCOMIP 相等 → ZF");
    assert_eq!(c.x87_top, 7, "FUCOMIP 弹栈一次");
}

#[test]
fn x87_fcmov_conditions_and_empty_stack_fault() {
    let one = x87_val(0x3fff, 0x8000_0000_0000_0000);
    let two = x87_val(0x4000, 0x8000_0000_0000_0000);

    let run_fcmov = |op: [u8; 2], flags: u64| -> (Cpu, Step) {
        let code = [
            0xdb, 0xe3, // FINIT
            0xdb, 0x2f, // FLD m80 [rdi] = two → ST(1)
            0xdb, 0x2e, // FLD m80 [rsi] = one → ST(0)
            op[0], op[1], 0xf4,
        ];
        let (c, _, s) = run_with(&code, move |c_, m_| {
            c_.regs[RDI] = 0x9100;
            c_.regs[RSI] = 0x9000;
            m_.write(0x9100, &two.to_le_bytes()[..10]).unwrap();
            m_.write(0x9000, &one.to_le_bytes()[..10]).unwrap();
            c_.flags = flags;
        });
        (c, s)
    };
    // CF=0x1、PF=0x4、ZF=0x40。
    for (op, flags, want, name) in [
        ([0xda, 0xc1], 0x01u64, two, "FCMOVB CF=1 取 ST1"),
        ([0xda, 0xc1], 0x00, one, "FCMOVB CF=0 不动"),
        ([0xda, 0xc9], 0x40, two, "FCMOVE ZF=1 取 ST1"),
        ([0xda, 0xc9], 0x00, one, "FCMOVE ZF=0 不动"),
        ([0xda, 0xd1], 0x01, two, "FCMOVBE CF=1 取 ST1"),
        ([0xda, 0xd1], 0x40, two, "FCMOVBE ZF=1 取 ST1"),
        ([0xda, 0xd1], 0x00, one, "FCMOVBE CF=ZF=0 不动"),
        ([0xda, 0xd9], 0x04, two, "FCMOVU PF=1 取 ST1"),
        ([0xda, 0xd9], 0x00, one, "FCMOVU PF=0 不动"),
        ([0xdb, 0xc1], 0x00, two, "FCMOVNB CF=0 取 ST1"),
        ([0xdb, 0xc1], 0x01, one, "FCMOVNB CF=1 不动"),
        ([0xdb, 0xc9], 0x00, two, "FCMOVNE ZF=0 取 ST1"),
        ([0xdb, 0xc9], 0x40, one, "FCMOVNE ZF=1 不动"),
        ([0xdb, 0xd1], 0x00, two, "FCMOVNBE CF=ZF=0 取 ST1"),
        ([0xdb, 0xd1], 0x01, one, "FCMOVNBE CF=1 不动"),
        ([0xdb, 0xd1], 0x40, one, "FCMOVNBE ZF=1 不动"),
        ([0xdb, 0xd9], 0x00, two, "FCMOVNU PF=0 取 ST1"),
        ([0xdb, 0xd9], 0x04, one, "FCMOVNU PF=1 不动"),
    ] {
        let (c, s) = run_fcmov(op, flags);
        halted(&s, name);
        assert_eq!(x87_top(&c), want, "{name}");
        assert_eq!(c.x87_top, 6, "{name}: 弹栈指针不动");
        assert_eq!(c.x87_sw, 0x3000, "{name}: 不改状态字（C1 保持 0）");
    }

    // 空 ST(i)：无论条件真伪都 Fault + IE|SF（真机探针；fail-closed）。
    for flags in [0x01u64, 0x00] {
        let code = [
            0xdb, 0xe3, // FINIT
            0xdb, 0x2e, // FLD m80 [rsi] = one → 只占 1 槽，ST(1) 空
            0xda, 0xc1, // FCMOVB ST0,ST1
            0xf4,
        ];
        let (c, _, s) = run_with(&code, move |c_, m_| {
            c_.regs[RDI] = 0x9100;
            c_.regs[RSI] = 0x9000;
            m_.write(0x9000, &one.to_le_bytes()[..10]).unwrap();
            c_.flags = flags;
        });
        assert!(matches!(s, Step::Fault(_)), "FCMOV 读空 ST(1) 应 Fault");
        assert_eq!(c.x87_sw & 0x41, 0x41, "空栈 FCMOV 置 IE|SF");
    }
}

#[test]
fn x87_fild_fist_fisttp_memory_forms() {
    let one = x87_val(0x3fff, 0x8000_0000_0000_0000);
    let two = x87_val(0x4000, 0x8000_0000_0000_0000);
    let one_half = x87_val(0x3fff, 0xc000_0000_0000_0000);

    // FILD m16（DF /0）：-1 精确；清 C1（预置 C1 必须被清）。
    let (c, _, s) = run_with(&[0xdf, 0x07, 0xf4], |c_, m_| {
        c_.regs[RDI] = 0x9100;
        c_.x87_sw = 0x0200;
        m_.write(0x9100, &(-1i16).to_le_bytes()).unwrap();
    });
    halted(&s, "DF FILD m16");
    assert_eq!(x87_top(&c), one | (1u128 << 79), "FILD m16 -1 精确 80 位");
    assert_eq!(c.x87_sw, 0x3800, "FILD 只清 C1，压栈后 TOP=7");

    // FILD m32（DB /0）：42 = 0x2A → exp 0x4004、尾数 0xA8<<56。
    let (c, _, s) = run_with(&[0xdb, 0x07, 0xf4], |c_, m_| {
        c_.regs[RDI] = 0x9100;
        c_.x87_sw = 0x0200;
        m_.write(0x9100, &42i32.to_le_bytes()).unwrap();
    });
    halted(&s, "DB FILD m32");
    assert_eq!(
        x87_top(&c),
        x87_val(0x4004, 0xa800_0000_0000_0000),
        "FILD m32 42"
    );
    assert_eq!(c.x87_sw, 0x3800, "FILD m32 清 C1");

    // FILD m64（DF /5）：-5 = -(1.25 × 2^2)。
    let (c, _, s) = run_with(&[0xdf, 0x2f, 0xf4], |c_, m_| {
        c_.regs[RDI] = 0x9100;
        c_.x87_sw = 0x0200;
        m_.write(0x9100, &(-5i64).to_le_bytes()).unwrap();
    });
    halted(&s, "DF FILD m64");
    assert_eq!(
        x87_top(&c),
        x87_val(0x4001, 0xa000_0000_0000_0000) | (1u128 << 79),
        "FILD m64 -5"
    );
    assert_eq!(c.x87_sw, 0x3800, "FILD m64 清 C1");

    // FIST m32/m16（不弹栈）：2.0 精确无标志；1.5 按 RNE → 2 + PE + C1。
    let (c, m, s) = run_x87_mem_op(&[0xdb, 0x17], two);
    halted(&s, "DB FIST m32 精确");
    let mut b4 = [0u8; 4];
    m.read(0x9100, &mut b4).unwrap();
    assert_eq!(u32::from_le_bytes(b4), 2, "FIST m32 2.0 → 2");
    assert_eq!(c.x87_sw, 0x3800, "FIST 精确：无 PE/C1");
    assert_eq!(c.x87_top, 7, "FIST 不弹栈");

    let (c, m, s) = run_x87_mem_op(&[0xdb, 0x17], one_half);
    halted(&s, "DB FIST m32 1.5");
    m.read(0x9100, &mut b4).unwrap();
    assert_eq!(u32::from_le_bytes(b4), 2, "FIST m32 1.5 RNE → 2");
    assert_eq!(c.x87_sw, 0x3a20, "FIST 不精确向上：PE|C1（TOP=7）");

    let (c, m, s) = run_x87_mem_op(&[0xdf, 0x17], one_half);
    halted(&s, "DF FIST m16 1.5");
    let mut b2 = [0u8; 2];
    m.read(0x9100, &mut b2).unwrap();
    assert_eq!(u16::from_le_bytes(b2), 2, "FIST m16 1.5 → 2");
    assert_eq!(c.x87_sw, 0x3a20, "FIST m16 同 FIST m32 标志");

    // FISTP（弹栈）：m32 / m16 / m64。
    for (op, name) in [
        (&[0xdb, 0x1f][..], "DB FISTP m32"),
        (&[0xdf, 0x1f][..], "DF FISTP m16"),
        (&[0xdf, 0x3f][..], "DF FISTP m64"),
    ] {
        let (c, m, s) = run_x87_mem_op(op, one_half);
        halted(&s, name);
        let mut b = [0u8; 8];
        let n = match (op[0], op[1]) {
            (0xdb, _) => 4,
            (0xdf, 0x1f) => 2,
            _ => 8,
        };
        m.read(0x9100, &mut b[..n]).unwrap();
        assert_eq!(&b[..n], &2u64.to_le_bytes()[..n], "{name}: 1.5 RNE → 2");
        assert_eq!(c.x87_sw, 0x0220, "{name}: 弹栈 + PE|C1");
        assert_eq!(c.x87_top, 0, "{name}: 弹栈一次");
    }

    // FISTTP（恒向零、忽略 RC、弹栈）：m32 / m16 / m64，1.5 → 1 + PE，C1=0。
    for (op, name) in [
        (&[0xdb, 0x0f][..], "DB FISTTP m32"),
        (&[0xdf, 0x0f][..], "DF FISTTP m16"),
        (&[0xdd, 0x0f][..], "DD FISTTP m64"),
    ] {
        let (c, m, s) = run_x87_mem_op(op, one_half);
        halted(&s, name);
        let n = if op[0] == 0xdb {
            4
        } else if op[0] == 0xdf {
            2
        } else {
            8
        };
        let mut b = [0u8; 8];
        m.read(0x9100, &mut b[..n]).unwrap();
        assert_eq!(
            &b[..n],
            &1u64.to_le_bytes()[..n],
            "{name}: 1.5 向零截断 → 1"
        );
        assert_eq!(c.x87_sw, 0x0020, "{name}: PE，C1=0，弹栈后 TOP=0");
        assert_eq!(c.x87_top, 0, "{name}: 弹栈一次");
    }

    // FIST 越界（舍入后判定）：2^40 → 整数 indefinite + IE，不置 PE、C1=0。
    let big = x87_val(0x4027, 0x8000_0000_0000_0000); // 2^40
    let (c, m, s) = run_x87_mem_op(&[0xdb, 0x17], big);
    halted(&s, "DB FIST m32 越界");
    let mut b4 = [0u8; 4];
    m.read(0x9100, &mut b4).unwrap();
    assert_eq!(
        u32::from_le_bytes(b4),
        0x8000_0000,
        "FIST m32 越界 → indefinite"
    );
    assert_eq!(c.x87_sw, 0x3801, "越界：仅 IE（不置 PE，C1=0）");

    // RC 集成：1.5 在不同控制字下的 FIST m32。
    let (c, m, s) = run_x87_mem_op_cw(&[0xdb, 0x17], one_half, 0x077f);
    halted(&s, "FIST RC=01 向 −∞");
    let mut b4 = [0u8; 4];
    m.read(0x9100, &mut b4).unwrap();
    assert_eq!(u32::from_le_bytes(b4), 1, "RC=01 1.5 → 1");
    assert_eq!(c.x87_sw, 0x3820, "RC=01：PE，C1=0");
    let (c, m, s) = run_x87_mem_op_cw(&[0xdb, 0x17], one_half, 0x0b7f);
    halted(&s, "FIST RC=10 向 +∞");
    m.read(0x9100, &mut b4).unwrap();
    assert_eq!(u32::from_le_bytes(b4), 2, "RC=10 1.5 → 2");
    assert_eq!(c.x87_sw, 0x3a20, "RC=10：PE|C1");
    let (c, m, s) = run_x87_mem_op_cw(&[0xdb, 0x17], one_half, 0x0f7f);
    halted(&s, "FIST RC=11 向零");
    m.read(0x9100, &mut b4).unwrap();
    assert_eq!(u32::from_le_bytes(b4), 1, "RC=11 1.5 → 1");
    assert_eq!(c.x87_sw, 0x3820, "RC=11：PE，C1=0");
}

#[test]
fn x87_unsupported_forms_register_high_byte_opcode_and_clean_run_stays_empty() {
    // 干净运行：只含已支持形态，不得往 unsupported_opcodes 写入任何条目。
    let (c, _, s) = run_with(&[0xdb, 0xe3, 0xd9, 0x07, 0xdf, 0xe0, 0xf4], |c_, m_| {
        c_.regs[RDI] = 0x9100;
        m_.write(0x9100, &1.5f32.to_le_bytes()).unwrap();
    });
    halted(&s, "x87 已支持形态");
    assert!(
        c.unsupported_opcodes.is_empty(),
        "已实现的 x87 形态不得进报表: {:?}",
        c.unsupported_opcodes
    );

    // 未实现形态：Fault，并以 (op as u16)<<8 | ModRM 精确登记。
    for (bytes, key, label) in [
        (vec![0xd9u8, 0xe0], 0xd9e0u16, "D9 /4 mod3 FCHS"),
        (vec![0xd9, 0xe8], 0xd9e8, "D9 /5 mod3 FLD1"),
        (vec![0xdb, 0xe2], 0xdbe2, "DB FNCLEX"),
        (vec![0xdb, 0x36], 0xdb36, "DB /6 m32 未实现形态"),
        (vec![0xde, 0x07], 0xde07, "DE /0 m16 FIADD"),
        (vec![0xdf, 0xc1], 0xdfc1, "DF /0 mod3 未实现形态"),
    ] {
        let mut code = bytes.clone();
        code.push(0xf4);
        let (c, _, s) = run(&code);
        assert!(matches!(s, Step::Fault(_)), "{label} 应 Fault");
        assert_eq!(
            c.unsupported_opcodes.iter().copied().collect::<Vec<_>>(),
            vec![key],
            "{label} 的登记编码应为 (op<<8)|ModRM = {key:#06x}"
        );
    }
}

#[test]
fn x87_empty_and_full_stack_fault_fail_closed() {
    // 空栈 FSTP m80：Fault 并置 IE|SF（#IS 未建模 → fail-closed，不静默继续）。
    let (c, _, s) = run_with(&[0xdb, 0x3f, 0xf4], |c_, _| c_.regs[RDI] = 0x9100);
    assert!(matches!(s, Step::Fault(_)), "空栈 FSTP m80 应 Fault");
    assert_eq!(c.x87_sw & 0x41, 0x41, "空栈读取置 IE|SF");

    // 空栈 FLD ST(0) / FXCH ST(1) / FSTP ST(1) 同样 Fault。
    for bytes in [vec![0xd9u8, 0xc0], vec![0xd9, 0xc9], vec![0xdd, 0xd9]] {
        let mut code = bytes.clone();
        code.push(0xf4);
        let (_, _, s) = run(&code);
        assert!(matches!(s, Step::Fault(_)), "{bytes:02x?} 在空栈上应 Fault");
    }

    // 连续 8 次 FLD 填满 8 槽后，第 9 次压栈 → 栈溢出 Fault 并置 IE|SF。
    let mut code = vec![0xdb, 0xe3]; // FINIT
    for _ in 0..9 {
        code.extend_from_slice(&[0xd9, 0x07]); // FLD m32 [rdi]
    }
    code.push(0xf4);
    let (c, _, s) = run_with(&code, |c_, m_| {
        c_.regs[RDI] = 0x9100;
        m_.write(0x9100, &1.5f32.to_le_bytes()).unwrap();
    });
    assert!(matches!(s, Step::Fault(_)), "第 9 次 FLD 应栈溢出 Fault");
    assert_eq!(c.x87_sw & 0x41, 0x41, "栈溢出置 IE|SF");
    assert_eq!(c.x87_top, 0, "溢出前 8 槽已压满，TOP 环绕到 0");
}

#[test]
fn vex_0f38_0f3a_perm_ext_semantic_anchors() {
    // 0.64.0：VEX 0F38/0F3A 浮点洗牌/广播/混合/测试的语义锚点（完整 448 行见 FVECT9）。
    // 1) VPERMILPS ymm0, ymm1, 0x1B：每半 lane0←3, lane1←2, lane2←1, lane3←0。
    let src: u128 = (0x1003u128 << 96) | (0x1002u128 << 64) | (0x1001u128 << 32) | 0x1000u128;
    let hi: u128 = (0x1007u128 << 96) | (0x1006u128 << 64) | (0x1005u128 << 32) | 0x1004u128;
    let (c, _, s) = run_with(&[0xC4, 0xE3, 0x7D, 0x04, 0xC1, 0x1B, 0xF4], |c_, _| {
        c_.xmm[1] = src;
        c_.ymm_hi[1] = hi;
    });
    halted(&s, "VPERMILPS ymm imm8");
    let out_lo: u128 = (0x1000u128 << 96) | (0x1001u128 << 64) | (0x1002u128 << 32) | 0x1003u128;
    let out_hi: u128 = (0x1004u128 << 96) | (0x1005u128 << 64) | (0x1006u128 << 32) | 0x1007u128;
    assert_eq!(c.xmm[0], out_lo, "低半 lane0←3,lane1←2,lane2←1,lane3←0");
    assert_eq!(c.ymm_hi[0], out_hi, "高半使用相同 4 个 2-bit 选择子");
    assert!(c.unsupported_opcodes.is_empty());

    // 2) VTESTPS xmm0, xmm1：a=+0/负号交替、b 符号位与 a 不交 → CF=1,ZF=1；不写目的。
    let (c, _, s) = run_with(&[0xC4, 0xE2, 0x79, 0x0E, 0xC1, 0xF4], |c_, _| {
        c_.xmm[0] = 0x8000_0000u128; // lane0 负
        c_.xmm[1] = 0x0000_0001u128; // lane0 正且非零 → (~a)&b 符号位=0，a&b 符号位=0
        c_.flags = 0x44; // ZF|PF 初值，应被清理
    });
    halted(&s, "VTESTPS xmm");
    assert_eq!(c.xmm[0], 0x8000_0000u128, "VTEST 不写目的");
    assert_eq!(c.flags & (CF | ZF | PF | AF | SF | OF), CF | ZF);

    // 3) VBROADCASTSS ymm0, [rdi]：4 字节内存源复制到 8 个 32 位 lane。
    let (c, _, s) = run_with(&[0xC4, 0xE2, 0x7D, 0x18, 0x07, 0xF4], |_, m_| {
        m_.write(0x9100, &0xDEAD_BEEFu32.to_le_bytes()).unwrap();
    });
    halted(&s, "VBROADCASTSS ymm");
    assert_eq!(c.xmm[0], 0xdead_beef_dead_beef_dead_beef_dead_beef);
    assert_eq!(c.ymm_hi[0], c.xmm[0]);

    // 4) VEXTRACTF128 [rdi], ymm1, 1：取源高 128，写 16 字节内存。
    let (_, m, s) = run_with(&[0xC4, 0xE3, 0x7D, 0x19, 0x0F, 0x01, 0xF4], |c_, _| {
        c_.xmm[1] = 0x1111_1111_1111_1111_1111_1111_1111_1111;
        c_.ymm_hi[1] = 0x2222_2222_2222_2222_2222_2222_2222_2222;
    });
    halted(&s, "VEXTRACTF128 mem");
    let mut buf = [0u8; 16];
    m.read(0x9100, &mut buf).unwrap();
    assert_eq!(
        u128::from_le_bytes(buf),
        0x2222_2222_2222_2222_2222_2222_2222_2222
    );

    // 5) VPERM2F128 ymm0, ymm1, ymm2, 0x08：lo 清零、hi 取 vvvv.lo。
    let (c, _, s) = run_with(&[0xC4, 0xE3, 0x75, 0x06, 0xC1, 0x08, 0xF4], |c_, _| {
        c_.xmm[1] = 0xAAAA_AAAA_AAAA_AAAA_AAAA_AAAA_AAAA_AAAA;
        c_.xmm[2] = 0x5555_5555_5555_5555_5555_5555_5555_5555;
    });
    halted(&s, "VPERM2F128");
    assert_eq!(c.xmm[0], 0);
    assert_eq!(c.ymm_hi[0], 0xAAAA_AAAA_AAAA_AAAA_AAAA_AAAA_AAAA_AAAA);
}

#[test]
fn vex_0f38_0f3a_perm_ext_unsupported_forms_are_reported() {
    for (code, label) in [
        (vec![0xC4, 0xE2, 0x71, 0x0E, 0xE1, 0xF4], "VTESTPS vvvv!=0"),
        (
            vec![0xC4, 0xE3, 0x75, 0x19, 0xC8, 0x00, 0xF4],
            "VEXTRACTF128 vvvv!=0",
        ),
        (
            vec![0xC4, 0xE2, 0x79, 0x2B, 0xC1, 0x00, 0xF4],
            "0F38 2B 未实现 L=0",
        ),
        (vec![0xC4, 0xE2, 0x79, 0x19, 0x07, 0xF4], "VBROADCASTSD L=0"),
        (
            vec![0xC4, 0xE2, 0x7D, 0x18, 0xC0, 0xF4],
            "VBROADCASTSS ymm reg",
        ),
        (
            vec![0xC4, 0xE3, 0x7E, 0x04, 0xC1, 0x00, 0xF4],
            "VPERMILPS W=1",
        ),
        (
            vec![0xC4, 0xE3, 0x7A, 0x04, 0xC1, 0x00, 0xF4],
            "VPERMILPS pp=F3",
        ),
    ] {
        let (c, _, s) = run(&code);
        assert!(matches!(s, Step::Fault(_)), "{label} 必须 Fault");
        assert!(
            !c.unsupported_opcodes.is_empty(),
            "{label} 必须进 unsupported_opcodes 报表"
        );
    }
}

#[test]
fn vex_avx2_int_perm_semantic_anchors() {
    // 0.65.0：AVX2 整数洗牌/广播/混合语义锚点（完整 552 行见 FVECT10）。
    // 1) VPERMD ymm0, ymm1, ymm2：data=rm（全 256 位 8 选 1），idx=vvvv。
    let idx: u128 = (0x0000_0007u128 << 96) | 0x0000_0001u128;
    let (c, _, s) = run_with(&[0xC4, 0xE2, 0x75, 0x36, 0xC2, 0xF4], |c_, _| {
        c_.xmm[1] = idx;
        c_.xmm[2] = (0x23u128 << 96) | (0x22u128 << 64) | (0x21u128 << 32) | 0x20u128;
        c_.ymm_hi[2] = (0x27u128 << 96) | (0x26u128 << 64) | (0x25u128 << 32) | 0x24u128;
    });
    halted(&s, "VPERMD");
    // idx 低半 dword0=1、dword1=0、dword2=0、dword3=7；高半全 0。
    assert_eq!(
        c.xmm[0],
        (0x27u128 << 96) | (0x20u128 << 64) | (0x20u128 << 32) | 0x21u128
    );
    assert_eq!(c.ymm_hi[0], 0x0000_0020_0000_0020_0000_0020_0000_0020u128);
    assert!(c.unsupported_opcodes.is_empty());

    // 2) VPERMQ ymm0, ymm2, 0x1B：低半 q0←3,q1←2；高半 q0←1,q1←0。
    let (c, _, s) = run_with(&[0xC4, 0xE3, 0xFD, 0x00, 0xC2, 0x1B, 0xF4], |c_, _| {
        c_.xmm[2] = (0x21u128 << 64) | 0x20u128;
        c_.ymm_hi[2] = (0x23u128 << 64) | 0x22u128;
    });
    halted(&s, "VPERMQ");
    assert_eq!(c.xmm[0], (0x22u128 << 64) | 0x23u128);
    assert_eq!(c.ymm_hi[0], (0x20u128 << 64) | 0x21u128);

    // 3) VPERM2I128 ymm0, ymm1, ymm2, 0x08：lo 清零，hi 取 vvvv.lo。
    let (c, _, s) = run_with(&[0xC4, 0xE3, 0x75, 0x46, 0xC2, 0x08, 0xF4], |c_, _| {
        c_.xmm[1] = 0xAAAA_AAAA_AAAA_AAAA_AAAA_AAAA_AAAA_AAAA;
        c_.xmm[2] = 0x5555_5555_5555_5555_5555_5555_5555_5555;
    });
    halted(&s, "VPERM2I128");
    assert_eq!(c.xmm[0], 0);
    assert_eq!(c.ymm_hi[0], 0xAAAA_AAAA_AAAA_AAAA_AAAA_AAAA_AAAA_AAAA);

    // 4) VPBLENDD ymm0, ymm1, ymm2, 0x0F：低半全取 rm，高半全取 vvvv。
    let (c, _, s) = run_with(&[0xC4, 0xE3, 0x75, 0x02, 0xC2, 0x0F, 0xF4], |c_, _| {
        c_.xmm[1] = 0x1111;
        c_.ymm_hi[1] = 0x3333;
        c_.xmm[2] = 0x2222;
        c_.ymm_hi[2] = 0x4444;
    });
    halted(&s, "VPBLENDD");
    assert_eq!(c.xmm[0], 0x2222);
    assert_eq!(c.ymm_hi[0], 0x3333);

    // 5) VPBROADCASTD ymm0, [rdi]：4 字节内存源复制到 8 个 dword。
    let (c, _, s) = run_with(&[0xC4, 0xE2, 0x7D, 0x58, 0x07, 0xF4], |_, m_| {
        m_.write(0x9100, &0xDEAD_BEEFu32.to_le_bytes()).unwrap();
    });
    halted(&s, "VPBROADCASTD");
    assert_eq!(c.xmm[0], 0xdead_beef_dead_beef_dead_beef_dead_beef);
    assert_eq!(c.ymm_hi[0], c.xmm[0]);

    // 6) VBROADCASTI128 ymm0, [rdi]：16 字节内存源复制到两个 128 位半。
    let src128: u128 = 0x1122_3344_5566_7788_99AA_BBCC_DDEE_FF00;
    let (c, _, s) = run_with(&[0xC4, 0xE2, 0x7D, 0x5A, 0x07, 0xF4], |_, m_| {
        m_.write(0x9100, &src128.to_le_bytes()).unwrap();
    });
    halted(&s, "VBROADCASTI128");
    assert_eq!(c.xmm[0], src128);
    assert_eq!(c.ymm_hi[0], src128);
}

#[test]
fn vex_avx2_int_perm_unsupported_forms_are_reported() {
    for (code, label) in [
        (vec![0xC4, 0xE2, 0x71, 0x36, 0xC2, 0xF4], "VPERMD L=0"),
        (
            vec![0xC4, 0xE3, 0xF5, 0x00, 0xC2, 0x1B, 0xF4],
            "VPERMQ vvvv!=0",
        ),
        (
            vec![0xC4, 0xE3, 0x71, 0x46, 0xC2, 0x21, 0xF4],
            "VPERM2I128 L=0",
        ),
        (
            vec![0xC4, 0xE3, 0xF5, 0x02, 0xC2, 0x5A, 0xF4],
            "VPBLENDD W=1",
        ),
        (
            vec![0xC4, 0xE2, 0x75, 0x78, 0xC2, 0xF4],
            "VPBROADCASTB vvvv!=0",
        ),
        (vec![0xC4, 0xE2, 0xFD, 0x58, 0xC2, 0xF4], "VPBROADCASTD W=1"),
        (
            vec![0xC4, 0xE2, 0x7D, 0x5A, 0xC2, 0xF4],
            "VBROADCASTI128 reg",
        ),
        (
            vec![0xC4, 0xE2, 0x79, 0x5A, 0x07, 0xF4],
            "VBROADCASTI128 L=0",
        ),
    ] {
        let (c, _, s) = run(&code);
        assert!(matches!(s, Step::Fault(_)), "{label} 必须 Fault");
        assert!(
            !c.unsupported_opcodes.is_empty(),
            "{label} 必须进 unsupported_opcodes 报表"
        );
    }
}

#[test]
fn vex_avx2_varshift_semantic_anchors() {
    // 0.66.0：AVX2 变量移位语义锚点（完整 480 行见 FVECT11 / ADR 0066）。
    let dword = |v: [u32; 4]| -> u128 {
        (v[0] as u128) | ((v[1] as u128) << 32) | ((v[2] as u128) << 64) | ((v[3] as u128) << 96)
    };
    // 1) VPSLLVD ymm0, ymm1, ymm2（c4 e2 75 47 c2）：count>=32 饱和为 0。
    let (c, _, s) = run_with(&[0xC4, 0xE2, 0x75, 0x47, 0xC2, 0xF4], |c_, _| {
        c_.xmm[1] = dword([1, 0x8000_0000, 0x1234_5678, 0xFFFF_FFFF]);
        c_.ymm_hi[1] = u128::MAX;
        c_.xmm[2] = dword([3, 1, 32, 33]);
    });
    halted(&s, "VPSLLVD");
    assert_eq!(c.xmm[0], dword([8, 0, 0, 0]));
    assert_eq!(c.ymm_hi[0], u128::MAX);
    assert!(c.unsupported_opcodes.is_empty());

    // 2) VPSLLVQ ymm0, ymm1, ymm2（c4 e2 f5 47 c2）：64 位 lane，count>=64 饱和为 0。
    let (c, _, s) = run_with(&[0xC4, 0xE2, 0xF5, 0x47, 0xC2, 0xF4], |c_, _| {
        c_.xmm[1] = 1u128 | (0x8000_0000_0000_0000u128 << 64);
        c_.xmm[2] = 63u128 | (64u128 << 64);
    });
    halted(&s, "VPSLLVQ");
    assert_eq!(c.xmm[0], 0x8000_0000_0000_0000u128);
    assert_eq!(c.ymm_hi[0], 0);

    // 3) VPSRLVD ymm0, ymm1, ymm2（c4 e2 75 45 c2）。
    let (c, _, s) = run_with(&[0xC4, 0xE2, 0x75, 0x45, 0xC2, 0xF4], |c_, _| {
        c_.xmm[1] = dword([0x8000_0000, 0xFFFF_FFFF, 0x1234_5678, 1]);
        c_.xmm[2] = dword([31, 32, 4, 33]);
    });
    halted(&s, "VPSRLVD");
    assert_eq!(c.xmm[0], dword([1, 0, 0x0123_4567, 0]));

    // 4) VPSRLVQ ymm0, ymm1, ymm2（c4 e2 f5 45 c2）。
    let (c, _, s) = run_with(&[0xC4, 0xE2, 0xF5, 0x45, 0xC2, 0xF4], |c_, _| {
        c_.xmm[1] = 0x8000_0000_0000_0000u128 | (u128::MAX << 64);
        c_.xmm[2] = 63u128 | (64u128 << 64);
    });
    halted(&s, "VPSRLVQ");
    assert_eq!(c.xmm[0], 1);

    // 5) VPSRAVD ymm0, ymm1, ymm2（c4 e2 75 46 c2）：count>=32 等效 31。
    let (c, _, s) = run_with(&[0xC4, 0xE2, 0x75, 0x46, 0xC2, 0xF4], |c_, _| {
        c_.xmm[1] = dword([0x8000_0000, 0x8000_0000, 0x7FFF_FFFF, 0x7FFF_FFFF]);
        c_.xmm[2] = dword([31, 32, 31, 33]);
    });
    halted(&s, "VPSRAVD");
    assert_eq!(c.xmm[0], dword([0xFFFF_FFFF, 0xFFFF_FFFF, 0, 0]));

    // 6) L=0 写 XMM 清 YMM 高半（c4 e2 71 47 c2）。
    let (c, _, s) = run_with(&[0xC4, 0xE2, 0x71, 0x47, 0xC2, 0xF4], |c_, _| {
        c_.xmm[1] = 1;
        c_.ymm_hi[1] = u128::MAX;
        c_.xmm[2] = 4;
    });
    halted(&s, "VPSLLVD xmm");
    assert_eq!(c.xmm[0], 16);
    assert_eq!(c.ymm_hi[0], 0);
}

#[test]
fn vex_avx2_varshift_unsupported_forms_are_reported() {
    for (code, label) in [
        (vec![0xC4, 0xE2, 0xF5, 0x46, 0xC2, 0xF4], "VPSRAVD W=1"),
        (vec![0xC4, 0xE2, 0x74, 0x47, 0xC2, 0xF4], "VPSLLVD pp=none"),
        (vec![0xC4, 0xE2, 0x76, 0x45, 0xC2, 0xF4], "VPSRLVD pp=F2"),
        (vec![0xC4, 0xE2, 0x77, 0x47, 0xC2, 0xF4], "VPSLLVQ pp=F3"),
        (vec![0xC4, 0xE2, 0xF1, 0x46, 0xC2, 0xF4], "VPSRAVD L=0 W=1"),
    ] {
        let (c, _, s) = run(&code);
        assert!(matches!(s, Step::Fault(_)), "{label} 必须 Fault");
        assert!(
            !c.unsupported_opcodes.is_empty(),
            "{label} 必须进 unsupported_opcodes 报表"
        );
    }
}

#[test]
fn vex_avx2_gather_semantic_anchors() {
    // 0.67.0：AVX2 gather 语义锚点（完整 384 行见 FVECT12 / ADR 0067）。
    let dword = |v: [u32; 4]| -> u128 {
        (v[0] as u128) | ((v[1] as u128) << 32) | ((v[2] as u128) << 64) | ((v[3] as u128) << 96)
    };
    let fill = |m: &mut GuestMemory| {
        let data: Vec<u8> = (0..16u32)
            .flat_map(|k| (0x1000u32 + 4 * k).to_le_bytes())
            .collect();
        m.write(0x9000, &data).unwrap();
    };

    // 1) vpgatherdd ymm1, [rsi+ymm2*4], ymm3（c4 e2 65 90 0c 96）：8 个 32 位 lane。
    let (c, m, s) = run_with(&[0xC4, 0xE2, 0x65, 0x90, 0x0C, 0x96, 0xF4], |c_, m_| {
        fill(m_);
        c_.regs[RSI] = 0x9000;
        c_.xmm[2] = dword([0, 1, 2, 3]);
        c_.ymm_hi[2] = dword([4, 5, 6, 7]);
        c_.xmm[3] = dword([0x8000_0000; 4]);
        c_.ymm_hi[3] = dword([0x8000_0000; 4]);
        c_.flags = 0x202;
    });
    halted(&s, "VPGATHERDD ymm");
    assert_eq!(c.xmm[1], dword([0x1000, 0x1004, 0x1008, 0x100C]));
    assert_eq!(c.ymm_hi[1], dword([0x1010, 0x1014, 0x1018, 0x101C]));
    assert_eq!(c.xmm[3], 0);
    assert_eq!(c.ymm_hi[3], 0);
    assert_eq!(c.xmm[2], dword([0, 1, 2, 3]));
    assert_eq!(c.flags, 0x202);
    assert!(c.unsupported_opcodes.is_empty());
    assert_eq!(m.read_u32(0x9000).unwrap(), 0x1000);

    // 2) vpgatherdq ymm1, QWORD [rsi+xmm2*4], ymm3（c4 e2 e5 90 0c 96）：
    //    W=1 时 4 个 64 位数据 lane 仍取第 0..3 个 32 位索引 lane（均在 xmm2 内）。
    let (c, _, s) = run_with(&[0xC4, 0xE2, 0xE5, 0x90, 0x0C, 0x96, 0xF4], |c_, m_| {
        fill(m_);
        c_.regs[RSI] = 0x9000;
        c_.xmm[2] = dword([1, 2, 3, 4]);
        c_.ymm_hi[2] = u128::MAX; // 高 4 个 32 位 lane 不使用
        c_.xmm[3] = u128::MAX;
        c_.ymm_hi[3] = u128::MAX;
    });
    halted(&s, "VPGATHERDQ ymm");
    assert_eq!(
        c.xmm[1],
        ((0x1008u128) << 32) | 0x1004 | (((0x100Cu128) << 32) | 0x1008) << 64
    );
    assert_eq!(
        c.ymm_hi[1],
        ((0x1010u128) << 32) | 0x100C | (((0x1014u128) << 32) | 0x1010) << 64
    );
    assert_eq!(c.ymm_hi[2], u128::MAX);

    // 3) vgatherdps xmm1, [rsi+xmm2*4], xmm3（c4 e2 61 92 0c 96）：
    //    仅 lane0/lane2 启用，禁用 lane 放越界索引且不触发故障，dst 保留、L=0 清高半。
    let dirty = 0xDEAD_BEEF_5A5A_5A5A_5A5A_5A5A_5A5A_5A5A;
    let (c, _, s) = run_with(&[0xC4, 0xE2, 0x61, 0x92, 0x0C, 0x96, 0xF4], |c_, m_| {
        fill(m_);
        c_.regs[RSI] = 0x9000;
        c_.xmm[0] = dirty;
        c_.ymm_hi[0] = dirty;
        c_.xmm[1] = dirty;
        c_.ymm_hi[1] = dirty;
        c_.xmm[2] = dword([0, 0xFFFF_FFFF, 2, 0xFFFF_FFFF]);
        c_.xmm[3] = dword([0x8000_0000, 0, 0x8000_0000, 0]);
        c_.flags = 0x202;
    });
    halted(&s, "VGATHERDPS xmm");
    assert_eq!(c.xmm[1], dword([0x1000, 0x5A5A_5A5A, 0x1008, 0xDEAD_BEEF]));
    assert_eq!(c.ymm_hi[1], 0);
    assert_eq!(c.xmm[3], 0);
    assert_eq!(c.ymm_hi[3], 0);
    assert_eq!(c.flags, 0x202);
}

#[test]
fn vex_avx2_gather_unsupported_forms_are_reported() {
    for (code, label) in [
        (
            vec![0xC4, 0xE2, 0x61, 0x91, 0x0C, 0x96, 0xF4],
            "VPGATHERQD op=0x91",
        ),
        (
            vec![0xC4, 0xE2, 0xE1, 0x91, 0x0C, 0xD6, 0xF4],
            "VPGATHERQQ op=0x91",
        ),
        (
            vec![0xC4, 0xE2, 0x61, 0x93, 0x0C, 0x96, 0xF4],
            "VGATHERQPS op=0x93",
        ),
        (
            vec![0xC4, 0xE2, 0xE5, 0x93, 0x0C, 0xD6, 0xF4],
            "VGATHERQPD op=0x93",
        ),
        (
            vec![0xC4, 0xE2, 0x64, 0x90, 0x0C, 0x96, 0xF4],
            "VPGATHERDD pp=none",
        ),
        (
            vec![0xC4, 0xE2, 0x66, 0x92, 0x0C, 0x96, 0xF4],
            "VGATHERDPS pp=F3",
        ),
        (
            vec![0xC4, 0xE2, 0x65, 0x90, 0xCC, 0xF4],
            "VPGATHERDD 非 VSIB (mod=3)",
        ),
        (
            vec![0xC4, 0xE2, 0x65, 0x90, 0x06, 0xF4],
            "VPGATHERDD 非 VSIB (rm!=4)",
        ),
        (
            vec![0xC4, 0xE2, 0x65, 0x90, 0x0C, 0x06, 0xF4],
            "VPGATHERDD scale=1",
        ),
        (
            vec![0xC4, 0xE2, 0x65, 0x90, 0x0C, 0x46, 0xF4],
            "VPGATHERDD scale=2",
        ),
    ] {
        let (c, _, s) = run(&code);
        assert!(matches!(s, Step::Fault(_)), "{label} 必须 Fault");
        assert!(
            !c.unsupported_opcodes.is_empty(),
            "{label} 必须进 unsupported_opcodes 报表"
        );
    }
}

#[test]
fn vex_avx2_maskmov_semantic_anchors() {
    // 0.68.0：AVX2 掩码加载/存储语义锚点（完整 288 行见 FVECT13 / ADR 0068）。
    let dword = |v: [u32; 4]| -> u128 {
        (v[0] as u128) | ((v[1] as u128) << 32) | ((v[2] as u128) << 64) | ((v[3] as u128) << 96)
    };
    let qword = |v: [u64; 2]| -> u128 { (v[0] as u128) | ((v[1] as u128) << 64) };
    let fill = |m: &mut GuestMemory| {
        let data: Vec<u8> = (0..16u32)
            .flat_map(|k| (0x1000u32 + 4 * k).to_le_bytes())
            .collect();
        m.write(0x9000, &data).unwrap();
    };

    // 1) vpmaskmovd ymm0, ymm1, [rsi]（c4 e2 75 8c 06）：32 位 lane，禁用 lane 清零目的。
    let (c, m, s) = run_with(&[0xC4, 0xE2, 0x75, 0x8C, 0x06, 0xF4], |c_, m_| {
        fill(m_);
        c_.xmm[0] = u128::MAX;
        c_.ymm_hi[0] = u128::MAX;
        c_.xmm[1] = dword([0x8000_0000, 0, 0x8000_0000, 0]);
        c_.ymm_hi[1] = dword([0x8000_0000, 0, 0x8000_0000, 0]);
        c_.flags = 0x202;
    });
    halted(&s, "VPMASKMOVD ymm");
    assert_eq!(c.xmm[0], dword([0x1000, 0, 0x1008, 0]));
    assert_eq!(c.ymm_hi[0], dword([0x1010, 0, 0x1018, 0]));
    assert_eq!(c.xmm[1], dword([0x8000_0000, 0, 0x8000_0000, 0]));
    assert_eq!(c.flags, 0x202);
    assert_eq!(m.read_u32(0x9000).unwrap(), 0x1000);
    assert!(c.unsupported_opcodes.is_empty());

    // 2) vpmaskmovq ymm0, ymm1, [rsi]（c4 e2 f5 8c 06）：64 位 lane，mask 位 bit63。
    let (c, _, s) = run_with(&[0xC4, 0xE2, 0xF5, 0x8C, 0x06, 0xF4], |c_, m_| {
        fill(m_);
        c_.xmm[0] = u128::MAX;
        c_.xmm[1] = qword([u64::MAX, 0]);
        c_.ymm_hi[1] = qword([1u64 << 63, 0]);
    });
    halted(&s, "VPMASKMOVQ ymm");
    assert_eq!(c.xmm[0], qword([0x1004_0000_1000, 0]));
    assert_eq!(c.ymm_hi[0], qword([0x1014_0000_1010, 0]));

    // 3) vmaskmovps ymm store（c4 e2 75 2e 06）：禁用 lane 保留内存，源/掩码不变。
    let (c, m, s) = run_with(&[0xC4, 0xE2, 0x75, 0x2E, 0x06, 0xF4], |c_, m_| {
        fill(m_);
        c_.xmm[0] = dword([0xA000_0000; 4]);
        c_.ymm_hi[0] = dword([0xB000_0000; 4]);
        c_.xmm[1] = dword([0x8000_0000, 0, 0x8000_0000, 0]);
        c_.ymm_hi[1] = dword([0x8000_0000, 0, 0x8000_0000, 0]);
        c_.flags = 0x202;
    });
    halted(&s, "VMASKMOVPS store ymm");
    assert_eq!(m.read_u32(0x9000).unwrap(), 0xA000_0000);
    assert_eq!(m.read_u32(0x9004).unwrap(), 0x1004);
    assert_eq!(m.read_u32(0x9008).unwrap(), 0xA000_0000);
    assert_eq!(m.read_u32(0x901C).unwrap(), 0x101C);
    assert_eq!(c.xmm[0], dword([0xA000_0000; 4]));
    assert_eq!(c.ymm_hi[0], dword([0xB000_0000; 4]));
    assert_eq!(c.flags, 0x202);

    // 4) vmaskmovpd ymm store（c4 e2 75 2f 06）：64 位 lane、L=1。
    let (_, m, s) = run_with(&[0xC4, 0xE2, 0x75, 0x2F, 0x06, 0xF4], |c_, m_| {
        fill(m_);
        c_.xmm[0] = qword([0xA000_0000_0000_0001, 0]);
        c_.ymm_hi[0] = qword([0, 0xB000_0000_0000_0003]);
        c_.xmm[1] = qword([1u64 << 63, 0]);
        c_.ymm_hi[1] = qword([0, 1u64 << 63]);
    });
    halted(&s, "VMASKMOVPD store ymm");
    assert_eq!(m.read_u64(0x9000).unwrap(), 0xA000_0000_0000_0001);
    assert_eq!(m.read_u64(0x9008).unwrap(), 0x100C_0000_1008);
    assert_eq!(m.read_u64(0x9018).unwrap(), 0xB000_0000_0000_0003);

    // 5) L=0 load 清 YMM 高 128 位（c4 e2 71 8c 06）。
    let (c, _, s) = run_with(&[0xC4, 0xE2, 0x71, 0x8C, 0x06, 0xF4], |c_, m_| {
        fill(m_);
        c_.xmm[0] = u128::MAX;
        c_.ymm_hi[0] = u128::MAX;
        c_.xmm[1] = dword([0x8000_0000; 4]);
        c_.ymm_hi[1] = dword([0x8000_0000; 4]);
    });
    halted(&s, "VPMASKMOVD xmm");
    assert_eq!(c.xmm[0], dword([0x1000, 0x1004, 0x1008, 0x100C]));
    assert_eq!(c.ymm_hi[0], 0);
}

#[test]
fn vex_avx2_maskmov_unsupported_forms_are_reported() {
    for (code, label) in [
        (
            vec![0xC4, 0xE2, 0xFD, 0x2C, 0x06, 0xF4],
            "VMASKMOVPS load W=1",
        ),
        (
            vec![0xC4, 0xE2, 0xFD, 0x2D, 0x06, 0xF4],
            "VMASKMOVPD load W=1",
        ),
        (
            vec![0xC4, 0xE2, 0xFD, 0x2E, 0x06, 0xF4],
            "VMASKMOVPS store W=1",
        ),
        (
            vec![0xC4, 0xE2, 0xFD, 0x2F, 0x06, 0xF4],
            "VMASKMOVPD store W=1",
        ),
        (
            vec![0xC4, 0xE2, 0x74, 0x8C, 0x06, 0xF4],
            "VPMASKMOVD pp=none",
        ),
        (vec![0xC4, 0xE2, 0x76, 0x2E, 0x06, 0xF4], "VMASKMOVPS pp=F3"),
        (
            vec![0xC4, 0xE2, 0x75, 0x8C, 0xC6, 0xF4],
            "VPMASKMOVD 寄存器形式 (mod=3)",
        ),
    ] {
        let (c, _, s) = run(&code);
        assert!(matches!(s, Step::Fault(_)), "{label} 必须 Fault");
        assert!(
            !c.unsupported_opcodes.is_empty(),
            "{label} 必须进 unsupported_opcodes 报表"
        );
    }
}

#[test]
fn vex_avx2_extend_semantic_anchors() {
    // 0.69.0：AVX2 窄到宽符号/零扩展搬移语义锚点（完整 576 行见 FVECT14 / ADR 0069）。
    let m = |m: &mut GuestMemory| {
        let raw: [u8; 16] = [
            0x80, 0x7F, 0x00, 0xFF, 0x81, 0x01, 0xFE, 0x00, 0x10, 0x20, 0x30, 0x40, 0x50, 0x60,
            0x70, 0x80,
        ];
        m.write(0x9000, &raw).unwrap();
    };

    // 1) vpmovsxbw ymm0, [rsi]（c4 e2 7d 20 06）：16 字节 → 16×16 符号扩展。
    let (c, _, s) = run_with(&[0xC4, 0xE2, 0x7D, 0x20, 0x06, 0xF4], |c_, m_| {
        m(m_);
        c_.xmm[0] = u128::MAX;
        c_.ymm_hi[0] = u128::MAX;
        c_.flags = 0x202;
    });
    halted(&s, "VPMOVSXBW ymm");
    assert_eq!(c.xmm[0], 0x0000_fffe_0001_ff81_ffff_0000_007f_ff80u128);
    assert_eq!(c.ymm_hi[0], 0xff80_0070_0060_0050_0040_0030_0020_0010u128);
    assert_eq!(c.flags, 0x202);

    // 2) vpmovzxbd xmm0, xmm2（c4 e2 79 31 c2）：4 字节 → 4×32 零扩展，L=0 清高半。
    let (c, _, s) = run_with(&[0xC4, 0xE2, 0x79, 0x31, 0xC2, 0xF4], |c_, _| {
        c_.xmm[2] = 0x0000_FF80_7F80u128;
        c_.xmm[0] = u128::MAX;
        c_.ymm_hi[0] = u128::MAX;
    });
    halted(&s, "VPMOVZXBD xmm");
    assert_eq!(c.xmm[0], 0x0000_00ff_0000_0080_0000_007f_0000_0080u128);
    assert_eq!(c.ymm_hi[0], 0);

    // 3) vpmovsxbq ymm0, xmm2（c4 e2 7d 22 c2）：4 字节 → 4×64 符号扩展（跨 128 边界）。
    let (c, _, s) = run_with(&[0xC4, 0xE2, 0x7D, 0x22, 0xC2, 0xF4], |c_, _| {
        c_.xmm[2] = 0x0000_FF80_7F80u128;
    });
    halted(&s, "VPMOVSXBQ ymm");
    assert_eq!(c.xmm[0], 0x0000_0000_0000_007f_ffff_ffff_ffff_ff80u128);
    assert_eq!(c.ymm_hi[0], 0xffff_ffff_ffff_ffff_ffff_ffff_ffff_ff80u128);

    // 4) vpmovzxdq ymm0, [rsi]（c4 e2 7d 35 06）：16 字节 → 4×64 零扩展。
    let (c, _, s) = run_with(&[0xC4, 0xE2, 0x7D, 0x35, 0x06, 0xF4], |c_, m_| {
        m(m_);
        c_.flags = 0x202;
    });
    halted(&s, "VPMOVZXDQ ymm");
    assert_eq!(c.xmm[0], 0x0000_0000_00fe_0181_0000_0000_ff00_7f80u128);
    assert_eq!(c.ymm_hi[0], 0x0000_0000_8070_6050_0000_0000_4030_2010u128);
    assert_eq!(c.flags, 0x202);

    // 5) VEX.W 忽略：W=1（c4 e2 fd 20 06）与 W=0 语义相同。
    let (c, _, s) = run_with(&[0xC4, 0xE2, 0xFD, 0x20, 0x06, 0xF4], |_, m_| m(m_));
    halted(&s, "VPMOVSXBW W=1");
    assert_eq!(c.xmm[0], 0x0000_fffe_0001_ff81_ffff_0000_007f_ff80u128);
    assert_eq!(c.ymm_hi[0], 0xff80_0070_0060_0050_0040_0030_0020_0010u128);
    assert!(c.unsupported_opcodes.is_empty());
}

#[test]
fn vex_avx2_extend_unsupported_forms_are_reported() {
    for (code, label) in [
        (
            vec![0xC4, 0xE2, 0x74, 0x20, 0x06, 0xF4],
            "VPMOVSXBW pp=none",
        ),
        (vec![0xC4, 0xE2, 0x7A, 0x30, 0x06, 0xF4], "VPMOVZXBW pp=F3"),
        (vec![0xC4, 0xE2, 0x7B, 0x25, 0x06, 0xF4], "VPMOVSXDQ pp=F2"),
        (vec![0xC4, 0xE2, 0x75, 0x20, 0x06, 0xF4], "VPMOVSXBW vvvv=1"),
        (
            vec![0xC4, 0xE2, 0x71, 0x33, 0x06, 0xF4],
            "VPMOVZXWD vvvv=1 L=0",
        ),
    ] {
        let (c, _, s) = run(&code);
        assert!(matches!(s, Step::Fault(_)), "{label} 必须 Fault");
        assert!(
            !c.unsupported_opcodes.is_empty(),
            "{label} 必须进 unsupported_opcodes 报表"
        );
    }
}

#[test]
fn vex_avx2_intmul_semantic_anchors() {
    // 0.70.0：AVX2 整数乘加/水平减法/符号/绝对值/舍入乘法语义锚点（完整 624 行见 FVECT15 / ADR 0070）。
    let m = |m: &mut GuestMemory| {
        let raw: [u8; 16] = [
            0xFF, 0x7F, 0x00, 0x80, 0x05, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00,
        ];
        m.write(0x9000, &raw).unwrap();
    };

    // 1) vpmaddubsw ymm0, ymm1, ymm2（c4 e2 75 04 c2）：128×(-128)×2 饱和到 0x8000 ×16。
    let (c, _, s) = run_with(&[0xC4, 0xE2, 0x75, 0x04, 0xC2, 0xF4], |c_, _| {
        c_.xmm[1] = 0x8080_8080_8080_8080_8080_8080_8080_8080u128;
        c_.ymm_hi[1] = 0x8080_8080_8080_8080_8080_8080_8080_8080u128;
        c_.xmm[2] = 0x8080_8080_8080_8080_8080_8080_8080_8080u128;
        c_.ymm_hi[2] = 0x8080_8080_8080_8080_8080_8080_8080_8080u128;
    });
    halted(&s, "VPMADDUBSW ymm");
    assert_eq!(c.xmm[0], 0x8000_8000_8000_8000_8000_8000_8000_8000u128);
    assert_eq!(c.ymm_hi[0], 0x8000_8000_8000_8000_8000_8000_8000_8000u128);

    // 2) vphsubsw xmm0, xmm1, [rsi]（c4 e2 71 07 06）：相邻 16 位水平差并饱和。
    // a = [-32768, 32767, 3, 1, ...] → [-65535→8000, 2, 0, 0]
    // b = [32767, -32768, 5, 2, ...] → [65535→7FFF, 3, 0, 0]
    let (c, _, s) = run_with(&[0xC4, 0xE2, 0x71, 0x07, 0x06, 0xF4], |c_, m_| {
        m(m_);
        c_.xmm[1] = 0x0001_0003_7FFF_8000u128;
        c_.xmm[0] = u128::MAX;
        c_.ymm_hi[0] = u128::MAX;
        c_.flags = 0x202;
    });
    halted(&s, "VPHSUBSW xmm");
    assert_eq!(c.xmm[0], 0x0000_0000_0003_7FFF_0000_0000_0002_8000u128);
    assert_eq!(c.ymm_hi[0], 0);
    assert_eq!(c.flags, 0x202);

    // 3) vpsignd xmm0, xmm1, xmm2（c4 e2 71 0a c2）：第二源符号决定取负 / 原值。
    let (c, _, s) = run_with(&[0xC4, 0xE2, 0x71, 0x0A, 0xC2, 0xF4], |c_, _| {
        c_.xmm[1] = 0xFFFF_FFFF_0000_0007u128;
        c_.xmm[2] = 0x8000_0000_0000_0001u128;
    });
    halted(&s, "VPSIGND xmm");
    assert_eq!(c.xmm[0], 0x0000_0001_0000_0007u128);

    // 4) vpmulhrsw ymm0, ymm1, ymm2（c4 e2 75 0b c2）：(-32768)^2 四舍五入后 0x8000（回绕，不饱和）。
    let (c, _, s) = run_with(&[0xC4, 0xE2, 0x75, 0x0B, 0xC2, 0xF4], |c_, _| {
        c_.xmm[1] = 0x8000_8000_8000_8000_8000_8000_8000_8000u128;
        c_.ymm_hi[1] = 0x8000_8000_8000_8000_8000_8000_8000_8000u128;
        c_.xmm[2] = 0x8000_8000_8000_8000_8000_8000_8000_8000u128;
        c_.ymm_hi[2] = 0x8000_8000_8000_8000_8000_8000_8000_8000u128;
    });
    halted(&s, "VPMULHRSW ymm");
    assert_eq!(c.xmm[0], 0x8000_8000_8000_8000_8000_8000_8000_8000u128);
    assert_eq!(c.ymm_hi[0], 0x8000_8000_8000_8000_8000_8000_8000_8000u128);

    // 5) vpabsb ymm0, ymm2（c4 e2 7d 1c c2）：-1 → 1，-128 → 0x80（回绕）。
    let (c, _, s) = run_with(&[0xC4, 0xE2, 0x7D, 0x1C, 0xC2, 0xF4], |c_, _| {
        c_.xmm[2] = u128::MAX;
        c_.ymm_hi[2] = 0x8080_8080_8080_8080_8080_8080_8080_8080u128;
    });
    halted(&s, "VPABSB ymm");
    assert_eq!(c.xmm[0], 0x0101_0101_0101_0101_0101_0101_0101_0101u128);
    assert_eq!(c.ymm_hi[0], 0x8080_8080_8080_8080_8080_8080_8080_8080u128);

    // 6) vpmuldq ymm0, ymm1, ymm2（c4 e2 75 28 c2）：偶数 32 位 lane 有符号相乘 → 64 位。
    let (c, _, s) = run_with(&[0xC4, 0xE2, 0x75, 0x28, 0xC2, 0xF4], |c_, _| {
        c_.xmm[1] = 0x0000_0000_0000_0003_0000_0000_FFFF_FFFFu128;
        c_.xmm[2] = 0x0000_0000_0000_0005_0000_0000_8000_0000u128;
    });
    halted(&s, "VPMULDQ ymm");
    assert_eq!(c.xmm[0], 0x0000_0000_0000_000F_0000_0000_8000_0000u128);
    assert_eq!(c.ymm_hi[0], 0);

    // 7) vpmulld xmm0, xmm1, [rsi]（c4 e2 71 40 06）：32 位无符号乘取低 32 位。
    let (c, _, s) = run_with(&[0xC4, 0xE2, 0x71, 0x40, 0x06, 0xF4], |c_, m_| {
        m_.write(
            0x9000,
            &[
                0xFF, 0xFF, 0xFF, 0xFF, 2, 0, 0, 0, 0, 0, 0, 0x80, 3, 0, 0, 0,
            ],
        )
        .unwrap();
        c_.xmm[1] = 0x0000_0002_0000_0002_0000_0002_0000_0002u128;
        c_.flags = 0x202;
    });
    halted(&s, "VPMULLD xmm");
    assert_eq!(c.xmm[0], 0x0000_0006_0000_0000_0000_0004_FFFF_FFFEu128);
    assert_eq!(c.ymm_hi[0], 0);
    assert_eq!(c.flags, 0x202);

    // 8) VEX.W 忽略：W=1（c4 e2 fd 1c c2）与 W=0 语义相同。
    let (c, _, s) = run_with(&[0xC4, 0xE2, 0xFD, 0x1C, 0xC2, 0xF4], |c_, _| {
        c_.xmm[2] = u128::MAX;
    });
    halted(&s, "VPABSB W=1");
    assert_eq!(c.xmm[0], 0x0101_0101_0101_0101_0101_0101_0101_0101u128);
    assert!(c.unsupported_opcodes.is_empty());
}

#[test]
fn vex_avx2_intmul_unsupported_forms_are_reported() {
    for (code, label) in [
        (
            vec![0xC4, 0xE2, 0x70, 0x04, 0x06, 0xF4],
            "VPMADDUBSW pp=none",
        ),
        (vec![0xC4, 0xE2, 0x72, 0x40, 0x06, 0xF4], "VPMULLD pp=F3"),
        (vec![0xC4, 0xE2, 0x73, 0x1C, 0x06, 0xF4], "VPABSB pp=F2"),
        (vec![0xC4, 0xE2, 0x71, 0x1C, 0x06, 0xF4], "VPABSB vvvv=1"),
        (
            vec![0xC4, 0xE2, 0x75, 0x1E, 0x06, 0xF4],
            "VPABSD vvvv=1 L=1",
        ),
    ] {
        let (c, _, s) = run(&code);
        assert!(matches!(s, Step::Fault(_)), "{label} 必须 Fault");
        assert!(
            !c.unsupported_opcodes.is_empty(),
            "{label} 必须进 unsupported_opcodes 报表"
        );
    }
}

#[test]
fn vex_avx2_minmax_semantic_anchors() {
    // 0.71.0：AVX2/SSE4.1 有符号/无符号整数极值语义锚点（完整 384 行见 FVECT16 / ADR 0071）。
    // VEX.vvvv=1 → b2=0x71(L=0)/0x75(L=1)/0xF1(W=1,L=0)；modrm 0xC2=ymm0,ymm1,ymm2；0x06=[rsi]。
    // 1) VPMINSB xmm0, xmm1, xmm2（c4 e2 71 38 c2）：有符号字节 min，-128 < 127、7 > 1。
    let (c, _, s) = run_with(&[0xC4, 0xE2, 0x71, 0x38, 0xC2, 0xF4], |c_, _| {
        c_.xmm[1] = 0x0000_0000_0000_0000_0000_0000_0007_0080u128;
        c_.xmm[2] = 0x0000_0000_0000_0000_0000_0000_0001_007Fu128;
        c_.flags = 0x202;
    });
    halted(&s, "VPMINSB xmm");
    assert_eq!(c.xmm[0], 0x0000_0000_0000_0000_0000_0000_0001_0080u128);
    assert_eq!(c.ymm_hi[0], 0);
    assert_eq!(c.flags, 0x202);

    // 2) VPMINSD xmm0, xmm1, [rsi]（c4 e2 71 39 06）：有符号 32 位 min，-1 < 2、5 > -3。
    let (c, _, s) = run_with(&[0xC4, 0xE2, 0x71, 0x39, 0x06, 0xF4], |c_, m_| {
        m_.write(
            0x9000,
            &[
                0x02, 0, 0, 0, 0xFD, 0xFF, 0xFF, 0xFF, 0, 0, 0, 0, 0, 0, 0, 0,
            ],
        )
        .unwrap();
        c_.xmm[1] = 0x0000_0005_FFFF_FFFFu128;
    });
    halted(&s, "VPMINSD xmm");
    assert_eq!(c.xmm[0], 0xFFFF_FFFD_FFFF_FFFFu128);

    // 3) VPMINUW ymm0, ymm1, ymm2（c4 e2 75 3a c2）：无符号 16 位 min，0xFFFF > 0x8000。
    let (c, _, s) = run_with(&[0xC4, 0xE2, 0x75, 0x3A, 0xC2, 0xF4], |c_, _| {
        c_.xmm[1] = 0x0001_FFFFu128;
        c_.ymm_hi[1] = 0x0001_FFFFu128;
        c_.xmm[2] = 0x0002_8000u128;
        c_.ymm_hi[2] = 0x0002_8000u128;
    });
    halted(&s, "VPMINUW ymm");
    assert_eq!(c.xmm[0], 0x0001_8000u128);
    assert_eq!(c.ymm_hi[0], 0x0001_8000u128);

    // 4) VPMINUD xmm0, xmm1, xmm2（c4 e2 71 3b c2）：无符号 32 位 min，0x80000000 < 0xFFFFFFFF。
    let (c, _, s) = run_with(&[0xC4, 0xE2, 0x71, 0x3B, 0xC2, 0xF4], |c_, _| {
        c_.xmm[1] = 0x0000_0003_FFFF_FFFFu128;
        c_.xmm[2] = 0x0000_0002_8000_0000u128;
    });
    halted(&s, "VPMINUD xmm");
    assert_eq!(c.xmm[0], 0x0000_0002_8000_0000u128);

    // 5) VPMAXSB xmm0, xmm1, xmm2（c4 e2 71 3c c2）：有符号字节 max，127 > -128、7 > 1。
    let (c, _, s) = run_with(&[0xC4, 0xE2, 0x71, 0x3C, 0xC2, 0xF4], |c_, _| {
        c_.xmm[1] = 0x0007_0080u128;
        c_.xmm[2] = 0x0001_007Fu128;
    });
    halted(&s, "VPMAXSB xmm");
    assert_eq!(c.xmm[0], 0x0007_007Fu128);

    // 6) VPMAXSD xmm0, xmm1, xmm2（c4 e2 71 3d c2）：有符号 32 位 max，5 > 1、-1 > -3。
    let (c, _, s) = run_with(&[0xC4, 0xE2, 0x71, 0x3D, 0xC2, 0xF4], |c_, _| {
        c_.xmm[1] = 0x0000_0005_FFFF_FFFFu128;
        c_.xmm[2] = 0x0000_0002_0000_0001u128;
    });
    halted(&s, "VPMAXSD xmm");
    assert_eq!(c.xmm[0], 0x0000_0005_0000_0001u128);

    // 7) VPMAXUW xmm0, xmm1, xmm2（c4 e2 71 3e c2）：无符号 16 位 max，0xFFFF > 0x8000。
    let (c, _, s) = run_with(&[0xC4, 0xE2, 0x71, 0x3E, 0xC2, 0xF4], |c_, _| {
        c_.xmm[1] = 0x0001_FFFFu128;
        c_.xmm[2] = 0x0002_8000u128;
    });
    halted(&s, "VPMAXUW xmm");
    assert_eq!(c.xmm[0], 0x0002_FFFFu128);

    // 8) VPMAXUD W=1（c4 e2 f1 3f c2）：VEX.W 忽略，语义与 W=0 一致。
    let (c, _, s) = run_with(&[0xC4, 0xE2, 0xF1, 0x3F, 0xC2, 0xF4], |c_, _| {
        c_.xmm[1] = 0x0000_0003_FFFF_FFFFu128;
        c_.xmm[2] = 0x0000_0002_8000_0000u128;
    });
    halted(&s, "VPMAXUD W=1");
    assert_eq!(c.xmm[0], 0x0000_0003_FFFF_FFFFu128);
    assert!(c.unsupported_opcodes.is_empty());
}

#[test]
fn vex_avx2_minmax_unsupported_forms_are_reported() {
    for (code, label) in [
        (vec![0xC4, 0xE2, 0x70, 0x38, 0x06, 0xF4], "VPMINSB pp=none"),
        (vec![0xC4, 0xE2, 0x72, 0x3B, 0x06, 0xF4], "VPMINUD pp=F3"),
        (vec![0xC4, 0xE2, 0x73, 0x3F, 0x06, 0xF4], "VPMAXUD pp=F2"),
        (
            vec![0xC4, 0xE2, 0x74, 0x3C, 0x06, 0xF4],
            "VPMAXSB pp=none L=1",
        ),
    ] {
        let (c, _, s) = run(&code);
        assert!(matches!(s, Step::Fault(_)), "{label} 必须 Fault");
        assert!(
            !c.unsupported_opcodes.is_empty(),
            "{label} 必须进 unsupported_opcodes 报表"
        );
    }
}

#[test]
fn evex_avx512_fp_arith_semantic_anchors() {
    // EVEX.128/256 map=0F，P0=F1、vvvv=1、V'=1、z=b=aaa=0；
    // PS：pp=0,W=0；PD：pp=1,W=1。
    let case = |code: &[u8], a: u128, b: u128| {
        let (c, _, s) = run_with(code, |c_, _| {
            c_.xmm[1] = a;
            c_.xmm[2] = b;
        });
        halted(&s, "EVEX 打包浮点算术");
        assert!(c.unsupported_opcodes.is_empty());
        (c.xmm[0], c.ymm_hi[0])
    };
    let one = 1.0f32.to_bits() as u128;
    let two = 2.0f32.to_bits() as u128;
    let two_d = 2.0f64.to_bits() as u128;

    // 1) VADDPS xmm0, xmm1, xmm2（62 f1 74 08 58 c2）：1+2=3，L=0 清高半。
    assert_eq!(
        case(
            &[0x62, 0xF1, 0x74, 0x08, 0x58, 0xC2, 0xF4],
            one | (one << 32),
            two | (two << 32)
        ),
        (
            3.0f32.to_bits() as u128 | ((3.0f32.to_bits() as u128) << 32),
            0
        )
    );
    // 2) VSUBPS ymm（62 f1 74 28 5c c2）：3-1=2，256 位四 lane。
    let (lo, hi) = case(
        &[0x62, 0xF1, 0x74, 0x28, 0x5C, 0xC2, 0xF4],
        (3.0f32.to_bits() as u128) | ((3.0f32.to_bits() as u128) << 32),
        one | (one << 32),
    );
    assert_eq!(
        lo,
        2.0f32.to_bits() as u128 | ((2.0f32.to_bits() as u128) << 32)
    );
    assert_eq!(hi, 0);

    // 3) VMULPD ymm0, ymm1, ymm2（62 f1 f5 28 59 c2）：双精度 2×3=6，高 128 位保留。
    let (lo, hi) = case(
        &[0x62, 0xF1, 0xF5, 0x28, 0x59, 0xC2, 0xF4],
        two_d | (two_d << 64),
        (3.0f64.to_bits() as u128) | ((4.0f64.to_bits() as u128) << 64),
    );
    assert_eq!(
        lo,
        (6.0f64.to_bits() as u128) | ((8.0f64.to_bits() as u128) << 64)
    );
    assert_eq!(hi, 0);

    // 4) VDIVPS xmm（62 f1 74 08 5e c2）：6/2=3。
    assert_eq!(
        case(
            &[0x62, 0xF1, 0x74, 0x08, 0x5E, 0xC2, 0xF4],
            6.0f32.to_bits() as u128,
            two | (two << 32) | (two << 64) | (two << 96)
        )
        .0,
        3.0f32.to_bits() as u128
    );

    // 5) VMINPS xmm（62 f1 74 08 5d c2）：NaN 作为源2 原样返回（不 quiet）。
    let snan = 0x7F80_0001u128;
    assert_eq!(
        case(&[0x62, 0xF1, 0x74, 0x08, 0x5D, 0xC2, 0xF4], one, snan).0,
        snan
    );
    // 6) VMAXPD ymm（62 f1 f5 28 5f c2）：双精度极值，+0 与 -0 返回源2。
    let (lo, _) = case(
        &[0x62, 0xF1, 0xF5, 0x28, 0x5F, 0xC2, 0xF4],
        0u128,
        0x8000_0000_0000_0000u128,
    );
    assert_eq!(lo, 0x8000_0000_0000_0000u128);
}

#[test]
fn evex_avx512_fp_arith_unsupported_forms_are_reported() {
    for (code, label) in [
        (
            vec![0x62, 0xF1, 0xF4, 0x08, 0x58, 0xC2, 0xF4],
            "pp=0 W=1 真机 #UD",
        ),
        (
            vec![0x62, 0xF1, 0x75, 0x08, 0x5F, 0xC2, 0xF4],
            "pp=1 W=0 真机 #UD",
        ),
        (
            vec![0x62, 0xF1, 0x70, 0x08, 0x58, 0xC2, 0xF4],
            "P1 bit2=0 真机 #UD",
        ),
        (
            vec![0x62, 0xF1, 0x74, 0x68, 0x58, 0xC2, 0xF4],
            "L'L=11 真机 #UD",
        ),
        (
            vec![0x62, 0xF1, 0x74, 0x88, 0x58, 0xC2, 0xF4],
            "z=1 aaa=0 真机 #UD",
        ),
        (
            vec![0x62, 0xF1, 0x76, 0xC8, 0x58, 0xC2, 0xF4],
            "标量 L'L=10 且 z=1 aaa=0 真机 #UD",
        ),
        (
            vec![0x62, 0xF1, 0x76, 0x98, 0x58, 0x06, 0xF4],
            "z=1 aaa=1 标量 b=1 内存源真机 #UD",
        ),
        (
            vec![0x62, 0xF1, 0x76, 0x18, 0x58, 0xC2, 0xF4],
            "标量 pp=2 且 b=1 真机 #UD",
        ),
        // 0.80.0：V'=0 / P0≠0xF1 扩展寄存器已实现，旧负例移除。
        (
            vec![0x62, 0xF2, 0x74, 0x08, 0x58, 0xC2, 0xF4],
            "map=0F38 未实现",
        ),
        (
            vec![0x62, 0xF1, 0xF6, 0x08, 0x58, 0xC2, 0xF4],
            "pp=2 W=1 真机 #UD",
        ),
    ] {
        let (c, _, s) = run(&code);
        assert!(matches!(s, Step::Fault(_)), "{label} 必须 Fault");
        assert!(
            !c.unsupported_opcodes.is_empty(),
            "{label} 必须进 unsupported_opcodes 报表"
        );
    }
}

#[test]
fn evex_avx512_fp_scalar_bcast_semantic_anchors() {
    // 0.73.0：EVEX 标量 SS/SD + 内存源广播 {1toN} 语义锚点（ADR 0073 / FVECT18）。
    let one = 1.0f32.to_bits() as u128;
    let two = 2.0f32.to_bits() as u128;
    let two_d = 2.0f64.to_bits() as u128;
    let hi_tag = 0xDEAD_BEEF_5A5A_5A5Au128;

    // 1) VADDSS xmm0, xmm1, xmm2（62 f1 76 08 58 c2）：仅低 32 位，高位取自 vvvv。
    let (c, _, s) = run_with(&[0x62, 0xF1, 0x76, 0x08, 0x58, 0xC2, 0xF4], |c_, _| {
        c_.xmm[1] = one | (hi_tag << 32);
        c_.xmm[2] = two;
    });
    halted(&s, "VADDSS");
    assert!(c.unsupported_opcodes.is_empty());
    assert_eq!(c.xmm[0], 3.0f32.to_bits() as u128 | (hi_tag << 32));
    assert_eq!(c.ymm_hi[0], 0);

    // 2) VADDSD xmm0, xmm1, [rsi]（62 f1 f7 08 58 06）：内存 8 字节，高位取自 vvvv。
    let (c, _, s) = run_with(&[0x62, 0xF1, 0xF7, 0x08, 0x58, 0x06, 0xF4], |c_, m_| {
        c_.xmm[1] = two_d | (hi_tag << 64);
        m_.write(0x9000, &3.0f64.to_bits().to_le_bytes()).unwrap();
    });
    halted(&s, "VADDSD");
    assert_eq!(c.xmm[0], 5.0f64.to_bits() as u128 | (hi_tag << 64));
    assert_eq!(c.ymm_hi[0], 0);

    // 3) VADDPS xmm0, xmm1, [rsi]{1to4}（62 f1 74 18 58 06）：1.0 广播到 4 lane 后 +2.0。
    let (c, _, s) = run_with(&[0x62, 0xF1, 0x74, 0x18, 0x58, 0x06, 0xF4], |c_, m_| {
        let t = two | (two << 32) | (two << 64) | (two << 96);
        c_.xmm[1] = t;
        m_.write(0x9000, &one.to_le_bytes()).unwrap();
    });
    halted(&s, "VADDPS 广播");
    let t3 = (3.0f32.to_bits() as u128)
        | ((3.0f32.to_bits() as u128) << 32)
        | ((3.0f32.to_bits() as u128) << 64)
        | ((3.0f32.to_bits() as u128) << 96);
    assert_eq!(c.xmm[0], t3);
    assert_eq!(c.ymm_hi[0], 0);

    // 4) VMAXPD ymm0, ymm1, [rsi]{1to2}（62 f1 f5 38 5f 06）：广播到 256 位全部 lane。
    let (c, _, s) = run_with(&[0x62, 0xF1, 0xF5, 0x38, 0x5F, 0x06, 0xF4], |c_, m_| {
        c_.xmm[1] = one;
        c_.ymm_hi[1] = two_d;
        m_.write(0x9000, &3.0f64.to_bits().to_le_bytes()).unwrap();
    });
    halted(&s, "VMAXPD 广播");
    let t3d = 3.0f64.to_bits() as u128;
    assert_eq!(c.xmm[0], t3d | (t3d << 64));
    assert_eq!(c.ymm_hi[0], t3d | (t3d << 64));
}

#[test]
fn evex_avx512_fp_scalar_bcast_illegal_and_out_of_scope_are_reported() {
    for (code, label) in [
        (
            vec![0x62, 0xF1, 0x76, 0x18, 0x58, 0x06, 0xF4],
            "标量 pp=2 b=1 内存源真机 #UD",
        ),
        (
            vec![0x62, 0xF1, 0x76, 0x18, 0x58, 0xC2, 0xF4],
            "标量 pp=2 b=1 寄存器源真机忽略 b 位（合法超子集）",
        ),
        (
            vec![0x62, 0xF1, 0xF7, 0x18, 0x58, 0x06, 0xF4],
            "标量 pp=3 b=1 真机 #UD",
        ),
        (
            vec![0x62, 0xF1, 0xF6, 0x08, 0x58, 0x06, 0xF4],
            "pp=2 W=1 真机 #UD",
        ),
        (
            vec![0x62, 0xF1, 0x77, 0x08, 0x58, 0x06, 0xF4],
            "pp=3 W=0 真机 #UD",
        ),
        (
            vec![0x62, 0xF1, 0x76, 0x88, 0x58, 0x06, 0xF4],
            "标量 L'L=01 且 z=1 aaa=0 真机 #UD",
        ),
        (
            vec![0x62, 0xF1, 0xF7, 0xC8, 0x58, 0x06, 0xF4],
            "标量 SD L'L=10 且 z=1 aaa=0 真机 #UD",
        ),
        (
            vec![0x62, 0xF1, 0x74, 0x88, 0x58, 0x06, 0xF4],
            "广播 z=1 aaa=0 真机 #UD",
        ),
    ] {
        let (c, _, s) = run(&code);
        assert!(matches!(s, Step::Fault(_)), "{label} 必须 Fault");
        assert!(
            !c.unsupported_opcodes.is_empty(),
            "{label} 必须进 unsupported_opcodes 报表"
        );
    }
}

#[test]
fn evex_avx512_fp_mask_kmov_semantic_anchors() {
    // 0.74.0：KMOVW k1←r8d（C4 C1 78 92 C8）+ VADDPS ymm0, ymm1, ymm2 {k1}（62 F1 74 29 58 C2）。
    let one = 1.0f32.to_bits() as u128;
    let two = 2.0f32.to_bits() as u128;
    let three = 3.0f32.to_bits() as u128;
    let old = 0xAA00_AA00_AA00_AA00_AA00_AA00_AA00_AA00u128;
    let code = [
        0xC4, 0xC1, 0x78, 0x92, 0xC8, 0x62, 0xF1, 0x74, 0x29, 0x58, 0xC2, 0xF4,
    ];
    let (c, _, s) = run_with(&code, |c_, _| {
        c_.regs[8] = 0b0101;
        c_.xmm[0] = old;
        c_.ymm_hi[0] = old;
        c_.xmm[1] = one | (one << 32) | (one << 64) | (one << 96);
        c_.ymm_hi[1] = one | (one << 32) | (one << 64) | (one << 96);
        c_.xmm[2] = two | (two << 32) | (two << 64) | (two << 96);
        c_.ymm_hi[2] = two | (two << 32) | (two << 64) | (two << 96);
    });
    halted(&s, "KMOVW + VADDPS {k1}");
    assert!(c.unsupported_opcodes.is_empty());
    assert_eq!(c.kregs[1], 0b0101);
    assert_eq!(
        c.xmm[0],
        three | (old & 0xFFFF_FFFFu128 << 32) | (three << 64) | (old & 0xFFFF_FFFFu128 << 96)
    );
    assert_eq!(
        c.ymm_hi[0], old,
        "k1 低 4 lane 仅置位 0/2，高 4 lane 全部合并目的旧值"
    );

    // z=1 归零：禁用 lane 清零，且标量高位仍取自 EVEX.vvvv 第一源。
    let code_z = [0x62, 0xF1, 0x76, 0x89, 0x58, 0xC2, 0xF4];
    let hi_tag = 0xDEAD_BEEF_CAFE_BABEu128;
    let (c, _, s) = run_with(&code_z, |c_, _| {
        c_.xmm[0] = 0xAAAA_AAAA | (old << 32);
        c_.xmm[1] = one | (hi_tag << 32);
        c_.xmm[2] = two;
        c_.kregs[1] = 0;
    });
    halted(&s, "VADDSS {k1}{z}");
    assert_eq!(c.xmm[0], hi_tag << 32);
    assert_eq!(c.ymm_hi[0], 0);
}

#[test]
fn evex_avx512_fp_mask_kmov_illegal_forms_are_reported() {
    for (code, label) in [
        (
            vec![0xC5, 0xF0, 0x92, 0xC8, 0xF4],
            "KMOV vvvv≠1111b 真机 #UD",
        ),
        (vec![0xC5, 0xFC, 0x92, 0xC8, 0xF4], "KMOV L=1 真机 #UD"),
        (
            vec![0xC4, 0xE1, 0x7B, 0x90, 0xC8, 0xF4],
            "KMOV pp/W 错配真机 #UD",
        ),
        (
            vec![0xC5, 0xF8, 0x91, 0xC1, 0xF4],
            "KMOV 0x91 mod=3 真机 #UD",
        ),
        (
            vec![0xC4, 0x61, 0xF8, 0x90, 0xC1, 0xF4],
            "KMOV k≥8 真机 #UD",
        ),
        (
            vec![0x62, 0xF1, 0x74, 0x88, 0x58, 0x06, 0xF4],
            "EVEX z=1 aaa=0 真机 #UD",
        ),
    ] {
        let (c, _, s) = run(&code);
        assert!(matches!(s, Step::Fault(_)), "{label} 必须 Fault");
        assert!(
            !c.unsupported_opcodes.is_empty(),
            "{label} 必须进 unsupported_opcodes 报表"
        );
    }
}

#[test]
fn vex_avx512_opmask_logic_semantic_anchors() {
    // KANDW k1,k3,k2（c5 ec 41 cb）：vvvv=2(k2)、dst=k1、rm=k3；
    // 仅低 16 位按位与，高位清零，不写 EFLAGS。
    let (c, _, s) = run_with(&[0xC5, 0xEC, 0x41, 0xCB, 0xF4], |c_, _| {
        c_.kregs = [0, 0xFFFF, 0xFF00, 0x0FF0, 0, 0, 0, 0];
    });
    halted(&s, "KANDW k1,k2,k3");
    assert!(c.unsupported_opcodes.is_empty());
    assert_eq!(c.kregs[1], 0x0F00);
    assert_eq!(c.kregs[2], 0xFF00);
    assert_eq!(c.kregs[3], 0x0FF0);
    assert_eq!(c.flags & 0x41, 0);

    // KTESTQ k1,k3：ZF=(k1&k3)==0、CF=((~k1)&k3)==0，不写 k。
    let (c, _, s) = run_with(&[0xC4, 0xE1, 0xF8, 0x99, 0xCB, 0xF4], |c_, _| {
        c_.kregs = [0, 0x1111, 0, 0x2222, 0, 0, 0, 0];
    });
    halted(&s, "KTESTQ k1,k3");
    assert_eq!(c.kregs[1], 0x1111, "KTESTQ 不写 k");
    assert_eq!(c.flags & 0x41, 0x40, "ZF=1 CF=0");

    // KORTESTQ k1,k3：并集全 1 → CF=1、ZF=0。
    let (c, _, s) = run_with(&[0xC4, 0xE1, 0xF8, 0x98, 0xCB, 0xF4], |c_, _| {
        c_.kregs = [
            0,
            0xAAAA_AAAA_AAAA_AAAA,
            0,
            0x5555_5555_5555_5555,
            0,
            0,
            0,
            0,
        ];
    });
    halted(&s, "KORTESTQ k1,k3");
    assert_eq!(c.flags & 0x41, 0x01, "ZF=0 CF=1");
}

#[test]
fn vex_avx512_opmask_logic_illegal_forms_are_reported() {
    for (code, label) in [
        (vec![0xC5, 0xE8, 0x41, 0xCB, 0xF4], "KANDW L=0 真机 #UD"),
        (vec![0xC5, 0xFC, 0x44, 0xCB, 0xF4], "KNOTW L=1 真机 #UD"),
        (
            vec![0xC4, 0xE1, 0x87, 0x41, 0xCB, 0xF4],
            "KAND pp=F2 真机 #UD",
        ),
        (vec![0xC5, 0xEC, 0x41, 0x0B, 0xF4], "KAND mod≠3 真机 #UD"),
        (
            vec![0xC4, 0xE1, 0x04, 0x41, 0xCB, 0xF4],
            "KAND vvvv≥8 真机 #UD",
        ),
    ] {
        let (c, _, s) = run(&code);
        assert!(matches!(s, Step::Fault(_)), "{label} 必须 Fault");
        assert!(
            !c.unsupported_opcodes.is_empty(),
            "{label} 必须进 unsupported_opcodes 报表"
        );
    }
}

#[test]
fn vex_avx512_opmask_arith_semantic_anchors() {
    // KADDQ k1,k2,k3（c4 e1 ec 4a cb）：64 位加法，无进位、不写 EFLAGS。
    let (c, _, s) = run_with(&[0xC4, 0xE1, 0xEC, 0x4A, 0xCB, 0xF4], |c_, _| {
        c_.kregs = [
            0,
            0,
            0x0001_0000_0000_0001,
            0x0000_FFFF_FFFF_FFFF,
            0,
            0,
            0,
            0,
        ];
        c_.flags = 0x8d5;
    });
    halted(&s, "KADDQ k1,k2,k3");
    assert!(c.unsupported_opcodes.is_empty());
    assert_eq!(c.kregs[1], 0x0002_0000_0000_0000);
    assert_eq!(c.flags & 0x8d5, 0x8d5, "KADD 不改 EFLAGS");

    // KUNPCKWD k1,k2,k3（c5 ec 4b cb）：k2 低 16 位在高半、k3 低 16 位在低半。
    let (c, _, s) = run_with(&[0xC5, 0xEC, 0x4B, 0xCB, 0xF4], |c_, _| {
        c_.kregs = [0, 0, 0xDEAD_0004, 0xBEEF_0008, 0, 0, 0, 0];
    });
    halted(&s, "KUNPCKWD k1,k2,k3");
    assert_eq!(c.kregs[1], 0x0004_0008);

    // KSHIFTLD k1,k2,3（c4 e3 79 33 ca 03）：32 位左移并零扩展。
    let (c, _, s) = run_with(&[0xC4, 0xE3, 0x79, 0x33, 0xCA, 0x03, 0xF4], |c_, _| {
        c_.kregs = [0, 0, 0x0000_0000_8000_0001, 0, 0, 0, 0, 0];
        c_.flags = 0x8d5;
    });
    halted(&s, "KSHIFTLD k1,k2,3");
    assert_eq!(c.kregs[1], 0x8, "32 位左移截断并零扩展");
    assert_eq!(c.flags & 0x8d5, 0x8d5, "KSHIFT 不改 EFLAGS");

    // KSHIFTRQ k1,k2,64（c4 e3 f9 31 ca 40）：imm ≥ 64 → 归零。
    let (c, _, s) = run_with(&[0xC4, 0xE3, 0xF9, 0x31, 0xCA, 0x40, 0xF4], |c_, _| {
        c_.kregs = [0, 0xFFFF, 0xFFFF_FFFF_FFFF_FFFF, 0, 0, 0, 0, 0];
    });
    halted(&s, "KSHIFTRQ k1,k2,64");
    assert_eq!(c.kregs[1], 0);
}

#[test]
fn vex_avx512_opmask_arith_illegal_forms_are_reported() {
    for (code, label) in [
        (vec![0xC5, 0xE8, 0x4A, 0xCB, 0xF4], "KADD L=0 真机 #UD"),
        (
            vec![0xC4, 0xE1, 0xED, 0x4B, 0xCB, 0xF4],
            "KUNPCK pp=66 W=1 真机 #UD",
        ),
        (
            vec![0xC4, 0xE1, 0x8F, 0x4A, 0xCB, 0xF4],
            "KADD pp=F2 W=0 真机 #UD",
        ),
        (vec![0xC5, 0xEC, 0x4A, 0x0B, 0xF4], "KADD mod≠3 真机 #UD"),
        (
            vec![0xC4, 0xE3, 0xF8, 0x33, 0xCA, 0x03, 0xF4],
            "KSHIFTL pp=0 真机 #UD",
        ),
        (
            vec![0xC4, 0xE3, 0x78, 0x30, 0xCA, 0x03, 0xF4],
            "KSHIFTR pp=0 W=0 真机 #UD",
        ),
        (
            vec![0xC4, 0xE3, 0x71, 0x33, 0xCA, 0x03, 0xF4],
            "KSHIFTL vvvv≠1111b 真机 #UD",
        ),
    ] {
        let (c, _, s) = run(&code);
        assert!(matches!(s, Step::Fault(_)), "{label} 必须 Fault");
        assert!(
            !c.unsupported_opcodes.is_empty(),
            "{label} 必须进 unsupported_opcodes 报表"
        );
    }
}

#[test]
fn vex_avx512_opmask_byte_semantic_anchors() {
    // KANDB k1,k2,k3（c5 ed 41 cb）：仅低 8 位按位与，零扩展，不写 EFLAGS。
    let (c, _, s) = run_with(&[0xC5, 0xED, 0x41, 0xCB, 0xF4], |c_, _| {
        c_.kregs = [0, 0, 0xFF00_00F0, 0x0000_000F, 0, 0, 0, 0];
        c_.flags = 0x8d5;
    });
    halted(&s, "KANDB k1,k2,k3");
    assert_eq!(c.kregs[1], 0);
    assert_eq!(c.flags & 0x8d5, 0x8d5, "KANDB 不改 EFLAGS");

    // KADDB k1,k2,k3：8 位回绕，不写 CF。
    let (c, _, s) = run_with(&[0xC5, 0xED, 0x4A, 0xCB, 0xF4], |c_, _| {
        c_.kregs = [0, 0, 0xFF, 0x02, 0, 0, 0, 0];
        c_.flags = 0x8d5;
    });
    halted(&s, "KADDB k1,k2,k3");
    assert_eq!(c.kregs[1], 1);
    assert_eq!(c.flags & 0x8d5, 0x8d5, "KADDB 不改 EFLAGS");

    // KNOTB k1,k2：8 位取反零扩展。
    let (c, _, s) = run_with(&[0xC5, 0xF9, 0x44, 0xCA, 0xF4], |c_, _| {
        c_.kregs = [0, 0, 0xDEAD_00F0, 0, 0, 0, 0, 0];
    });
    halted(&s, "KNOTB k1,k2");
    assert_eq!(c.kregs[1], 0x0F);

    // KTESTB k2,k3：空集 → ZF=1 CF=0；KORTESTB 并集全 1 → ZF=0 CF=1。
    let (c, _, s) = run_with(&[0xC5, 0xF9, 0x99, 0xD3, 0xF4], |c_, _| {
        c_.kregs = [0, 0, 0x0F, 0xF0, 0, 0, 0, 0];
        c_.flags = 0x8d5;
    });
    halted(&s, "KTESTB k2,k3");
    assert_eq!(c.flags & 0x41, 0x40, "KTESTB ZF=1 CF=0");
    let (c, _, s) = run_with(&[0xC5, 0xF9, 0x98, 0xD3, 0xF4], |c_, _| {
        c_.kregs = [0, 0, 0x0F, 0xF0, 0, 0, 0, 0];
        c_.flags = 0x8d5;
    });
    halted(&s, "KORTESTB k2,k3");
    assert_eq!(c.flags & 0x41, 0x01, "KORTESTB ZF=0 CF=1");

    // KSHIFTLB/KSHIFTRB：8 位边界与 imm≥8 归零。
    let (c, _, s) = run_with(&[0xC4, 0xE3, 0x79, 0x32, 0xCA, 0x03, 0xF4], |c_, _| {
        c_.kregs = [0, 0, 0xFF, 0, 0, 0, 0, 0];
    });
    halted(&s, "KSHIFTLB k1,k2,3");
    assert_eq!(c.kregs[1], 0xF8);
    let (c, _, s) = run_with(&[0xC4, 0xE3, 0x79, 0x30, 0xCA, 0x08, 0xF4], |c_, _| {
        c_.kregs = [0, 0, 0xFF, 0, 0, 0, 0, 0];
    });
    halted(&s, "KSHIFTRB k1,k2,8");
    assert_eq!(c.kregs[1], 0);

    // KMOVB k←k / GPR→k / k→GPR / mem→k / k→mem。
    let (c, _, s) = run_with(&[0xC5, 0xF9, 0x90, 0xCA, 0xF4], |c_, _| {
        c_.kregs = [0, 0, 0xDEAD_00AB, 0, 0, 0, 0, 0];
    });
    halted(&s, "KMOVB k1,k2");
    assert_eq!(c.kregs[1], 0xAB);

    let (c, _, s) = run_with(&[0xC5, 0xF9, 0x92, 0xC8, 0xF4], |c_, _| {
        c_.regs[0] = 0xDEAD_BEEF_0000_00CD;
    });
    halted(&s, "KMOVB k1,eax");
    assert_eq!(c.kregs[1], 0xCD);

    let (c, _, s) = run_with(&[0xC5, 0xF9, 0x93, 0xC3, 0xF4], |c_, _| {
        c_.regs[0] = u64::MAX;
        c_.kregs[3] = 0xFFFF_FFFF_FFFF_FF3C;
    });
    halted(&s, "KMOVB eax,k3");
    assert_eq!(c.regs[0], 0x3C);

    let data = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];
    let (c, _, s) = run_with(&[0xC5, 0xF9, 0x90, 0x0E, 0xF4], |c_, m_| {
        c_.regs[6] = 0x9000;
        m_.write(0x9000, &data).unwrap();
    });
    halted(&s, "KMOVB k1,[rsi]");
    assert_eq!(c.kregs[1], 0x11);

    let (_, m, s) = run_with(&[0xC5, 0xF9, 0x91, 0x0E, 0xF4], |c_, m_| {
        c_.regs[6] = 0x9000;
        c_.kregs[1] = 0xDEAD_00EF;
        m_.write(0x9000, &data).unwrap();
    });
    halted(&s, "KMOVB [rsi],k1");
    assert_eq!(m.read_u32(0x9000).unwrap(), 0x4433_22EF);
}

#[test]
fn vex_avx512_opmask_byte_illegal_forms_are_reported() {
    for (code, label) in [
        (vec![0xC5, 0xE8, 0x41, 0xCB, 0xF4], "KANDB L=0 真机 #UD"),
        (vec![0xC5, 0xFD, 0x44, 0xCB, 0xF4], "KNOTB L=1 真机 #UD"),
        (
            vec![0xC4, 0xE1, 0x8B, 0x99, 0xCB, 0xF4],
            "KTESTB pp=F3 真机 #UD",
        ),
        (
            vec![0xC4, 0xE1, 0x8F, 0x4A, 0xCB, 0xF4],
            "KADDB pp=F2 真机 #UD",
        ),
        (
            vec![0xC4, 0xE3, 0x78, 0x30, 0xCA, 0x03, 0xF4],
            "KSHIFTRB pp=0 真机 #UD",
        ),
        (
            vec![0xC5, 0xF1, 0x90, 0xCA, 0xF4],
            "KMOVB vvvv≠1111b 真机 #UD",
        ),
        (
            vec![0xC5, 0xF9, 0x91, 0xCA, 0xF4],
            "KMOVB 0x91 mod=3 真机 #UD",
        ),
        (
            vec![0xC5, 0xF9, 0x92, 0x0E, 0xF4],
            "KMOVB 0x92 mod≠3 真机 #UD",
        ),
        (
            vec![0xC4, 0xC1, 0xED, 0x4A, 0xCB, 0xF4],
            "KADDB VEX.B k8..15 未实现",
        ),
    ] {
        let (c, _, s) = run(&code);
        assert!(matches!(s, Step::Fault(_)), "{label} 必须 Fault");
        assert!(
            !c.unsupported_opcodes.is_empty(),
            "{label} 必须进 unsupported_opcodes 报表"
        );
    }
}

#[test]
fn evex_zmm_fp_arith_semantic_anchors() {
    let one = 1.0f32.to_bits() as u128;
    let two = 2.0f32.to_bits() as u128;
    let quad = one | (one << 32) | (one << 64) | (one << 96);

    // VADDPS zmm0{k1}{z}, zmm1, zmm2（62 F1 74 C9 58 C2）：
    // k1=0xA5A5（16 位）按 16 个 32 位 lane 合并/归零，ZMM[511:256] 高半真实写入。
    let (c, _, s) = run_with(&[0x62, 0xF1, 0x74, 0xC9, 0x58, 0xC2, 0xF4], |c_, _| {
        c_.kregs[1] = 0xA5A5;
        c_.zmm_hi256[0] = [0xAAAA_AAAA_AAAA_AAAA_AAAA_AAAA_AAAA_AAAA; 2];
        c_.xmm[1] = quad;
        c_.ymm_hi[1] = quad;
        c_.zmm_hi256[1] = [quad, quad];
        c_.xmm[2] = quad;
        c_.ymm_hi[2] = quad;
        c_.zmm_hi256[2] = [quad, quad];
    });
    halted(&s, "VADDPS zmm0{k1}{z},zmm1,zmm2");
    // k1=0xA5A5 = 1010_0101_1010_0101：半 0/2 偶数 lane 启用，半 1/3 奇数 lane 启用；
    // z=1 归零禁用 lane，每个启用 lane 为 1.0+1.0=2.0。
    let even = two | (two << 64);
    let odd = (two << 32) | (two << 96);
    assert_eq!(c.xmm[0], even);
    assert_eq!(c.ymm_hi[0], odd);
    assert_eq!(c.zmm_hi256[0], [even, odd]);
    assert_eq!(c.kregs[1], 0xA5A5);
    assert_eq!(c.flags, 0);

    // VADDPS zmm0{k2}, zmm1, DWORD PTR [rsi]{1to16}（62 F1 74 5A 58 06）：
    // z=0 合并、k2=0x8000 仅最高 lane 启用，广播只读 4 字节；其余 lane 保留目的旧值。
    let data = [0x00, 0x00, 0x80, 0x3F, 0xFF, 0xFF, 0xFF, 0xFF];
    let (c, m, s) = run_with(&[0x62, 0xF1, 0x74, 0x5A, 0x58, 0x06, 0xF4], |c_, m_| {
        c_.kregs[2] = 0x8000;
        c_.xmm[0] = 0x5555_5555_5555_5555_5555_5555_5555_5555;
        c_.ymm_hi[0] = 0x5555_5555_5555_5555_5555_5555_5555_5555;
        c_.zmm_hi256[0] = [0x5555_5555_5555_5555_5555_5555_5555_5555; 2];
        m_.write(0x9000, &data).unwrap();
    });
    halted(&s, "VADDPS zmm0{k2},zmm1,DWORD BCST [rsi]");
    let old = 0x5555_5555_5555_5555_5555_5555_5555_5555u128;
    assert_eq!(c.xmm[0], old);
    assert_eq!(c.ymm_hi[0], old);
    assert_eq!(c.zmm_hi256[0][0], old);
    assert_eq!(
        c.zmm_hi256[0][1],
        (one << 96) | (old & ((1u128 << 96) - 1)),
        "最高 lane 0+1=1，其余保留旧值"
    );
    assert_eq!(m.read_u32(0x9000).unwrap(), 0x3F80_0000);

    // 64 字节内存源 VADDPD zmm0,zmm1,ZMMWORD PTR [rsi]（62 F1 F5 48 58 06）
    let (c, _, s) = run_with(&[0x62, 0xF1, 0xF5, 0x48, 0x58, 0x06, 0xF4], |c_, m_| {
        let f1 = 1.0f64.to_bits() as u128;
        for i in 0..8 {
            m_.write_u64(0x9000 + i * 8, 2.0f64.to_bits()).unwrap();
            let sh = ((i % 2) * 64) as u32;
            match i / 2 {
                0 => c_.xmm[1] |= f1 << sh,
                1 => c_.ymm_hi[1] |= f1 << sh,
                2 => c_.zmm_hi256[1][0] |= f1 << sh,
                _ => c_.zmm_hi256[1][1] |= f1 << sh,
            }
        }
    });
    halted(&s, "VADDPD zmm0,zmm1,ZMMWORD PTR [rsi]");
    let q = 3.0f64.to_bits() as u128;
    let half = q | (q << 64);
    assert_eq!(c.xmm[0], half);
    assert_eq!(c.ymm_hi[0], half);
    assert_eq!(c.zmm_hi256[0], [half, half]);
}

#[test]
fn evex_zmm_fp_arith_illegal_forms_are_reported() {
    for (code, label) in [
        (
            vec![0x62, 0xF1, 0x74, 0xC8, 0x58, 0xC2, 0xF4],
            "z=1 aaa=0 真机 #UD",
        ),
        (
            vec![0x62, 0xF1, 0xF4, 0x48, 0x58, 0xC2, 0xF4],
            "pp=0 W=1 真机 #UD",
        ),
        (
            vec![0x62, 0xF1, 0x75, 0x48, 0x58, 0xC2, 0xF4],
            "pp=1 W=0 真机 #UD",
        ),
        (
            vec![0x62, 0xF1, 0x70, 0x48, 0x58, 0xC2, 0xF4],
            "P1 bit2=0 真机 #UD",
        ),
        (
            vec![0x62, 0xF1, 0x74, 0x68, 0x58, 0xC2, 0xF4],
            "L'L=11 真机 #UD",
        ),
        (
            vec![0x62, 0xF1, 0x76, 0xC8, 0x58, 0xC2, 0xF4],
            "标量 L'L=10 且 z=1 aaa=0 真机 #UD",
        ),
        // 0.80.0：V'=0 / P0≠0xF1 扩展寄存器已实现，旧负例移除。
        // 0.81.0：op=0x51（EVEX VSQRT* + {er}/{sae}）已实现，旧负例移除（见 ADR 0081 / FVECT26）。
    ] {
        let (c, _, s) = run(&code);
        assert!(matches!(s, Step::Fault(_)), "{label} 必须 Fault");
        assert!(
            !c.unsupported_opcodes.is_empty(),
            "{label} 必须进 unsupported_opcodes 报表"
        );
    }
}

#[test]
fn evex_scalar_512_semantic_anchors() {
    let full = 0xDEAD_BEEF_CAFE_BABE_1234_5678_9ABC_DEF0u128;
    let one = 1.0f32.to_bits() as u128;
    let two = 2.0f32.to_bits() as u128;
    let three = 3.0f32.to_bits() as u128;

    // VADDSS zmm0, zmm1, zmm2（62 F1 76 48 58 C2）：L'L=10 标量只写低 32 位，
    // XMM[127:32] 取自第一源，YMM 高半与 ZMM[511:256] 清零（真机核准）。
    let (c, _, s) = run_with(&[0x62, 0xF1, 0x76, 0x48, 0x58, 0xC2, 0xF4], |c_, _| {
        c_.xmm[0] = full;
        c_.ymm_hi[0] = full;
        c_.zmm_hi256[0] = [full, full];
        c_.xmm[1] = one;
        c_.xmm[2] = two;
    });
    halted(&s, "VADDSS zmm0,zmm1,zmm2");
    assert_eq!(c.xmm[0], three);
    assert_eq!(c.ymm_hi[0], 0);
    assert_eq!(c.zmm_hi256[0], [0; 2]);
    assert_eq!(c.flags, 0);

    // VADDSS zmm0{k1}{z}, zmm1, DWORD PTR [rsi]（62 F1 76 C9 58 06）：
    // k1=0 且 z=1 → 低 32 位归零，XMM[127:32] 仍取自第一源，内存只读 4 字节。
    let data = [0x00, 0x00, 0x80, 0x3F, 0xFF, 0xFF, 0xFF, 0xFF];
    let (c, m, s) = run_with(&[0x62, 0xF1, 0x76, 0xC9, 0x58, 0x06, 0xF4], |c_, m_| {
        c_.kregs[1] = 0;
        c_.xmm[0] = full;
        c_.ymm_hi[0] = full;
        c_.zmm_hi256[0] = [full, full];
        c_.xmm[1] = one | (full & !((1u128 << 32) - 1));
        m_.write(0x9000, &data).unwrap();
    });
    halted(&s, "VADDSS zmm0{k1}{z},zmm1,DWORD PTR [rsi]");
    assert_eq!(c.xmm[0], full & !((1u128 << 32) - 1));
    assert_eq!(c.ymm_hi[0], 0);
    assert_eq!(c.zmm_hi256[0], [0; 2]);
    let mut out = [0u8; 8];
    m.read(0x9000, &mut out).unwrap();
    assert_eq!(&out[..], &data[..]);

    // VADDSD zmm0{k1}, zmm1, QWORD PTR [rsi]（62 F1 F7 49 58 06）：k1=1 合并，
    // 1.0 + 2.0 = 3.0（f64），XMM[127:64] 取自第一源。
    let sd = [0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x40];
    let (c, _, s) = run_with(&[0x62, 0xF1, 0xF7, 0x49, 0x58, 0x06, 0xF4], |c_, m_| {
        c_.kregs[1] = 1;
        c_.xmm[0] = full;
        c_.xmm[1] = 1.0f64.to_bits() as u128 | (full & !((1u128 << 64) - 1));
        m_.write(0x9000, &sd).unwrap();
    });
    halted(&s, "VADDSD zmm0{k1},zmm1,QWORD PTR [rsi]");
    assert_eq!(
        c.xmm[0],
        (3.0f64.to_bits() as u128) | (full & !((1u128 << 64) - 1))
    );
    assert_eq!(c.ymm_hi[0], 0);
    assert_eq!(c.zmm_hi256[0], [0; 2]);
}

#[test]
fn evex_scalar_512_illegal_and_out_of_scope_are_reported() {
    for (code, label) in [
        (
            vec![0x62, 0xF1, 0x76, 0xC8, 0x58, 0xC2, 0xF4],
            "标量 L'L=10 且 z=1 aaa=0 真机 #UD",
        ),
        (
            vec![0x62, 0xF1, 0x76, 0x88, 0x58, 0x06, 0xF4],
            "标量 L'L=01 且 z=1 aaa=0 真机 #UD",
        ),
        (
            vec![0x62, 0xF1, 0xF6, 0x48, 0x58, 0xC2, 0xF4],
            "标量 pp=2 W=1 真机 #UD",
        ),
        (
            vec![0x62, 0xF1, 0x77, 0x48, 0x58, 0xC2, 0xF4],
            "标量 pp=3 W=0 真机 #UD",
        ),
        (
            vec![0x62, 0xF1, 0x76, 0x58, 0x06, 0xF4],
            "标量 b=1 内存源真机 #UD",
        ),
        // 0.80.0：标量 V'=0 / P0≠0xF1 扩展寄存器已实现，旧负例移除。
        // 0.81.0：op=0x51（EVEX VSQRT* + {er}/{sae}）已实现，旧负例移除（见 ADR 0081 / FVECT26）。
    ] {
        let (c, _, s) = run(&code);
        assert!(matches!(s, Step::Fault(_)), "{label} 必须 Fault");
        assert!(
            !c.unsupported_opcodes.is_empty(),
            "{label} 必须进 unsupported_opcodes 报表"
        );
    }
}

#[test]
fn evex_ext_regs_semantic_anchors() {
    // 0.80.0：EVEX 32 寄存器扩展（ADR 0080 / FVECT25）。
    // 62 A1 76 40 58 C2 = vaddss xmm16, xmm17, xmm18（L'L=10，V'=0，X̄=0）
    let one = 1.0f32.to_bits() as u128;
    let two = 2.0f32.to_bits() as u128;
    let three = 3.0f32.to_bits() as u128;
    let full = 0xDEAD_BEEF_CAFE_BABE_1234_5678_9ABC_DEF0u128;
    let (c, _, s) = run_with(&[0x62, 0xA1, 0x76, 0x40, 0x58, 0xC2, 0xF4], |c_, _| {
        c_.xmm[16] = full;
        c_.ymm_hi[16] = full;
        c_.zmm_hi256[16] = [full, full];
        c_.xmm[17] = one | (full & !((1u128 << 32) - 1));
        c_.ymm_hi[17] = full;
        c_.xmm[18] = two;
    });
    halted(&s, "VADDSS xmm16,xmm17,xmm18");
    assert_eq!(c.xmm[16], three | (full & !((1u128 << 32) - 1)));
    assert_eq!(c.ymm_hi[16], 0);
    assert_eq!(c.zmm_hi256[16], [0; 2]);
    assert_eq!(c.ymm_hi[17], full, "第一源高半不改写");

    // 62 71 74 59 58 06 = vaddps zmm8{k1}, zmm1, DWORD BCST [rsi]（R̄=0→+8、b=1 广播）
    let data = [0x00, 0x00, 0x80, 0x3F];
    let one_u32 = one as u32;
    let all_one = ((one_u32 as u128) << 96)
        | ((one_u32 as u128) << 64)
        | ((one_u32 as u128) << 32)
        | (one_u32 as u128);
    let (c, _, s) = run_with(&[0x62, 0x71, 0x74, 0x59, 0x58, 0x06, 0xF4], |c_, m_| {
        c_.kregs[1] = 0x0000_FFFF;
        c_.xmm[1] = all_one;
        c_.xmm[8] = full;
        m_.write(0x9000, &data).unwrap();
    });
    halted(&s, "VADDPS zmm8{k1},zmm1,DWORD BCST [rsi]");
    let two_u32 = two as u32;
    let all_two = ((two_u32 as u128) << 96)
        | ((two_u32 as u128) << 64)
        | ((two_u32 as u128) << 32)
        | (two_u32 as u128);
    assert_eq!(c.xmm[8], all_two);
    assert_eq!(c.ymm_hi[8], all_one, "广播 1.0 + 第一源高 128 位 0");
    assert_eq!(c.zmm_hi256[8], [all_one, all_one]);

    // 62 61 FE 48 6F 06 = vmovdqu64 zmm24, ZMMWORD PTR [rsi]（R̄=0,R̄'=0→+16）
    let buf = [0x5Au8; 64];
    let (c, _, s) = run_with(&[0x62, 0x61, 0xFE, 0x48, 0x6F, 0x06, 0xF4], |c_, m_| {
        c_.xmm[24] = full;
        m_.write(0x9000, &buf).unwrap();
    });
    halted(&s, "VMOVDQU64 zmm24, [rsi]");
    let half = u128::from_le_bytes([0x5A; 16]);
    assert_eq!(c.xmm[24], half);
    assert_eq!(c.ymm_hi[24], half);
    assert_eq!(c.zmm_hi256[24], [half, half]);
}

#[test]
fn evex_ext_regs_illegal_and_out_of_scope_are_reported() {
    for (code, label) in [
        (
            vec![0x62, 0xE1, 0x76, 0x68, 0x58, 0xC2, 0xF4],
            "扩展寄存器 + L'L=11 真机 #UD",
        ),
        (
            vec![0x62, 0xA1, 0x76, 0xC8, 0x58, 0xC2, 0xF4],
            "扩展寄存器 + z=1 aaa=0 真机 #UD",
        ),
        (
            vec![0x62, 0xF2, 0x76, 0x48, 0x58, 0xC2, 0xF4],
            "扩展寄存器 + map=0F38 未实现",
        ),
        (
            vec![0x62, 0xA1, 0x76, 0x50, 0x58, 0xC2, 0xF4],
            "标量 b=1 寄存器源 {ru-sae} 合法超子集",
        ),
    ] {
        let (c, _, s) = run(&code);
        assert!(matches!(s, Step::Fault(_)), "{label} 必须 Fault");
        assert!(
            !c.unsupported_opcodes.is_empty(),
            "{label} 必须进 unsupported_opcodes 报表"
        );
    }
    // REX 前缀在 EVEX 前 → #UD，不进报表
    let (c, _, s) = run(&[0x48, 0x62, 0xA1, 0x76, 0x40, 0x58, 0xC2, 0xF4]);
    assert!(matches!(s, Step::Fault(_)));
    assert!(c.unsupported_opcodes.is_empty());
}

#[test]
fn evex_sqrt_er_semantic_anchors() {
    // 0.81.0：EVEX VSQRT*（0x51）+ {er}/{sae}（ADR 0081 / FVECT26）。
    let two = 2.0f64.to_bits() as u128;
    let full = 0xDEAD_BEEF_CAFE_BABE_1234_5678_9ABC_DEF0u128;

    // 62 F1 EF (38/58/78) 51 C1 = vsqrtsd xmm0,xmm2,xmm1{rn/rd/ru/rz-sae}
    for (ll, want) in [
        (0u8, 0x3FF6_A09E_667F_3BCDu64),
        (1, 0x3FF6_A09E_667F_3BCC),
        (2, 0x3FF6_A09E_667F_3BCD),
        (3, 0x3FF6_A09E_667F_3BCC),
    ] {
        let code = [0x62, 0xF1, 0xEF, (ll << 5) | 0x18, 0x51, 0xC1, 0xF4];
        let (c, _, s) = run_with(&code, |c_, _| {
            c_.xmm[1] = two;
            c_.xmm[2] = full;
        });
        halted(&s, "VSQRTSD {er}");
        assert_eq!(c.xmm[0] as u64, want, "vsqrtsd {{er}} ll={ll}");
        assert_eq!(c.xmm[0] >> 64, full >> 64, "XMM[127:64] 取自第一源");
        assert_eq!(c.ymm_hi[0], 0);
        assert_eq!(c.zmm_hi256[0], [0; 2]);
    }
    // 62 F1 FD 38 51 C2 = vsqrtpd zmm0,zmm2{rd-sae}（强制 512 位）
    let (c, _, s) = run_with(&[0x62, 0xF1, 0xFD, 0x38, 0x51, 0xC2, 0xF4], |c_, _| {
        let v = two | (two << 64);
        c_.xmm[2] = v;
        c_.ymm_hi[2] = v;
        c_.zmm_hi256[2] = [v, v];
    });
    halted(&s, "VSQRTPD {rd-sae}");
    let v = 0x3FF6_A09E_667F_3BCCu128 | (0x3FF6_A09E_667F_3BCCu128 << 64);
    assert_eq!(
        [c.xmm[0], c.ymm_hi[0], c.zmm_hi256[0][0], c.zmm_hi256[0][1]],
        [v; 4]
    );
}

#[test]
fn evex_sqrt_er_illegal_and_out_of_scope_are_reported() {
    for (code, label) in [
        (
            vec![0x62, 0xF1, 0x7C, 0x68, 0x51, 0xC2, 0xF4],
            "打包 L'L=11 非 {er} #UD",
        ),
        (
            vec![0x62, 0xF1, 0x76, 0xC8, 0x51, 0xC2, 0xF4],
            "z=1 aaa=0 #UD",
        ),
        (
            vec![0x62, 0xF1, 0xF6, 0x48, 0x51, 0xC2, 0xF4],
            "pp=2 W=1 #UD",
        ),
        (
            vec![0x62, 0xF1, 0x74, 0x40, 0x51, 0xC2, 0xF4],
            "打包 V'=0 #UD",
        ),
        (
            vec![0x62, 0xF1, 0x6C, 0x48, 0x51, 0xC2, 0xF4],
            "打包 vvvv≠1111b #UD",
        ),
        (
            vec![0x62, 0xF1, 0x76, 0x58, 0x51, 0x06, 0xF4],
            "标量 b=1 内存源 #UD",
        ),
        (
            vec![0x62, 0xF2, 0x7C, 0x48, 0x51, 0xC2, 0xF4],
            "map=0F38 未实现",
        ),
    ] {
        let (c, _, s) = run(&code);
        assert!(matches!(s, Step::Fault(_)), "{label} 必须 Fault");
        assert!(!c.unsupported_opcodes.is_empty(), "{label} 必须进报表");
    }
    let (c, _, s) = run(&[0x48, 0x62, 0xF1, 0x7C, 0x38, 0x51, 0xC2, 0xF4]);
    assert!(matches!(s, Step::Fault(_)));
    assert!(c.unsupported_opcodes.is_empty(), "REX+EVEX #UD 不进报表");
}

#[test]
fn evex_scalef_er_semantic_anchors() {
    // 0.82.0：EVEX map=0F38 VSCALEF*（0x2C/0x2D）+ {er}/{sae}（ADR 0082 / FVECT27）。
    // 62 F2 75 (08/28/48/68) 2C C2 = vscalefps zmm0,zmm2,zmm1{rn/rd/ru/rz-sae}
    let a = [0x0080_0003u64, 0x8080_0003, 0x7F7F_FFFF, 0x3F80_0001];
    let e = [0xBF80_0000u64, 0xBF80_0000, 0x3F80_0000, 0x3F00_0000];
    let mut z1 = 0u128;
    let mut z2 = 0u128;
    for i in 0..4 {
        z1 |= (a[i] as u128) << (i * 32);
        z2 |= (e[i] as u128) << (i * 32);
    }
    for (ll, want) in [
        (0u8, [0x0040_0002u64, 0x8040_0002, 0x7F80_0000, 0x3F80_0001]),
        (1, [0x0040_0001, 0x8040_0002, 0x7F7F_FFFF, 0x3F80_0001]),
        (2, [0x0040_0002, 0x8040_0001, 0x7F80_0000, 0x3F80_0001]),
        (3, [0x0040_0001, 0x8040_0001, 0x7F7F_FFFF, 0x3F80_0001]),
    ] {
        let code = [0x62, 0xF2, 0x75, (ll << 5) | 0x18, 0x2C, 0xC2, 0xF4];
        let (c, _, s) = run_with(&code, |c_, _| {
            c_.xmm[1] = z1;
            c_.xmm[2] = z2;
        });
        halted(&s, "VSCALEFPS {er}");
        let lanes = [
            (c.xmm[0] as u32) as u64,
            ((c.xmm[0] >> 32) as u32) as u64,
            ((c.xmm[0] >> 64) as u32) as u64,
            ((c.xmm[0] >> 96) as u32) as u64,
        ];
        assert_eq!(lanes, want, "vscalefps {{er}} ll={ll} 舍入结果");
    }
    // 标量 floor 指数：指数源 -0.5（0xBF00_0000）→ floor=-1，0.25 * 2^-1 = 0.125。
    // 62 F2 75 08 2D C1 = vscalefss xmm0,xmm1,xmm2
    let (c, _, s) = run_with(&[0x62, 0xF2, 0x75, 0x08, 0x2D, 0xC2, 0xF4], |c_, _| {
        c_.xmm[1] = 0x3E80_0000;
        c_.xmm[2] = 0xBF00_0000;
    });
    halted(&s, "VSCALEFSS floor");
    assert_eq!(c.xmm[0] as u32, 0x3E00_0000, "0.25 * 2^floor(-0.5) = 0.125");
    assert_eq!(c.xmm[0] >> 64, 0);
    assert_eq!(c.ymm_hi[0], 0);
    assert_eq!(c.zmm_hi256[0], [0; 2]);
}

#[test]
fn evex_scalef_er_illegal_and_out_of_scope_are_reported() {
    for (code, label) in [
        (
            vec![0x62, 0xF2, 0x75, 0x68, 0x2C, 0xC2, 0xF4],
            "打包 L'L=11 非 {er} #UD",
        ),
        (
            vec![0x62, 0xF2, 0x75, 0xC8, 0x2D, 0xC2, 0xF4],
            "z=1 aaa=0 #UD",
        ),
        (vec![0x62, 0xF2, 0x74, 0x48, 0x2C, 0xC2, 0xF4], "pp=0 #UD"),
        (
            vec![0x62, 0xF3, 0x75, 0x48, 0x2C, 0xC2, 0xF4],
            "map=0F3A 未实现",
        ),
        (
            vec![0x62, 0xF2, 0x75, 0x58, 0x2D, 0x06, 0xF4],
            "标量 b=1 内存源 #UD",
        ),
    ] {
        let (c, _, s) = run(&code);
        assert!(matches!(s, Step::Fault(_)), "{label} 必须 Fault");
        assert!(!c.unsupported_opcodes.is_empty(), "{label} 必须进报表");
    }
    let (c, _, s) = run(&[0x48, 0x62, 0xF2, 0x75, 0x38, 0x2C, 0xC2, 0xF4]);
    assert!(matches!(s, Step::Fault(_)));
    assert!(c.unsupported_opcodes.is_empty(), "REX+EVEX #UD 不进报表");
}
