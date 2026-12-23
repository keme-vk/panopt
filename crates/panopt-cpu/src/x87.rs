//! 0.59.0 / WP3.7：x87 80 位扩展精度浮点内核（最小子集）。
//!
//! 纯函数式实现：不读宿主浮点环境、零外部 crate、无 `unsafe`；所有算术用
//! `u128` 精确整数 + 显式舍入核完成（不调用 `f32`/`f64` 运算），保证跨平台确定性。
//! 语义口径由 `differential/float_vectors_x87.py`（PANOPT-FVECT5，5331 行表）锚定，
//! 该表另经真机 x87 探针（gcc 内联 asm 逐行执行）全量比对一致（ADR 0059）。
//!
//! 口径要点（真机探针见 ADR 0059）：
//! - 80 位格式：sign=bit79、exp=bits78..64（偏置 16383）、mant=bits63..0（bit63=显式整数位 j）。
//! - PC 控制字（bits9..8）把结果舍入到 24/53/64 位有效精度，指数范围保持 [−16382, 16383]
//!   （不按 f32/f64 的指数范围截断）；RC（bits11..10）0=RNE、1=向 −inf、2=向 +inf、3=向零。
//! - underflow 为**舍入后 tininess**：结果为次正规/零且不精确 → UE+PE。
//! - 无效编码操作数（exp≠0 且 j=0 的 unnormal；exp=7FFF 且 j=0 的「不支持 NaN」）优先于
//!   NaN 传播，按无效运算返回负 indefinite + IE。
//! - 除零只置 ZE（不置 DE）；DE 由参与运算的次正规操作数置位。
//! - 双 NaN：quiet 位（bit62）置位后按 payload 取大者，相等取符号 0 者；任一 SNaN → IE。

/// 状态字（低标志位）常量；与 `Cpu.x87_sw` 位布局一致。
pub(crate) const IE: u16 = 0x01;
pub(crate) const DE: u16 = 0x02;
pub(crate) const ZE: u16 = 0x04;
pub(crate) const OE: u16 = 0x08;
pub(crate) const UE: u16 = 0x10;
pub(crate) const PE: u16 = 0x20;
pub(crate) const SF: u16 = 0x40;
pub(crate) const C1: u16 = 0x200;

/// FINIT 控制字复位值（真机：0x037F，实测 FNSTCW 读回 0x037F）。
pub(crate) const DEFAULT_CW: u16 = 0x037F;

/// 80 位值掩码（`u128` 存低 80 位）。
pub(crate) const MASK80: u128 = (1u128 << 80) - 1;

const MANT_J: u64 = 1 << 63;
const QUIET: u64 = 1 << 62;
/// 负 indefinite：sign=1、exp=7FFF、mant=0xC000000000000000。
pub(crate) const INDEF: u128 = (1u128 << 79) | (0x7FFF_u128 << 64) | 0xC000_0000_0000_0000u128;

const EMIN: i64 = -16382;
const EMAX: i64 = 16383;

/// 真机 FLDCW 写入掩码：bits 15..13 清零、bit12 保留、bit7 清零、bit6 强制 1。
pub(crate) fn sanitize_cw(v: u16) -> u16 {
    (v & 0x1F7F) | 0x0040
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Class {
    Zero,
    Denorm,
    Normal,
    Inf,
    Qnan,
    Snan,
    Unnormal,
    /// exp=7FFF 且 j=0 的「不支持格式」NaN 编码（真机按无效操作数处理）。
    Invalid,
}

pub(crate) fn parts(v: u128) -> (u8, u16, u64) {
    (((v >> 79) & 1) as u8, ((v >> 64) & 0x7FFF) as u16, v as u64)
}

pub(crate) fn pack80(sign: u8, exp: u16, mant: u64) -> u128 {
    (((sign & 1) as u128) << 79) | (((exp & 0x7FFF) as u128) << 64) | (mant as u128)
}

pub(crate) fn classify(v: u128) -> Class {
    let (_, e, m) = parts(v);
    if e == 0x7FFF {
        if m == MANT_J {
            Class::Inf
        } else if m >> 63 == 0 {
            Class::Invalid
        } else if (m >> 62) & 1 == 1 {
            Class::Qnan
        } else {
            Class::Snan
        }
    } else if e == 0 {
        if m == 0 {
            Class::Zero
        } else {
            Class::Denorm
        }
    } else if m >> 63 == 0 {
        Class::Unnormal
    } else {
        Class::Normal
    }
}

/// 有限非零值的精确表示 `(sign, m, exp)`：值 = sign × m × 2^exp，m 的 bit63 = 1。
pub(crate) fn finite_sig_exp(v: u128) -> (u8, u128, i64) {
    let (s, e, m) = parts(v);
    if e != 0 {
        // 正规（j=1）；调用方已排除 unnormal。
        (s, m as u128, e as i64 - 16446)
    } else {
        // 次正规/伪次正规：值 = m × 2^-16445，规格化到 bit63。
        let k = 63 - m.leading_zeros(); // 0..=63
        let sig = (m as u128) << (63 - k);
        (s, sig, k as i64 - 16508)
    }
}

/// 舍入核输出。
#[derive(Debug, Clone, Copy)]
pub(crate) enum Rounded {
    Zero,
    Finite { q: u128, qexp: i64 },
    Overflow { is_inf: bool },
}

fn is_inf_for(sign: u8, rc: u8) -> bool {
    match rc {
        0 => true,
        1 => sign == 1,
        2 => sign == 0,
        _ => false,
    }
}

/// 通用精确舍入：输入 `(sig + eps) × 2^exp`（0 ≤ eps < 1，sticky 表示 eps ≠ 0），
/// 舍入到 p 位精度、指数范围 [emin, emax]；返回舍入结果与状态字标志（含 base 的粘滞位）。
#[allow(clippy::too_many_arguments)]
fn round_core(
    sign: u8,
    sig: u128,
    exp: i64,
    sticky: bool,
    p: u32,
    emin: i64,
    emax: i64,
    rc: u8,
    base: u16,
) -> (Rounded, u16) {
    if sig == 0 {
        return (Rounded::Zero, base);
    }
    let bits = (128 - sig.leading_zeros()) as i64;
    let e = bits - 1 + exp;
    if e > emax {
        let is_inf = is_inf_for(sign, rc);
        let fl = base | OE | PE | if is_inf { C1 } else { 0 };
        return (Rounded::Overflow { is_inf }, fl);
    }
    let qexp = if e >= emin {
        e - p as i64 + 1
    } else {
        emin - p as i64 + 1
    };
    let sh = qexp - exp;
    let q0: u128;
    let inexact: bool;
    // cmp: 0 = 低于半位，1 = 恰好半位（tie），2 = 高于半位
    let cmp: u8;
    if sh > 0 {
        if sh >= 129 {
            q0 = 0;
            inexact = true;
            cmp = 0;
        } else if sh == 128 {
            q0 = 0;
            inexact = true;
            let half: u128 = 1u128 << 127;
            cmp = if sig > half {
                2
            } else if sig < half {
                0
            } else if sticky {
                2
            } else {
                1
            };
        } else {
            let shu = sh as u32;
            q0 = sig >> shu;
            let rem = sig & ((1u128 << shu) - 1);
            let half = 1u128 << (shu - 1);
            inexact = rem != 0 || sticky;
            cmp = if rem > half {
                2
            } else if rem < half {
                0
            } else if sticky {
                2
            } else {
                1
            };
        }
    } else {
        // 不变量：sticky 仅在 sh > 0 出现（见 add_magnitudes 的守卫位/精确分离）；
        // 此处 l = -sh ≤ 63，左移不溢出 u128。
        let l = (-sh) as u32;
        q0 = if l >= 128 { 0 } else { sig << l };
        inexact = sticky;
        cmp = 0;
    }
    let up = match rc {
        0 => cmp == 2 || (cmp == 1 && (q0 & 1) == 1),
        1 => sign == 1 && inexact,
        2 => sign == 0 && inexact,
        _ => false,
    };
    let q = q0 + up as u128;
    let mut fl = base | if inexact { PE } else { 0 } | if up { C1 } else { 0 };
    if q == 0 {
        if inexact {
            fl |= UE;
        }
        return (Rounded::Zero, fl);
    }
    let qbits = (128 - q.leading_zeros()) as i64;
    let e_res = qbits - 1 + qexp;
    if e_res > emax {
        let is_inf = is_inf_for(sign, rc);
        let fl2 = base | OE | PE | if is_inf { C1 } else { 0 };
        return (Rounded::Overflow { is_inf }, fl2);
    }
    if e_res < emin && inexact {
        fl |= UE;
    }
    (Rounded::Finite { q, qexp }, fl)
}

/// 把舍入结果打包为 80 位值。
fn pack_rounded80(sign: u8, r: Rounded, p: u32, fl: u16) -> (u128, u16) {
    match r {
        Rounded::Zero => (pack80(sign, 0, 0), fl),
        Rounded::Overflow { is_inf } => {
            if is_inf {
                (pack80(sign, 0x7FFF, MANT_J), fl)
            } else {
                (pack80(sign, 0x7FFE, u64::MAX), fl)
            }
        }
        Rounded::Finite { q, qexp } => {
            let qbits = (128 - q.leading_zeros()) as i64;
            let e_res = qbits - 1 + qexp;
            if e_res >= EMIN {
                let mant64: u64 = if qbits >= 64 {
                    (q >> (qbits - 64)) as u64
                } else {
                    (q << (64 - qbits)) as u64
                };
                (pack80(sign, (e_res + 16383) as u16, mant64), fl)
            } else {
                // 次正规：网格 2^-16445，q 至多 p-1 位。
                let mant64 = (q << (64 - p)) as u64;
                (pack80(sign, 0, mant64), fl)
            }
        }
    }
}

fn round_pack80(
    sign: u8,
    sig: u128,
    exp: i64,
    sticky: bool,
    p: u32,
    rc: u8,
    base: u16,
) -> (u128, u16) {
    let (r, fl) = if sig == 0 {
        (Rounded::Zero, base)
    } else {
        round_core(sign, sig, exp, sticky, p, EMIN, EMAX, rc, base)
    };
    pack_rounded80(sign, r, p, fl)
}

fn nan_result(a: u128, b: u128) -> (u128, u16) {
    let (sa, _, ma) = parts(a);
    let (sb, _, mb) = parts(b);
    let ca = classify(a);
    let cb = classify(b);
    let mut ie = 0u16;
    if ca == Class::Snan || cb == Class::Snan {
        ie = IE;
    }
    let mut best: Option<(u64, u8)> = None;
    for (s, m, c) in [(sa, ma, ca), (sb, mb, cb)] {
        if !matches!(c, Class::Qnan | Class::Snan) {
            continue;
        }
        let key = m | QUIET;
        match best {
            None => best = Some((key, s)),
            Some((bk, bs)) => {
                if key > bk || (key == bk && bs == 1 && s == 0) {
                    best = Some((key, s));
                }
            }
        }
    }
    let (key, s) = best.unwrap_or((QUIET, 0));
    (pack80(s, 0x7FFF, key), ie)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ArithOp {
    Fadd,
    Fsub,
    Fsubr,
    Fmul,
    Fdiv,
    Fdivr,
}

/// 有限同号/异号量值相加（含对齐守卫位），返回 `(sign, sig, exp, sticky, exact_zero)`。
fn add_magnitudes(
    s1: u8,
    m1: u128,
    e1: i64,
    s2: u8,
    m2: u128,
    e2: i64,
    same_sign: bool,
) -> (u8, u128, i64, bool, bool) {
    let ((sa, ma, ea), (sb, mb, eb)) = if e1 >= e2 {
        ((s1, m1, e1), (s2, m2, e2))
    } else {
        ((s2, m2, e2), (s1, m1, e1))
    };
    let diff = ea - eb;
    if diff < 64 {
        // 精确路径：把 ma 左移 diff 位后与 mb 在 u128 内精确相加减。
        let a_int = ma << (diff as u32);
        if same_sign {
            let sig = a_int + mb;
            return (sa, sig, eb, false, false);
        }
        // 异号：先比较量值。
        let b_int = mb;
        if a_int == b_int {
            return (0, 0, 0, false, true);
        }
        if a_int > b_int {
            (sa, a_int - b_int, eb, false, false)
        } else {
            (sb, b_int - a_int, eb, false, false)
        }
    } else {
        // 守卫位路径：guard = 8 位；EA 至少比 EB 大 64 个二进制指数。
        let acc = ma << 8;
        let total = mb << 8;
        let (bpart, bsticky) = if diff >= 72 {
            (0u128, true)
        } else {
            let d = diff as u32;
            (total >> d, (total & ((1u128 << d) - 1)) != 0)
        };
        let exp = ea - 8;
        if same_sign {
            (sa, acc + bpart, exp, bsticky, false)
        } else if bsticky {
            // 真值 = acc − (bpart + f) = (acc − bpart − 1) + (1 − f)，0 < 1−f < 1。
            (sa, acc - bpart - 1, exp, true, false)
        } else {
            (sa, acc - bpart, exp, false, false)
        }
    }
}

/// x87 四则：返回 `(结果 80 位, 状态字标志)`。
pub(crate) fn arith(op: ArithOp, a: u128, b: u128, cw: u16) -> (u128, u16) {
    let rc = ((cw >> 10) & 3) as u8;
    let pc = ((cw >> 8) & 3) as u32;
    let p = match pc {
        0 => 24,
        2 => 53,
        _ => 64,
    };
    let mut a = a & MASK80;
    let mut b = b & MASK80;
    let mut ca = classify(a);
    let mut cb = classify(b);
    let (mut sa, _, _) = parts(a);
    let (mut sb, _, _) = parts(b);

    // 1) 无效编码操作数优先于 NaN 传播。
    if matches!(ca, Class::Unnormal | Class::Invalid)
        || matches!(cb, Class::Unnormal | Class::Invalid)
    {
        return (INDEF, IE);
    }
    // 2) NaN 传播。
    if matches!(ca, Class::Qnan | Class::Snan) || matches!(cb, Class::Qnan | Class::Snan) {
        return nan_result(a, b);
    }
    let de = if matches!(ca, Class::Denorm) || matches!(cb, Class::Denorm) {
        DE
    } else {
        0
    };

    // 3) 归约到 add / mul / div。
    let kind = match op {
        ArithOp::Fsub => {
            b ^= 1u128 << 79;
            sb ^= 1;
            cb = classify(b);
            ArithOp::Fadd
        }
        ArithOp::Fsubr => {
            a ^= 1u128 << 79;
            sa ^= 1;
            ca = classify(a);
            ArithOp::Fadd
        }
        ArithOp::Fdivr => {
            core::mem::swap(&mut a, &mut b);
            core::mem::swap(&mut sa, &mut sb);
            core::mem::swap(&mut ca, &mut cb);
            ArithOp::Fdiv
        }
        other => other,
    };

    match kind {
        ArithOp::Fadd => {
            if ca == Class::Inf && cb == Class::Inf {
                if sa == sb {
                    return (pack80(sa, 0x7FFF, MANT_J), de);
                }
                return (INDEF, IE);
            }
            if ca == Class::Inf {
                return (a, de);
            }
            if cb == Class::Inf {
                return (b, de);
            }
            if ca == Class::Zero && cb == Class::Zero {
                let sgn = if sa == sb {
                    sa
                } else if rc == 1 {
                    1
                } else {
                    0
                };
                return (pack80(sgn, 0, 0), de);
            }
            if ca == Class::Zero {
                let (_, sig, exp) = finite_sig_exp(b);
                return round_pack80(sb, sig, exp, false, p, rc, de);
            }
            if cb == Class::Zero {
                let (_, sig, exp) = finite_sig_exp(a);
                return round_pack80(sa, sig, exp, false, p, rc, de);
            }
            let (fa_s, fa_m, fa_e) = finite_sig_exp(a);
            let (fb_s, fb_m, fb_e) = finite_sig_exp(b);
            let same = fa_s == fb_s;
            let (sign, sig, exp, sticky, zero) =
                add_magnitudes(fa_s, fa_m, fa_e, fb_s, fb_m, fb_e, same);
            if zero {
                let sgn = if rc == 1 { 1 } else { 0 };
                return (pack80(sgn, 0, 0), de);
            }
            round_pack80(sign, sig, exp, sticky, p, rc, de)
        }
        ArithOp::Fmul => {
            let sgn = sa ^ sb;
            if (ca == Class::Zero && cb == Class::Inf) || (ca == Class::Inf && cb == Class::Zero) {
                return (INDEF, IE);
            }
            if ca == Class::Inf || cb == Class::Inf {
                return (pack80(sgn, 0x7FFF, MANT_J), de);
            }
            if ca == Class::Zero || cb == Class::Zero {
                return (pack80(sgn, 0, 0), de);
            }
            let (_, ma, ea) = finite_sig_exp(a);
            let (_, mb, eb) = finite_sig_exp(b);
            let sig = ma * mb;
            round_pack80(sgn, sig, ea + eb, false, p, rc, de)
        }
        ArithOp::Fdiv => {
            let sgn = sa ^ sb;
            if (ca == Class::Zero && cb == Class::Zero) || (ca == Class::Inf && cb == Class::Inf) {
                return (INDEF, IE);
            }
            if ca == Class::Inf {
                return (pack80(sgn, 0x7FFF, MANT_J), de);
            }
            if cb == Class::Inf {
                return (pack80(sgn, 0, 0), de);
            }
            if cb == Class::Zero {
                // 真机：除零只置 ZE，不置 DE（即便分子为次正规）。
                return (pack80(sgn, 0x7FFF, MANT_J), ZE);
            }
            if ca == Class::Zero {
                return (pack80(sgn, 0, 0), de);
            }
            let (_, ma, ea) = finite_sig_exp(a);
            let (_, mb, eb) = finite_sig_exp(b);
            // q = floor(ma × 2^126 / mb)，余数非零 → sticky。
            let mut q = ma / mb;
            let mut rem = ma % mb;
            for _ in 0..126 {
                rem <<= 1;
                q <<= 1;
                if rem >= mb {
                    rem -= mb;
                    q |= 1;
                }
            }
            round_pack80(sgn, q, ea - eb - 126, rem != 0, p, rc, de)
        }
        // 归约后不会到这两个分支。
        ArithOp::Fsub | ArithOp::Fsubr | ArithOp::Fdivr => unreachable!(),
    }
}

// ---------------------------------------------------------------- f32/f64 ↔ 80 位

/// FLD m32：f32 位模式 → (80 位值, 标志)。
pub(crate) fn fld32(w: u32) -> (u128, u16) {
    let s = ((w >> 31) & 1) as u8;
    let e = (w >> 23) & 0xFF;
    let f = w & 0x7F_FFFF;
    if e == 0xFF {
        if f == 0 {
            return (pack80(s, 0x7FFF, MANT_J), 0);
        }
        let mant = MANT_J | ((f as u64) << 40);
        if (f >> 22) & 1 == 1 {
            (pack80(s, 0x7FFF, mant), 0)
        } else {
            (pack80(s, 0x7FFF, mant | QUIET), IE)
        }
    } else if e == 0 {
        if f == 0 {
            (pack80(s, 0, 0), 0)
        } else {
            let k = 31 - f.leading_zeros(); // 0..=22
            let mant = (f as u64) << (63 - k);
            let ef = (16234 + k) as u16;
            (pack80(s, ef, mant), DE)
        }
    } else {
        let mant = ((1u64 << 23) | f as u64) << 40;
        let ef = (e as u16) + 16256; // e − 127 + 16383
        (pack80(s, ef, mant), 0)
    }
}

/// FLD m64：f64 位模式 → (80 位值, 标志)。
pub(crate) fn fld64(w: u64) -> (u128, u16) {
    let s = ((w >> 63) & 1) as u8;
    let e = (w >> 52) & 0x7FF;
    let f = w & ((1u64 << 52) - 1);
    if e == 0x7FF {
        if f == 0 {
            return (pack80(s, 0x7FFF, MANT_J), 0);
        }
        let mant = MANT_J | (f << 11);
        if (f >> 51) & 1 == 1 {
            (pack80(s, 0x7FFF, mant), 0)
        } else {
            (pack80(s, 0x7FFF, mant | QUIET), IE)
        }
    } else if e == 0 {
        if f == 0 {
            (pack80(s, 0, 0), 0)
        } else {
            let k = 63 - f.leading_zeros(); // 0..=51
            let mant = f << (63 - k);
            let ef = (15309 + k) as u16; // −1074 + k + 16383
            (pack80(s, ef, mant), DE)
        }
    } else {
        let mant = ((1u64 << 52) | f) << 11;
        let ef = (e as u16) + 15360; // e − 1023 + 16383
        (pack80(s, ef, mant), 0)
    }
}

fn pack_f32_bits(q: u128, qexp: i64) -> u32 {
    let qbits = (128 - q.leading_zeros()) as i64;
    let e_res = qbits - 1 + qexp;
    if e_res >= -126 {
        let mant24: u32 = if qbits >= 24 {
            (q >> (qbits - 24)) as u32
        } else {
            (q << (24 - qbits)) as u32
        };
        (((e_res + 127) as u32) << 23) | (mant24 & 0x7F_FFFF)
    } else {
        (q as u32) & 0x7F_FFFF
    }
}

fn pack_f64_bits(q: u128, qexp: i64) -> u64 {
    let qbits = (128 - q.leading_zeros()) as i64;
    let e_res = qbits - 1 + qexp;
    if e_res >= -1022 {
        let mant53: u64 = if qbits >= 53 {
            (q >> (qbits - 53)) as u64
        } else {
            (q << (53 - qbits)) as u64
        };
        (((e_res + 1023) as u64) << 52) | (mant53 & 0xF_FFFF_FFFF_FFFF)
    } else {
        (q as u64) & 0xF_FFFF_FFFF_FFFF
    }
}

/// FSTP m32：80 位值 → (f32 位模式, 标志)；tininess 取舍入后。
pub(crate) fn fst32(v: u128, cw: u16) -> (u32, u16) {
    let rc = ((cw >> 10) & 3) as u8;
    let (s, _, m) = parts(v);
    match classify(v) {
        Class::Inf => (((s as u32) << 31) | 0x7F80_0000, 0),
        Class::Unnormal | Class::Invalid => (0xFFC0_0000, IE),
        Class::Qnan | Class::Snan => {
            let frac = ((m & !MANT_J) >> 40) as u32 & 0x3F_FFFF;
            let out = ((s as u32) << 31) | 0x7F80_0000 | (1 << 22) | frac;
            (out, if classify(v) == Class::Snan { IE } else { 0 })
        }
        Class::Zero => ((s as u32) << 31, 0),
        _ => {
            let (_, sig, exp) = finite_sig_exp(v);
            let (r, fl) = round_core(s, sig, exp, false, 24, -126, 127, rc, 0);
            let mag = match r {
                Rounded::Zero => 0u32,
                Rounded::Overflow { is_inf } => {
                    if is_inf {
                        0x7F80_0000
                    } else {
                        0x7F7F_FFFF
                    }
                }
                Rounded::Finite { q, qexp } => pack_f32_bits(q, qexp),
            };
            (((s as u32) << 31) | mag, fl)
        }
    }
}

/// FSTP m64：80 位值 → (f64 位模式, 标志)；tininess 取舍入后。
pub(crate) fn fst64(v: u128, cw: u16) -> (u64, u16) {
    let rc = ((cw >> 10) & 3) as u8;
    let (s, _, m) = parts(v);
    match classify(v) {
        Class::Inf => (((s as u64) << 63) | 0x7FF0_0000_0000_0000, 0),
        Class::Unnormal | Class::Invalid => (0xFFF8_0000_0000_0000, IE),
        Class::Qnan | Class::Snan => {
            let frac = ((m & !MANT_J) >> 11) & 0xF_FFFF_FFFF_FFFF;
            let out = ((s as u64) << 63) | 0x7FF0_0000_0000_0000 | (1u64 << 51) | frac;
            (out, if classify(v) == Class::Snan { IE } else { 0 })
        }
        Class::Zero => ((s as u64) << 63, 0),
        _ => {
            let (_, sig, exp) = finite_sig_exp(v);
            let (r, fl) = round_core(s, sig, exp, false, 53, -1022, 1023, rc, 0);
            let mag = match r {
                Rounded::Zero => 0u64,
                Rounded::Overflow { is_inf } => {
                    if is_inf {
                        0x7FF0_0000_0000_0000
                    } else {
                        0x7FEF_FFFF_FFFF_FFFF
                    }
                }
                Rounded::Finite { q, qexp } => pack_f64_bits(q, qexp),
            };
            (((s as u64) << 63) | mag, fl)
        }
    }
}

// ---------------------------------------------------------------- 比较 / 条件码 / 整数转换（0.60.0）

/// 状态字条件码 C0/C2/C3（C1 见上）。
pub(crate) const C0: u16 = 0x0100;
pub(crate) const C2: u16 = 0x0400;
pub(crate) const C3: u16 = 0x4000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CmpKind {
    Fcom,
    Fucom,
}

/// 比较：返回应写入状态字的 C0/C2/C3 位（C1 恒 0）与 IE/DE 标志。
/// 小于=C0、等于=C3、大于=0、无序=C3|C2|C0；FCOM 对任意 NaN 置 IE，FUCOM 仅 SNaN；
/// unnormal 与 exp=7FFF j=0 按无效编码 → 无序 + IE；次正规参与 → DE。
pub(crate) fn compare(a: u128, b: u128, kind: CmpKind) -> u16 {
    let ca = classify(a);
    let cb = classify(b);
    if matches!(ca, Class::Unnormal | Class::Invalid)
        || matches!(cb, Class::Unnormal | Class::Invalid)
    {
        return C3 | C2 | C0 | IE;
    }
    let nan = |c: Class| matches!(c, Class::Qnan | Class::Snan);
    if nan(ca) || nan(cb) {
        let ie = match kind {
            CmpKind::Fcom => IE,
            CmpKind::Fucom => {
                if ca == Class::Snan || cb == Class::Snan {
                    IE
                } else {
                    0
                }
            }
        };
        return C3 | C2 | C0 | ie;
    }
    let de = if ca == Class::Denorm || cb == Class::Denorm {
        DE
    } else {
        0
    };
    let (sa, ea, ma) = parts(a);
    let (sb, eb, mb) = parts(b);
    // 次正规/伪次正规按 exp=1 的量级参与比较（值 = mant × 2^-16383）。
    let ka = (((ea.max(1)) as u128) << 64) | (ma as u128);
    let kb = (((eb.max(1)) as u128) << 64) | (mb as u128);
    let rel = if (ca == Class::Zero && cb == Class::Zero) || (ka == kb && sa == sb) {
        C3
    } else if sa != sb {
        if sa == 1 {
            C0
        } else {
            0
        }
    } else if (ka < kb) != (sa == 1) {
        C0
    } else {
        0
    };
    rel | de
}

/// FTST：ST(0) 与 +0.0 的 FCOM 语义比较。
pub(crate) fn ftst(a: u128) -> u16 {
    compare(a, pack80(0, 0, 0), CmpKind::Fcom)
}

/// FXAM 空栈编码（0101）。
pub(crate) const FXAM_EMPTY: u16 = C3 | C0;

/// FXAM：重写 C0..C3；C1 = 符号位（空栈为 0）；不置 IE/DE。
pub(crate) fn fxam(a: u128) -> u16 {
    let (s, _, _) = parts(a);
    let code = match classify(a) {
        Class::Zero => C3,
        Class::Denorm => C3 | C2,
        Class::Normal => C2,
        Class::Inf => C2 | C0,
        Class::Qnan | Class::Snan => C0,
        Class::Unnormal | Class::Invalid => 0,
    };
    code | if s == 1 { C1 } else { 0 }
}

/// FCOMI/FUCOMI：返回 `(EFLAGS 位 CF/PF/ZF, 状态字 IE/DE 位)`。
/// `quiet`=true 为 FCOMI/FCOMIP（对任意 NaN 置 IE），false 为 FUCOMI/FUCOMIP（仅 SNaN）。
/// 大于全 0、小于 CF=1、等于 ZF=1、无序 CF|PF|ZF；不改 x87 的 C 位。
pub(crate) fn comi(a: u128, b: u128, quiet: bool) -> (u16, u16) {
    const CF: u16 = 0x1;
    const PF: u16 = 0x4;
    const ZF: u16 = 0x40;
    let ca = classify(a);
    let cb = classify(b);
    let bad = matches!(ca, Class::Unnormal | Class::Invalid)
        || matches!(cb, Class::Unnormal | Class::Invalid);
    let nan = matches!(ca, Class::Qnan | Class::Snan) || matches!(cb, Class::Qnan | Class::Snan);
    if bad || nan {
        let ie = if bad || quiet || ca == Class::Snan || cb == Class::Snan {
            IE
        } else {
            0
        };
        return (CF | PF | ZF, ie);
    }
    let de = if ca == Class::Denorm || cb == Class::Denorm {
        DE
    } else {
        0
    };
    let r = compare(a, b, CmpKind::Fucom);
    let ef = if r & C0 != 0 {
        CF
    } else if r & C3 != 0 {
        ZF
    } else {
        0
    };
    (ef, de)
}

/// FILD：有符号整数 → 80 位精确值（只清 C1，不进本函数）。
pub(crate) fn fild(v: i64) -> u128 {
    if v == 0 {
        return pack80(0, 0, 0);
    }
    let s = (v < 0) as u8;
    let mag = v.unsigned_abs() as u128;
    let k = 127 - mag.leading_zeros() as i64;
    let sig = (mag << (63 - k as u32)) as u64;
    pack80(s, (16383 + k) as u16, sig)
}

/// FIST/FISTP/FISTTP：80 位值 → 整数位模式与状态字标志（PE / IE / C1）。
/// `bits` ∈ {16,32,64}；`truncate`=true 为 FISTTP（向零截断、忽略 RC）。
/// 越界在舍入后判定：越界 → 整数 indefinite + IE（不置 PE、C1=0）。
pub(crate) fn fist(a: u128, bits: u32, cw: u16, truncate: bool) -> (u64, u16) {
    let ind: u64 = match bits {
        16 => 0x8000,
        32 => 0x8000_0000,
        _ => 0x8000_0000_0000_0000,
    };
    match classify(a) {
        Class::Zero => return (0, 0),
        Class::Qnan | Class::Snan | Class::Inf | Class::Unnormal | Class::Invalid => {
            return (ind, IE)
        }
        _ => {}
    }
    let (s, _, _) = parts(a);
    let (_, sig, exp) = finite_sig_exp(a);
    let rc = ((cw >> 10) & 3) as u8;
    let mut q0: u128 = 0;
    let mut cmp: u8 = 0; // 0 低于半位，1 恰好半位，2 高于半位
    let inexact: bool;
    if exp >= 0 {
        if exp >= 65 {
            return (ind, IE);
        }
        q0 = sig << (exp as u32);
        inexact = false;
    } else {
        let sh = (-exp) as u32;
        if sh <= 64 {
            q0 = sig >> sh;
            let rem = sig & ((1u128 << sh) - 1);
            let half = 1u128 << (sh - 1);
            inexact = rem != 0;
            cmp = if rem > half {
                2
            } else if rem < half {
                0
            } else {
                1
            };
        } else {
            inexact = true;
        }
    }
    let mut q = q0;
    let mut up = false;
    if inexact && !truncate {
        let inc = match rc {
            0 => cmp == 2 || (cmp == 1 && (q0 & 1) == 1),
            1 => s == 1,
            2 => s == 0,
            _ => false,
        };
        if inc {
            q = q0 + 1;
            up = true;
        }
    }
    let max_mag: u128 = 1u128 << (bits - 1);
    let over = if s == 1 { q > max_mag } else { q >= max_mag };
    if over {
        return (ind, IE);
    }
    let mask: u64 = if bits == 64 {
        u64::MAX
    } else {
        (1u64 << bits) - 1
    };
    let bitsval = if s == 1 {
        ((q as i128).wrapping_neg() as u64) & mask
    } else {
        (q as u64) & mask
    };
    let mut fl = 0u16;
    if inexact {
        fl |= PE;
        if up {
            fl |= C1;
        }
    }
    (bitsval, fl)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cw_mask_matches_host_probe() {
        assert_eq!(sanitize_cw(0x0000), 0x0040);
        assert_eq!(sanitize_cw(0xFFFF), 0x1F7F);
        assert_eq!(sanitize_cw(0x1234), 0x1274);
        assert_eq!(sanitize_cw(0xFC00), 0x1C40);
    }

    #[test]
    fn fld32_anchors() {
        // QNaN/SNaN/次正规（真机探针锚点，见 FVECT5）
        assert_eq!(fld32(0x7FC0_0001), (0x7FFF_C000_0100_0000_0000, 0));
        assert_eq!(fld32(0x7F80_0001), (0x7FFF_C000_0100_0000_0000, IE));
        assert_eq!(fld32(0x0000_0001), (0x3F6A_8000_0000_0000_0000, DE));
    }

    #[test]
    fn arith_anchors() {
        let one = pack80(0, 0x3FFF, MANT_J);
        let two = pack80(0, 0x4000, MANT_J);
        let three = pack80(0, 0x4000, 0xC000_0000_0000_0000);
        let r = arith(ArithOp::Fadd, two, three, DEFAULT_CW);
        assert_eq!(r, (0x4001_A000_0000_0000_0000, 0));
        let r = arith(ArithOp::Fdiv, one, three, DEFAULT_CW);
        assert_eq!(r, (0x3FFD_AAAA_AAAA_AAAA_AAAB, PE | C1));
        let r = arith(ArithOp::Fdiv, one, three, 0x007F);
        assert_eq!(r, (0x3FFD_AAAA_AB00_0000_0000, PE | C1));
    }

    #[test]
    fn cmp_and_fxam_anchors() {
        let one = pack80(0, 0x3FFF, MANT_J);
        let two = pack80(0, 0x4000, MANT_J);
        let qnan = pack80(0, 0x7FFF, 0xC000_0000_0000_0001);
        let snan = pack80(0, 0x7FFF, 0x8000_0000_0000_0001);
        let den = pack80(0, 0, 1);
        let unnorm = pack80(0, 7, 0x4000_0000_0000_0000);
        assert_eq!(compare(two, one, CmpKind::Fcom), 0);
        assert_eq!(compare(one, two, CmpKind::Fcom), C0);
        assert_eq!(compare(one, one, CmpKind::Fcom), C3);
        assert_eq!(compare(qnan, one, CmpKind::Fcom), C3 | C2 | C0 | IE);
        assert_eq!(compare(qnan, one, CmpKind::Fucom), C3 | C2 | C0);
        assert_eq!(compare(snan, one, CmpKind::Fucom), C3 | C2 | C0 | IE);
        assert_eq!(compare(unnorm, one, CmpKind::Fucom), C3 | C2 | C0 | IE);
        assert_eq!(compare(den, one, CmpKind::Fcom), C0 | DE);
        assert_eq!(compare(pack80(0, 0, 0), pack80(1, 0, 0), CmpKind::Fcom), C3);
        assert_eq!(ftst(one), 0);
        assert_eq!(fxam(one), C2);
        assert_eq!(fxam(pack80(1, 0, 0)), C3 | C1);
        assert_eq!(fxam(unnorm), 0);
        assert_eq!(FXAM_EMPTY, C3 | C0);
        assert_eq!(comi(one, two, true), (0x1, 0));
        assert_eq!(comi(one, one, true), (0x40, 0));
        assert_eq!(comi(two, one, true), (0, 0));
        assert_eq!(comi(qnan, one, true), (0x45, IE));
        assert_eq!(comi(qnan, one, false), (0x45, 0));
    }

    #[test]
    fn fild_fist_anchors() {
        let qnan = pack80(0, 0x7FFF, 0xC000_0000_0000_0001);
        let den = pack80(0, 0, 1);
        assert_eq!(fild(0), pack80(0, 0, 0));
        assert_eq!(fild(-1), pack80(1, 0x3FFF, MANT_J));
        assert_eq!(fild(1), pack80(0, 0x3FFF, MANT_J));
        assert_eq!(fild(i64::MIN), pack80(1, 0x403E, MANT_J));
        // 2.5 / 3.5 / -2.5（RNE 与定向舍入）
        let f25 = pack80(0, 0x4000, 0xA000_0000_0000_0000);
        let f35 = pack80(0, 0x4000, 0xE000_0000_0000_0000);
        let n25 = pack80(1, 0x4000, 0xA000_0000_0000_0000);
        assert_eq!(fist(f25, 32, DEFAULT_CW, false), (2, PE));
        assert_eq!(fist(f35, 32, DEFAULT_CW, false), (4, PE | C1));
        assert_eq!(fist(f25, 32, DEFAULT_CW | (2 << 10), false), (3, PE | C1));
        assert_eq!(
            fist(n25, 32, DEFAULT_CW | (1 << 10), false),
            (0xFFFF_FFFD, PE | C1)
        );
        assert_eq!(fist(qnan, 32, DEFAULT_CW, false), (0x8000_0000, IE));
        assert_eq!(fist(den, 32, DEFAULT_CW, false), (0, PE));
        assert_eq!(fist(f25, 32, DEFAULT_CW, true), (2, PE));
    }
}
