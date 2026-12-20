//! PANOPT C ABI 动态库门面（`cdylib`）。
//!
//! 这里**只做符号转发**，不重新实现任何逻辑：所有行为来自 `panopt_sdk::capi`，
//! 因此 C 侧看到的 `panopt_scan` / `panopt_version` 名字、参数、`PanoptResult` 布局
//! 与拆分前逐字节一致（ADR 0001 冻结的契约零变化）。
//!
//! 为什么单独成一个 crate：把 `rlib` 与 `cdylib` 放在同一个 lib target 上，会让
//! Cargo 在 `cargo test --workspace --all-targets --release` 下产出两份同名
//! `libpanopt_sdk.rlib`（cargo#6313），进而把 `panopt_core` 链接成两个不同实例，
//! 报 "multiple versions of crate" 并在 LTO 下丢符号。拆成「纯 rlib 实现 +
//! 纯 cdylib 门面」后，依赖图里每个 crate 只有一份，release 与 debug 行为一致。
//!
//! `panic = "abort"`（workspace release profile）下这里不做 `catch_unwind`：
//! 崩溃隔离由外层 worker 进程（`panopt_sdk::sandbox`）负责。

use panopt_sdk::capi::{PanoptResult, ERR_LEN, ERR_NULL};

/// 与 `PANOPT_ABI_VERSION` 对应；这是**独立的 ABI 版本**，不跟随 crate 版本
/// （workspace 已是 0.2.0，但 `PanoptResult` 布局与符号未变，ABI 仍是 1.0.0）。
/// 破坏性变更须升主版本并换符号名。
#[no_mangle]
pub extern "C" fn panopt_version() -> u32 {
    panopt_sdk::capi::panopt_version()
}

/// # Safety
/// `data` 必须指向至少 `len` 字节可读内存；`out` 必须是有效可写指针。
/// 返回 `0` 成功、`ERR_NULL`(-1) 空指针、`ERR_LEN`(-2) 长度非法。
#[no_mangle]
pub unsafe extern "C" fn panopt_scan(data: *const u8, len: usize, out: *mut PanoptResult) -> i32 {
    // 薄转发：参数校验、扫描、结果填充全在 panopt-sdk 里，保证双份实现不会漂移。
    panopt_sdk::capi::panopt_scan(data, len, out)
}

// 常量仅供 Rust 侧文档/检查使用，不额外导出 C 符号。
pub const C_ABI_ERR_NULL: i32 = ERR_NULL;
pub const C_ABI_ERR_LEN: i32 = ERR_LEN;

#[cfg(test)]
mod tests {
    use super::*;

    /// REG-005：release 下 `rlib + cdylib` 同名输出冲突，拆出纯 `cdylib` 门面后
    /// C 符号、版本号与 `PanoptResult` 布局必须零漂移。
    #[test]
    fn version_matches_sdk_abi() {
        assert_eq!(panopt_version(), panopt_sdk::capi::panopt_version());
        assert_eq!(panopt_version(), 0x00_01_00);
    }

    /// REG-005 编号锚点；保留原测试名以稳定既有文档中的命令。
    #[test]
    fn reg_005_version_matches_sdk_abi() {
        version_matches_sdk_abi();
    }

    #[test]
    fn facade_forwards_null_and_length_errors() {
        unsafe {
            assert_eq!(
                panopt_scan(std::ptr::null(), 0, std::ptr::null_mut()),
                ERR_NULL
            );
            let mut out = PanoptResult {
                label: -9,
                confidence: 0,
                score: 0,
                evidence_count: 0,
                api_coverage: 0,
                emulated: 0,
                reserved: 0,
            };
            let buf = [0u8; 4];
            assert_eq!(panopt_scan(buf.as_ptr(), 0, &mut out), ERR_LEN);
        }
    }

    #[test]
    fn facade_result_layout_matches_sdk() {
        // 门面与实现层共用同一个 #[repr(C)] 类型，布局必须逐字段一致。
        assert_eq!(
            std::mem::size_of::<PanoptResult>(),
            std::mem::size_of::<panopt_sdk::capi::PanoptResult>()
        );
        assert_eq!(std::mem::align_of::<PanoptResult>(), 4);
    }
}
