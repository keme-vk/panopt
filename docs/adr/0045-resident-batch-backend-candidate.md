# ADR 0045：常驻批级后端接口候选设计（只写设计，不落地）

- 状态：Accepted（**候选设计草案；本版零代码改动，不接入默认路径**）
- 日期：2026-12-19
- 版本：0.46.0
- 相关：ADR 0039（常驻后端可行性实测）、ADR 0012（CPU 后端差分骨架）、
  ADR 0017（PFBT 见证主执行路径）、AC-54

## 背景

ADR 0039 已用实测数据证明：真后端常驻有两条路，**case/批级可行、step 级 RPC 出局**：

| 路径 | 实测 | 判定 |
|---|---|---|
| case 级常驻（其余 84 次 case 请求） | 6181 µs/次，P50 4933 µs | ✅ 批量场景可接受 |
| 常驻整批（85 case，不含首次 import） | ≈ 525 ms，对比一次性桥 562 ms 基本打平 | ✅ 省掉每 case 起进程（外推 4.4 s） |
| step 级往返（200 次 ping-pong） | 2053 µs/往返，单 case 40~80 ms | ❌ 比解释器单步慢 4~5 个数量级 |
| 语义一致性 | 85/85 末态逐字节相等（归一化 volatile 后） | ✅ 可作为准入门槛 |

本 ADR 把这些结论收敛成**批级契约草案**，并明确**为何仍不接入默认路径**。
按用户拍板（0.46.0「零代码改动 + 一篇 ADR」），本文**不产生任何代码变更**，
是否进入实施由后续单独决定。

## 批级契约草案（Candidate，不实现）

现有 `CpuBackend::step` 契约（`step(&mut self, cpu, mem) -> Step` 每指令同步回状态）
保持不变。若将来接入常驻后端，**另立**一个批级 trait，与 `step` 并存、互不替换：

```rust
/// 候选：批级后端契约（仅供评审，未实现）。
/// 一次请求跑完一个 case 的完整轨迹，避免 step 级 RPC 的往返开销。
pub trait BatchBackend: Send {
    fn name(&self) -> &'static str;
    /// 跑一个确定性 case，返回逐指令末态轨迹（等价 PFBT v1 的 CASE 块）。
    fn run_case(&mut self, case: &ProgramCase, max_steps: u64)
        -> Result<CaseTrace, BackendError>;
    /// 批级：一次跑多个 case，供 CI 回归摊薄进程/连接成本。
    fn run_batch(&mut self, cases: &[ProgramCase], max_steps: u64)
        -> Result<Vec<CaseTrace>, BackendError>;
}
```

设计要点：

1. **输入是 `ProgramCase`**（code/data/init_regs/addr），不是单条指令 —— 与差分 case
   表 `CASES` 同构，能直接复用 94 个现有 case 做语义档对照。
2. **输出是 `CaseTrace`**（逐指令 `BackendState` 序列），与 `PFBT v1` 的 `CASE` 块
   等价；这样既有的 `compare_traces_with` / `ComparisonProfile::Semantic` /
   `conclusions` 归档机制**原样复用**，不用重写比较器。
3. **`step` 零改动**：`Interpreted`、`PfbtWitnessBackend`、所有现有 `CpuBackend`
   实现不受影响；批级后端是**并列的新接口**，不是替换。

## 准入门槛（将来若实施，必须全部满足）

| # | 门槛 | 依据 |
|---|---|---|
| 1 | 语义档对全部 94 case **100% 相等**（`diffs:0`、`equal:true`） | ADR 0039 的 85/85 已证明可行性；扩到 94 是实施前置 |
| 2 | `CpuBackend::step` 契约**零改动**，默认路径仍是 `Interpreted` | 不破坏现有见证主路径（ADR 0017） |
| 3 | 常驻进程异常/超时 → **自动回退离线桥**，不静默降级 | fail-closed 原则（ADR 0044 已审计） |
| 4 | `rdtsc_cpuid` 等 volatile 寄存器按既有 `KNOWN_NOISE` 归一化，不新增特例 | ADR 0039 的归一化先例 |
| 5 | 不引入任何外部 crate（`Cargo.lock source =` 保持 0 行） | 长期红线；`ctypes` 调 libunicorn 同样禁止 |
| 6 | 批级接口**默认不启用**，只在显式 CLI 开关/CI 下走 | 保持默认路径确定性与速度 |

## 为何仍不接入默认路径

- **收益有限**：常驻整批 525 ms vs 一次性桥 562 ms，基线几乎打平；真正收益在
  「同一进程反复跑大量 case」的 CI 场景，而当前 94 case 的单次差分已足够快。
- **代价明确**：新增契约 = 新增维护面 + 新增失败模式（进程存活、连接状态、超时回退），
  与本项目「零外部 crate、可离线复现、fail-closed」的红线相张力。
- **step 级已证不可行**（2.05 ms/往返）：任何试图把常驻后端塞进 `CpuBackend::step`
  的方案都会被通信开销淹没，因此**不修改 step**。

## 决策与后果

- 本版**零代码改动**：不新增 trait、不改 `CpuBackend`、不接常驻后端、不改默认路径。
- 产出仅为本文 + AC-54 + 文档同步；测试数/ case 数/严格档数字全部不变
  （551 / 94 / 2646）。
- 是否实施由用户另行决定；若实施，须另起版本、按上表六条门槛逐条签字。
- 边界不变：WP3.7 整体未达成、M3 停 3/8、AC-11 ⚠️、Unicorn 仍是离线桥、零外部 crate。
