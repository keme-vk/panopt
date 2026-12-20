# ADR 0039：真后端「离线桥」→「可选常驻后端」可行性探测（只探测，不接入）

- 状态：Accepted（**探测结论，不产生代码变更**）
- 日期：2026-12-16
- 版本：0.40.0
- 相关：ADR 0012（CPU 后端差分骨架）、ADR 0013（PFBT v1）、ADR 0017（PFBT 见证主执行路径）、
  AC-48

## 背景

0.15.0 起 Unicorn 2.1.4 以**离线桥**方式接入差分：每次都「起一个 Python 进程 →
`import unicorn` → 映射内存 → 跑 85 个 case → 写 PFBT → 退出」。
0.39.0 的 `CpuBackend` trait 是

```rust
pub trait CpuBackend: Send + Sync {
    fn name(&self) -> &'static str;
    fn step(&mut self, cpu: &mut Cpu, mem: &mut GuestMemory) -> Step;
}
```

`step` 的契约是**每执行一条指令就同步回 `Cpu` / `GuestMemory`**。这决定了
「真后端常驻化」有两条完全不同的路：

1. **case 级 / 批级常驻**（一个进程、一条长连接、一次请求跑完一个 case）；
2. **step 级 RPC**（每次 `step()` 打一次往返），这是 `CpuBackend` 原生形状。

本 ADR 只回答「哪条能走、代价多大」，**不引入新契约、不产线代码**。
探针脚本：`/tmp/probe_daemon_040.py`（**不入仓**，一次性探测，结果见下）。

## 探测结果（实测）

| 项 | 实测 |
|---|---|
| 一次性桥整批（85 case，含进程启动 + `import unicorn`） | **562 ms** |
| 单 case 子进程（85 个 case 逐个起进程外推） | ≈ **51 ms/个 → 4.4 s** |
| 常驻进程：首请求（含首次 `import`） | **5 ms** |
| 常驻进程：其余 84 次 case 级请求平均 | **6181 µs/次**，P50 **4933 µs** |
| 常驻整批（不含首次 import） | ≈ **525 ms**（纯 Unicorn 执行 + JSON 往返） |
| 常驻进程内纯执行（不含 JSON） | ≈ **511 ms** |
| **step 级往返**（200 次 ping-pong） | **2053 µs / 往返**（200 次共 411 ms） |
| `import unicorn` 一次性代价 | ≈ **47 ms** |
| 空 Python 进程启动 | ≈ **11 ms** |
| Unicorn 桥单次运行峰值 RSS | ≈ **25.9 MB**，墙钟 ≈ **0.56 s** |

### 语义一致性

常驻进程对 85 个 case 的末态（寄存器 / XMM / RIP / flags / 内存页）与一次性桥
**逐字节相等：85/85，不一致 0**。

两条必须如实登记的归一化：

- 一次性桥把 `PFBT1` / `BACKEND` 头只放首块（且 `BACKEND` 行在文件末尾），
  常驻进程**每块自带完整头** —— 比较前两边都归一化到「从 `CASE 行` 起」并剥掉
  `BACKEND` 行，否则会把格式差异误报成语义不一致。
- `rdtsc_cpuid` 的 RAX 取自真实时钟，同一个桥跑两次也不相等（已验证
  `t1 == t2 → False`）。这是既有已知噪声：`semantic_volatile_regs("rdtsc_cpuid")`
  把 RAX/RCX/RDX/RBX 归一化，`DiffKind::Rdtsc` 在严格档归 `KnownNoise`。
  探针把它列入 `KNOWN_NOISE = {"rdtsc_cpuid"}` 后，**85/85 相等**。
  **不是**新发现的缺陷，也不改差分契约。

## 决策

### 1. case 级 / 批级常驻可行，step 级 RPC 不可行

- **case 级 6.2 ms/次** 对「一次差分跑 85 个 case」完全可接受：常驻整批 525 ms
  对比一次性桥 562 ms 基本打平，真正省掉的是**每 case 起进程**（外推 4.4 s）。
  也就是说：常驻化的收益在**批量**（大量 case 的回归、CI 反复跑），不在单 case。
- **step 级 2.05 ms/往返**：一条 case 平均 20~40 条指令 → 单 case 就要 40~80 ms，
  85 个 case 光通信就是 **3.4~6.8 s**（只算往返，不算执行）。
  这比 `CpuBackend::step` 想替代的东西（解释器单步几十纳秒）慢 4~5 个数量级。
  **按 1 ms 的交互预算，step 级 RPC 直接出局。**

### 2. 结论：不把常驻后端接入默认路径

- `CpuBackend` 的 `step` 契约**不变**。要接常驻后端，必须新增一个**批级**接口
  （例如 `run_case(&Case) -> BackendState`），那是**新契约**——
  必须另立 ADR 并配 AC，**本版不做**。
- 默认路径仍是**解释器 `Interpreted`**；真后端仍是**离线桥** + 见证
  （`PfbtWitnessBackend`，逐指令约束主闭环，见 ADR 0017）。
  理由：`step` 级 RPC 不可行 + 常驻化的收益只在批量 + 常驻进程引入了
  「长连接状态」这一类新的失效模式（半截响应、超时、进程崩溃）。

### 3. 保留的方向（未排期）

- 批级常驻接口 + 一请求跑完一个 case 的协议（JSON-lines，换行分帧）在
  6.2 ms/次的量级是**可行候选**，可用于 CI 的差分回归降耗时；
- 若要降低 step 级成本，唯一有量级希望的是**同进程**（`ctypes` 调 libunicorn）
  而不是跨进程 RPC —— 这会把 Unicorn 的 C 依赖带进 SDK 主产物，
  与「零外部 crate / 主产物不引入外部依赖」的红线冲突，故**不推荐**。

## 后果

- 正面：把「常驻化」从「想想很美好」变成**有数字的结论**：
  case 级 6.2 ms ✓、step 级 2.05 ms ✗、语义 85/85 一致 ✓。
  后续任何人再提「接常驻后端」，先看这三行数字。
- 负面：本版**没有**任何性能改进落地；`import unicorn`（47 ms）与单 case 起进程
  （51 ms）的开销继续存在。
- 边界：所有数字是**单机单次**实测（同一台沙箱、同一批 85 case），
  不是基准测试套件；没有做多轮取均值/方差，只给了 P50 与前 84 次均值。

## 边界（如实登记）

- Unicorn 仍是**离线桥**，不是实时接管；icicle-emu / WHP 适配层仍未接入。
- 常驻后端**未**进入任何默认路径或 SDK 主产物；探针脚本不在仓库内。
- `CpuBackend` / `PFBT v1` / `panopt cpu-diff` 的公开契约**零改动**。
- **WP3.7 整体仍未达成**；**M3 仍停在 3/8**；AC-11 ⚠️；零外部 crate 红线不变。

## 验证

- `python3 /tmp/probe_daemon_040.py`：输出见上表（85 case、语义 85/85、step 2053 µs）。
- `cargo test --workspace --all-targets`：**528** 测试全绿（debug / release），
  本 ADR 不改变任何测试与差分结论。
- `panopt cpu-diff` 仍 85 case、语义档 `diffs:0` / `equal:true`；
  12 条 golden 零变化，`golden_digest=0x34c07b816b4d3943`。
