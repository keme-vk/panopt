# ADR 0012：CPU 后端差分骨架与故障注入自检

- 状态：Accepted（0.14.0）
- 日期：2026-11-29
- 关联：ADR 0001（契约冻结）、ADR 0008（确定性 fuzz）、WP2.1

## 背景

`CpuBackend` trait 从 P3 起就是可替换 CPU 后端的稳定接口，但只有 `name()` / `step()` 两个方法，
缺少"同一段客户机程序在两个后端上是否等价"的可执行判据。长期计划 WP2.1 要求接入真 CPU
后端（icicle-emu / Unicorn / WHP）并与现有子集解释器做差分，否则换后端只能靠人工看轨迹。

直接引入外部 emulator crate 会破坏"零外部依赖"与 C ABI 冻结边界，也不适合作为第一步。
本轮先落骨架：定义可比较语义、确定性 case 集、差异报告与门禁，再让未来真后端适配同一契约。

## 决策

- **不改 `CpuBackend` trait**。差分只依赖现有最小契约：后端执行一条指令并把客户机可见状态
  同步回 `Cpu` / `GuestMemory`。真后端适配层负责同步，不需要上层改动。
- 新增 `panopt_cpu::differential`，以 `BackendState`（16 个寄存器、RIP、flags、halted、
  固定 RDTSC/CPUID、页表摘要、wx/SMC 记录）作为逐指令边界的可比较状态。
- 页内容用稳定 FNV-1a 摘要而不是整页字节入报告；页的保护位、tag、written/executed 标志
  逐页比较，避免把 4 KiB 原始字节塞进 JSON。
- 12 个 `ProgramCase` 全是静态字节：空转/算术/标志跳转/栈/内存读写/跳转/调用返回/
  ABI 桩/syscall/RDTSC+CPUID/UD2 故障/进位。所有 case 从干净克隆后端起跑，避免状态串扰。
- `DiffSuite` 输出单行稳定 JSON；`--inject` 用 `FaultInjector` 在第 2 步故意改寄存器，
  门禁必须观察到 `equal:false`，防止"两边跑同一个函数所以恒真"的假阳性。
- `GuestMemory::pages()` 只暴露只读页表引用，差分不绕过权限检查，也不改变 `write_init`
  不设置 `written` 的加载语义。

## 关键实现约束

- C ABI `PanoptResult` 布局与 `panopt_version() == 0x000100` 零改动（ADR 0001）；
- `Report::to_json()`、G8 黄金轨迹、ABI 表规模 150/105、真桩 46/35 全部零漂移；
- 差分对象是**客户机可见状态**，不是宿主进程状态；不把宿主时间、地址随机化或
  后端内部缓存写进快照；
- `FaultInjector` 只用于测试/CI，不进入 `Engine::scan()` 运行时路径；
- 真 CPU 后端尚未接入，本轮左右两侧仍是内置解释器；CI Gate 3g 只是为未来接入预留的
  同一把尺子，不构成"已完成真后端"的证据。

## 边界

- 这不是"真 CPU 后端已可用"。icicle-emu / Unicorn / WHP 适配、真实样本差分、
  跨后端性能对照仍未完成。
- 12 个 case 覆盖解释器已实现的子集，不代表完整 x86-64 语义一致性；未实现 opcode 仍走
  `Step::Fault` fail-closed。
- `FaultInjector` 证明的是门禁会失败，不证明任意真后端实现正确；真后端接入时仍需补充
  针对其语义的 case。

## 验收

- `d1_identical_backends_are_equal_on_all_cases`：同后端 12 个 case 全相等；
- `d2_register_fault_is_detected` / `d3_memory_fault_is_detected`：寄存器与内存偏差都被抓到；
- `d5_write_init_does_not_pollute_write_then_exec_baseline`：加载写入不产生假脱壳信号；
- CLI `panopt cpu-diff` 顶层 `diffs:0, equal:true`；`--inject` 顶层 `equal:false`；
- Gate 3g 上线；debug/release 全量测试、G6/G6b 覆盖率门禁、G8 零漂移继续通过。
