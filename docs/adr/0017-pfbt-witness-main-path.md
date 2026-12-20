# ADR 0017：PFBT 外部轨迹见证主执行路径

- 状态：Accepted（0.19.0）
- 版本：0.19.0
- 关联工作包：H2 / WP2.1（真 CPU 后端）
- 关联门禁：Gate 3k

## 背景

0.14.0 建立 `CpuBackend` 与差分骨架，0.15.0 用 PFBT v1 完成 Unicorn 2.1.4 的首次真后端差分，0.16.0 把 case 扩到 24 并归档严格档差异。但 PFBT 轨迹此前只进入 `panopt_cpu::differential`，不经过 `panopt-os::Emulator` 的 ABI 桩、事件轨迹与判定输入。换言之：外部后端证据与真实主执行路径仍是两条平行线。

## 决定

1. 在 `panopt-cpu` 新增 `replay::PfbtWitnessBackend`：包装内置解释器，逐步执行后用 PFBT 记录对照当前客户机可见状态；语义档忽略已论证噪声，严格档逐字段比较。
2. 任一步状态不兼容或轨迹提前耗尽，立即返回 `Step::Fault`，主执行路径按既有 fail-closed 规则输出「分析不完整」，绝不继续跑后续步骤。
3. 在 `panopt-os::Emulator` 新增 `run_loaded_with_backend`；默认 `run_loaded` / `run_bytes` 仍使用内置解释器，公开契约与 C ABI 零变化。
4. 新增 CLI `panopt backend-verify --trace <PFBT> --case <name> [--strict]`，输出稳定的 `PANOPT-BV1` JSON；见证失败退出码 3。

## 明确不做

- 不把 PFBT 见证称为「外部后端实时接管执行」。PFBT v1 只携带页内容摘要而非整页字节，无法据此恢复完整内存状态；见证后端只约束主路径，不伪造执行结果。
- 不宣称 icicle-emu / WHP 适配层已完成，不打开真实样本集闸门，AC-11、M3 状态不变。
- 不改变 C ABI 版本（`0x000100`）、事件 schema、golden 指纹或规则版本。

## 后果

- 外部后端轨迹第一次可以驱动同一条 ABI/事件/判定闭环，并保留 fail-closed 语义。
- 未来接入实时后端时，只需实现 `CpuBackend`；本轮新增的见证门禁可复用为新后端的逐指令回归基线。
- CI 新增 Gate 3k：内置参考轨迹必须通过，篡改 RIP 后必须 `witness_ok:false` / `complete:false` / 退出码 3，防止门禁恒真。
