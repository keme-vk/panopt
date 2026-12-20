# ADR 0002 · OS 级隔离基线：先验证，后执行

- **状态**：Accepted（0.3.0）
- **日期**：2026-11-11
- **对应步骤**：实施计划 P6 / S6.2；第五篇 H2 / WP2.6；验收标准 AC-11
- **0.4.0 注记**：本 ADR 记录的是 0.3.0 当时的决策，正文保持原样以保留决策沿革。
  其中的「`KNOWN_GAPS` 6 条 / 不降 UID / 拦不住已继承 fd」在 **0.4.0 已被 ADR 0003 扩展**：
  差距减到 4 条，写拦截 / 降权 / fd 收口已落地，只读根仍缺。四层解耦、fail-closed、
  先验证后执行、契约不变等原则**继续有效**。
- **0.5.0 注记**：ADR 0004 把「只读根」实现为**显式可选开关**（`--readonly-root`），
  默认 `strict()` 行为零漂移，`KNOWN_GAPS` 常量仍是 4 条，只在本次执行的
  `active_gaps()` 中凭双证据减到 3 条。正文里「先验证后执行」「闸门放行 ≠ 实测通过」
  的原则不但继续有效，还被扩展成三条独立证据（mountinfo / EROFS / mnt ns inode）。
- **0.6.0 注记**：ADR 0005 把「写家族 `fd≥3` 收口」实现为**显式可选开关**
  （`--harden-writes`），默认 `strict()` 继续零漂移，`KNOWN_GAPS` 常量仍是 4 条。
  验证链再追加一条独立证据 `fd_write_errno=1`（真实 `pipe()` 后写 fd≥3 返回 EPERM）。

## 背景

0.2.0 的 `sandbox` 只提供**进程边界**：worker 崩溃 / 死循环不带崩父进程，但子进程仍继承
父进程的网络、文件系统与权限。第五篇把「沙箱先于真实样本集」列为不可交换的关键路径：
**没有 OS 级隔离就不碰真实恶意样本**。

要在不破坏 M2「零外部依赖、可离线复现」的前提下落地第一层宿主约束，有三条路：

| 方案 | 优点 | 取舍 |
|---|---|---|
| nsjail / bubblewrap / gVisor 外挂 | 隔离最完整 | 引入外部二进制与平台差异，CI 无法离线复现，Windows 无对应物 → 留到 H2/WP2.6 完整版 |
| `libseccomp` / `nix` 等 crate | 封装成熟 | 破坏「零外部 crate 依赖」这条 M2 门槛 |
| **直接 FFI 调 libc 原语 + 手写 classic-BPF** | 零依赖、可审计、可离线复现 | ✅ 本轮采用 |

## 决策

1. **策略、预检、应用、验证四层解耦**：`IsolationPolicy`（要什么）→ `Probe` + `evaluate`
   （能不能）→ `apply_in_child`（在 `pre_exec` 里做）→ `inspect_self`（到底做没做到）。
   四层各自可单测，**不互相代替**。

2. **闸门 fail-closed**：`evaluate` 判定 `Unavailable` 时**根本不 spawn**，返回
   `IsolationGate::Blocked` + `SpawnFailed`（归一 exit 3）。`Partial`（仅可选 netns 缺失）
   允许执行但如实记录。能力探测不靠 `CapEff` 猜，用 `prctl` 与 `unshare(0)` 实测。

3. **断网用两条独立措施**：seccomp-BPF 拦新建网络 socket（`socket()` 除 `AF_UNIX` 外
   返回 `EPERM`，另有 11 个网络 syscall 被拦）；`unshare(CLONE_NEWNET)` 作为可选增强，
   让即使已有 fd 也失去路由。两者是否生效分别由 `socket_errno` 与 `netns` inode 比对实测。

4. **`pre_exec` 里零分配**：测试 harness 是多线程进程，`fork` 之后拿不到父进程的 malloc 锁。
   BPF 过滤器用 `const fn` 编译期构造成静态数组，应用路径只调 libc 与整数运算，
   不 `format!`、不 `Vec`、不 `std::io`、不 `catch_unwind`（`panic = "abort"` 下是虚假安全感）。

5. **先验证、后执行**（本 ADR 最核心的一条）：CLI `isolate --strict-isolation` 先用
   **同一策略**跑一次 `isolation-probe`，实测 `network_blocked` / `no_new_privs` /
   `rlimit_core`；任一不达标输出 `incomplete` / exit 3 并**不启动扫描 worker**。
   预检通过不等于措施生效。

6. **契约不变、平台诚实**：`run_isolated` 签名与行为零变化，`IsolationPolicy::none()`
   与原路径逐字节一致；非 Linux / 非 x86_64 编译通过但预检直接 `Unavailable`，
   不伪装支持；C ABI `PANOPT_ABI_VERSION` 保持 `0x000100`。

7. **剩余差距硬编码**：`KNOWN_GAPS` 6 条（FS 只读 / UID 降级 / AppContainer /
   外层 VM / 已继承 fd / 真实样本集闸门）在闸门通过时**照样输出**，
   AC-11 因此只标 ⚠️ 部分达成，M3 门槛不勾选。

## 后果

**正面**：断网、资源上限、禁提权、崩溃注入演练第一次成为可自动判定的代码与 CI 门禁；
默认路径与 strict 路径边界清晰；`isolation-probe` 让「措施是否生效」可被外部复核；
公开契约与 C ABI 零改动，158 个老测试原样复用。

**负面 / 取舍**：

- seccomp 过滤器按 x86-64 syscall 号硬编码，aarch64 上预检直接判不可用（诚实，但能力缺失）；
- 拦不住**已继承的 fd**，不提供文件系统只读，不降 UID —— 这三条决定了**还不能碰真实样本**；
- 手写 BPF 与内核常量必须靠单测钉死：0.3.0 就抓到 `CLONE_NEWNET` 写成
  `CLONE_SYSVSEM` 的静默假成功（`unshare()` 返回 0、`netns_changed=false`、日志却报
  `Enforced`）；
- `AF_UNIX` 的 `socket()` 放行但 `connect` 等被拦：worker 不需要本机 socket 通信，
  这是有意收窄，不是疏漏。

## 验证

| 判据 | 命令 / 测试 |
|---|---|
| 闸门绝不假成功 | `gate_never_claims_allowed_while_network_is_open` |
| 默认路径确实无隔离 | `default_worker_is_honestly_not_a_sandbox` |
| 崩溃注入后父进程存活 | `crash_injection_worker_does_not_take_down_the_parent` |
| strict 三段式与 fail-closed | `strict_cli_runs_scan_only_when_isolation_was_verified`、CI Gate S6.2 |
| none 策略零行为差异 | `none_policy_is_byte_identical_to_legacy_run_isolated` |
| BPF 形状与前向跳转 | `network_filter_has_valid_shape_and_forward_only_jumps` |
| 内核常量正确 | `handwritten_kernel_constants_are_correct` |

## 变更规则

任何修改 `IsolationPolicy` / `KNOWN_GAPS` / BPF 过滤器 / `inspect_self` 字段的 PR 必须：
① 附本 ADR 修订；② 跑 `cargo test --test isolation` 并 debug/release 双跑；
③ 在 `ACCEPTANCE.md` 更新 AC-11 子项状态；④ **不得**因闸门通过而删除 `KNOWN_GAPS` 条目 ——
删除只能发生在对应措施真正落地并有实测证据时。
