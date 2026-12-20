# ADR 0003 · 隔离扩展：syscall 级写拦截、UID 降权与继承 fd 收口

- **状态**：Accepted（0.4.0）
- **日期**：2026-11-13
- **对应步骤**：实施计划 P6 / S6.3；第五篇 H2 / WP2.6；验收标准 AC-11
- **前置**：ADR 0002 继续有效（四层解耦、闸门 fail-closed、先验证后执行、契约不变）。本 ADR 只做扩展，不推翻其中任何一条。
- **0.5.0 注记**：本 ADR「背景」里「不做 mount namespace / 只读根」的判断在 0.4.0 时点成立，
  **0.5.0 已被 ADR 0004 部分推翻**：先探明宿主能力、用 `/dev/shm` 解决 worker 输出通路后，
  只读根以**显式可选开关**落地。但本 ADR 第 1 条「写拦截 ≠ 只读文件系统」、
  「只认 EPERM」、「`write` 与已打开的可写 fd 不设限」**全部继续有效** ——
  0.5.0 实测中 `fs_write_errno=1`（EPERM）与 `root_write_errno=30`（EROFS）同时成立，
  正是这两个层次互不替代的证据。
- **0.6.0 注记**：本 ADR 第 1 条「`write` 与已打开的可写 fd 不设限」已被
  **ADR 0005 部分收口**：`--harden-writes` 显式启用后，`write` / `writev` / `pwrite64`
  等写家族在 `fd≥3` 时返回 EPERM，`fd 0/1/2` 仍放行保证报告输出。默认 `strict()`
  仍保持 0.5.0 行为，本 ADR 的「只认 EPERM」与「写拦截 ≠ 只读文件系统」继续有效。

## 背景

0.3.0 把 AC-11 从 ❌ 推到 ⚠️，并把剩余差距硬编码成 `KNOWN_GAPS` 6 条。其中 Linux 侧可以
在不引入外部依赖、不破坏 M2 门槛的前提下补齐的有三条：

| 0.3.0 差距 | 0.4.0 处理 |
|---|---|
| 权限未降级到非特权 UID | ✅ `setgid` + `setuid(65534)`，worker 内 `getuid/getgid` 实测 |
| 已继承的文件描述符仍可通信 | ✅ `close_range(3, .., CLOSE_RANGE_CLOEXEC)`，`/proc/self/fd` 条目数实测 |
| mount / 文件系统 namespace 与只读白名单 | ⚠️ **拆开处理**：落地 syscall 级写拦截（可验证），只读根仍登记为差距 |

第三条为什么不做 mount：在容器里 `unshare(CLONE_NEWNS)` + remount 只读根会与 stdout 的
临时文件重定向、动态加载器读取互相干扰（remount ro 可能让已打开的可写 fd 写失败，或直接
EBUSY），效果强依赖宿主能力，无法用「不变量断言」写出不 flaky 的验收标准。**宁可少做一层、
把它如实登记，也不做一个看起来生效、实际无法复核的 mount。**

## 决策

1. **seccomp 写拦截不等于只读文件系统**（本 ADR 最核心的一条）。过滤器只拦
   「主动新建一个可写文件」（`open` / `openat` 按 `flags` 位判定）与 40 个写类 /
   宿主级 syscall（`creat` / `unlink*` / `rename*` / `chmod*` / `chown*` / `mount` /
   `ptrace` / `memfd_create` / `bpf` / `setns` / `unshare` …）。
   **刻意不拦** `write(1)` / `writev(20)` / `execve(59)` / `clone(56)` /
   `getdents64(217)` / `readlink(89)` —— 前两个是 stdout 报告输出所必需，中间两个是
   worker 启动所必需，后两个是自检探针读 `/proc/self/fd` 所必需。因此**已打开的可写 fd
   与 `write` 本身不设限**，`KNOWN_GAPS` 第一条必须原样保留这层区别，不许写成
   「已实现只读根」。

2. **参数化 BPF，三套编译期静态数组**。`build(deny_network, deny_writes)` 共用一套布局，
   不启用的跳转把 `jt` 置 0（`jt=jf=0` 在 classic BPF 里等于 NOP，落到下一条），产出
   `NETWORK_ONLY` / `FS_ONLY` / `FULL`。`NETWORK_ONLY` 与 0.3.0 断网行为严格一致，由
   `network_only_policy_keeps_0_3_0_behaviour` 端到端锁定；`FS_ONLY` 由
   `fs_only_policy_blocks_writes_but_not_network` 锁定。仍保持 `pre_exec` 零分配。

3. **补上 `socketpair(53)`**。0.3.0 放行 `AF_UNIX` 的 `socket()` 后用网络 syscall 列表
   拦 `connect`，但 `socketpair` 直接返回一对已连接 fd，是条真实的 IPC 旁路。0.4.0 把它
   加入网络拒绝列表；`AF_UNIX` 的 `socket()` 仍放行（标准库/运行时需要），**但不能连出去**。

4. **应用顺序不可交换**：`unshare(netns)` → `setrlimit` → `PR_SET_NO_NEW_PRIVS` →
   seccomp 过滤器 → `close_range(CLOEXEC)` → `setgid` → `setuid`。
   降权必须最后：一旦失去 `CAP_SYS_ADMIN`，前面的 `unshare(CLONE_NEWNET)` 就做不了；
   `setgid` 必须在 `setuid` 之前，否则失去 `CAP_SETGID`。

5. **fd 收口用「exec 时关闭」而非立即关闭**。`close_range(..., CLOSE_RANGE_CLOEXEC)`
   只打标志，`execve` 时由内核统一关闭。这样 `pre_exec` 之后标准库用来报告 exec 失败的
   CLOEXEC 管道仍在（它本来就带该标志），失败能正确回传；而 3+ 的继承 fd 在 exec 后消失。
   `close_range` 是**可选增强**（内核 < 5.9 返回 ENOSYS → 闸门 `Partial`），因为 Rust
   `Command` 默认已给非 stdio fd 加 CLOEXEC，缺失不等于完全无防护。

6. **验证条件集中到 `IsolationStatus::satisfies_strict`**：断网、NNP、`rlimit_core`、
   写拦截、UID+GID 降权、`open_fds ≤ 4` 六项实测。CLI 与 `tests/isolation.rs` 共用同一函数，
   避免「CLI 通过了、测试却在验另一套标准」。预检仍只挡明显不可用的宿主，最终以 worker
   内实测为准（ADR 0002 第 5 条不变）。

7. **`fs_write_blocked` 只认 EPERM**。写探针真的 `open(O_CREAT|O_WRONLY|O_TRUNC)` 一个
   `/tmp` 文件，成功就立刻 close+unlink。若把 `EACCES` 也当作成功，目录权限不足会伪装成
   「seccomp 拦下了」—— 这正是 0.3.0 `CLONE_NEWNET` 那类「调用成功 ≠ 措施生效」的假成功。

8. **`mount_ns` 只报告、不变更**。`inspect_self()` 输出 mount namespace inode，
   strict 日志打印 `mount_ns_changed=false`，用可复核的事实坐实「没做只读根」，
   而不是靠文档自称。

9. **`KNOWN_GAPS` 6 → 4 条**，只删「未降权 UID」「已继承 fd 未收口」两条 —— 两者都有
   worker 内实测证据。其余四条一条不减，第一条改写得更精确。AC-11 **仍只标 ⚠️**，
   M3 门槛不勾选，真实样本集 WP2.3 闸门不开。

10. **内核常量先核对、再手写、再钉死**。所有 syscall 号对照 `asm/unistd_64.h`，
    `CLOSE_RANGE_CLOEXEC` / `CLONE_NEWNET` 对照 `linux/*.h`，open flags 对照
    `asm-generic/fcntl.h`；用 `handwritten_kernel_constants_are_correct` 与
    `syscall_numbers_match_the_kernel_header` 两个单测锁住，BPF 形状与前向跳转另有 5 个单测。

## 后果

**正面**：0.3.0 留下的三条 Linux 侧差距里，两条被实测消掉，第三条被拆成「可验证的 syscall
写拦截」+「诚实登记的只读根差距」；默认 / `NETWORK_ONLY` / `FS_ONLY` / `FULL` 四条路径
各有端到端测试，行为不会随新措施悄悄漂移；`known gaps` 从 6 减到 4 是**有证据的减少**，
不是删文案。C ABI、公开契约、零外部 crate 依赖全部不变。

**负面 / 取舍**：

- 写拦截拦不住「通过已打开 fd 写」与 `write` 本身，也不防共享内存 / 已建立的 IPC；
  **这不是只读文件系统**，真实样本分析前仍需 mount namespace 或外层 VM。
- 降权到 65534 后，worker 只能读**对该 UID 可读**的样本路径；权限不足会如实返回
  `incomplete`，不会伪装成 clean。
- BPF 仍按 x86-64 syscall 号硬编码，aarch64 上预检判不可用（诚实但能力缺失）；
  40 个拒绝项需要随内核新增 syscall 定期复核。
- `open` / `openat` 的 flags 判定只取低 32 位，依赖 x86-64 seccomp_data 布局；
  换架构必须重写过滤器与偏移单测。

## 验证

| 判据 | 命令 / 测试 |
|---|---|
| 六项实测缺一即拒绝 | `strict_verification_requires_every_measured_effect`、`strict_cli_runs_scan_only_when_isolation_was_verified` |
| 闸门放行时六项都真达标 | `gate_never_claims_allowed_while_network_is_open`、`strict_probe_reports_every_measured_effect` |
| 默认探针不假报隔离 | `default_probe_never_fakes_isolation`、`default_worker_is_honestly_not_a_sandbox` |
| 老策略零行为漂移 | `network_only_policy_keeps_0_3_0_behaviour`、`fs_only_policy_blocks_writes_but_not_network` |
| BPF 布局 / 偏移 / 前向跳转 | `full_filter_enables_every_deny_and_uses_correct_arg_offsets` 等 6 条 `bpf_tests` |
| 内核常量与 syscall 号 | `handwritten_kernel_constants_are_correct`、`syscall_numbers_match_the_kernel_header` |
| CI 冒烟 | `Gate S6.2` / `Gate S6.3` / Linux `isolation` job（`uid=65534` / `fs_write_errno=1` / `mount_ns_changed=false` / `已知缺口=4`） |

## 变更规则

任何修改 `IsolationPolicy` / `isolation::bpf` / `inspect_self` 字段 / `KNOWN_GAPS` 的 PR 必须：
① 附本 ADR 修订或新 ADR；② debug + release 双跑并额外跑 `cargo test --test isolation`；
③ 在 `ACCEPTANCE.md` 更新 AC-11 子项；④ 删除 `KNOWN_GAPS` 条目时，必须同时给出对应
**worker 内实测字段**与测试名 —— 只改文档不算证据。
