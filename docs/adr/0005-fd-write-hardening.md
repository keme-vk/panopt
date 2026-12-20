# ADR 0005 · 写家族 fd 收口：classic-BPF 第三段与默认 ALLOW 的控制流顺序

- **状态**：Accepted（0.6.0）
- **日期**：2026-11-23
- **对应步骤**：实施计划 P6 / Gate S6.5；第五篇 H2 / WP2.6；验收标准 AC-11
- **前置**：ADR 0002（四层解耦、闸门 fail-closed、先验证后执行）、ADR 0003（写拦截 ≠ 只读文件系统、只认 EPERM、统一 `satisfies_strict`）、ADR 0004（只读根必须双证据 + 私有化短路）继续有效。本 ADR 只扩展第三条旁路，不推翻任何既有决策。

## 背景

ADR 0003 把「`write` 本身与已打开的可写 fd」列为已知缺口：seccomp 只拦新建写打开（`open/openat` flags）与 40 个元数据写类 syscall，但一个已经拿到的 fd 仍可 `write`。ADR 0004 的只读根也没有解决这条路径——只读根管的是 VFS 挂载属性，管不到进程已经持有的 fd，更管不到 `write` 这个 syscall 本身。

0.6.0 先用一次性 C 探针把内核能力问清楚，结论是 classic-BPF 可以直接读 `seccomp_data.args[0]` 当 fd 号：

| 探测项 | 结果 |
|---|---|
| `write(1)` / `write(2)` | ✅ 成功（stdout/stderr 必须保留，报告要输出） |
| `write(pipe fd=4)` | ❌ `EPERM(1)` |
| `writev(pipe fd=4)` | ❌ `EPERM(1)` |
| `read(pipe)` | ✅ 不受影响（非阻塞读返回 `EAGAIN(11)`） |

因此可以按 fd 号做第三段判定，而不必引入 `libseccomp` 或额外 crate。

## 决策

1. **写家族 fd 收口是显式开关，不进默认 `strict()`**。`--harden-writes` 必须与 `--strict-isolation` 同用，单独使用报用法错误 64；默认 `strict()` 行为与 0.5.0 一致。新增 `IsolationPolicy::strict_hardened()` / `strict_hardened_with_readonly_root()` 供库调用方显式选择。

2. **启用后是必需措施，不是可选增强**。`evaluate()` 在 `policy.deny_fd_writes` 为真时把 `Measure::WriteFdDeny` 列入必需项；`IsolationStatus::satisfies_strict()` 追加第九项 `(!policy.deny_fd_writes || fd_write_blocked)`。CLI 与 `tests/isolation.rs` 共用同一套标准，避免「闸门说通过、探针没证据」的漂移。

3. **拦截范围只覆盖写家族本身**：`write(1)`、`pwrite64(18)`、`writev(20)`、`sendfile(40)`、`writev2(327)`、`pwritev(328)`、`pwritev2(329)`。`fd > 2` 返回 `SECCOMP_RET_ERRNO | EPERM`，`fd 0/1/2` 放行。`sendto(49)` / `sendmsg(46)` 已由网络段处理，不重复；`open/openat` 已在第二段按 flags 处理，也不重复。

4. **控制流顺序是本 ADR 最核心的一条：write-fd JEQ 段必须在默认 `RET ALLOW` 之前**。0.6.0 初次接入时把 JEQ 放在默认 ALLOW 之后，导致所有未命中前面规则的 syscall（包括 `write`）在 ALLOW 处提前返回，第三段永远不可达。当时探针如实报出 `fd_write_errno=0`；临时把 fd 编码进 errno 得到 `1004`，证明 fd=4 的写实际成功；dump BPF 尾部后确认是「数组正确但控制流不可达」。现在布局固定为 `D = DENY_LEN`、`W = WRITE_FD_LEN`：DENY 表 `6..5+D`，write-fd 表 `6+D..5+D+W`，默认 ALLOW `6+D+W`，`WRITE_FD_ARGS = 16+D+W`，`RET_DENY = 19+D+W`。新增 `write_fd_checks_precede_default_allow()` 单测把顺序钉死。

5. **老过滤器的行为零漂移，但静态数组变长**。四套过滤器现在都含 `W` 条 write-fd NOP，后续跳转目标整体后移 `W`；`NETWORK_ONLY` / `FS_ONLY` / `FULL` 的 JEQ `jt=0`，执行流跨过 NOP 后仍落到默认 ALLOW。0.3.0 / 0.4.0 的策略语义未变，只是不能再要求与旧数组逐字节相同。

6. **证据必须独立且真实**。`fd_write_probe()` 真实 `pipe()` 后向 fd≥3 写 1 字节，只认 `EPERM(1)`；`fd_write_errno` / `fd_write_blocked` 进入自检 JSON 与 CLI 日志。它不能和 `fs_write_errno`（`open(O_CREAT)` 的 EPERM）合并，更不能和 `root_write_errno`（只读根的 EROFS）合并。三条证据分别对应三种不同层次的拦截。

7. **`KNOWN_GAPS` 常量仍是 4 条**。它记录的是默认基线的战略差距，不是单次执行的战术统计。0.6.0 消减了「`write` 本身」这条旁路，但 AppContainer / Job Object、外层 VM / gVisor、真实样本集闸门仍在；CLI 在 hardened 模式仍打印「已知缺口=4」，只有叠加 `--readonly-root` 且双证据成立时才减到 3。绝不因为加了一个开关就宣布 AC-11 完成。

## 实测结果（2026-11-23，Linux/x86-64）

```
# 默认 strict（0.5.0 零漂移）
... fs_write_errno=1 fd_write_errno=0 root_write_errno=0 已知缺口=4 项 → malicious / exit 2

# --strict-isolation --harden-writes
... fs_write_errno=1 fd_write_errno=1 root_write_errno=0 已知缺口=4 项 → malicious / exit 2

# --strict-isolation --readonly-root --harden-writes
... root_readonly=true root_write_errno=30 fd_write_errno=1 已知缺口=3 项 → malicious / exit 2

# 单独 --harden-writes
→ 用法错误 64（不执行扫描）
```

新增 1 条 BPF 控制流单测与 3 条端到端测试；加上 0.6.0 先期落地的 5 条 lib 单测，全量从 0.5.0 的 203 增至 **212**。`Gate S6.5` 同时覆盖 lib 布局断言和 CLI 三段式；fmt 零 diff、clippy `-D warnings` 零告警、debug/release 各 212 passed / 0 failed / 0 ignored。

## 刻意不做

- **不把 `--harden-writes` 塞进默认 strict**：会破坏 0.5.0 零漂移，也会让无 seccomp 的 CI runner 变成环境相关 flaky。
- **不宣称「进程完全不能写文件」**：fd 0/1/2 仍可写，前提是父进程把它们预先指向受控 sink；这收口的是任意 fd 旁路，不是全盘只读。
- **不把 AC-11 标 ✅**、**不打开真实样本集闸门**。M2 达成 / M3 未达成的结论不变。
- **不改公开契约**：`Engine` / `Emulator` / `Report` / C ABI 零改动，`panopt_version()` 仍为 `0x000100`（ADR 0001）；workspace 升 `0.6.0` 不影响 ABI。
