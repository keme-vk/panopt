# ADR 0004 · 可选只读根：mount namespace + bind-remount ro

- **状态**：Accepted（0.5.0）
- **日期**：2026-11-13
- **对应步骤**：实施计划 P6 / Gate S6.4；第五篇 H2 / WP2.6；验收标准 AC-11
- **前置**：ADR 0002（四层解耦、闸门 fail-closed、先验证后执行）与 ADR 0003（写拦截 ≠ 只读文件系统、只认 EPERM、统一 `satisfies_strict`）继续有效。本 ADR 只做扩展，不推翻其中任何一条。
- **0.6.0 注记**：本 ADR「刻意不做」第 3 条「不宣称解决已打开的可写 fd」在 0.5.0 时点成立；
  **ADR 0005** 以显式 `--harden-writes` 收口了 `fd≥3` 的写家族，但 `fd 0/1/2` 仍可写，
  只读根与写家族收口依旧是两条独立措施。

## 背景

ADR 0003 曾明确**不做** mount namespace，理由是「在容器里 `unshare(CLONE_NEWNS)` + remount 只读根会与 stdout 临时文件重定向、动态加载器读取互相干扰，效果强依赖宿主能力，无法用不变量断言写出不 flaky 的验收标准」。这条判断在 0.4.0 时点是对的：当时没有先探明环境，也没有解决「根只读后 worker 往哪写报告」。

0.5.0 先用一次性 ctypes 探针把环境问清楚，结论是能力足够但路径有坑：

| 探测项 | 结果 |
|---|---|
| `CapEff` 含 `CAP_SYS_ADMIN` | ✅ |
| `unshare(CLONE_NEWNS)` | ✅ 成功 |
| **直接** `mount("/", MS_REMOUNT\|MS_RDONLY)` | ❌ `EPERM`（overlayfs 常见限制） |
| `mount("/", MS_REC\|MS_PRIVATE)` → `MS_REMOUNT\|MS_BIND\|MS_RDONLY` | ✅ 成功，根 / `/workspace` / `/tmp` 写一律 `EROFS(30)` |
| `/dev/shm` | ✅ **独立 tmpfs 挂载，根只读后仍可写** |
| 跑完后宿主根 | ✅ 仍可写，`mountinfo` 根挂载仍是 `rw` |

最后一条是整件事的前提：只读根必须建立在**独立** mount namespace 里，且挂载传播必须先被切断，否则改的是宿主本身。

## 决策

1. **只读根是显式开关，不进默认 `strict()`**。`--readonly-root` 必须与 `--strict-isolation` 同用，否则报用法错误 64。默认 `strict()` 行为与 0.4.0 **逐字段一致**，因此 CI runner 没有 `CAP_SYS_ADMIN` 时老门禁不会变成环境相关的 flaky。新增验证条件只在策略显式要求时才追加。

2. **一旦启用就是必需措施，不是可选增强**。`evaluate()` 在 `probe.mount_namespace_supported == false` 时返回 `Unavailable`，`run_isolated_with_policy` 根本不 spawn worker。这是「没有 OS 级隔离就不碰样本」的直接体现：**能力不足就拒绝执行，不降级成跑了再说**。

3. **应用顺序有三条硬约束**：① 必须在 seccomp 之前（`FS_DENY` 含 `mount(165)`，装完过滤器就调不动了）；② 必须在 `setuid` 降权之前（需要 `CAP_SYS_ADMIN`）；③ 必须先 `MS_REC|MS_PRIVATE`，再 `MS_REMOUNT|MS_BIND|MS_RDONLY`。

4. **`MS_REC|MS_PRIVATE` 失败时必须短路，绝不继续 remount ro**（本 ADR 最核心的一条）。挂载若仍是 shared，只读属性会沿 propagation **反噬父进程所在的挂载命名空间**，等于把宿主根改成只读。初版把两个 `mount` 调用并列执行、只在最后用 `private_ok && ro_ok` 判定位掩码，属于「检查了但没拦住」；改为 `let ro_ok = private_ok && mount(...) == 0` 后，宁可本次验证不通过（fail-closed），也不许改宿主。CI 用「跑完 `touch` 一个文件」把这条安全性质钉死。

5. **worker 输出改走 `/dev/shm`**。根只读后 `/tmp` 变 EROFS，而 stdout/stderr 是父进程**预先打开**再 `dup2` 继承的 fd —— 指向只读挂载时连报告都写不出来。`/dev/shm` 是独立 tmpfs 挂载，实测仍可写；不存在则回退 `temp_dir()`，由 strict 验证 fail-closed 拒绝，**不静默降级**。

6. **双证据才算做了只读根**：`/proc/self/mountinfo` 中 mount point 为 `/` 的挂载选项含 `ro`，**且** `access("/tmp", W_OK)` 真的返回 `EROFS(30)`。只靠 `access` 不够（可能来自目录权限 `EACCES(13)`），只靠 mountinfo 也不够（可能只是个标志）。CLI 侧再加第三条：父子 `mount ns` inode 必须真的不同，防止「改了标志没换 ns」。三条缺一即 `incomplete` / exit 3。

7. **`EPERM` 与 `EROFS` 是两条独立证据，不许合并成一个「文件不可写」布尔**。seccomp 钩子在 VFS 之前生效，`open(O_CREAT|O_WRONLY|O_TRUNC)` 仍返回 `EPERM(1)`；`access` 才返回 `EROFS(30)`。实测日志里 `fs_write_errno=1 root_write_errno=30` 同时成立，正是这一分层的结果。把两者混认会重蹈 0.4.0「`EACCES` 假成功」的覆辙。

8. **常量与本次执行分离**。`KNOWN_GAPS` 是**默认基线**，仍是 4 条，第 1 条文案从「未接入」改成「默认未启用」；新增 `active_gaps(status, policy)` 只在 `policy.readonly_root && status.root_readonly` 同时成立时，本次返回 3 条。**单次执行绝不改写常量本身**——否则「有闸门 = 沙箱已完成」的误读又会回来。

9. **`satisfies_strict` 追加第八项**，仅在 `policy.readonly_root` 时生效；CLI 与 `tests/isolation.rs` 共用同一套条件，避免两处标准漂移。

10. **顺带修掉一个真实 flaky**：`tests/isolation.rs` 里所有测试原先并发写同一个固定路径，`fs::write` 的 truncate-then-write 有竞争窗口，新增只读根测试提高并发度后，别的线程会读到 0 字节样本并报 `parse_error`。改为每次调用写独立文件。这类缺陷只有多跑几次全量测试才会暴露。

## 实测结果（2026-11-13，Linux/x86-64）

```
# 默认 strict（0.4.0 零漂移）
... mount_ns_changed=false root_readonly=false root_write_errno=0 已知缺口=4 项   → malicious / exit 2

# --strict-isolation --readonly-root
... mount_ns_changed=true root_readonly=true root_write_errno=30 已知缺口=3 项
    fs_write_errno=1 uid=65534 gid=65534 open_fds=4                          → malicious / exit 2

# 单独 --readonly-root
→ 用法错误 64（不执行扫描）

# 宿主根
touch 成功；mountinfo 根挂载仍为 rw
```

debug 全量 **203 个测试**（0.4.0 为 193），连跑三次 0 failed / 0 ignored；`cargo fmt --check` 零 diff、`clippy -D warnings` 零告警。

## 刻意不做

- **不把 AC-11 标 ✅**：只读根只是可选开关，Windows AppContainer / Job Object、外层 VM / gVisor 仍是差距。
- **不把只读根塞进默认 strict**：会破坏 0.4.0 零漂移，并让无 `CAP_SYS_ADMIN` 的 CI 挂掉。
- **不宣称解决「已打开的可写 fd」**：只读根只影响新建写打开，`write` 本身与已打开的可写 fd 不设限，ADR 0003 第 1 条继续有效。
- **不打开真实样本集闸门**、**不宣称 M3 达成**。M2 达成 / M3 未达成的结论没有变化。
- **不改公开契约**：`Engine` / `Emulator` / `Report` / C ABI 零改动，`panopt_version()` 仍为 `0x000100`（ADR 0001），workspace 升 `0.5.0` 不影响 ABI。
