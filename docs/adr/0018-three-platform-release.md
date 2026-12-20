# ADR 0018：三平台发布流水线与 golden 回放

- 状态：Accepted（0.20.0）
- 版本：0.20.0
- 关联工作包：H2 / WP2.7（三平台发布）
- 关联门禁：Gate R1–R5（ci.yml）、release.yml（tag 触发）

## 背景

WP2.7 要求「Linux / Windows / macOS 构建、CLI 冒烟、golden 回放、LICENSE 复核」。0.2.0 起 `tests/golden.rs` 已有 12 条黄金轨迹，但指纹函数是**测试私有**的，发布流水线无法在三个宿主上独立回放同一把尺子。若发布侧另写一套指纹算法，两套实现必然漂移，golden 门禁就会失去意义。CI 此前只覆盖 ubuntu + windows，既无 macOS，也没有 tag 触发的发布产物流程。

## 决定

1. 把 golden 指纹函数提升为公共 API `panopt_sdk::release::report_fingerprint`，`tests/golden.rs` 与 `panopt release` 共用同一实现，杜绝算法双份。
2. 定义 `PANOPT-REL1` 发布清单 schema：固定字段顺序、包含 workspace 版本、C ABI 版本（`0x000100`）、双许可声明、`THIRD_PARTY.md` 的 SHA-256、冻结的三平台目标矩阵、CLI 冒烟清单、C ABI 符号清单、12 条 golden 指纹与聚合摘要。清单用严格子集 JSON 解析器解析，并做 canonical round-trip 校验（乱序/多余空白即拒绝）。
3. `THIRD_PARTY.md` 哈希计算先做行尾规范化（`\r\n` / `\r` → `\n`），因为 git `core.autocrlf` 会让 Windows 上的同一份许可清单变成 CRLF，不规范化则同一 tag 的发布在 Windows 必然复核失败。
4. 新增 CLI `panopt release --generate | --verify | --cross-check`：复核失败退出码 3（发布门禁失败），用法错误退出 64。`--verify` 只回放内置合成样本、不读样本字节。
5. `ci.yml` 新增 `release-smoke`（ubuntu / windows / macos 三平台构建 + CLI 冒烟 + 固化基线回放 + 生成本平台清单）与 `release-crosscheck`（下载三份清单做交叉核对）；`release.yml` 由 `v*` tag 触发，做 release 产物打包 + GitHub Release。
6. 三平台交叉核对条件：每份清单 golden 自检通过，版本 / ABI / golden 摘要 / golden 明细 / 目标矩阵完全一致，且目标集恰好覆盖冻结的三平台。

## 明确不做

- 不把 golden 回放称为「检出率验证」。回放对象是 12 条宿主无关合成 PoC，证明的是三平台行为逐字节一致，**不是**真实恶意样本上的检出能力。
- 不编造不存在的 `LICENSE` 文件。本仓库许可声明在 `Cargo.toml`（`MIT OR Apache-2.0`）与 `THIRD_PARTY.md`，复核以此为准。
- 不下载、不引入、不执行任何真实恶意样本；不打开真实样本集闸门，AC-11、M3 状态不变。
- 不改变 C ABI 版本（`0x000100`）、事件 schema、规则版本与 G8 的 12 条指纹基线。

## 后果

- 三平台第一次能用同一把尺子做发布前回放，任一平台在版本 / ABI / golden / 许可上漂移都会在 Gate R3 / R5 失败。
- golden 指纹只有一份实现：G8 测试与发布回放共用，改算法必须同时改 G8 基线并经评审。
- 行尾规范化消除了 Windows 发布的 CRLF 假失败；`THIRD_PARTY.md` 内容变化仍会被哈希绑定，不会被规范化掩盖。
- golden 摘要实测稳定为 `0x4edaaa145dc55759`，版本从 0.19.0 升到 0.20.0 时摘要不变，证明版本升级零漂移。
