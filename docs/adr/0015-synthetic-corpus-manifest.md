# ADR 0015：合成语料集与哈希清单（真实样本集接入前的底座）

- 状态：Accepted
- 版本：0.17.0
- 关联：WP2.3（真实样本集）、ADR 0008（确定性 fuzz 内核）

## 背景

WP2.3 的终局是「隔离 VM 内 ≥1000 样本，来源、哈希、标签成表；CI 只存哈希清单」，
并据此产出「检出率 / 误报率逐条可复核记录」。但本工作区有两条不可交换的硬约束：

1. **安全红线**：不引入、不下载、不执行任何真实恶意样本。没有 OS 级隔离（WP2.6 的
   AppContainer / Job Object / 外层 VM / gVisor 仍缺）之前碰真实样本，等于把宿主暴露在
   样本之下，这与整个项目的隔离前提矛盾。
2. **零外部 crate 依赖**：不能用 `sha2` 等现成 crate 做哈希清单。

这意味着 WP2.3 不能一步到位。但它有一段**必须先有、且可立即落地**的基础设施：
一套可复现的语料生成 + 哈希清单 + 篡改检测机制。没有它，将来接入真实样本时，
「来源 / 哈希 / 标签成表」和「CI 只存清单」仍是空中楼阁。

## 决策

### 1. 只做合成语料，明确不是真实样本

以 `panopt_os::fixtures::all()` 的 12 个无害合成 PoC 为种子（6 种形态 × 2 OS），
复用 0.10.0 的 `Mutator`（xorshift64* + 5 变异算子 + 有界长度）确定性重建 ≥1000 个变体。
清单里每条都带 `source:"synthetic"` 且顶层 `synthetic_only:true`，
CLI 与 ADR 明确写出「不是真实恶意样本」。

**形态标签 `seed_kind` 不是 ground truth**：它只是父样本的类别，变异后字节可能已损坏，
因此本模块**不计算检出率 / 误报率**，也不产出任何「检出 X%」的结论。
分层统计只用于抽样覆盖度检查，不用于效果评估。

### 2. 纯 std SHA-256

在 `panopt_sdk::corpus` 内实现标准 SHA-256（NIST 测试向量钉死：空串 / `abc` / 56 字节跨块），
用于内容完整性校验。它是**完整性校验而非密码学安全承诺**：语料来自本地确定性生成，
不需要抵抗敌手刻意碰撞。零外部依赖的门槛因此保住。

### 3. 清单 schema `PANOC1` 与稳定 JSON

`CorpusManifest` 字段顺序固定：`schema` / `generator` / `seed` / `count` /
`synthetic_only` / `entries`。每条 entry 固定 `id` / `name` / `source` / `seed_kind` /
`guest_os` / `label` / `sha256` / `size` / `variant`。稳定输出便于 golden diff 与 CI 文本断言。

**CI 只存清单**：`panopt corpus --generate N --manifest <file>` 写出哈希清单，
不写语料字节；字节可随时由 `(seed, count)` 重建。`(seed, count)` 相同则清单逐字节一致。

### 4. 篡改检测闭环

`panopt corpus --verify --manifest <file> --dir <dir>` 逐条比对哈希与长度，
区分 `mismatched` / `missing` / `extra`，只有全部为零才 `all_match:true`，否则退出码 3。
CLI 的清单解析器对 `synthetic_only:false`、错误 schema、条数不符一律 fail-closed，
防止伪造清单把非合成来源洗进清单。

### 5. CLI 与门禁

新增 `panopt corpus --generate/--verify/--stats` 三个模式。
CI Gate 3i 验证：确定性重建、1000 条规模、落盘后全匹配、篡改一字节后 `mismatched:1` + 退出 3。

## 后果

- **正面**：WP2.3 有了可复现底座；真实样本接入时，只需把种子来源从合成 PoC 换成
  隔离 VM 内经授权的样本，哈希 / 标签 / 清单 / 校验机制可直接复用。G10 回归也多了一层
  「1000 条确定性重建不漂移」的尺度。
- **负面 / 边界**：本轮**没有**真实样本、没有检出率 / 误报率数字、没有隔离 VM 执行证据。
  WP2.3 仍是 ⚠️ 部分达成，AC-11 仍 ⚠️，M3 未达成结论不变。形态标签不是效果标签，
  不得据此声称检测能力。
- **不做的**：不引入 `sha2` / `serde_json` crate；不下载任何样本；不把合成语料当作
  真实恶意代码进行「检出」演练。
