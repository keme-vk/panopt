# ADR 0016：样本准入与判定账本

- 状态：Accepted（0.18.0）
- 版本：0.18.0
- 承接：ADR 0015《合成语料与哈希清单》

## 背景

0.17.0 已把 WP2.3 的第一层底座落地：`PANOC1` 清单给出 1000 条合成语料的来源、哈希、
形态标签与确定性重建。但 WP2.3 的验收门槛还有一句硬要求：**检出率 / 误报率要有逐条
可复核记录**。直接把形态标签当真值去算检出率，会违反项目红线：`seed_kind` 只是合成
PoC 的形态继承，不是 ground truth；真实样本又必须在隔离 VM 里经授权后进入，不能在
没有准入证据的情况下记录判定。

## 决策

新增 `panopt_sdk::ledger`（schema `PANOL1` / 报告 `PANOR1`），把「准入」与「判定」
分开管住：

1. **账本不存样本字节**。只存 `id` / `sha256` / 来源 / 许可 / 安全等级 / ground truth /
   审批状态 / 隔离证据 / 判定序号。
2. **合成语料固定不评分**。`from_synthetic_corpus()` 只接受 `synthetic_only=true` 的
   `PANOC1` 清单，每条样本固定标为 `SafetyTier::Synthetic` +
   `GroundTruth::SyntheticPoc`，`expected_label` 留空；报告必须 `scored:0` /
   `metrics_available:false`。
3. **真实样本必须三重隔离证据 + 人工审批**。`ControlledMalware` / `BenignReal` 只有
   `vm_isolated && network_denied && hash_verified` 且 `approved=true` 才能记录判定；
   来源、许可为空一律拒绝。
4. **执行不完整不能变成结论**。`complete=false` 时 `label` 必须是 `incomplete`；
   `incomplete` 判定不进入 TP/FP/FN/TN，也不会被当成 clean。
5. **威胁判定必须有证据序号**。非 `clean` / `incomplete` 的判定若 `evidence_seqs`
   为空，拒绝入账。
6. **哈希绑定判定**。判定的 `sample_sha256` 必须与准入记录一致，不一致即
   `HashMismatch`，防止把 A 样本的结论挂到 B 样本上。
7. **统计只在真值样本上做**。仅 `AnalystReviewed` / `ThreatIntelVerified` 且
   `complete=true` 才计分；比率用 ppm 整数，避免浮点 JSON 漂移。

## 替代方案与否决理由

- **直接扩展 `PANOC1` 加 ground truth 字段**：会破坏 0.17.0 已冻结的清单 schema，
  且容易把合成形态误写成真值；否决。
- **用外部数据库/SQLite**：引入新依赖与部署状态，破坏零外部 crate 与离线复现；否决。
- **只写文档不写校验**：无法阻止「未批准样本被记成已复核」；否决。

## 后果

- 正面：WP2.3 的“逐条可复核记录”有了可执行判据；隔离 VM 一旦就绪，只需补准入记录与
  判定记录即可产出可审计统计。
- 负面：账本 API 只覆盖准入与判定，仍不解析真实样本字节，也不自动扫描；真实检出率
  依然未产生。
- 不变：`PANOC1` 清单、C ABI `0x000100`、`Report::to_json()`、G8 黄金轨迹、ABI
  150/105、真桩 46/35 全部零漂移。
