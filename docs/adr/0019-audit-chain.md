# ADR 0019：单次判定可复核审计链（PANOPT-AUDIT1）

- 状态：Accepted（0.21.0）
- 版本：0.21.0
- 关联工作包：研究侧可复核性（与 H2 / WP2.3 账本互补）
- 关联门禁：Gate 3m（ci.yml）

## 背景

`ledger` 解决「真实样本能不能进入统计」，`release` 解决「三平台发布是否一致」，但一次日常扫描的结论仍缺少可归档的答案：**这个判定怎么来的，事后有没有被改过？** 现有 `Report` 会输出判定、证据、CAPE 轨迹与指纹，却没有把「输入字节 / 预算 / 每条证据 / 轨迹 / 判定全字段 / 指纹」绑定成一件可验证的产物。

另外，`Engine::scan()` 有 verdict 缓存。缓存命中时返回 `stop_reason:"cached"` 的最小报告；如果把这种报告直接当审计源，「复核」就会退化成「复读旧结论」。

## 决定

1. 新增 `panopt_sdk::audit`，定义稳定 schema **`PANOPT-AUDIT1`**。审计清单固定字段顺序，canonical JSON 逐字节可比较；任何字段乱序、重复、多余空白或未知字段都在解析阶段拒绝。
2. 用纯 std SHA-256 串接哈希链，链步依次绑定：生成器与 C ABI、输入 SHA-256/长度、三重预算、每条证据（`seq` / `api` / `detail`）、CAPE 轨迹（长度 + SHA-256）、判定全字段（含 `ioc` 与 `incomplete_reason`）、报告全字段（含 usage/notes）与最终 `report_fingerprint`。
3. 复用 `panopt_sdk::release::report_fingerprint`，让 G8、发布回放与审计链共用同一把尺子；审计链不另写报告指纹算法。
4. `verify()` 只做**包内自洽**校验：重算每步链摘要、复核 `report_fingerprint` 与判定全字段。无密钥、不签名，**不抵抗敌手刻意伪造**；它检测误改、截断、字段漂移和半套篡改。
5. `replay()` 要求调用方提供原始样本字节，在**全新 `Engine`** 上按链中预算重扫，比对输入哈希、报告全字段与公共指纹。缓存报告不得作为审计源，`from_scan()` 遇到 `stop_reason:"cached"` 直接拒绝。
6. 新增 CLI `panopt audit --export <file> [--budget ...] [--out ...]`、`--verify --audit <file>`、`--replay --audit <file> <sample>`；复核失败退出码 3，用法错误 64。
7. CI Gate 3m 把 export / verify / replay 串成门禁，并强制「篡改证据字段 → exit 3」与「换原始样本 → exit 3」，防止门禁恒真。

## 明确不做

- 不把审计链称为数字签名或 authenticity 证明；它证明的是自洽与回放一致，不是来源可信。
- 不下载、不引入、不执行任何真实恶意样本；回放对象仍是宿主无关合成 PoC。
- 不改变 C ABI（`0x000100`）、事件 schema、报告 JSON 字段位置与 G8 的 12 条指纹基线。
- 不把审计链当检出率证据；合成形态标签仍不是 ground truth。

## 后果

- 一次判定现在有可归档的「输入 → 预算 → 证据 → 轨迹 → 判定 → 指纹」闭环；复核者能先查包内自洽，再拿原始样本做实扫回放。
- 篡改任一被绑定字段都会打断哈希链；只改报告指纹也无效，因为指纹本身是链末步。
- 旧审计清单仍可按其生成时的 `generator` 自洽复核；跨版本重放则以 `report_fingerprint` 与实际报告为准。
- 没有密钥意味着掌握全部字段的攻击者可以重算整条链；因此真实取证场景仍需外部签名、只读归档或 WORM 存储，本模块不冒充这些能力。
