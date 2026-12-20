# ADR 0021 · 规则 Detection as Code：PANOPT-RULES1、指纹、lint 与回放门禁

- **状态**：已采纳（0.23.0 / WP3.3）
- **相关**：[ADR 0001 契约冻结](./0001-contracts.md)、[ADR 0018 三平台发布](./0018-three-platform-release.md)、[ADR 0019 审计链](./0019-audit-chain.md)

## 背景

R12 登记的风险是「**规则改动静默失效**」，对策写的是「Detection as Code：lint、
正负样本、历史回放、ATT&CK 覆盖度」。0.22.0 及以前这四样**一件都不存在**，根因是
一个类型决定：

```rust
pub struct Rule {
    pub name: &'static str,
    pub required: Vec<&'static str>,
    // ...
}
```

`&'static str` 只能来自编译期字面量。于是：

- 规则**只能**是 `builtin_rules()` 里的 6 条硬编码常量；
- 「改规则」等价于「改代码 + 重新发版」，规则集无法作为**数据**被版本化、diff、评审；
- 没有规则文本，就没有指纹；没有指纹，就没有「这次改动是否被记录」的判据；
- `tests/golden.rs` 确实会因判定变化而变红，但它**说不出是规则变了还是引擎变了**，
  也没有任何机制在规则被改坏（例如误删一条）时给出「这是规则问题」的定位。

一句话：0.22.0 的规则是**代码**，不是**配置**。R12 的四件对策全部落空。

## 决策

### 1. `Rule` / `Match` 字段改为 owned `String`

`panopt-analysis` 的 `Rule` 与 `Match` 全部字段由 `&'static str` / `Vec<&'static str>`
改为 owned。影响面：`eval()` 改为 clone、`score()` 的 `HashMap<&str, u32>` 改为
`HashMap<String, u32>`、`evidence` 构造改 owned。

**不变量**：判定语义、证据顺序、封顶行为、分数与标签**逐位不变** —— 0.23.0 的
golden 摘要仍是 `0x4edaaa145dc55759`，12 条样本指纹逐条未动。owned 改造是纯表示层
变更，这是它被接受的前提。

### 2. `PANOPT-RULES1` 文本 schema

新增 `panopt_sdk::ruleset`：

```
PANOPT-RULES1
process_injection_chain|defense-evasion|3|90|3|VirtualAllocEx,WriteProcessMemory,CreateRemoteThread|T1055|E1055
persistence_run_key|persistence|2|75|2|RegOpenKey,RegSetValueEx|T1547.001|F0012
...
```

- 一行一条规则，8 个字段：`name|objective|severity|confidence|weight|required|attack|mbc`；
- 字段内**禁止** `|`、`,`（标量字段）、换行与控制字符 —— lint 报 `R-FIELD`；
- 空行与 `#` 注释行被跳过。注释支持是刻意的：`panopt rules --fingerprint` 的输出
  末尾带一行 `# fingerprint <sha256>`，跳过注释才能让这份输出**原样**回灌给 `--from`；
- **保持声明顺序，不排序**。`RuleSet::eval` 按声明顺序产出 `Match`，顺序变化会改变
  证据顺序与封顶后的分数，属于必须被指纹捕获的语义变更。

`to_text(parse(t)) == t` 逐字节往返，是「规则集可进 git、可 diff、可评审」的技术前提。

### 3. 指纹：绑定内容**与顺序**

`fingerprint()` = 规范化文本的纯 std SHA-256（复用 `corpus::sha256_hex`）。
单测逐字段反证：`confidence` / `severity` / `weight` / `required` / `attack` / `mbc` /
`objective` / **顺序** 任一改动都必须改指纹，同输入必须同指纹。

当前内置基线：`ec73e75f4382e84b5dc8d5d144039dea59201b85ecdd8d3ec26041241bc3dd98`，
固化在 `tests/ruleset.rs`。改它 = 改规则真值，必须附逐字段 diff 与评审批准。

### 4. lint：写错在加载期就红

| code | 严重度 | 含义 |
|---|---|---|
| `R-EMPTY` | error | 规则集为空 —— 等于关闭检测 |
| `R-SINGLE` | error | 单事件规则（`required.len() < 2`） |
| `R-META` | error | severity / confidence / weight 越界 |
| `R-UNKNOWN-NAME` | error | `required` 引用识别面外的名字，**永远不可能命中** |
| `R-DUP-NAME` | error | 规则名重复，证据无法区分 |
| `R-DUP-REQUIRED` | error | 同规则内 `required` 重复，顺序链自相矛盾 |
| `R-NO-ATTACK` / `R-NO-MBC` | error | 判定无法映射到 ATT&CK / MBC |
| `R-BAD-TAG` | error | 标签格式非法（`T1055` / `T1547.001` / `E1055`） |
| `R-FIELD` | error | 字段含分隔符或控制字符，往返会被破坏 |
| `R-PLATFORM` | warning | 只用无 norm 锚点的 Linux syscall 名，Windows 轨迹永不命中 |
| `R-OBJECTIVE` | warning | `objective` 为空或含空白 |

`R-UNKNOWN-NAME` 的判据是 [`known_names`] = `WINDOWS_APIS` ∪ `capability_to_windows_name`
归一化锚点 ∪ `LINUX_SYSCALLS`，与 `RuleSet::eval` 的 `names_of(e)`（事件原始名 + `norm:` 标签）
**同源**。不在其中的名字不可能命中，所以是 error 而不是 warning。实测识别面 254 个名字，
内置 6 条规则引用其中 11 个。

`R-SINGLE` / `R-META` 与 `RuleSet::compile` 的校验**故意重复**：lint 要对一份尚未编译的
外部规则集给出**完整**报表，而不是只报第一条就停。两道防线结论必须一致，这一点由
`a_single_event_rule_is_rejected_before_it_can_ever_run` 断言（lint 报错 **且**
`Engine::with_ruleset` 拒绝 **且** `replay` fail-closed）。

### 5. 历史回放：规则改动不可能静默通过

`replay(rules)` 用给定规则集回放全部 12 条 G8 合成样本（`research_default` 预算，
每样本全新 `Engine`，排除 verdict 缓存与规则集交叉污染）。
`compare_with_builtin(candidate)` 逐条比对指纹与标签，任一漂移即 `ok == false`。

**决定性反证**：删掉 `process_injection_chain` 一条规则后 ——

```
injection_windows.exe  malicious -> clean   a271949c9af15a27 -> b753baf32aa909ed
injection_linux.elf    malicious -> clean   1ca1055e5f932ac7 -> 103f02f873280021
```

两条样本**从 malicious 掉到 clean**，回放门禁标红、`panopt rules --replay` 退出码 3。
这正是 R12 要防的「静默漏报」的真实样子；如果门禁对此不红，本 ADR 就是自欺。

### 6. ATT&CK / MBC 覆盖度报表

`coverage()` 按 technique / MBC id / objective 统计「引用它的规则数」，并输出
`referenced_names` 与 `known_names`（11 / 254）。

**诚实边界**：报表 JSON 自带一行 `"note":"仅统计规则集声明的标签，不是对真实样本的检出覆盖"`。
它衡量的是规则集**声明了什么**，不是**检出了什么**；12 条合成样本上的回放同理。

### 7. `Engine` 支持外部规则集

新增 `Engine::with_rules(emulator, rules) -> Result<Self, &'static str>` 与
`Engine::with_ruleset(rules)`，以及只读视图 `Engine::rules()`；`RuleSet::rules()`
提供编译后规则的只读访问。判定路径、缓存、报告布局与 `Engine::new()` **完全一致**，
只换规则来源。编译期校验失败返回 `Err` 而不是 panic，调用方据此 fail-closed。

### 8. CLI 与 CI

`panopt rules [--from <file>] [--lint] [--fingerprint] [--coverage] [--replay] [--out <file>]`
—— `--lint` 有 error 或 `--replay` 有漂移一律**退出 3**；非法 schema 退出 64。

`rules` 进入 `release::CLI_SMOKE`（18 → 19）。CI 新增 **Gate 3o**，含三条反证：
单事件规则必须 exit 3、非法 schema 必须 exit 64、删规则必须 exit 3 且报表点名
`injection_windows.exe`。少了反证，这条门禁就是恒真的 —— 而恒真的门禁等于没验证。

## 影响

| 项 | 0.22.0 | 0.23.0 |
|---|---|---|
| 规则来源 | 编译期字面量 | `PANOPT-RULES1` 文本 / 内置 |
| 规则指纹 | 无 | `ec73e75f…dd98`（内容 + 顺序） |
| 规则 lint | 无 | 12 个 code，error/warning 分级 |
| 规则回放 | 无 | 12 条样本逐条比对，漂移 exit 3 |
| ATT&CK 覆盖度 | 无 | 声明式报表 + 诚实 note |
| `CLI_SMOKE` | 18 | 19 |
| 测试总数 | 345 | 375 |
| golden 摘要 | `0x4edaaa145dc55759` | `0x4edaaa145dc55759`（**零漂移**） |

## 边界与未达成

- `PANOPT-RULES1` **不是** SIGMA / YARA 方言，也不承诺与任何外部规则集互转。它只描述
  本仓库判定层能识别的规则。
- 规则指纹用纯 std SHA-256 做完整性校验，**不是**密码学安全承诺。
- 回放基线是 12 条**合成**样本。它证明「规则改动不会静默改变既有判定」，**不证明检出率**，
  也不代表真实恶意样本上的任何能力。
- 规则集的**常态运营**（外部规则仓库、评审流程、灰度发布）属 M4，本 ADR 只交付技术底座。
- 本模块不下载、不引入、不执行任何真实样本。
