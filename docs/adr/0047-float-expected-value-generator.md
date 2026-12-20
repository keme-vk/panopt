# ADR 0047：浮点期望值表生成器（Intel 语义 + TestFloat 权威向量）

- 状态：Accepted
- 日期：2026-12-19
- 版本：0.48.0（前置工具，本版不实现浮点 opcode）
- 相关：ADR 0040（浮点/AVX 边界）、ADR 0046（CLI 输入面）、
  `/workspace/panopt-interpreter-vs-unicorn-gap.md`、`panopt-unicorn-ab-test.md`

## 背景

用户问"参考源码实现能否更快"，我给了三条路径：A 读 Intel 手册实现（零风险）、
B 读 Unicorn/QEMU 源码理解语义（GPL 灰色地带）、C 直接移植（禁止）。用户拍板走
**A 的增强版**：从 Intel 手册语义 + 公开测试向量（Berkeley TestFloat）生成期望值表，
加速后续 SSE 标量浮点实现，且不碰 GPL 源码。

## 决策

### 1. 期望值权威源：Berkeley TestFloat 3e

- TestFloat 3e（John R. Hauser / UC Berkeley）是 IEEE-754 合规测试的黄金标准，
  许可 **BSD-3-Clause**；依赖 Berkeley SoftFloat（同为 BSD-3-Clause）。
- 离线编译 `testfloat_gen`（在 /tmp 临时目录，不进仓库），输出格式
  `操作数hex ... 期望结果hex 异常标志`，直接是期望值表所需。
- 仓库只放**生成的纯数据 JSON 表**与生成脚本；不放 C 源码、不放编译产物。
  纯数据无版权传染性，BSD 工具的产出进入 MIT/Apache-2.0 产品无义务。

### 2. 双源交叉验证（防单一来源错误）

- 权威源：TestFloat 全量向量。
- 便携源：Python 纯 std（`struct` + 宿主 double）复算**正常有限数**子集。
- 每条记录标 `source`：
  - `testfloat+portable`：两源一致（正常数）；
  - `testfloat`：边界/NaN/inf/双舍入，便携复算不覆盖，信任权威源；
  - `ieee-manual`：显式注入的 IEEE-754 标准边界位模式（±0/±inf/NaN/次正规/max）。
- 不一致不静默：表中如实标注，不用便携值覆盖权威值。

### 3. 不读 Unicorn/QEMU 源码

完全不接触 GPL-2.0 的 Unicorn 指令实现源码。ISA 语义是公开标准，实现标准不构成
衍生作品。Unicorn 只作为**可选交叉验证探针**（`float_vectors_verify.py`），
用真后端执行向量确认期望值——它依赖 GPL 工具但仅离线验证，不进主产物。

### 4. 交付物

| 文件 | 说明 |
|---|---|
| `differential/float_vectors.py` | 离线生成器（零外部 Python 依赖） |
| `differential/float_vectors.json` | 期望值表：2016 条，digest `0xcb37d378f7ac57d7` |
| `differential/float_vectors_verify.py` | 可选 Unicorn 交叉验证探针（GPL 工具，离线） |
| `crates/panopt-cpu/tests/float_vectors.rs` | Rust 契约门禁：schema/digest/位宽/边界 |

### 5. 表格式（PANOPT-FVECT1）

```json
{"schema":"PANOPT-FVECT1","version":"0.48.0",
 "source":{"testfloat":"3e","softfloat_license":"BSD-3-Clause",...},
 "stats":{...},"ops":[{"op":"f32_add","a":"...","b":"...",
 "expect":"...","flags":"..","source":"..."}],"digest":"0x..."}
```

- 位模式 hex：f32=8 字符、f64=16 字符（不是十进制），解释器直接按位比较。
- `digest` 对规范化序列做 FNV-1a，Rust 侧契约测试复核，防篡改/防漂移。
- 抽样：每运算 200 条（特殊值优先 + 固定步长补齐），10 类运算 + 16 条显式边界。

## 验证

1. **确定性**：同种子两次生成逐字节一致 ✅
2. **Rust 契约**：`cargo test -p panopt-cpu --test float_vectors` 2 条通过 ✅
3. **Unicorn 交叉验证**：1616 条二元运算全量匹配（diffs=0）✅
   - 验证过程**抓出并修正**了一条手工边界错误：`-0 + +0` 期望值原写 `-0`，
     按 IEEE-754 6.3 与真后端应为 `+0`。证明双源验证有效。
4. **红线**：零外部 crate、`Cargo.lock source =` 0 行、无浮点 opcode 实现 ✅

## 后果与边界

- 本版**不实现任何浮点 opcode**——只交付期望值表与生成工具，为 0.48.x 的 SSE 标量浮点铺路。
- 后续实现时，每条 opcode 的期望值从这个表取，不再依赖"读 Unicorn 源码"或"临时写 Python 计算器"。
- 边界不变：WP3.7 整体未达成、M3 3/8、AC-11 ⚠️、Unicorn 离线桥、零外部 crate。
- 若将来重新生成表，需临时编译 TestFloat/SoftFloat（BSD，/tmp），但产品交付物始终是纯数据。

## 引用

- Berkeley TestFloat 3e：https://github.com/ucb-bar/berkeley-testfloat-3 （BSD-3-Clause）
- Berkeley SoftFloat：https://github.com/ucb-bar/berkeley-softfloat-3 （BSD-3-Clause）
- testfloat_gen 输出格式：https://www.jhauser.us/arithmetic/TestFloat-3/doc/testfloat_gen.html
