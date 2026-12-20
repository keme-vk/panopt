# ADR 0029：ENTER 栈帧指令与真后端差分

- 状态：Accepted
- 日期：2026-12-11
- 版本：0.31.0
- 工作包：WP3.7 延续
- 相关：ADR 0013（PFBT v1）、ADR 0014（差异结论归档）、ADR 0025（x86 指令覆盖）、
  ADR 0027 / 0028（标志差分）、AC-38 / AC-39

## 背景

0.27.0 补齐了 `LEAVE` 与 `RET`，但函数序言一侧的 `ENTER`（单字节 `0xC8`）一直是
「未实现 opcode」。这造成一个不对称：真实函数尾声 `leave; ret` 可跑，而某些老编译器
与脱壳 stub 用 `enter imm16,imm8` 建栈帧时仍会 `Step::Fault`、被上层降级为
`incomplete`。0.30.0 的边界清单继续点名它，本版消掉。

注意 `0F C8..CF` 是 BSWAP 组，**不是** `ENTER`；两者编码路径不同，不能混淆。

## 决策

### 1. 按 Intel 伪代码实现 64 位栈帧，`nesting=0` 与 `nesting>0` 分开

```
Push(RBP); frameTemp = RSP;
if nesting > 0:
    for i = 1..nesting-1: RBP -= PushSize; Push([RBP])
    Push(frameTemp)
RBP = frameTemp; RSP -= frameSize
```

- `PushSize=8`（64 位模式），`frameSize` 是零扩展 imm16。
- **`nesting=0` 不压 `frameTemp`**，等价于 `push rbp; mov rbp,rsp; sub rsp,imm16`。
  这一点若写错，会把所有普通函数序言的栈布局整体偏移 8 字节。
- `nesting>0` 时循环上界是 `nesting-1`，即 `level=1` 只额外压一个 frameTemp，
  不复制外层帧；`level=2` 才复制一次 `[RBP-8]`。
- `imm8 & 0x1f`：高 3 位忽略（规范里 nesting level 取低 5 位）。
- 任一次压栈或外层帧读取失败立即 `Step::Fault`，不静默跳过——与 0.27.0 以来
  「未实现/失败必须留痕」的红线一致。

### 2. 差分 case 覆盖三种 nesting 与往返

新增 4 个确定性 case：`enter_level0_frame`、`enter_level1_frame`、
`enter_level2_frame`、`enter_leave_roundtrip`。前两个验证 RBP/RSP 与栈内容，
第三个用 `RBP=0x300900` 的真实嵌套布局验证 `[RBP-8]` 被复制（若沿用 `RBP==RSP`
会把预置的外层帧覆盖掉，测试本身会失去证明力），第四个验证 `ENTER; LEAVE`
完整恢复 RSP/RBP。

### 3. 反证链

新增 d14（case 在册且正常 Halt）、d15（篡改 `enter_level0_frame` 的 RBP，语义档
必须指认 `regs[5]`），并在 CI Gate 3h 加第 5 条篡改断言：翻转 PFBT 里该 case 的
RBP 帧指针，严格档归档必须 `accepted:false`。每条断言都从干净副本出发。

## 后果

- 正面：`ENTER` 不再落到未实现 opcode 报表；4 个 case 经 Unicorn 2.1.4 真后端
  逐位比对，帧指针、栈内容与 RIP 全部一致，说明 64 位 PushSize=8 建模与真 CPU 对齐。
- 负面：栈帧指令对初始 RBP/RSP 布局敏感，测试用例必须构造真实嵌套布局而非
  `RBP==RSP` 的退化情形，否则会自我欺骗。
- 边界：x87 / SSE / AVX、特权指令、分段前缀完整语义仍未实现；严格档归档是规则
  分类、非逐条人工审阅；Unicorn 仍是离线桥；WP3.7 整体仍未达成，M3 停在 3/8，
  AC-11 ⚠️。

## 验证

- `cargo test --workspace --all-targets`：474 通过（debug / release 各 474）。
- `panopt cpu-diff --foreign <unicorn.pfbt>`：54 case，语义档 `diffs:0` / `equal:true`。
- `panopt cpu-diff --foreign <unicorn.pfbt> --classify`：954 处全 KnownNoise，
  `needs_review:0` / `accepted:true`。
- 5 条篡改断言各自 `accepted:false`，退出码 1；第 5 条只标记 `enter_level0_frame`。
- 12 条 golden 判定零漂移，`golden_digest=0x34c07b816b4d3943`；规则指纹
  `ec73e75f…dd98`；`release --verify ok:true`；C ABI `0x000100`；Cargo.lock 外部源 0 行。
