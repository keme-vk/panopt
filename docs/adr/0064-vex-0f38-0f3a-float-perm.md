# ADR 0064：AVX VEX 0F38/0F3A 浮点洗牌/广播/混合/测试 + PANOPT-FVECT9 期望值表

- 状态：Accepted
- 日期：2026-12-25
- 版本：0.64.0
- 相关：ADR 0063（FMA3 YMM + FVECT8，本版直接前驱）、ADR 0062（AVX VEX.256 YMM 高半）、
  ADR 0061（AVX VEX.128）、ADR 0057/0058（VEX FMA3）、ADR 0056（阶段决策）

## 背景

0.61–0.63 把 VEX.128、VEX.256 与 FMA3 YMM 打包形态落地之后，AVX 浮点仍缺一组高频指令：
`VPERMILPS/PD`、`VTESTPS/PD`、`VBROADCASTSS/SD/F128`、`VPERM2F128`、`VBLENDPS/PD`、
`VINSERTF128/VEXTRACTF128`。这些指令跨 0F38 与 0F3A 两个 map，操作数角色（data=vvvv 还是
data=rm）、imm8 位映射（PS 2-bit 组 / PD 1-bit 组 / blend 逐 lane）与 VEX.L 约束都不能靠
推导猜测：例如 `VPERMILPS/PD` 寄存器形式的 `vvvv` 是数据而 `rm` 是索引，与 `VPERMILPS/PD` imm8
形式的源寄存器相反；`VTESTPS/PD` 要求 `vvvv=0` 且不写目的；`VEXTRACTF128` 的源是 `ModRM.reg`、
目的是 `ModRM.rm`。本版用**精确编码真机黑盒探针**逐族标定语义，再用 448 行独立期望值表
（FVECT9）钉死实现。

## 决策

### 1. 分派：打通 VEX map=3（0F3A）并扩展 map=2（0F38）

- `exec_vex_avx`：`3 => self.exec_vex_0f3a(vex, rex, op, c, mem, start)`（map=1/2/3 覆盖完整）。
- `exec_vex_0f38`：`(1, 0x0c | 0x0d | 0x0e | 0x0f | 0x18..=0x1a)` → `exec_vex_perm_ext(vex, 2, op, ...)`；
  保留 0.61/0.62 的 `VPSHUFB` 与 FMA3 分派。
- `exec_vex_0f3a`：`(1, 0x04 | 0x05 | 0x06 | 0x0c | 0x0d | 0x18 | 0x19)` → `exec_vex_perm_ext(vex, 3, op, ...)`；
  其余 Fault + `unsupported_opcodes.insert(0x0f00 | op)`。
- `exec_vex_perm_ext` 统一先校验 `pp == 1`（66）且 `W == 0`，解析 ModRM 与 map=3 的 imm8，
  再按 `(map, op)` 分派；非法形态由 `reject` 闭包统一 Fault + 报表，且发生在触碰任何
  内存/寄存器之前（fail-closed）。

### 2. 14 个形态族的真机标定语义（pp=66、W=0）

编码由 GNU as 反汇编校准，语义由独立 `/tmp/probe64` 精确编码探针在宿主 CPU（`avx avx2`）上
黑盒标定；840 组随机样本独立模型 `checked 840 bad 0`：

| 族 | 编码 | 语义要点 |
| --- | --- | --- |
| `VPERMILPS/PD` reg | 0F38 0C/0D | `data=vvvv`、`idx=rm`；每 128 位半独立；PS 取 `idx&3`，PD 取 `(idx>>1)&1` |
| `VTESTPS/PD` | 0F38 0E/0F | `vvvv` 必须为 0；目的不变；`ZF=1` 当且仅当所有参与 lane 无 `(a_sign & b_sign)`；`CF=1` 当且仅当无 `((~a_sign) & b_sign)`；OF/SF/AF/PF 清零；L=0 只看低 128 |
| `VBROADCASTSS/SD/F128` | 0F38 18/19/1A | 18 广播 32 位（L=0/1，L=0 允许寄存器源），19 广播 64 位、1A 广播 128 位（仅 L=1 且仅内存源） |
| `VPERMILPS/PD` imm8 | 0F3A 04/05 | 源=`rm`；PS lane i 取 `imm8[2i+1:2i]`（两半复用 4 个 2-bit 选择子）；PD lane i 取 `imm8[i]`（4 个 64 位 lane 用 `imm8[3:0]`，高半传 `imm>>2`） |
| `VPERM2F128` | 0F3A 06 | 仅 L=1；lo=`imm8[3]?0:[vvvv0,vvvv1,rm0,rm1][imm8[1:0]]`，hi=`imm8[7]?0:[...][imm8[5:4]]`；`imm8[2]/[6]` 忽略 |
| `VBLENDPS/PD` | 0F3A 0C/0D | lane i 取 `rm` 当 `imm8[i]=1`，否则 `vvvv`；PS/PD 均 bit stride=1；L=0 清高 128；低半用 `imm` 低 `128/bits` 位，高半用紧接的 `128/bits` 位 |
| `VINSERTF128` | 0F3A 18 | 仅 L=1；`imm8[0]=0` 插入 `rm.lo` 到 `vvvv.hi`，`imm8[0]=1` 插入 `rm.lo` 到 `vvvv.lo` |
| `VEXTRACTF128` | 0F3A 19 | 仅 L=1、`vvvv=0`；源=`ModRM.reg`、目的=`ModRM.rm`；`imm8[0]=0` 取源低半，1 取高半；写 XMM 寄存器清高 128 |

实现细节：新增 `read_src_vex`（按 L 读 128/256 位 rm）、`read_vex_bytes`（4/8/16 字节小端广播源，
寄存器/内存、不要求对齐）与 6 个 128 位单半纯函数（`vpermilps_reg_128`、`vpermilpd_reg_128`、
`vpermilps_imm_128`、`vpermilpd_imm_128`、`vblend_imm_128`、`vtest_flags_128`），256 位形态
对低/高两半各调一次；不改 `BackendState`/PFBT 字段，不引入 u256。

### 3. FVECT9 期望值表（`PANOPT-FVECT9`）

- `differential/float_vectors_avx_perm.py` → `float_vectors_avx_perm.json`：**448 行**，
  `version = 0.64.0`，digest `0x6ece76cdb27d6218`，行格式 `op|a|b|imm|expect|flags`
  （a/b/expect 为 256 位十六进制，flags 为 `CF,ZF` 或 `-`）。
- 独立 Python 逐 lane 语义模型 `ref_eval` 生成；`--verify` 通过；`--host-probe` 在独立 `.s`
  mmap 执行器上逐行喂入 4 个 YMM 初态、EFLAGS 与 64 字节内存源，`checked 448 bad 0`，
  同时核对 OF/SF/AF/PF 全为 0。

### 4. 差分 case 与篡改断言

- `avx_vex_perm_ext`（`PERM_EXT_DATA` 0x260 字节）：14 个形态族全部入链（12 个结果块 +
  `VTESTPS` 的 CF/ZF 经 `setc`/`setz` 物化）；case 代码由 GNU as 汇编生成，12 个输出块与
  CF/ZF 与真机同编码汇编逐字节一致；`vzeroall` 收尾。
- `CASES` 120→**121**；`panopt.rs` usage 与 PFBT 断言 120→**121**。
- d45 两条（`differential::` 69→**71**）：
  - `d45_semantic_profile_detects_tampered_vex_perm_ext_high_result`：篡改 `ymm_hi[3]` bit0 →
    语义档必抓 `DiffKind::Xmm` / field `ymm_hi[3]`；
  - `d45_vex_perm_ext_case_has_expected_interpreter_results`：12 个 u128 对 + `CF=1,ZF=1` 锚点。
- `panopt cpu-diff --verbose` → `cases:121 steps:1165 diffs:0 equal:true`；`--inject` `equal:false`。

### 5. 测试

- 新 `crates/panopt-cpu/tests/float_vectors_avx_perm.rs` 4 条：schema/digest/手工锚点、
  448 行逐行驱动（含 `(xmm[0], ymm_hi[0])` 与 CF/ZF 及 OF/SF/AF/PF 清零）、
  9 种非法形态 Fault + 报表、内存源与跨页边界。
- `opcode_coverage.rs` 新增 2 条（5 组语义锚点 + 7 种非法形态报表）。
- 计数：全量 debug 756→**764**（+4 FVECT9 + 2 d45 + 2 opcode_coverage）；`opcode_coverage` 210→**212**。

### 6. Unicorn 桥（白名单 10→11）

- 实测 Unicorn 2.1.4 在 `avx_vex_perm_ext` 上执行 2 步即在 `vpermilps ymm3,ymm0,ymm2` 后停住
  （`rip=0x10000a`，与解释器 32 步产生 6 处差异），不能作真后端差分 →
  `UNICORN_UNSUPPORTED_CASES` 加 `avx_vex_perm_ext`，**11 个**；
  可运行 case 仍为 121 − 11 = **110**。
- `--foreign` → `cases:110 diffs:0 equal:true`；`--classify` → `total:3990 known_noise:3990
  needs_review:0 accepted:true`；CI Gate 3h 增 `! grep -q '^CASE avx_vex_perm_ext'` 与 skipped 11 断言。

### 7. 版本与发布

- `Cargo.toml`/`Cargo.lock` 0.63.0→**0.64.0**；`release/PANOPT-REL1.json` 重生成（仅 version/generator
  变化，`golden_digest=0x34c07b816b4d3943` 12 条 golden 零漂移）；`panopt version` → `panopt 0.64.0 · PANOPT/百眼`；
  `release --verify` → `ok:true`。

## 后果

- 补齐 AVX 浮点 0F38/0F3A 的 14 个形态族（含 XMM 与 YMM 两档），正确性由 FVECT9 448 行表 +
  真机精确编码逐行探针独立保证；VEX 0F3A map 已打通。
- 仍**未做**：AVX2 专属 256 位整数/gather、`VPERM2I128`/`VINSERTI128`/`VEXTRACTI128`、
  `VBROADCASTI128`/`VBROADCASTSS` 寄存器 YMM 形式、EVEX/AVX-512；AVX 仍为子集；x87 仍为子集；
  **FMA3 / x87 / AVX 无 Unicorn 真后端**（FVECT9/FVECT8/FVECT7/FVECT6/FVECT5/FVECT3/FVECT4
  为独立期望值源）。WP3.7 整体未达成；M3 3/8；AC-11 ⚠️；无新增 `REG-NNN`。

## 验证

- `cargo test --workspace --all-targets`（debug 764 / release 同）：全绿；`opcode_coverage` 212；
  `differential::` 71；`float_vectors_avx_perm` 4。
- `cargo fmt --all -- --check` 通过；`cargo clippy --workspace --all-targets -- -D warnings` 零告警。
- `panopt cpu-diff --verbose`：`cases:121 steps:1165 diffs:0 equal:true`；`--inject` `equal:false`；
  `--emit-cases` 121。
- 桥：`--foreign` `cases:110 diffs:0 equal:true`；`--classify` `total:3990 known_noise:3990
  needs_review:0 accepted:true`；stderr `skipped 11 unicorn-unsupported`。
- `panopt release --verify --manifest release/PANOPT-REL1.json` → `ok:true`、`golden_digest=0x34c07b816b4d3943`、`samples:12`。
- 真机：FVECT9 `--host-probe checked 448 bad 0`；`avx_vex_perm_ext` 12 个输出块 + CF/ZF 逐字节一致。
