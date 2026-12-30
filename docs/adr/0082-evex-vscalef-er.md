# ADR 0082：EVEX map=0F38 `VSCALEF*`（`0x2C`/`0x2D`）+ `{er}/{sae}` 静态舍入 + FVECT27

- **状态**：已接受（2026-12-31，0.82.0）
- **上下文**：0.72.0–0.81.0（ADR 0072..0081）已落地 EVEX 前缀、打包/标量浮点算术、广播、写掩码/归零、KMOV、opmask 族、512 位 ZMM、32 个扩展寄存器与 `VSQRT*`（`0x51`）的 `{er}/{sae}` 静态舍入，但 `EVEX.map=0F38` 整张指令表仍为合法超子集，一律显式 Fault + `unsupported_opcodes` 留痕。本版把 EVEX 支持从 map=0F 扩展到 **map=0F38** 的第一族：**`VSCALEFPS/VSCALEFPD/VSCALEFSS/VSCALEFSD`（`0x2C`/`0x2D`）+ `{er}/{sae}` 四种静态舍入模式（RNE/RD/RU/RZ）**，以纯整数精确有理数缩放内核实现，不引入动态 MXCSR 建模。Unicorn 2.1.4 不支持 EVEX，语义继续由权威期望值表 + 真机精确编码探针锚定。

## 1. 编码映射与语义（真机 AMD EPYC 9K65 / GAS·objdump 2.42 核准）

`62 P0 P1 P2 2C/2D modrm [disp32]`：

- `map=0F38`（`P0&0x0F=2`，`P0=0xF2` 起）、`pp=1 (66)`、`P1 bit2=1`；打包 `op=0x2C`（`W=0`=PS / `W=1`=PD），标量 `op=0x2D`（`W=0`=SS / `W=1`=SD）；
- **三源**：目的 = `ModRM.reg`（EVEX.R̄'/R̄ 解码为 0..31），第一源（被缩放值）= `EVEX.vvvv_full()`（0..31，`V'` 位在 `P2 bit3`，不是 `P0 bit6`），第二源（指数源）= `ModRM.rm`（寄存器或内存）；
- `EVEX.b=1` 且寄存器源 → `{er}/{sae}`：`L'L` 重解释为舍入模式（`00=RNE/sae`、`01=RD`、`10=RU`、`11=RZ`），打包形态**强制 512 位 ZMM**，标量 `L'L` 忽略（LLIG），`aaa` 仍为写掩码；
- `b=0`：`L'L=00/01/10` 为向量长度 128/256/512，固定 RNE；`b=1` 内存源为打包广播 `{1to4}/{1to8}/{1to16}`（`L'L` 为长度），标量 #UD；
- 非法形态：`L'L=11` 且非 `{er}`（#UD）、`z=1 且 aaa=0`（#UD）、`EVEX` 前叠加 REX/66/F2/F3、`pp≠1`、`map≠0F38` 的非 `0x2C/0x2D`、`pp/W` 错配；
- **指数取整为 floor（向 -∞ 取整）**，结果为 `src1 * 2^e` 的精确有理数单次舍入（不依赖宿主浮点舍入模式）；特殊值优先级按 AMD EPYC 9K65 **10×10 真机矩阵**核准：`sNaN(a)` > `b=±Inf`（覆盖 `a=qNaN`）> `a=qNaN` > `sNaN(b)` > `b=qNaN` > 精确缩放；`a=±Inf,b=-Inf` → QNaN indefinite、`a=±0,b=+Inf` → QNaN indefinite；
- 打包逐 lane 按 `k[aaa]` 合并/归零（长度按 `eff_ll`，其中 `{er}` 强制 512；向量长度以上清零）；标量仅低 32/64 位受 `k[aaa]` bit0 控制，XMM[127:bits] 恒取自第一源（`EVEX.vvvv`），ZMM[511:128] 清零；全族保持 EFLAGS，源/内存/k0..k7 不改写。
- 合法超子集（EVEX 0F38/0F3A 其它指令、EVEX `{er}/{sae}` 其它指令、x87 超越/控制指令）仍显式 Fault + `unsupported_opcodes` 留痕，不宣称 #UD。

关键 objdump 核准编码：

```text
62 f2 75 48 2c c2   vscalefps %zmm2,%zmm1,%zmm0
62 f2 75 58 2c c2   vscalefps {ru-sae},%zmm2,%zmm1,%zmm0
62 f2 75 d9 2c c2   vscalefps {ru-sae},%zmm2,%zmm1,%zmm0{%k1}{z}
62 f2 f5 78 2d ca   vscalefsd {rz-sae},%xmm2,%xmm1,%xmm1
```

## 2. FVECT27 期望值表（`differential/float_vectors_avx512_scalef_er.py|json`）

- `PANOPT-FVECT27` **600 行**（24 形态 × 25 行，`digest=0x308a74642f121eeb`），形态为 4 种精度/类型（`PS`/`PD`/`SS`/`SD`）× 6 种编码形态（普通寄存器、普通内存、`b=1` 内存广播及 `RD`/`RU`/`RZ` 三种 `{er}`，RNE 由普通形态覆盖）；三源寄存器 `dst/vvvv/rm` 两两互异，确保行内独立状态与真机登记一致。
- 行格式 `op|mode|ll|b|dst|vvvv|rm|src|dst_in|vvvv_in|rm_in|mem|aaa|kmask|z|expect|flags`：每行自带完整 512 位输入状态，可独立复算；`expect` 为目的 512 位精确期望值，`flags` 恒为 `-`（EFLAGS 保持）。
- 独立 Python 精确有理数整数缩放 + floor 指数转换 + 四种静态舍入 + 10×10 特殊值矩阵模型（`--verify bad=0`）；独立真机 `.s` 精确编码探针逐行核对 zmm0..31、k0..k7、64 字节内存与 EFLAGS（`--host-probe checked 600 bad 0`）；额外 4096 lane 随机/边界真机比对与 400 格特殊值矩阵（32/64 × er=0/1）逐位 0 差异。

## 3. 解释器、契约、差分与门禁

- `crates/panopt-cpu/src/x86.rs`：新增 `decode_fp`、`floor_fp_exp`、`pack_scaled`、`scale_rounded(bits, a, b, rc) -> u64`（纯整数精确缩放 + floor 指数 + RNE/RD/RU/RZ + 真机核准特殊值矩阵）；`exec_evex` 把 `map=2` 且 `op2=0x2C/0x2D` 分派到新增 `exec_evex_scalef`，其余 `map≠1` 形态继续 fail-closed；`z=1 且 aaa=0` 检查提前到 map 分派之前。
- `crates/panopt-cpu/tests/float_vectors_avx512_scalef_er.rs` 新增 4 条（schema/digest、600 行全量逐行驱动解释器、非法形态 Fault + `unsupported_opcodes` 留痕、`{er}` 四种舍入与标量高位/高半/写掩码边界）；`opcode_coverage` 246→**248**（+2）；全量 debug / release 各 900→**908**（54 suites）。
- 差分 case 138→**139**（`avx512_scalef_er`：1931 字节代码、24 个输出块覆盖 `VSCALEF*` 四形态 × `L'L`/`b`/reg/mem/广播/写掩码/归零/扩展寄存器，`{er}` 四种舍入）+ d49 两条（`differential::` 105→**107**）。
- Unicorn 2.1.4 不支持 EVEX → `UNICORN_UNSUPPORTED_CASES` 28→**29**（`skipped 29 unicorn-unsupported`），可运行 case 仍 **110**；语义档 `--foreign` 相等、严格档 `--classify` 全 KnownNoise；CI Gate 3h/5e 同步（FVECT10..FVECT27、ADR 0057..0082）。

## 4. 边界与结论

- **WP3.7 整体仍未达成**：EVEX 整数/洗牌/转换（0F38/0F3A 其它指令）、EVEX `{er}/{sae}` 其它指令、x87 超越函数/控制指令仍未实现；AVX 仍是 VEX 子集；FMA3 仅 XMM 与 YMM 打包形态。
- 零外部 crate、零 `unsafe_code`、确定性、fail-closed、无 MXCSR 动态建模（0.82.0 仅通过 `{er}` 静态舍入显式覆盖 RNE/RD/RU/RZ）、无异常向量/IDT 建模、M3 3/8、AC-11 ⚠️ 均延续；无新增已发布缺陷，REG 仍 16 条。

## 5. 门禁实测（2026-12-30，本地全量）

- `cargo fmt --all -- --check` ✅；`cargo clippy --workspace --all-targets -- -D warnings` ✅；`cargo test --workspace` debug **908 / 54 suites** ✅、`--release` **908 / 54 suites** ✅；分项 `opcode_coverage` **248**、`differential::` **107**、`float_vectors_avx512_scalef_er` **4**、`golden` **7** ✅。
- `panopt cpu-diff --verbose`：`cases:139 steps:4827 diffs:0 equal:true`；`--inject`：`diffs:7151 equal:false`；`emit-foreign` 路径断言 139 条 `CASE ` 行 ✅。
- `python3 differential/unicorn_bridge.py`：`110 cases, 1059400 bytes (skipped 29 unicorn-unsupported)`；`cpu-diff --foreign`：`cases:110 steps:884 diffs:0 equal:true`；`--classify`：`total:3990 known_noise:3990 needs_review:0 accepted:true` ✅。
- FVECT1..FVECT27 全 24 张表 `--verify` 全 `bad=0`；FVECT27 `--host-probe checked 600 bad 0`；`jobs=7`；`panopt release --verify --manifest release/PANOPT-REL1.json`：`ok:true golden_digest:0x34c07b816b4d3943 samples:12 abi_version:0x000100`；`Cargo.lock` `source =` 0 行、零新增 `unsafe` ✅。
- CI 终态：提交 `ddf5008` 已推送 `origin/main`，CI run `52815994199` 截至 2026-12-30 19:01 UTC 全部 9 个 job 仍为 queued（平台全局排队阻塞约 17 分钟，未产生 conclusion），`gh run watch` 两次遇 `api.github.com` TLS handshake timeout；按外部阻塞停止重试，不宣称 CI 10/10 全绿（详见 `/workspace/panopt-consistency-audit-0.82.0.md` 第 5 节）。
