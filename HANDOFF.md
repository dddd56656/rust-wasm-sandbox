# HANDOFF — rust-wasm-sandbox

面向维护者与后续 Linux / MSVC CI Agent 的交接说明。

## 1. 已验证 vs 未执行命令（100% 诚实记录）

当前执行环境：Windows，`rustc 1.93.0` / `cargo 1.93.0`（`stable-x86_64-pc-windows-msvc`），**无 MSVC `link.exe`**，无本地缓存的 `rust:*` Docker 镜像，Python `3.11.5`（含 `PyYAML 6.0.3`）。

- **已本地执行并通过**：
  - `cargo check --workspace --offline --all-targets`（使用临时 `CARGO_TARGET_DIR`，`exit 0`，`0` warnings，覆盖 `sandbox-core` lib/unit-tests/integration-tests 与 `sandbox-cli` bin/unit-tests）。
  - Python 校验全部 3 份策略 JSON（`policies/readonly_rag.json`、`policies/ros2_sim_tool.json`、`policies/strict_airgap.json`）及 `.github/workflows/ci.yml` YAML（`exit 0`）。
- **未在本地执行（需要 Linux Rust / Docker `rust:1.85-slim` / MSVC Build Tools / 在线 `cargo fetch`）**：
  - 未运行 `cargo test --workspace --offline`（缺少 `link.exe` 无法链接生成测试可执行文件）。
  - 未运行 `cargo clippy` / `cargo fmt`（本地未安装对应 rustup 组件）。
  - 未运行 `sandbox-cli` 二进制（`demo` / `simulate` / `check-policy` / `mcp-stdio`）。
  - 未拉取或编译 `crates/sandbox-wasm`（`wasmtime`、`landlock`、`serde`、`serde_json` 需联网 `cargo fetch`，`landlock` 需 Linux 内核）。
  - 未执行 `docker build` 或任何 GitHub 推送 / PR 操作（仅提交至本地分支 `sww/rust-wasm-sandbox`）。

## 2. 文件地图

- `Cargo.toml`：离线默认工作区（`members = ["crates/sandbox-core", "crates/sandbox-cli"]`，`exclude = ["crates/sandbox-wasm"]`）。
- `crates/sandbox-core/Cargo.toml` & `src/`（零依赖、`#![forbid(unsafe_code)]`、Edition 2021）：
  - `lib.rs`：公共导出。
  - `json.rs`：严格 RFC 8259 JSON 解析与按 `BTreeMap` 规范化序列化（BOM 安全、拒重键、拒尾随、限字节与深度）。
  - `sha256.rs`：纯 Rust FIPS 180-4 SHA-256（含 NIST 测试向量单测）。
  - `policy.rs`：能力清单模型、规范化路径校验（空字节/控制字符/编码遍历/`..`/软链逃逸标记/已知软链别名/`resolved_target`/Windows 设备与 ADS/目录边界）、网络 SSRF 拒绝（RFC1918/回环/link-local `169.254.169.254`/CGNAT/IPv6/映射 IPv4/十进制-十六进制-八进制混淆 IPv4）、环境变量/预算/RBAC 检查、拒绝优先与 `tighten_with` 分层收敛。
  - `compiler.rs`：`compile_wasi`（WASI Preview 2 preopens + HTTP egress + Wasmtime 限额）与 `compile_landlock`（ABI v1–v5 `AccessFs` 与 v4+ `AccessNet`，含覆盖剥离与嵌套拒绝告警）。
  - `audit.rs`：确定性 SHA-256 哈希链 JSONL 审计日志（写入、严格解析、篡改/删行/乱序检测）。
  - `taint.rs`：`ToolCallRequest`（兼容 MCP JSON-RPC 2.0 `tools/call`）、`TrustTier` 与 `SessionMonitor`（不可信→特权工具、敏感读→外传链、W^X 执行后写、污点探测环境变量、累计资源预算超限）。
- `crates/sandbox-core/tests/integration.rs`：针对 3 份真实 `policies/*.json` 的端到端集成测试。
- `crates/sandbox-cli/Cargo.toml` & `src/main.rs`：7 个命令入口（`check-policy`、`compile-landlock`、`compile-wasi`、`simulate`、`verify-audit`、`demo`、`mcp-stdio` 干跑服务端），内嵌 `policies/strict_airgap.json` 作为默认策略。
- `crates/sandbox-wasm/Cargo.toml` & `src/lib.rs`：独立可选在线/Linux 适配器（`wasmtime-runtime` 与 `landlock-linux` features，非 Linux 平台自动 fail-closed 返回 `UnsupportedPlatform`）。
- `policies/`：`readonly_rag.json`、`ros2_sim_tool.json`、`strict_airgap.json`。
- `Dockerfile`、`.github/workflows/ci.yml`、`scripts/bootstrap_and_test.{ps1,sh}`、`LICENSE`、`.gitignore`。
- `README.md`、`docs/UPSTREAM_AND_PAPERS.md`、`HANDOFF.md`。

## 3. 与 `rust-mcp-shield` 的集成指南

1. **前置过滤**：所有外部提示词、工具描述及 `tools/call` 载荷先经过 `rust-mcp-shield`（`ShieldPipeline::scan_with_ddg`）。
2. **协议与角色透传**：将已放行的 MCP JSON-RPC 2.0 `tools/call` 帧连同 `_meta: {"role": "...", "trust": "...", "taint_labels": [...]}` 传入 `ToolCallRequest::from_json_str`（或通过 `sandbox-cli mcp-stdio` 干跑校验）。
3. **双层能力约束**：`CapabilityManifest` 的 `tools.roles` 使用与 `rust-mcp-shield` `stage3.rs` 一致的 glob `deny` 优先语义；`TrustTier` 映射 `ddg.rs` 的 `TrustLevel`。
4. **审计联动**：将 `SessionMonitor.audit.to_jsonl()` 与 `rust-mcp-shield` 决策 JSON 关联同一 `session_id`，定期通过 `sandbox-cli verify-audit --file ...` 校验哈希链完整性。

## 4. 在 Linux / MSVC 主机的下一步建议

1. 执行完整测试与静态检查：
   ```bash
   cargo fmt --all --check
   cargo clippy --workspace --all-targets --offline -- -D warnings
   cargo test --workspace --offline
   ```
2. 实跑 CLI smoke test 与策略编译检查：
   ```bash
   cargo run --release -p sandbox-cli --offline -- demo
   for p in policies/*.json; do
     cargo run --release -p sandbox-cli --offline -- check-policy --policy "$p"
     cargo run --release -p sandbox-cli --offline -- compile-landlock --policy "$p" --abi 5
     cargo run --release -p sandbox-cli --offline -- compile-wasi --policy "$p"
   done
   ```
3. 在线 Linux 主机验证并锁定 `sandbox-wasm` 依赖版本与 API 签名（核对 `wasmtime` 实际版本中 `ResourceLimiter::memory_growing` 签名与 `landlock` 0.4 `AccessFs`/`ABI::V5` 特性）：
   ```bash
   cargo check --manifest-path crates/sandbox-wasm/Cargo.toml --features "wasmtime-runtime,landlock-linux"
   ```
4. 如需真实执行 WASI guest（含 `wasi:filesystem` 与 `wasi:http`），在 `sandbox-wasm` 中按 `WasiPlan` 进一步接入 `wasmtime-wasi` 与定制的 SSRF 过滤 `wasi-http` outgoing handler。
5. 可选构建容器镜像并运行 `demo`：
   ```bash
   docker build -t rust-wasm-sandbox:latest .
   docker run --rm rust-wasm-sandbox:latest demo
   ```
