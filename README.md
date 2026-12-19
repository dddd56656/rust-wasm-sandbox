# rust-wasm-sandbox

面向不可信 AI Agent / MCP 工具执行的**零依赖 Rust 能力沙箱策略引擎与 WASI / Landlock 编译器**。

项目选择复用经过验证的开源隔离底座（WebAssembly/WASI 运行时 `wasmtime` 与 Linux 非特权 LSM `rust-landlock`），而非重复造轮子手写虚拟化或 hypervisor：核心策略库 `sandbox-core` 与 CLI / 干跑 MCP 服务端 `sandbox-cli` 采用**零外部依赖纯 Rust `std` 实现**（`#![forbid(unsafe_code)]`，Edition 2021），可在离线 / 气隙环境直接通过 `cargo check --workspace --offline --all-targets`；可选运行时适配层 `sandbox-wasm` 被置于 `exclude` 中，在联网 Linux 主机按需启用。

## 架构总览

```mermaid
flowchart LR
    Call["MCP tools/call / 能力清单 JSON\n(严格解析: 拒重键 / 拒尾随 / 限深度)"] --> Policy["sandbox-core 策略引擎\n(FS 规范化/软链/空字节 + SSRF 拒绝\n+ Env 白名单 + Fuel/内存/超时 + 拒绝优先)"]
    Policy --> Taint["污点与提权检测\n(不可信->特权工具 / W^X 执行后写\n敏感读->外传链 / RBAC Glob)"]
    Policy --> WASI["WASI Preview 2 编译器\n(preopens + HTTP egress + Wasmtime 限额)"]
    Policy --> LL["Linux Landlock 编译器\n(ABI v1-v5 AccessFs / v4+ AccessNet)"]
    Taint --> Audit["SHA-256 哈希链审计日志\n(JSONL 确定性指纹 / 篡改检测)"]
    WASI --> Adapter["可选 sandbox-wasm\n(online: wasmtime + Linux landlock)"]
    LL --> Adapter
```

## 工作区结构

| 路径 | 角色 | 依赖 |
| --- | --- | --- |
| `crates/sandbox-core` | 能力清单校验、路径规范化/软链逃逸检测、RFC1918/link-local SSRF 拒绝、拒绝优先决策、WASI/Landlock 编译器、SHA-256 审计链与污点/提权检测 | 无（纯 `std`） |
| `crates/sandbox-cli` | `check-policy`、`compile-landlock`、`compile-wasi`、`simulate`、`verify-audit`、`demo`、`mcp-stdio`（干跑） | 仅 `sandbox-core` |
| `crates/sandbox-wasm` | 可选运行时适配层（`wasmtime` fuel/epoch/内存限额 + `cfg(target_os = "linux")` `landlock` builder），已从离线默认工作区 `exclude` | 需线上 `cargo fetch`（`landlock` 仅 Linux） |
| `policies/` | 3 份即用策略模板：`readonly_rag.json`、`ros2_sim_tool.json`、`strict_airgap.json` | — |
| `Dockerfile` / `.github/workflows/ci.yml` | `rust:1.85-slim` → `debian:12-slim` 多阶段镜像与 CI（`clippy` / `test` / 策略校验） | — |
| `scripts/bootstrap_and_test.{ps1,sh}` | 一键校验策略 JSON、离线检查、可选 Docker / `sandbox-wasm` 检查 | — |

## 快速开始

在具备完整 Rust 工具链（Linux / macOS / 已安装 MSVC Build Tools 的 Windows）的主机上：

```bash
# 运行离线单元测试与集成测试（零外网依赖）
cargo test --workspace --offline

# 校验 3 份预设策略
cargo run -p sandbox-cli --offline -- check-policy --policy policies/readonly_rag.json
cargo run -p sandbox-cli --offline -- check-policy --policy policies/ros2_sim_tool.json
cargo run -p sandbox-cli --offline -- check-policy --policy policies/strict_airgap.json

# 编译为 Linux Landlock ABI v5 与 WASI Preview 2 配置 JSON
cargo run -p sandbox-cli --offline -- compile-landlock --policy policies/readonly_rag.json --abi 5
cargo run -p sandbox-cli --offline -- compile-wasi --policy policies/strict_airgap.json

# 运行端到端干跑演示（路径遍历 / 软链逃逸 / 元数据 SSRF / 提权阻断 / 审计链篡改检测）
cargo run -p sandbox-cli --offline -- demo

# 模拟单条或数组 MCP tools/call 并输出哈希链审计 JSONL
cargo run -p sandbox-cli --offline -- simulate --policy policies/strict_airgap.json --json-str '{"role":"viewer","tool_name":"shell_exec"}' --audit-out audit.jsonl
cargo run -p sandbox-cli --offline -- verify-audit --file audit.jsonl

# 启动干跑 BOM 安全 JSON-RPC 2.0 MCP stdio 服务
cargo run -p sandbox-cli --offline -- mcp-stdio --policy policies/strict_airgap.json
```

在联网 Linux 主机检查可选运行时适配层 `sandbox-wasm`：

```bash
cargo check --manifest-path crates/sandbox-wasm/Cargo.toml --features wasmtime-runtime
cargo check --manifest-path crates/sandbox-wasm/Cargo.toml --features "wasmtime-runtime,landlock-linux"
```

## 与 `rust-mcp-shield` 的集成方式

- `ToolCallRequest::from_json_str` 直接兼容标准 MCP JSON-RPC 2.0 `tools/call` 帧与 `_meta.{role,trust,taint_labels}`。
- `TrustTier` 与 `rust-mcp-shield` DDG 模块中的 `TrustLevel`（`trusted` / `semi_trusted` / `untrusted` / `tainted`）一一对应。
- `ToolPolicy.roles` 复用相同的 glob `deny` 优先 RBAC 语义，可作为防火墙 `ALLOW` 后的第二层运行时能力边界。

## 当前环境验证状态（诚实记录）

- **已本地验证**：`cargo check --workspace --offline --all-targets` 通过（`exit 0`、`0 warnings`），以及 `policies/*.json` 与 `.github/workflows/ci.yml` 的 Python 校验通过。
- **尚未本地执行**：当前 Windows 主机缺少 MSVC `link.exe` 且无本地 `rust:1.85-slim` 镜像缓存，因此未在本地实际链接执行 `cargo test`、`cargo run`、`clippy` 或联网构建 `sandbox-wasm`（`wasmtime` / `landlock`）。详见 [HANDOFF.md](HANDOFF.md)。

## 参考依据

仅引用经核实的上游项目与机构文档，详见 [docs/UPSTREAM_AND_PAPERS.md](docs/UPSTREAM_AND_PAPERS.md)：

- `bytecodealliance/wasmtime`（`https://github.com/bytecodealliance/wasmtime`）
- `landlock-lsm/rust-landlock`（`https://github.com/landlock-lsm/rust-landlock`）
- `modelcontextprotocol/rust-sdk`（`rmcp`）
- NSA *"Model Context Protocol (MCP): Security Design Considerations for AI-Driven Automation"*（2026 年 5 月）

## 许可证

MIT，见 [LICENSE](LICENSE)。
