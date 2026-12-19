# 上游开源项目与机构安全参考映射

本文件仅引用经核实的开源仓库与机构文档，不添加未经验证的 URL、论文编号或版本实测声明。

## 核实参考清单

| 参考来源 | 链接 / 出版信息 | 本项目对齐与落地位置 |
| --- | --- | --- |
| `bytecodealliance/wasmtime` | `https://github.com/bytecodealliance/wasmtime` | WASI Preview 2 (`wasi:filesystem` / `wasi:http` / `wasi:cli/environment`) 编译目标与 `wasmtime` fuel / epoch 中断 / `ResourceLimiter` 适配骨架（`crates/sandbox-core/src/compiler.rs`、`crates/sandbox-wasm/src/lib.rs`） |
| `landlock-lsm/rust-landlock` | `https://github.com/landlock-lsm/rust-landlock` | 非特权 Linux Security Module (LSM) 文件系统 `AccessFs`（ABI v1–v5）与 TCP 端口 `AccessNet`（ABI v4+）编译目标与 `cfg(target_os = "linux")` 构建器骨架（`crates/sandbox-core/src/compiler.rs`、`crates/sandbox-wasm/src/lib.rs`） |
| `modelcontextprotocol/rust-sdk` (`rmcp`) | 官方 Rust MCP SDK | 与同级仓库 `rust-mcp-shield` 对齐 MCP `tools/call` JSON-RPC 2.0 协议帧、工具描述符与 `mcp-stdio` 干跑服务端接口（`crates/sandbox-core/src/taint.rs`、`crates/sandbox-cli/src/main.rs`） |
| NSA MCP Security Considerations | NSA *"Model Context Protocol (MCP): Security Design Considerations for AI-Driven Automation"* (May 2026) | 默认拒绝最小权限能力清单、拒绝优先（deny-wins）RBAC、不可信工具输入隔离、防 SSRF / 路径遍历 / 软链逃逸，以及防篡改哈希链审计日志（`policy.rs`、`taint.rs`、`audit.rs`） |

## 架构诚实边界声明

1. **正向白名单限制**：WASI preopens 与 Linux Landlock 均采用正向 allowlist 模型，无法在内核/preopen 层直接表达“父目录允许、子目录拒绝”的负向例外。`compile_wasi` 与 `compile_landlock` 在检测到嵌套 `deny` 时会显式输出警告，并在编译阶段自动剥离被完全覆盖的 `allow` 目录或权限。
2. **Landlock `AccessNet` 粒度**：Landlock ABI v4+ 仅能约束 TCP 端口（`BindTcp` / `ConnectTcp`），无法在内核规则内解析 DNS 域名、TLS SNI 或阻止 RFC1918 / 云元数据 SSRF；这类校验必须在用户态策略代理层（`evaluate_net`）执行。
3. **可选 `sandbox-wasm` 状态**：`crates/sandbox-wasm/Cargo.toml` 声明的 `wasmtime`、`landlock`、`serde`、`serde_json` 需在联网主机通过 `cargo fetch` 拉取锁定，且 `landlock` 仅在 Linux 内核（>= 5.13，ABI v5 需较新内核）可用；当前离线 Windows 主机未编译或运行该 crate。
