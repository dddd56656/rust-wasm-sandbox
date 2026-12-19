//! Zero-dependency Rust capability sandbox policy engine & WASI/Landlock compiler.
//!
//! Grounded in:
//! - `bytecodealliance/wasmtime` (`https://github.com/bytecodealliance/wasmtime`)
//! - `landlock-lsm/rust-landlock` (`https://github.com/landlock-lsm/rust-landlock`)
//! - `modelcontextprotocol/rust-sdk` (`rmcp`) — schema/protocol alignment with `rust-mcp-shield`
//! - NSA "Model Context Protocol (MCP): Security Design Considerations for AI-Driven Automation" (May 2026)

#![forbid(unsafe_code)]

pub mod audit;
pub mod compiler;
pub mod json;
pub mod policy;
pub mod sha256;
pub mod taint;

pub use audit::{AuditChain, AuditEntry, AuditEvent, AuditVerifyResult, GENESIS_PREV_HASH};
pub use compiler::{
    compile_landlock, compile_wasi, handled_access_fs_for_abi, handled_access_net_for_abi,
    LandlockNetRule, LandlockPathRule, LandlockPlan, WasiPlan, WasiPreopen,
};
pub use json::{parse_bytes_with_options, parse_strict, JsonError, JsonErrorKind, JsonValue, ParseOptions};
pub use policy::{
    canonicalize_path, glob_match, is_private_or_metadata_host, path_is_within,
    CanonicalPathResult, CapabilityManifest, EnvPolicy, FsPerm, FsPolicy, FsRequest, FsRule,
    NetPolicy, NetRequest, NetRule, PolicyDecision, PolicyError, ResourceBudgets,
    RoleCapabilityRule, ToolPolicy, ValidationReport, SUPPORTED_SCHEMA_VERSION,
};
pub use sha256::{sha256_bytes, sha256_hex, sha256_prefix};
pub use taint::{CallVerdict, EscalationAlert, SessionMonitor, ToolCallRequest, TrustTier};
