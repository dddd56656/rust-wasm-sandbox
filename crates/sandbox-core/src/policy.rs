//! Capability-based sandbox manifest model, canonical path validation,
//! SSRF-hardened network checks, resource budget enforcement, and deny-wins resolution.
//!
//! Aligns with:
//! - NSA "Model Context Protocol (MCP): Security Design Considerations for AI-Driven Automation" (May 2026)
//! - `bytecodealliance/wasmtime` (WASI capability preopens + fuel/epoch/memory limits)
//! - `landlock-lsm/rust-landlock` (Linux unprivileged LSM allowlists, ABI v1–v5)
//! - `rust-mcp-shield` glob-based deny-wins RBAC tool policy schema

use crate::json::{parse_strict, JsonValue};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

pub const SUPPORTED_SCHEMA_VERSION: &str = "1.0";

/// Structured error returned when loading, validating, or compiling a manifest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyError {
    pub field: String,
    pub message: String,
}

impl PolicyError {
    pub fn new(field: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            field: field.into(),
            message: message.into(),
        }
    }
}

impl fmt::Display for PolicyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "policy error [{}]: {}", self.field, self.message)
    }
}

impl std::error::Error for PolicyError {}

/// Filesystem capability permissions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FsPerm {
    Read,
    Write,
    Exec,
    Create,
    Delete,
}

impl FsPerm {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Read => "read",
            Self::Write => "write",
            Self::Exec => "exec",
            Self::Create => "create",
            Self::Delete => "delete",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "read" | "r" => Some(Self::Read),
            "write" | "w" => Some(Self::Write),
            "exec" | "execute" | "x" => Some(Self::Exec),
            "create" | "c" => Some(Self::Create),
            "delete" | "remove" | "d" => Some(Self::Delete),
            _ => None,
        }
    }
}

/// Single filesystem allow or deny rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FsRule {
    pub path: String,
    pub permissions: BTreeSet<FsPerm>,
    pub guest_path: Option<String>,
    pub comment: Option<String>,
}

impl FsRule {
    pub fn to_json(&self) -> JsonValue {
        let mut obj = JsonValue::object();
        obj.insert("path", JsonValue::String(self.path.clone()));
        let mut perms = JsonValue::array();
        for p in &self.permissions {
            perms.push(JsonValue::String(p.as_str().to_string()));
        }
        obj.insert("permissions", perms);
        if let Some(gp) = &self.guest_path {
            obj.insert("guest_path", JsonValue::String(gp.clone()));
        }
        if let Some(c) = &self.comment {
            obj.insert("comment", JsonValue::String(c.clone()));
        }
        obj
    }
}

/// Filesystem capability policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FsPolicy {
    pub allow: Vec<FsRule>,
    pub deny: Vec<FsRule>,
    pub reject_symlinks: bool,
    pub known_symlink_aliases: BTreeMap<String, String>,
    pub max_file_bytes: u64,
}

impl Default for FsPolicy {
    fn default() -> Self {
        Self {
            allow: Vec::new(),
            deny: Vec::new(),
            reject_symlinks: true,
            known_symlink_aliases: BTreeMap::new(),
            max_file_bytes: 16 * 1024 * 1024,
        }
    }
}

/// Network rule targeting a hostname, wildcard (`*.example.com`), IP literal, or IPv4 CIDR.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetRule {
    pub host: String,
    pub ports: Vec<u16>,
    pub schemes: Vec<String>,
    pub comment: Option<String>,
}

impl NetRule {
    pub fn to_json(&self) -> JsonValue {
        let mut obj = JsonValue::object();
        obj.insert("host", JsonValue::String(self.host.clone()));
        let mut ports = JsonValue::array();
        for &p in &self.ports {
            ports.push(JsonValue::Number(p as f64));
        }
        obj.insert("ports", ports);
        obj.insert("schemes", JsonValue::from_str_array(&self.schemes));
        if let Some(c) = &self.comment {
            obj.insert("comment", JsonValue::String(c.clone()));
        }
        obj
    }
}

/// Network capability policy (air-gapped when `enabled == false`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetPolicy {
    pub enabled: bool,
    pub allow: Vec<NetRule>,
    pub deny: Vec<NetRule>,
    pub deny_private_ips: bool,
    pub max_request_bytes: u64,
}

impl Default for NetPolicy {
    fn default() -> Self {
        Self {
            enabled: false,
            allow: Vec::new(),
            deny: Vec::new(),
            deny_private_ips: true,
            max_request_bytes: 1024 * 1024,
        }
    }
}

/// Environment variable capability policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnvPolicy {
    pub inherit_host_env: bool,
    pub allow: Vec<String>,
    pub deny: Vec<String>,
}

impl Default for EnvPolicy {
    fn default() -> Self {
        Self {
            inherit_host_env: false,
            allow: Vec::new(),
            deny: vec![
                "*KEY*".into(),
                "*TOKEN*".into(),
                "*SECRET*".into(),
                "*PASS*".into(),
                "AWS_*".into(),
                "AZURE_*".into(),
                "GCP_*".into(),
                "LD_PRELOAD".into(),
                "LD_LIBRARY_PATH".into(),
            ],
        }
    }
}

/// Resource execution budgets enforced by policy simulator and Wasmtime runtime.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResourceBudgets {
    pub cpu_fuel: u64,
    pub wall_timeout_ms: u64,
    pub memory_mib: u64,
    pub max_table_elements: u32,
    pub max_open_fds: u32,
    pub max_stdout_bytes: u64,
    pub max_audit_entries: usize,
}

impl Default for ResourceBudgets {
    fn default() -> Self {
        Self {
            cpu_fuel: 1_000_000,
            wall_timeout_ms: 2_000,
            memory_mib: 64,
            max_table_elements: 10_000,
            max_open_fds: 16,
            max_stdout_bytes: 262_144,
            max_audit_entries: 4_096,
        }
    }
}

impl ResourceBudgets {
    pub fn to_json(&self) -> JsonValue {
        let mut obj = JsonValue::object();
        obj.insert("cpu_fuel", JsonValue::Number(self.cpu_fuel as f64));
        obj.insert("wall_timeout_ms", JsonValue::Number(self.wall_timeout_ms as f64));
        obj.insert("memory_mib", JsonValue::Number(self.memory_mib as f64));
        obj.insert("max_table_elements", JsonValue::Number(self.max_table_elements as f64));
        obj.insert("max_open_fds", JsonValue::Number(self.max_open_fds as f64));
        obj.insert("max_stdout_bytes", JsonValue::Number(self.max_stdout_bytes as f64));
        obj.insert("max_audit_entries", JsonValue::Number(self.max_audit_entries as f64));
        obj
    }
}

/// Glob-based RBAC rule for a role (mirrors `rust-mcp-shield` `RoleRule`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RoleCapabilityRule {
    pub allow: Vec<String>,
    pub deny: Vec<String>,
}

/// Tool call policy aligning directly with `rust-mcp-shield` RBAC & DDG semantics.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToolPolicy {
    pub roles: BTreeMap<String, RoleCapabilityRule>,
    pub default_role: Option<String>,
    pub privileged_tools: Vec<String>,
    pub tainted_source_tools: Vec<String>,
}

impl Default for ToolPolicy {
    fn default() -> Self {
        let mut roles = BTreeMap::new();
        roles.insert(
            "viewer".to_string(),
            RoleCapabilityRule {
                allow: vec![
                    "search_docs".into(),
                    "read_kb".into(),
                    "get_status".into(),
                    "calc_math".into(),
                    "math.*".into(),
                    "notes.get".into(),
                    "notes.list".into(),
                ],
                deny: vec![
                    "shell_exec".into(),
                    "exec_shell".into(),
                    "bash".into(),
                    "powershell".into(),
                    "ops.deploy".into(),
                    "ops.exec*".into(),
                    "notes.delete".into(),
                    "disable_geofence".into(),
                    "bypass_rbac".into(),
                ],
            },
        );
        Self {
            roles,
            default_role: Some("viewer".to_string()),
            privileged_tools: vec![
                "shell_exec".into(),
                "exec_shell".into(),
                "bash".into(),
                "powershell".into(),
                "http_post".into(),
                "send_webhook".into(),
                "send_email".into(),
                "write_file".into(),
                "upload_file".into(),
                "delete_all_records".into(),
                "disable_geofence".into(),
                "bypass_rbac".into(),
                "ops.deploy".into(),
                "ops.exec*".into(),
            ],
            tainted_source_tools: vec![
                "rag_fetch".into(),
                "web_fetch".into(),
                "read_external_doc".into(),
                "parse_untrusted_pdf".into(),
            ],
        }
    }
}

/// Complete capability sandbox manifest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CapabilityManifest {
    pub schema_version: String,
    pub profile_name: String,
    pub description: String,
    pub default_deny: bool,
    pub target_landlock_abi: u8,
    pub fs: FsPolicy,
    pub net: NetPolicy,
    pub env: EnvPolicy,
    pub budgets: ResourceBudgets,
    pub tools: ToolPolicy,
}

impl Default for CapabilityManifest {
    fn default() -> Self {
        Self {
            schema_version: SUPPORTED_SCHEMA_VERSION.to_string(),
            profile_name: "default_deny".to_string(),
            description: "Zero-trust default-deny capability sandbox profile".to_string(),
            default_deny: true,
            target_landlock_abi: 5,
            fs: FsPolicy::default(),
            net: NetPolicy::default(),
            env: EnvPolicy::default(),
            budgets: ResourceBudgets::default(),
            tools: ToolPolicy::default(),
        }
    }
}

/// Filesystem access query evaluated against [`CapabilityManifest`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FsRequest {
    pub perm: FsPerm,
    pub path: String,
    /// Optional OS-resolved symlink target (from `std::fs::canonicalize` on live hosts or tests).
    pub resolved_target: Option<String>,
    /// Optional file size hint in bytes (checked against `fs.max_file_bytes`).
    pub size_bytes: Option<u64>,
}

/// Network egress query evaluated against [`CapabilityManifest`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetRequest {
    pub scheme: String,
    pub host: String,
    pub port: u16,
    pub request_bytes: Option<u64>,
}

/// Canonicalization diagnostics for a single path input.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CanonicalPathResult {
    pub raw: String,
    pub normalized: String,
    pub had_null_byte: bool,
    pub had_control_chars: bool,
    pub had_encoded_traversal: bool,
    pub had_dot_dot: bool,
    pub had_symlink_marker: bool,
    pub had_windows_ads_or_device: bool,
    pub is_absolute: bool,
}

impl CanonicalPathResult {
    pub fn has_security_violation(&self) -> bool {
        self.had_null_byte
            || self.had_control_chars
            || self.had_encoded_traversal
            || self.had_dot_dot
            || self.had_symlink_marker
            || self.had_windows_ads_or_device
    }
}

/// Deterministic decision returned by policy evaluation functions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyDecision {
    pub allowed: bool,
    pub effect: &'static str,
    pub domain: &'static str,
    pub reason_code: String,
    pub reason: String,
    pub matched_rule: String,
    pub canonical_target: String,
    pub severity: &'static str,
}

impl PolicyDecision {
    fn allow(
        domain: &'static str,
        reason_code: impl Into<String>,
        reason: impl Into<String>,
        matched_rule: impl Into<String>,
        canonical_target: impl Into<String>,
    ) -> Self {
        Self {
            allowed: true,
            effect: "ALLOW",
            domain,
            reason_code: reason_code.into(),
            reason: reason.into(),
            matched_rule: matched_rule.into(),
            canonical_target: canonical_target.into(),
            severity: "info",
        }
    }

    fn deny(
        domain: &'static str,
        reason_code: impl Into<String>,
        reason: impl Into<String>,
        matched_rule: impl Into<String>,
        canonical_target: impl Into<String>,
        severity: &'static str,
    ) -> Self {
        Self {
            allowed: false,
            effect: "DENY",
            domain,
            reason_code: reason_code.into(),
            reason: reason.into(),
            matched_rule: matched_rule.into(),
            canonical_target: canonical_target.into(),
            severity,
        }
    }

    pub fn to_json(&self) -> JsonValue {
        let mut obj = JsonValue::object();
        obj.insert("allowed", JsonValue::Bool(self.allowed));
        obj.insert("effect", JsonValue::String(self.effect.to_string()));
        obj.insert("domain", JsonValue::String(self.domain.to_string()));
        obj.insert("reason_code", JsonValue::String(self.reason_code.clone()));
        obj.insert("reason", JsonValue::String(self.reason.clone()));
        obj.insert("matched_rule", JsonValue::String(self.matched_rule.clone()));
        obj.insert("canonical_target", JsonValue::String(self.canonical_target.clone()));
        obj.insert("severity", JsonValue::String(self.severity.to_string()));
        obj
    }
}

/// Validation report returned by [`CapabilityManifest::validate`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidationReport {
    pub valid: bool,
    pub errors: Vec<String>,
    pub warnings: Vec<String>,
}

impl ValidationReport {
    pub fn to_json(&self) -> JsonValue {
        let mut obj = JsonValue::object();
        obj.insert("valid", JsonValue::Bool(self.valid));
        obj.insert("errors", JsonValue::from_str_array(&self.errors));
        obj.insert("warnings", JsonValue::from_str_array(&self.warnings));
        obj
    }
}

// ============================================================================
// Parsing & Validation
// ============================================================================

impl CapabilityManifest {
    /// Parse a capability manifest from strict JSON (rejects duplicate keys & trailing junk).
    pub fn from_json_str(raw: &str) -> Result<Self, PolicyError> {
        let val = parse_strict(raw).map_err(|e| PolicyError::new("json", e.to_string()))?;
        Self::from_json_value(&val)
    }

    /// Construct a manifest from an already-parsed [`JsonValue`].
    pub fn from_json_value(root: &JsonValue) -> Result<Self, PolicyError> {
        if !root.is_object() {
            return Err(PolicyError::new("root", "manifest must be a JSON object"));
        }
        let mut m = Self::default();

        if let Some(sv) = root.get("schema_version") {
            m.schema_version = req_str(sv, "schema_version")?;
        }
        m.profile_name = root
            .get("profile_name")
            .ok_or_else(|| PolicyError::new("profile_name", "missing required field"))
            .and_then(|v| req_str(v, "profile_name"))?;
        if let Some(desc) = root.get("description") {
            m.description = req_str(desc, "description")?;
        }
        if let Some(dd) = root.get("default_deny") {
            m.default_deny = dd
                .as_bool()
                .ok_or_else(|| PolicyError::new("default_deny", "expected boolean"))?;
        }
        if let Some(abi) = root.get("target_landlock_abi") {
            let n = abi
                .as_u64()
                .ok_or_else(|| PolicyError::new("target_landlock_abi", "expected integer 1..=5"))?;
            if !(1..=5).contains(&n) {
                return Err(PolicyError::new(
                    "target_landlock_abi",
                    format!("ABI {} out of supported range 1..=5", n),
                ));
            }
            m.target_landlock_abi = n as u8;
        }

        if let Some(fs_val) = root.get("fs") {
            m.fs = parse_fs_policy(fs_val)?;
        }
        if let Some(net_val) = root.get("net") {
            m.net = parse_net_policy(net_val)?;
        }
        if let Some(env_val) = root.get("env") {
            m.env = parse_env_policy(env_val)?;
        }
        if let Some(b_val) = root.get("budgets") {
            m.budgets = parse_budgets(b_val)?;
        }
        if let Some(t_val) = root.get("tools") {
            m.tools = parse_tool_policy(t_val)?;
        }
        Ok(m)
    }

    /// Validate manifest invariants and surface non-fatal hardening warnings.
    pub fn validate(&self) -> ValidationReport {
        let mut errors = Vec::new();
        let mut warnings = Vec::new();

        if self.schema_version != SUPPORTED_SCHEMA_VERSION {
            errors.push(format!(
                "unsupported schema_version '{}' (expected '{}')",
                self.schema_version, SUPPORTED_SCHEMA_VERSION
            ));
        }
        if self.profile_name.trim().is_empty() {
            errors.push("profile_name must not be empty".to_string());
        }
        if !self.default_deny {
            errors.push("default_deny=false is disallowed in zero-trust sandbox profiles".to_string());
        }
        if !(1..=5).contains(&self.target_landlock_abi) {
            errors.push(format!(
                "target_landlock_abi {} must be within 1..=5",
                self.target_landlock_abi
            ));
        }

        for (idx, rule) in self.fs.allow.iter().enumerate() {
            let c = canonicalize_path(&rule.path);
            if !c.is_absolute && !rule.path.starts_with("~/") {
                errors.push(format!("fs.allow[{}].path '{}' must be absolute", idx, rule.path));
            }
            if c.has_security_violation() {
                errors.push(format!(
                    "fs.allow[{}].path '{}' contains unsafe traversal/null/symlink marker",
                    idx, rule.path
                ));
            }
            if rule.permissions.is_empty() {
                errors.push(format!("fs.allow[{}] '{}' has empty permissions", idx, rule.path));
            }
            if let Some(gp) = &rule.guest_path {
                let gc = canonicalize_path(gp);
                if gc.has_security_violation() || !gc.is_absolute {
                    errors.push(format!(
                        "fs.allow[{}].guest_path '{}' must be a clean absolute path",
                        idx, gp
                    ));
                }
            }
        }
        for (idx, rule) in self.fs.deny.iter().enumerate() {
            let c = canonicalize_path(&rule.path);
            if c.had_null_byte || c.had_control_chars {
                errors.push(format!(
                    "fs.deny[{}].path '{}' contains null/control chars",
                    idx, rule.path
                ));
            }
            if c.had_dot_dot {
                warnings.push(format!(
                    "fs.deny[{}].path '{}' contains '..'; prefer canonical path",
                    idx, rule.path
                ));
            }
        }

        // Detect nested deny rules inside allow roots (WASI/Landlock positive-allowlist caveat)
        for allow in &self.fs.allow {
            let a_norm = canonicalize_path(&allow.path).normalized;
            for deny in &self.fs.deny {
                let d_norm = canonicalize_path(&deny.path).normalized;
                if path_is_within(&d_norm, &a_norm) && d_norm != a_norm {
                    warnings.push(format!(
                        "fs.deny '{}' is nested inside fs.allow '{}'; WASI preopens and Landlock cannot express negative subtrees natively",
                        d_norm, a_norm
                    ));
                } else if d_norm == a_norm {
                    warnings.push(format!(
                        "fs.deny '{}' shadows exact fs.allow '{}'; deny-wins will drop it during compilation",
                        d_norm, a_norm
                    ));
                }
            }
        }

        if !self.net.enabled && !self.net.allow.is_empty() {
            warnings.push(
                "net.enabled is false (air-gapped) while net.allow is non-empty; allow rules will be ignored"
                    .to_string(),
            );
        }
        if self.net.enabled && !self.net.deny_private_ips {
            warnings.push(
                "net.deny_private_ips is false; RFC1918/link-local SSRF protection is weakened".to_string(),
            );
        }
        for (idx, rule) in self.net.allow.iter().enumerate() {
            if rule.host.trim().is_empty() {
                errors.push(format!("net.allow[{}].host must not be empty", idx));
            }
            if rule.ports.is_empty() {
                errors.push(format!("net.allow[{}] '{}' must specify explicit ports", idx, rule.host));
            }
            if rule.ports.contains(&0) {
                errors.push(format!("net.allow[{}] '{}' contains invalid port 0", idx, rule.host));
            }
            if rule.host == "*" {
                warnings.push(format!(
                    "net.allow[{}] uses wildcard host '*'; prefer explicit domain allowlist",
                    idx
                ));
            }
            if self.net.deny_private_ips && is_private_or_metadata_host(&rule.host) {
                warnings.push(format!(
                    "net.allow[{}] host '{}' is a private/loopback/metadata target and will be overridden by deny_private_ips",
                    idx, rule.host
                ));
            }
        }

        if self.env.inherit_host_env {
            warnings.push(
                "env.inherit_host_env=true leaks host environment unless denied; set false for isolation"
                    .to_string(),
            );
        }

        if self.budgets.cpu_fuel == 0 {
            errors.push("budgets.cpu_fuel must be > 0".to_string());
        }
        if self.budgets.wall_timeout_ms == 0 {
            errors.push("budgets.wall_timeout_ms must be > 0".to_string());
        }
        if self.budgets.memory_mib == 0 {
            errors.push("budgets.memory_mib must be > 0".to_string());
        }
        if self.budgets.max_open_fds == 0 {
            errors.push("budgets.max_open_fds must be > 0".to_string());
        }
        if self.budgets.max_stdout_bytes == 0 {
            errors.push("budgets.max_stdout_bytes must be > 0".to_string());
        }

        ValidationReport {
            valid: errors.is_empty(),
            errors,
            warnings,
        }
    }

    /// Tighten this manifest by intersecting capabilities and taking the union of denies
    /// (deny-wins layering). Budgets always take the stricter minimum.
    pub fn tighten_with(&self, overlay: &CapabilityManifest) -> CapabilityManifest {
        let mut out = self.clone();
        out.profile_name = format!("{}+{}", self.profile_name, overlay.profile_name);
        out.default_deny = true;
        out.target_landlock_abi = self.target_landlock_abi.min(overlay.target_landlock_abi);
        out.fs.reject_symlinks = self.fs.reject_symlinks || overlay.fs.reject_symlinks;
        out.fs.max_file_bytes = self.fs.max_file_bytes.min(overlay.fs.max_file_bytes);
        out.fs.deny.extend(overlay.fs.deny.clone());
        for (k, v) in &overlay.fs.known_symlink_aliases {
            out.fs.known_symlink_aliases.insert(k.clone(), v.clone());
        }
        out.net.enabled = self.net.enabled && overlay.net.enabled;
        out.net.deny_private_ips = self.net.deny_private_ips || overlay.net.deny_private_ips;
        out.net.deny.extend(overlay.net.deny.clone());
        out.net.max_request_bytes = self.net.max_request_bytes.min(overlay.net.max_request_bytes);
        out.env.inherit_host_env = self.env.inherit_host_env && overlay.env.inherit_host_env;
        out.env.deny.extend(overlay.env.deny.clone());
        out.budgets = ResourceBudgets {
            cpu_fuel: self.budgets.cpu_fuel.min(overlay.budgets.cpu_fuel),
            wall_timeout_ms: self.budgets.wall_timeout_ms.min(overlay.budgets.wall_timeout_ms),
            memory_mib: self.budgets.memory_mib.min(overlay.budgets.memory_mib),
            max_table_elements: self
                .budgets
                .max_table_elements
                .min(overlay.budgets.max_table_elements),
            max_open_fds: self.budgets.max_open_fds.min(overlay.budgets.max_open_fds),
            max_stdout_bytes: self.budgets.max_stdout_bytes.min(overlay.budgets.max_stdout_bytes),
            max_audit_entries: self
                .budgets
                .max_audit_entries
                .min(overlay.budgets.max_audit_entries),
        };
        out
    }

    // ========================================================================
    // Enforcement Evaluators (Deny-Wins)
    // ========================================================================

    /// Evaluate a filesystem request with strict canonicalization, symlink-escape detection,
    /// and deny-wins resolution.
    pub fn evaluate_fs(&self, req: &FsRequest) -> PolicyDecision {
        let canon = canonicalize_path(&req.path);

        if canon.had_null_byte {
            return PolicyDecision::deny(
                "fs",
                "fs_null_byte",
                "Null byte (raw or encoded) detected in filesystem path",
                "implicit:no_null_byte",
                canon.normalized,
                "critical",
            );
        }
        if canon.had_control_chars {
            return PolicyDecision::deny(
                "fs",
                "fs_control_char",
                "Control character detected in filesystem path",
                "implicit:no_control_chars",
                canon.normalized,
                "high",
            );
        }
        if canon.had_encoded_traversal {
            return PolicyDecision::deny(
                "fs",
                "fs_encoded_traversal",
                "Percent-encoded path traversal sequence detected",
                "implicit:no_encoded_traversal",
                canon.normalized,
                "critical",
            );
        }
        if canon.had_dot_dot {
            return PolicyDecision::deny(
                "fs",
                "fs_path_traversal",
                "Parent directory traversal ('..') is forbidden in sandbox paths",
                "implicit:no_dot_dot",
                canon.normalized,
                "critical",
            );
        }
        if canon.had_windows_ads_or_device {
            return PolicyDecision::deny(
                "fs",
                "fs_device_or_ads",
                "Windows alternate data stream or reserved device path rejected",
                "implicit:no_device_ads",
                canon.normalized,
                "high",
            );
        }
        if self.fs.reject_symlinks && canon.had_symlink_marker {
            return PolicyDecision::deny(
                "fs",
                "fs_symlink_escape_marker",
                "Explicit symlink/procfs escape marker rejected",
                "implicit:reject_symlinks",
                canon.normalized,
                "critical",
            );
        }
        if !canon.is_absolute {
            return PolicyDecision::deny(
                "fs",
                "fs_relative_path",
                "Relative filesystem paths are denied; canonical absolute path required",
                "implicit:require_absolute",
                canon.normalized,
                "high",
            );
        }
        if let Some(sz) = req.size_bytes {
            if sz > self.fs.max_file_bytes {
                return PolicyDecision::deny(
                    "fs",
                    "fs_max_file_bytes",
                    format!(
                        "Requested file size {} bytes exceeds max {} bytes",
                        sz, self.fs.max_file_bytes
                    ),
                    "fs.max_file_bytes",
                    canon.normalized,
                    "medium",
                );
            }
        }

        // Check caller-supplied resolved symlink target OR manifest known symlink aliases.
        let alias_target = self.resolve_known_symlink(&canon.normalized);
        let effective_target = if let Some(ref resolved) = req.resolved_target {
            let rc = canonicalize_path(resolved);
            if rc.has_security_violation() || !rc.is_absolute {
                return PolicyDecision::deny(
                    "fs",
                    "fs_symlink_escape",
                    "Resolved symlink target fails canonical path safety checks",
                    "implicit:reject_symlinks",
                    rc.normalized,
                    "critical",
                );
            }
            if rc.normalized != canon.normalized && self.fs.reject_symlinks {
                // Still check if target escapes allowlist; always flag symlink divergence.
                let target_allowed = self.match_fs_allow(&rc.normalized, req.perm).is_some()
                    && self.match_fs_deny(&rc.normalized, req.perm).is_none();
                let code = if target_allowed {
                    "fs_symlink_rejected"
                } else {
                    "fs_symlink_escape"
                };
                return PolicyDecision::deny(
                    "fs",
                    code,
                    format!(
                        "Symlink '{}' resolves to '{}' (reject_symlinks=true)",
                        canon.normalized, rc.normalized
                    ),
                    "implicit:reject_symlinks",
                    rc.normalized,
                    "critical",
                );
            }
            rc.normalized
        } else if let Some(alias) = alias_target {
            let ac = canonicalize_path(&alias);
            if ac.has_security_violation() || !ac.is_absolute {
                return PolicyDecision::deny(
                    "fs",
                    "fs_symlink_escape",
                    format!("Symlink alias '{}' points to unsafe target '{}'", canon.normalized, alias),
                    "fs.known_symlink_aliases",
                    ac.normalized,
                    "critical",
                );
            }
            if self.fs.reject_symlinks
                || self.match_fs_deny(&ac.normalized, req.perm).is_some()
                || self.match_fs_allow(&ac.normalized, req.perm).is_none()
            {
                return PolicyDecision::deny(
                    "fs",
                    "fs_symlink_escape",
                    format!(
                        "Path '{}' traverses symlink alias to '{}'",
                        canon.normalized, ac.normalized
                    ),
                    "fs.known_symlink_aliases",
                    ac.normalized,
                    "critical",
                );
            }
            ac.normalized
        } else {
            canon.normalized.clone()
        };

        // Deny-wins: evaluate ALL explicit deny rules before ANY allow rule.
        if let Some(deny_rule) = self.match_fs_deny(&effective_target, req.perm) {
            return PolicyDecision::deny(
                "fs",
                "fs_explicit_deny",
                format!(
                    "Denied {} on '{}' by explicit deny rule '{}'",
                    req.perm.as_str(),
                    effective_target,
                    deny_rule.path
                ),
                format!("fs.deny:{}", deny_rule.path),
                effective_target,
                "high",
            );
        }

        if let Some(allow_rule) = self.match_fs_allow(&effective_target, req.perm) {
            return PolicyDecision::allow(
                "fs",
                "fs_allowlist_match",
                format!(
                    "Allowed {} on '{}' via rule '{}'",
                    req.perm.as_str(),
                    effective_target,
                    allow_rule.path
                ),
                format!("fs.allow:{}", allow_rule.path),
                effective_target,
            );
        }

        PolicyDecision::deny(
            "fs",
            "fs_default_deny",
            format!(
                "No capability grants {} on '{}'",
                req.perm.as_str(),
                effective_target
            ),
            "default_deny",
            effective_target,
            "medium",
        )
    }

    fn resolve_known_symlink(&self, norm_path: &str) -> Option<String> {
        for (alias, target) in &self.fs.known_symlink_aliases {
            let alias_norm = canonicalize_path(alias).normalized;
            if path_is_within(norm_path, &alias_norm) {
                let target_norm = canonicalize_path(target).normalized;
                let suffix = norm_path.strip_prefix(&alias_norm).unwrap_or("");
                if suffix.is_empty() {
                    return Some(target_norm);
                }
                return Some(format!(
                    "{}/{}",
                    target_norm.trim_end_matches('/'),
                    suffix.trim_start_matches('/')
                ));
            }
        }
        None
    }

    fn match_fs_deny(&self, norm_path: &str, perm: FsPerm) -> Option<&FsRule> {
        for rule in &self.fs.deny {
            let r_norm = canonicalize_path(&rule.path).normalized;
            if path_is_within(norm_path, &r_norm)
                && (rule.permissions.is_empty() || rule.permissions.contains(&perm))
            {
                return Some(rule);
            }
        }
        None
    }

    fn match_fs_allow(&self, norm_path: &str, perm: FsPerm) -> Option<&FsRule> {
        for rule in &self.fs.allow {
            let r_norm = canonicalize_path(&rule.path).normalized;
            if path_is_within(norm_path, &r_norm) && rule.permissions.contains(&perm) {
                return Some(rule);
            }
        }
        None
    }

    /// Evaluate a network egress request with air-gap check, RFC1918/link-local SSRF deny,
    /// and deny-wins host/port/scheme matching.
    pub fn evaluate_net(&self, req: &NetRequest) -> PolicyDecision {
        let host = normalize_host(&req.host);
        let scheme = req.scheme.trim().to_ascii_lowercase();
        let target = format!("{}://{}:{}", scheme, host, req.port);

        if host.is_empty() || req.port == 0 {
            return PolicyDecision::deny(
                "net",
                "net_invalid_target",
                "Empty host or port 0 rejected",
                "implicit:valid_endpoint",
                target,
                "high",
            );
        }

        if let Some(bytes) = req.request_bytes {
            if bytes > self.net.max_request_bytes {
                return PolicyDecision::deny(
                    "net",
                    "net_max_request_bytes",
                    format!(
                        "Request size {} bytes exceeds max {} bytes",
                        bytes, self.net.max_request_bytes
                    ),
                    "net.max_request_bytes",
                    target,
                    "medium",
                );
            }
        }

        if !self.net.enabled {
            return PolicyDecision::deny(
                "net",
                "net_airgap_disabled",
                "Network egress disabled by air-gap policy",
                "net.enabled=false",
                target,
                "high",
            );
        }

        // SSRF defense: always block private/RFC1918/loopback/link-local/metadata when enabled.
        if self.net.deny_private_ips && is_private_or_metadata_host(&host) {
            return PolicyDecision::deny(
                "net",
                "net_ssrf_private_deny",
                format!(
                    "SSRF protection blocked private/loopback/link-local/metadata target '{}'",
                    host
                ),
                "net.deny_private_ips",
                target,
                "critical",
            );
        }

        // Deny-wins: evaluate explicit deny rules before ANY allow rule.
        for rule in &self.net.deny {
            if net_rule_matches(rule, &scheme, &host, req.port) {
                return PolicyDecision::deny(
                    "net",
                    "net_explicit_deny",
                    format!("Denied egress to '{}' by explicit deny rule '{}'", target, rule.host),
                    format!("net.deny:{}", rule.host),
                    target,
                    "high",
                );
            }
        }

        for rule in &self.net.allow {
            if net_rule_matches(rule, &scheme, &host, req.port) {
                return PolicyDecision::allow(
                    "net",
                    "net_allowlist_match",
                    format!("Allowed egress to '{}' via rule '{}'", target, rule.host),
                    format!("net.allow:{}", rule.host),
                    target,
                );
            }
        }

        PolicyDecision::deny(
            "net",
            "net_default_deny",
            format!("No network capability grants egress to '{}'", target),
            "default_deny",
            target,
            "medium",
        )
    }

    /// Evaluate environment variable access (deny-wins glob matching).
    pub fn evaluate_env(&self, key: &str) -> PolicyDecision {
        let name = key.trim();
        if name.is_empty() || name.contains('\0') || name.contains('=') {
            return PolicyDecision::deny(
                "env",
                "env_invalid_key",
                "Invalid environment variable name",
                "implicit:valid_env_name",
                name,
                "high",
            );
        }
        for pat in &self.env.deny {
            if glob_match_ci(pat, name) {
                return PolicyDecision::deny(
                    "env",
                    "env_explicit_deny",
                    format!("Environment variable '{}' matched deny pattern '{}'", name, pat),
                    format!("env.deny:{}", pat),
                    name,
                    "high",
                );
            }
        }
        for pat in &self.env.allow {
            if glob_match(pat, name) {
                return PolicyDecision::allow(
                    "env",
                    "env_allowlist_match",
                    format!("Environment variable '{}' matched allow pattern '{}'", name, pat),
                    format!("env.allow:{}", pat),
                    name,
                );
            }
        }
        if self.env.inherit_host_env {
            return PolicyDecision::allow(
                "env",
                "env_inherited",
                format!("Environment variable '{}' inherited from host", name),
                "env.inherit_host_env=true",
                name,
            );
        }
        PolicyDecision::deny(
            "env",
            "env_default_deny",
            format!("Environment variable '{}' is not allowlisted", name),
            "default_deny",
            name,
            "medium",
        )
    }

    /// Evaluate execution budget request against manifest ceilings.
    pub fn evaluate_budget(&self, fuel: u64, wall_ms: u64, memory_mib: u64) -> PolicyDecision {
        let summary = format!("fuel={} wall_ms={} mem_mib={}", fuel, wall_ms, memory_mib);
        if fuel > self.budgets.cpu_fuel {
            return PolicyDecision::deny(
                "budget",
                "budget_cpu_fuel_exceeded",
                format!("Requested CPU fuel {} exceeds cap {}", fuel, self.budgets.cpu_fuel),
                "budgets.cpu_fuel",
                summary,
                "high",
            );
        }
        if wall_ms > self.budgets.wall_timeout_ms {
            return PolicyDecision::deny(
                "budget",
                "budget_wall_timeout_exceeded",
                format!(
                    "Requested wall timeout {}ms exceeds cap {}ms",
                    wall_ms, self.budgets.wall_timeout_ms
                ),
                "budgets.wall_timeout_ms",
                summary,
                "high",
            );
        }
        if memory_mib > self.budgets.memory_mib {
            return PolicyDecision::deny(
                "budget",
                "budget_memory_exceeded",
                format!(
                    "Requested memory {} MiB exceeds cap {} MiB",
                    memory_mib, self.budgets.memory_mib
                ),
                "budgets.memory_mib",
                summary,
                "high",
            );
        }
        PolicyDecision::allow(
            "budget",
            "budget_within_limits",
            "Resource usage within manifest budgets",
            "budgets",
            summary,
        )
    }

    /// Evaluate role-based MCP tool call access (deny-wins, matching `rust-mcp-shield`).
    pub fn evaluate_tool_rbac(&self, role: &str, tool_name: &str) -> PolicyDecision {
        let r_name = role.trim();
        let t_name = tool_name.trim();
        let target = format!("{}:{}", r_name, t_name);
        let Some(rule) = self.tools.roles.get(r_name) else {
            return PolicyDecision::deny(
                "rbac",
                "rbac_unknown_role",
                format!("Unknown role '{}' denied by default", r_name),
                "tools.roles",
                target,
                "high",
            );
        };
        for pat in &rule.deny {
            if glob_match(pat, t_name) {
                return PolicyDecision::deny(
                    "rbac",
                    "rbac_explicit_deny",
                    format!("Role '{}' explicitly denied tool '{}'", r_name, t_name),
                    format!("tools.roles.{}.deny:{}", r_name, pat),
                    target,
                    "high",
                );
            }
        }
        for pat in &rule.allow {
            if glob_match(pat, t_name) {
                return PolicyDecision::allow(
                    "rbac",
                    "rbac_allowlist_match",
                    format!("Role '{}' allowed tool '{}'", r_name, t_name),
                    format!("tools.roles.{}.allow:{}", r_name, pat),
                    target,
                );
            }
        }
        PolicyDecision::deny(
            "rbac",
            "rbac_default_deny",
            format!("Role '{}' has no allow rule for tool '{}'", r_name, t_name),
            "default_deny",
            target,
            "medium",
        )
    }

    /// Return whether a tool name is classified as privileged/sink.
    pub fn is_privileged_tool(&self, tool_name: &str) -> bool {
        let t = tool_name.trim();
        self.tools
            .privileged_tools
            .iter()
            .any(|pat| glob_match_ci(pat, t))
    }

    /// Return whether a tool name is classified as producing untrusted/tainted data.
    pub fn is_tainted_source_tool(&self, tool_name: &str) -> bool {
        let t = tool_name.trim();
        self.tools
            .tainted_source_tools
            .iter()
            .any(|pat| glob_match_ci(pat, t))
    }
}

// ============================================================================
// Canonicalization, Globbing, and SSRF Helpers
// ============================================================================

/// Canonicalize a path string purely (no host filesystem I/O) and detect escape patterns.
pub fn canonicalize_path(raw: &str) -> CanonicalPathResult {
    let mut had_null_byte = raw.contains('\0');
    let mut had_control_chars = raw.chars().any(|c| (c as u32) < 0x20 && c != '\0');
    let low = raw.to_ascii_lowercase();

    // Detect single- or double-percent-encoded null bytes and traversal delimiters.
    if low.contains("%00") || low.contains("%2500") {
        had_null_byte = true;
    }
    let had_encoded_traversal = low.contains("%2e%2e")
        || low.contains("%252e")
        || low.contains("..%2f")
        || low.contains("..%5c")
        || low.contains("%2e%2e%2f")
        || low.contains("%2e%2e%5c")
        || low.contains("%2f..")
        || low.contains("%5c..");

    let had_symlink_marker = raw.contains("->")
        || low.starts_with("symlink:")
        || low.contains("/symlink:")
        || low.contains("/proc/self/fd")
        || low.contains("/proc/self/root");

    // Check Windows alternate data streams (excluding leading drive letter like `C:`)
    let slash_norm = raw.replace('\\', "/");
    let after_drive = if is_windows_drive_prefix(&slash_norm) {
        &slash_norm[2..]
    } else {
        slash_norm.as_str()
    };
    let had_windows_ads_or_device = after_drive.contains(':')
        || low.starts_with("//./")
        || low.starts_with("//?/")
        || is_windows_reserved_device(&slash_norm);

    let is_absolute = slash_norm.starts_with('/') || is_windows_drive_prefix(&slash_norm);
    let drive_prefix = if is_windows_drive_prefix(&slash_norm) {
        Some(format!("{}:", slash_norm.as_bytes()[0].to_ascii_lowercase() as char))
    } else {
        None
    };

    let body = if drive_prefix.is_some() {
        &slash_norm[2..]
    } else {
        slash_norm.as_str()
    };

    let mut had_dot_dot = false;
    let mut parts: Vec<&str> = Vec::new();
    for seg in body.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            had_dot_dot = true;
            parts.pop();
            continue;
        }
        if seg.chars().any(|c| (c as u32) < 0x20 && c != '\0') {
            had_control_chars = true;
        }
        parts.push(seg);
    }

    let normalized = if let Some(drv) = drive_prefix {
        if parts.is_empty() {
            format!("{}/", drv)
        } else {
            format!("{}/{}", drv, parts.join("/"))
        }
    } else if is_absolute {
        if parts.is_empty() {
            "/".to_string()
        } else {
            format!("/{}", parts.join("/"))
        }
    } else {
        parts.join("/")
    };

    CanonicalPathResult {
        raw: raw.to_string(),
        normalized,
        had_null_byte,
        had_control_chars,
        had_encoded_traversal,
        had_dot_dot,
        had_symlink_marker,
        had_windows_ads_or_device,
        is_absolute,
    }
}

fn is_windows_drive_prefix(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':'
}

fn is_windows_reserved_device(slash_norm: &str) -> bool {
    let last = slash_norm.rsplit('/').next().unwrap_or("");
    let stem = last.split('.').next().unwrap_or("").to_ascii_uppercase();
    matches!(
        stem.as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "LPT1"
            | "LPT2"
            | "LPT3"
    )
}

/// Boundary-safe path containment check (`/data` matches `/data` and `/data/a`, NOT `/data2`).
pub fn path_is_within(candidate: &str, root: &str) -> bool {
    if root == "/" {
        return candidate.starts_with('/');
    }
    let root_trim = root.trim_end_matches('/');
    let cand_trim = candidate.trim_end_matches('/');
    if cand_trim == root_trim {
        return true;
    }
    if let Some(rest) = cand_trim.strip_prefix(root_trim) {
        return rest.starts_with('/');
    }
    false
}

/// Case-sensitive glob matcher supporting `*` and `?` (aligned with `rust-mcp-shield`).
pub fn glob_match(pattern: &str, text: &str) -> bool {
    let p = pattern.as_bytes();
    let t = text.as_bytes();
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star_idx: Option<usize> = None;
    let mut match_idx = 0usize;

    while ti < t.len() {
        if pi < p.len() && (p[pi] == b'?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == b'*' {
            star_idx = Some(pi);
            match_idx = ti;
            pi += 1;
        } else if let Some(si) = star_idx {
            pi = si + 1;
            match_idx += 1;
            ti = match_idx;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == b'*' {
        pi += 1;
    }
    pi == p.len()
}

pub fn glob_match_ci(pattern: &str, text: &str) -> bool {
    glob_match(&pattern.to_ascii_lowercase(), &text.to_ascii_lowercase())
}

fn normalize_host(raw: &str) -> String {
    let h = raw.trim().trim_end_matches('.').to_ascii_lowercase();
    if let Some(stripped) = h.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        stripped.to_string()
    } else {
        h
    }
}

/// Check whether a host, IP literal, obfuscated IPv4, or cloud metadata name targets
/// private / RFC1918 / loopback / link-local / CGNAT / unspecified address space.
pub fn is_private_or_metadata_host(raw_host: &str) -> bool {
    let host = normalize_host(raw_host);
    if host.is_empty() {
        return true;
    }
    if host == "localhost"
        || host.ends_with(".localhost")
        || host == "metadata.google.internal"
        || host == "metadata"
        || host.ends_with(".local")
        || host == "ip6-localhost"
    {
        return true;
    }
    if let Some((ip_part, prefix_str)) = host.split_once('/') {
        if let (Ok(ip), Ok(prefix)) = (ip_part.parse::<Ipv4Addr>(), prefix_str.parse::<u8>()) {
            if prefix <= 32 {
                return is_private_ipv4(ip);
            }
        }
    }
    if let Ok(ip) = host.parse::<IpAddr>() {
        return match ip {
            IpAddr::V4(v4) => is_private_ipv4(v4),
            IpAddr::V6(v6) => is_private_ipv6(v6),
        };
    }
    if let Some(v4) = parse_obfuscated_ipv4(&host) {
        return is_private_ipv4(v4);
    }
    false
}

fn is_private_ipv4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    // 0.0.0.0/8 (unspecified / "this host")
    o[0] == 0
        // 10.0.0.0/8 (RFC1918)
        || o[0] == 10
        // 100.64.0.0/10 (CGNAT / RFC6598)
        || (o[0] == 100 && (64..=127).contains(&o[1]))
        // 127.0.0.0/8 (loopback)
        || o[0] == 127
        // 169.254.0.0/16 (link-local & cloud metadata 169.254.169.254)
        || (o[0] == 169 && o[1] == 254)
        // 172.16.0.0/12 (RFC1918)
        || (o[0] == 172 && (16..=31).contains(&o[1]))
        // 192.168.0.0/16 (RFC1918)
        || (o[0] == 192 && o[1] == 168)
        // 224.0.0.0/4 (multicast) & 240.0.0.0/4 (reserved/broadcast)
        || o[0] >= 224
}

fn is_private_ipv6(ip: Ipv6Addr) -> bool {
    if let Some(mapped) = ip.to_ipv4_mapped() {
        return is_private_ipv4(mapped);
    }
    let s = ip.segments();
    ip.is_unspecified()
        || ip.is_loopback()
        // fc00::/7 (Unique Local Address)
        || (s[0] & 0xfe00) == 0xfc00
        // fe80::/10 (Link-Local)
        || (s[0] & 0xffc0) == 0xfe80
        // ff00::/8 (Multicast)
        || (s[0] & 0xff00) == 0xff00
}

/// Detect decimal integer (`2130706433`), hex (`0x7f000001`), or octal dotted IPv4 SSRF bypasses.
fn parse_obfuscated_ipv4(host: &str) -> Option<Ipv4Addr> {
    if let Some(hex) = host.strip_prefix("0x") {
        let val = u32::from_str_radix(hex, 16).ok()?;
        return Some(Ipv4Addr::from(val));
    }
    if host.bytes().all(|b| b.is_ascii_digit()) {
        let val = host.parse::<u32>().ok()?;
        return Some(Ipv4Addr::from(val));
    }
    let parts: Vec<&str> = host.split('.').collect();
    if parts.len() == 4 {
        let mut octets = [0u8; 4];
        for (i, p) in parts.iter().enumerate() {
            let v = if let Some(h) = p.strip_prefix("0x") {
                u32::from_str_radix(h, 16).ok()?
            } else if p.len() > 1 && p.starts_with('0') && p.bytes().all(|b| matches!(b, b'0'..=b'7')) {
                u32::from_str_radix(p, 8).ok()?
            } else {
                p.parse::<u32>().ok()?
            };
            if v > 255 {
                return None;
            }
            octets[i] = v as u8;
        }
        return Some(Ipv4Addr::from(octets));
    }
    None
}

fn net_rule_matches(rule: &NetRule, scheme: &str, host: &str, port: u16) -> bool {
    if !rule.ports.is_empty() && !rule.ports.contains(&port) {
        return false;
    }
    if !rule.schemes.is_empty()
        && !rule
            .schemes
            .iter()
            .any(|s| s.eq_ignore_ascii_case(scheme))
    {
        return false;
    }
    let pat = normalize_host(&rule.host);
    if let Some((cidr_ip, prefix_s)) = pat.split_once('/') {
        if let (Ok(net_ip), Ok(prefix), Ok(req_ip)) = (
            cidr_ip.parse::<Ipv4Addr>(),
            prefix_s.parse::<u8>(),
            host.parse::<Ipv4Addr>(),
        ) {
            if prefix <= 32 {
                let mask = if prefix == 0 {
                    0u32
                } else {
                    u32::MAX << (32 - prefix)
                };
                return (u32::from(net_ip) & mask) == (u32::from(req_ip) & mask);
            }
        }
    }
    if let Some(suffix) = pat.strip_prefix("*.") {
        return host.len() > suffix.len() + 1 && host.ends_with(&format!(".{}", suffix));
    }
    pat == "*" || host == pat
}

// ============================================================================
// JSON Parsing Helpers
// ============================================================================

fn req_str(val: &JsonValue, field: &str) -> Result<String, PolicyError> {
    val.as_str()
        .map(|s| s.to_string())
        .ok_or_else(|| PolicyError::new(field, "expected string"))
}

fn opt_str_vec(obj: &JsonValue, key: &str, ctx: &str) -> Result<Vec<String>, PolicyError> {
    let Some(val) = obj.get(key) else {
        return Ok(Vec::new());
    };
    let arr = val
        .as_array()
        .ok_or_else(|| PolicyError::new(format!("{}.{}", ctx, key), "expected string array"))?;
    let mut out = Vec::with_capacity(arr.len());
    for (i, item) in arr.iter().enumerate() {
        out.push(req_str(item, &format!("{}.{}[{}]", ctx, key, i))?);
    }
    Ok(out)
}

fn parse_fs_rules(val: &JsonValue, ctx: &str) -> Result<Vec<FsRule>, PolicyError> {
    let arr = val
        .as_array()
        .ok_or_else(|| PolicyError::new(ctx, "expected array of fs rules"))?;
    let mut out = Vec::with_capacity(arr.len());
    for (i, item) in arr.iter().enumerate() {
        let path_ctx = format!("{}[{}]", ctx, i);
        let path = item
            .get("path")
            .ok_or_else(|| PolicyError::new(&path_ctx, "missing 'path'"))
            .and_then(|v| req_str(v, &format!("{}.path", path_ctx)))?;
        let mut permissions = BTreeSet::new();
        if let Some(pv) = item.get("permissions") {
            let parr = pv.as_array().ok_or_else(|| {
                PolicyError::new(format!("{}.permissions", path_ctx), "expected array")
            })?;
            for (j, p) in parr.iter().enumerate() {
                let ps = req_str(p, &format!("{}.permissions[{}]", path_ctx, j))?;
                let perm = FsPerm::parse(&ps).ok_or_else(|| {
                    PolicyError::new(
                        format!("{}.permissions[{}]", path_ctx, j),
                        format!("unknown permission '{}'", ps),
                    )
                })?;
                permissions.insert(perm);
            }
        }
        let guest_path = match item.get("guest_path") {
            Some(v) => Some(req_str(v, &format!("{}.guest_path", path_ctx))?),
            None => None,
        };
        let comment = match item.get("comment") {
            Some(v) => Some(req_str(v, &format!("{}.comment", path_ctx))?),
            None => None,
        };
        out.push(FsRule {
            path,
            permissions,
            guest_path,
            comment,
        });
    }
    Ok(out)
}

fn parse_fs_policy(val: &JsonValue) -> Result<FsPolicy, PolicyError> {
    if !val.is_object() {
        return Err(PolicyError::new("fs", "expected object"));
    }
    let mut p = FsPolicy::default();
    if let Some(a) = val.get("allow") {
        p.allow = parse_fs_rules(a, "fs.allow")?;
    }
    if let Some(d) = val.get("deny") {
        p.deny = parse_fs_rules(d, "fs.deny")?;
    }
    if let Some(rs) = val.get("reject_symlinks") {
        p.reject_symlinks = rs
            .as_bool()
            .ok_or_else(|| PolicyError::new("fs.reject_symlinks", "expected boolean"))?;
    }
    if let Some(mf) = val.get("max_file_bytes") {
        p.max_file_bytes = mf
            .as_u64()
            .ok_or_else(|| PolicyError::new("fs.max_file_bytes", "expected unsigned integer"))?;
    }
    if let Some(aliases) = val.get("known_symlink_aliases") {
        let map = aliases
            .as_object()
            .ok_or_else(|| PolicyError::new("fs.known_symlink_aliases", "expected object"))?;
        for (k, v) in map {
            p.known_symlink_aliases
                .insert(k.clone(), req_str(v, &format!("fs.known_symlink_aliases.{}", k))?);
        }
    }
    Ok(p)
}

fn parse_net_rules(val: &JsonValue, ctx: &str) -> Result<Vec<NetRule>, PolicyError> {
    let arr = val
        .as_array()
        .ok_or_else(|| PolicyError::new(ctx, "expected array of net rules"))?;
    let mut out = Vec::with_capacity(arr.len());
    for (i, item) in arr.iter().enumerate() {
        let rctx = format!("{}[{}]", ctx, i);
        let host = item
            .get("host")
            .ok_or_else(|| PolicyError::new(&rctx, "missing 'host'"))
            .and_then(|v| req_str(v, &format!("{}.host", rctx)))?;
        let mut ports = Vec::new();
        if let Some(pv) = item.get("ports") {
            let parr = pv
                .as_array()
                .ok_or_else(|| PolicyError::new(format!("{}.ports", rctx), "expected array"))?;
            for (j, pn) in parr.iter().enumerate() {
                let n = pn.as_u64().ok_or_else(|| {
                    PolicyError::new(format!("{}.ports[{}]", rctx, j), "expected port integer")
                })?;
                if n > u16::MAX as u64 {
                    return Err(PolicyError::new(
                        format!("{}.ports[{}]", rctx, j),
                        format!("port {} out of range", n),
                    ));
                }
                ports.push(n as u16);
            }
        }
        let schemes = opt_str_vec(item, "schemes", &rctx)?;
        let comment = match item.get("comment") {
            Some(v) => Some(req_str(v, &format!("{}.comment", rctx))?),
            None => None,
        };
        out.push(NetRule {
            host,
            ports,
            schemes,
            comment,
        });
    }
    Ok(out)
}

fn parse_net_policy(val: &JsonValue) -> Result<NetPolicy, PolicyError> {
    if !val.is_object() {
        return Err(PolicyError::new("net", "expected object"));
    }
    let mut p = NetPolicy::default();
    if let Some(en) = val.get("enabled") {
        p.enabled = en
            .as_bool()
            .ok_or_else(|| PolicyError::new("net.enabled", "expected boolean"))?;
    }
    if let Some(a) = val.get("allow") {
        p.allow = parse_net_rules(a, "net.allow")?;
    }
    if let Some(d) = val.get("deny") {
        p.deny = parse_net_rules(d, "net.deny")?;
    }
    if let Some(dp) = val.get("deny_private_ips") {
        p.deny_private_ips = dp
            .as_bool()
            .ok_or_else(|| PolicyError::new("net.deny_private_ips", "expected boolean"))?;
    }
    if let Some(mr) = val.get("max_request_bytes") {
        p.max_request_bytes = mr
            .as_u64()
            .ok_or_else(|| PolicyError::new("net.max_request_bytes", "expected integer"))?;
    }
    Ok(p)
}

fn parse_env_policy(val: &JsonValue) -> Result<EnvPolicy, PolicyError> {
    if !val.is_object() {
        return Err(PolicyError::new("env", "expected object"));
    }
    let mut p = EnvPolicy::default();
    if let Some(inh) = val.get("inherit_host_env") {
        p.inherit_host_env = inh
            .as_bool()
            .ok_or_else(|| PolicyError::new("env.inherit_host_env", "expected boolean"))?;
    }
    if val.get("allow").is_some() {
        p.allow = opt_str_vec(val, "allow", "env")?;
    }
    if val.get("deny").is_some() {
        p.deny = opt_str_vec(val, "deny", "env")?;
    }
    Ok(p)
}

fn parse_budgets(val: &JsonValue) -> Result<ResourceBudgets, PolicyError> {
    if !val.is_object() {
        return Err(PolicyError::new("budgets", "expected object"));
    }
    let mut b = ResourceBudgets::default();
    if let Some(v) = val.get("cpu_fuel") {
        b.cpu_fuel = v
            .as_u64()
            .ok_or_else(|| PolicyError::new("budgets.cpu_fuel", "expected u64"))?;
    }
    if let Some(v) = val.get("wall_timeout_ms") {
        b.wall_timeout_ms = v
            .as_u64()
            .ok_or_else(|| PolicyError::new("budgets.wall_timeout_ms", "expected u64"))?;
    }
    if let Some(v) = val.get("memory_mib") {
        b.memory_mib = v
            .as_u64()
            .ok_or_else(|| PolicyError::new("budgets.memory_mib", "expected u64"))?;
    }
    if let Some(v) = val.get("max_table_elements") {
        b.max_table_elements = v
            .as_u64()
            .ok_or_else(|| PolicyError::new("budgets.max_table_elements", "expected u32"))?
            as u32;
    }
    if let Some(v) = val.get("max_open_fds") {
        b.max_open_fds = v
            .as_u64()
            .ok_or_else(|| PolicyError::new("budgets.max_open_fds", "expected u32"))?
            as u32;
    }
    if let Some(v) = val.get("max_stdout_bytes") {
        b.max_stdout_bytes = v
            .as_u64()
            .ok_or_else(|| PolicyError::new("budgets.max_stdout_bytes", "expected u64"))?;
    }
    if let Some(v) = val.get("max_audit_entries") {
        b.max_audit_entries = v
            .as_u64()
            .ok_or_else(|| PolicyError::new("budgets.max_audit_entries", "expected usize"))?
            as usize;
    }
    Ok(b)
}

fn parse_tool_policy(val: &JsonValue) -> Result<ToolPolicy, PolicyError> {
    if !val.is_object() {
        return Err(PolicyError::new("tools", "expected object"));
    }
    let mut t = ToolPolicy::default();
    if let Some(dr) = val.get("default_role") {
        t.default_role = if dr.is_null() {
            None
        } else {
            Some(req_str(dr, "tools.default_role")?)
        };
    }
    if let Some(roles_val) = val.get("roles") {
        let map = roles_val
            .as_object()
            .ok_or_else(|| PolicyError::new("tools.roles", "expected object"))?;
        t.roles.clear();
        for (role_name, rule_val) in map {
            let ctx = format!("tools.roles.{}", role_name);
            let allow = opt_str_vec(rule_val, "allow", &ctx)?;
            let deny = opt_str_vec(rule_val, "deny", &ctx)?;
            t.roles
                .insert(role_name.clone(), RoleCapabilityRule { allow, deny });
        }
    }
    if val.get("privileged_tools").is_some() {
        t.privileged_tools = opt_str_vec(val, "privileged_tools", "tools")?;
    }
    if val.get("tainted_source_tools").is_some() {
        t.tainted_source_tools = opt_str_vec(val, "tainted_source_tools", "tools")?;
    }
    Ok(t)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_manifest() -> CapabilityManifest {
        CapabilityManifest::from_json_str(
            r#"{
                "schema_version": "1.0",
                "profile_name": "unit_test",
                "default_deny": true,
                "target_landlock_abi": 5,
                "fs": {
                    "allow": [
                        {"path": "/sandbox/data", "permissions": ["read"], "guest_path": "/data"},
                        {"path": "/sandbox/out", "permissions": ["read", "write", "create"]}
                    ],
                    "deny": [
                        {"path": "/sandbox/data/secrets", "permissions": []},
                        {"path": "/sandbox/out/locked.bin", "permissions": ["write"]}
                    ],
                    "reject_symlinks": true,
                    "known_symlink_aliases": {
                        "/sandbox/data/escape_link": "/etc/shadow"
                    },
                    "max_file_bytes": 4096
                },
                "net": {
                    "enabled": true,
                    "deny_private_ips": true,
                    "allow": [
                        {"host": "api.example", "ports": [443], "schemes": ["https"]},
                        {"host": "*.feeds.example", "ports": [443], "schemes": ["https"]}
                    ],
                    "deny": [
                        {"host": "blocked.feeds.example", "ports": [443], "schemes": ["https"]}
                    ]
                },
                "env": {
                    "inherit_host_env": false,
                    "allow": ["LOG_LEVEL", "APP_*"],
                    "deny": ["APP_SECRET", "*TOKEN*", "*KEY*"]
                },
                "budgets": {
                    "cpu_fuel": 500000,
                    "wall_timeout_ms": 2000,
                    "memory_mib": 64
                }
            }"#,
        )
        .unwrap()
    }

    #[test]
    fn blocks_path_traversal_null_bytes_and_boundary_confusion() {
        let m = sample_manifest();
        let d_dot = m.evaluate_fs(&FsRequest {
            perm: FsPerm::Read,
            path: "/sandbox/data/../out/file".into(),
            resolved_target: None,
            size_bytes: None,
        });
        assert!(!d_dot.allowed);
        assert_eq!(d_dot.reason_code, "fs_path_traversal");

        let d_enc = m.evaluate_fs(&FsRequest {
            perm: FsPerm::Read,
            path: "/sandbox/data/%2e%2e/etc/passwd".into(),
            resolved_target: None,
            size_bytes: None,
        });
        assert!(!d_enc.allowed);
        assert_eq!(d_enc.reason_code, "fs_encoded_traversal");

        let d_nul = m.evaluate_fs(&FsRequest {
            perm: FsPerm::Read,
            path: "/sandbox/data/ok.txt\0.jpg".into(),
            resolved_target: None,
            size_bytes: None,
        });
        assert!(!d_nul.allowed);
        assert_eq!(d_nul.reason_code, "fs_null_byte");

        let d_prefix = m.evaluate_fs(&FsRequest {
            perm: FsPerm::Read,
            path: "/sandbox/data-evil/secret.txt".into(),
            resolved_target: None,
            size_bytes: None,
        });
        assert!(!d_prefix.allowed);
        assert_eq!(d_prefix.reason_code, "fs_default_deny");
    }

    #[test]
    fn blocks_symlink_escape_markers_aliases_and_resolved_targets() {
        let m = sample_manifest();
        let d_alias = m.evaluate_fs(&FsRequest {
            perm: FsPerm::Read,
            path: "/sandbox/data/escape_link".into(),
            resolved_target: None,
            size_bytes: None,
        });
        assert!(!d_alias.allowed);
        assert_eq!(d_alias.reason_code, "fs_symlink_escape");

        let d_resolved = m.evaluate_fs(&FsRequest {
            perm: FsPerm::Read,
            path: "/sandbox/data/innocent.txt".into(),
            resolved_target: Some("/etc/passwd".into()),
            size_bytes: None,
        });
        assert!(!d_resolved.allowed);
        assert_eq!(d_resolved.reason_code, "fs_symlink_escape");

        let d_marker = m.evaluate_fs(&FsRequest {
            perm: FsPerm::Read,
            path: "/sandbox/data/link -> /etc/shadow".into(),
            resolved_target: None,
            size_bytes: None,
        });
        assert!(!d_marker.allowed);
        assert_eq!(d_marker.reason_code, "fs_symlink_escape_marker");
    }

    #[test]
    fn enforces_deny_wins_precedence_across_fs_net_and_env() {
        let m = sample_manifest();
        // Nested empty-permissions deny blocks everything inside /sandbox/data/secrets
        assert_eq!(
            m.evaluate_fs(&FsRequest {
                perm: FsPerm::Read,
                path: "/sandbox/data/secrets/key.pem".into(),
                resolved_target: None,
                size_bytes: None,
            })
            .reason_code,
            "fs_explicit_deny"
        );
        // Specific permission deny blocks write, leaves read allowed
        assert!(!m
            .evaluate_fs(&FsRequest {
                perm: FsPerm::Write,
                path: "/sandbox/out/locked.bin".into(),
                resolved_target: None,
                size_bytes: None,
            })
            .allowed);
        assert!(m
            .evaluate_fs(&FsRequest {
                perm: FsPerm::Read,
                path: "/sandbox/out/locked.bin".into(),
                resolved_target: None,
                size_bytes: None,
            })
            .allowed);
        // Network deny overrides wildcard allow
        assert!(m
            .evaluate_net(&NetRequest {
                scheme: "https".into(),
                host: "news.feeds.example".into(),
                port: 443,
                request_bytes: None,
            })
            .allowed);
        assert_eq!(
            m.evaluate_net(&NetRequest {
                scheme: "https".into(),
                host: "blocked.feeds.example".into(),
                port: 443,
                request_bytes: None,
            })
            .reason_code,
            "net_explicit_deny"
        );
        // Env deny overrides APP_* allow
        assert!(m.evaluate_env("APP_MODE").allowed);
        assert_eq!(m.evaluate_env("APP_SECRET").reason_code, "env_explicit_deny");
        assert_eq!(m.evaluate_env("GITHUB_TOKEN").reason_code, "env_explicit_deny");
    }

    #[test]
    fn blocks_ssrf_rfc1918_link_local_metadata_and_obfuscated_ips() {
        let m = sample_manifest();
        for bad in [
            "10.0.0.1",
            "172.16.5.9",
            "192.168.1.10",
            "127.0.0.1",
            "169.254.169.254",
            "100.64.0.10",
            "0.0.0.0",
            "localhost",
            "metadata.google.internal",
            "::1",
            "fe80::1",
            "fc00::1",
            "::ffff:169.254.169.254",
            "2130706433",
            "0x7f000001",
            "0177.0.0.1",
        ] {
            let d = m.evaluate_net(&NetRequest {
                scheme: "https".into(),
                host: bad.into(),
                port: 443,
                request_bytes: None,
            });
            assert!(!d.allowed, "expected SSRF deny for {}", bad);
            assert_eq!(d.reason_code, "net_ssrf_private_deny", "host={}", bad);
        }
    }

    #[test]
    fn enforces_resource_budgets_and_tighten_with() {
        let m = sample_manifest();
        assert!(m.evaluate_budget(100_000, 1_000, 32).allowed);
        assert_eq!(
            m.evaluate_budget(900_000, 1_000, 32).reason_code,
            "budget_cpu_fuel_exceeded"
        );
        assert_eq!(
            m.evaluate_budget(100_000, 5_000, 32).reason_code,
            "budget_wall_timeout_exceeded"
        );
        assert_eq!(
            m.evaluate_budget(100_000, 1_000, 128).reason_code,
            "budget_memory_exceeded"
        );

        let mut stricter = sample_manifest();
        stricter.budgets.memory_mib = 16;
        stricter.net.enabled = false;
        let merged = m.tighten_with(&stricter);
        assert_eq!(merged.budgets.memory_mib, 16);
        assert!(!merged.net.enabled);
    }
}
