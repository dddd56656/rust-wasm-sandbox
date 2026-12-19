//! Compilers translating a validated [`CapabilityManifest`] into:
//! 1. WASI Preview 2 (`wasi:filesystem` preopens + `wasi:http` egress + Wasmtime resource limits).
//! 2. Linux Landlock LSM (`AccessFs` ABI v1–v5 & `AccessNet` ABI v4–v5) JSON rule sets.
//!
//! Honest architectural notes emitted directly in compiled output:
//! - Both WASI preopens and Landlock LSM are positive allowlists; neither can natively encode
//!   a negative subtree deny nested strictly inside an allowed parent directory. When detected,
//!   the compiler emits an explicit warning rather than silently dropping the deny rule.
//! - Landlock ABI v4+ `AccessNet` filters TCP ports, not DNS hostnames, TLS SNI, or RFC1918 CIDRs.

use crate::json::JsonValue;
use crate::policy::{canonicalize_path, path_is_within, CapabilityManifest, FsPerm, PolicyError};
use std::collections::BTreeSet;

// ============================================================================
// WASI Preview 2 Compiler
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WasiPreopen {
    pub host_path: String,
    pub guest_path: String,
    pub dir_perms: Vec<String>,
    pub file_perms: Vec<String>,
    pub source_rule: String,
    pub exec_requested: bool,
}

impl WasiPreopen {
    pub fn to_json(&self) -> JsonValue {
        let mut obj = JsonValue::object();
        obj.insert("host_path", JsonValue::String(self.host_path.clone()));
        obj.insert("guest_path", JsonValue::String(self.guest_path.clone()));
        obj.insert("dir_perms", JsonValue::from_str_array(&self.dir_perms));
        obj.insert("file_perms", JsonValue::from_str_array(&self.file_perms));
        obj.insert("source_rule", JsonValue::String(self.source_rule.clone()));
        obj.insert("exec_requested", JsonValue::Bool(self.exec_requested));
        obj
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WasiPlan {
    pub profile_name: String,
    pub wasi_version: String,
    pub preopens: Vec<WasiPreopen>,
    pub dropped_shadowed_rules: Vec<String>,
    pub http_enabled: bool,
    pub allowed_origins: Vec<String>,
    pub denied_hosts: Vec<String>,
    pub deny_private_ips: bool,
    pub env_allow: Vec<String>,
    pub env_deny: Vec<String>,
    pub inherit_host_env: bool,
    pub cpu_fuel: u64,
    pub wall_timeout_ms: u64,
    pub memory_mib: u64,
    pub max_memory_bytes: u64,
    pub max_table_elements: u32,
    pub max_open_fds: u32,
    pub max_stdout_bytes: u64,
    pub reject_symlinks: bool,
    pub warnings: Vec<String>,
}

impl WasiPlan {
    pub fn to_json(&self) -> JsonValue {
        let mut obj = JsonValue::object();
        obj.insert("compiler", JsonValue::String("policy-to-wasi".to_string()));
        obj.insert("profile_name", JsonValue::String(self.profile_name.clone()));
        obj.insert("wasi_version", JsonValue::String(self.wasi_version.clone()));
        obj.insert(
            "reference_runtime",
            JsonValue::String("https://github.com/bytecodealliance/wasmtime".to_string()),
        );

        let mut pre = JsonValue::array();
        for p in &self.preopens {
            pre.push(p.to_json());
        }
        let mut fs = JsonValue::object();
        fs.insert("interface", JsonValue::String("wasi:filesystem/types@0.2".to_string()));
        fs.insert("preopens", pre);
        fs.insert("reject_symlinks", JsonValue::Bool(self.reject_symlinks));
        fs.insert(
            "dropped_shadowed_rules",
            JsonValue::from_str_array(&self.dropped_shadowed_rules),
        );
        obj.insert("wasi_filesystem", fs);

        let mut http = JsonValue::object();
        http.insert("interface", JsonValue::String("wasi:http/outgoing-handler@0.2".to_string()));
        http.insert("enabled", JsonValue::Bool(self.http_enabled));
        http.insert(
            "mode",
            JsonValue::String(if self.http_enabled { "allowlist" } else { "airgap" }.to_string()),
        );
        http.insert("allowed_origins", JsonValue::from_str_array(&self.allowed_origins));
        http.insert("denied_hosts", JsonValue::from_str_array(&self.denied_hosts));
        http.insert("deny_private_ips", JsonValue::Bool(self.deny_private_ips));
        obj.insert("wasi_http_egress", http);

        let mut env = JsonValue::object();
        env.insert("interface", JsonValue::String("wasi:cli/environment@0.2".to_string()));
        env.insert("inherit_host_env", JsonValue::Bool(self.inherit_host_env));
        env.insert("allow_patterns", JsonValue::from_str_array(&self.env_allow));
        env.insert("deny_patterns", JsonValue::from_str_array(&self.env_deny));
        obj.insert("wasi_environment", env);

        let mut lim = JsonValue::object();
        lim.insert("consume_fuel", JsonValue::Bool(true));
        lim.insert("cpu_fuel", JsonValue::Number(self.cpu_fuel as f64));
        lim.insert("epoch_interruption", JsonValue::Bool(true));
        lim.insert("wall_timeout_ms", JsonValue::Number(self.wall_timeout_ms as f64));
        lim.insert("memory_mib", JsonValue::Number(self.memory_mib as f64));
        lim.insert("max_memory_bytes", JsonValue::Number(self.max_memory_bytes as f64));
        lim.insert(
            "max_table_elements",
            JsonValue::Number(self.max_table_elements as f64),
        );
        lim.insert("max_open_fds", JsonValue::Number(self.max_open_fds as f64));
        lim.insert("max_stdout_bytes", JsonValue::Number(self.max_stdout_bytes as f64));
        lim.insert("max_instances", JsonValue::Number(1.0));
        obj.insert("wasmtime_limits", lim);

        obj.insert("warnings", JsonValue::from_str_array(&self.warnings));
        obj
    }
}

/// Compile a [`CapabilityManifest`] into a WASI Preview 2 + Wasmtime enforcement plan.
pub fn compile_wasi(manifest: &CapabilityManifest) -> Result<WasiPlan, PolicyError> {
    let report = manifest.validate();
    if !report.valid {
        return Err(PolicyError::new(
            "manifest",
            format!("cannot compile invalid manifest: {}", report.errors.join("; ")),
        ));
    }

    let mut preopens = Vec::new();
    let mut dropped_shadowed_rules = Vec::new();
    let mut warnings = Vec::new();

    for rule in &manifest.fs.allow {
        let host_norm = canonicalize_path(&rule.path).normalized;
        let effective = subtract_covering_denies(&host_norm, &rule.permissions, manifest);

        if effective.is_empty() {
            dropped_shadowed_rules.push(host_norm.clone());
            warnings.push(format!(
                "fs.allow '{}' fully shadowed by deny-wins rule; omitted from WASI preopens",
                host_norm
            ));
            continue;
        }

        // Warn about strictly nested denies under this allow root
        for deny in &manifest.fs.deny {
            let d_norm = canonicalize_path(&deny.path).normalized;
            if path_is_within(&d_norm, &host_norm) && d_norm != host_norm {
                warnings.push(format!(
                    "nested deny '{}' inside WASI preopen '{}' requires host-side VFS filter or split preopens",
                    d_norm, host_norm
                ));
            }
        }

        let guest_path = rule
            .guest_path
            .as_deref()
            .map(|g| canonicalize_path(g).normalized)
            .unwrap_or_else(|| host_norm.clone());

        let mut dir_perms = Vec::new();
        let mut file_perms = Vec::new();
        if effective.contains(&FsPerm::Read) {
            dir_perms.push("READ".to_string());
            file_perms.push("READ".to_string());
        }
        if effective.contains(&FsPerm::Write)
            || effective.contains(&FsPerm::Create)
            || effective.contains(&FsPerm::Delete)
        {
            dir_perms.push("MUTATE".to_string());
        }
        if effective.contains(&FsPerm::Write) || effective.contains(&FsPerm::Create) {
            file_perms.push("WRITE".to_string());
        }
        let exec_requested = effective.contains(&FsPerm::Exec);
        if exec_requested {
            warnings.push(format!(
                "fs.allow '{}' requests Exec, which has no native WASI preopen flag; enforce via host policy",
                host_norm
            ));
        }

        preopens.push(WasiPreopen {
            host_path: host_norm,
            guest_path,
            dir_perms,
            file_perms,
            source_rule: format!("fs.allow:{}", rule.path),
            exec_requested,
        });
    }

    let mut allowed_origins = Vec::new();
    if manifest.net.enabled {
        for r in &manifest.net.allow {
            let schemes = if r.schemes.is_empty() {
                vec!["https".to_string()]
            } else {
                r.schemes.clone()
            };
            for s in &schemes {
                for &p in &r.ports {
                    allowed_origins.push(format!("{}://{}:{}", s.to_ascii_lowercase(), r.host, p));
                }
            }
        }
    }
    let denied_hosts: Vec<String> = manifest
        .net
        .deny
        .iter()
        .map(|r| {
            if r.ports.is_empty() {
                r.host.clone()
            } else {
                let ps: Vec<String> = r.ports.iter().map(|p| p.to_string()).collect();
                format!("{}:[{}]", r.host, ps.join(","))
            }
        })
        .collect();

    if manifest.net.enabled && !allowed_origins.is_empty() {
        warnings.push(
            "wasi:http/outgoing-handler requires a custom host proxy to enforce DNS rebinding & RFC1918 SSRF denial"
                .to_string(),
        );
    }

    let max_memory_bytes = manifest
        .budgets
        .memory_mib
        .saturating_mul(1024)
        .saturating_mul(1024);

    Ok(WasiPlan {
        profile_name: manifest.profile_name.clone(),
        wasi_version: "0.2".to_string(),
        preopens,
        dropped_shadowed_rules,
        http_enabled: manifest.net.enabled,
        allowed_origins,
        denied_hosts,
        deny_private_ips: manifest.net.deny_private_ips,
        env_allow: manifest.env.allow.clone(),
        env_deny: manifest.env.deny.clone(),
        inherit_host_env: manifest.env.inherit_host_env,
        cpu_fuel: manifest.budgets.cpu_fuel,
        wall_timeout_ms: manifest.budgets.wall_timeout_ms,
        memory_mib: manifest.budgets.memory_mib,
        max_memory_bytes,
        max_table_elements: manifest.budgets.max_table_elements,
        max_open_fds: manifest.budgets.max_open_fds,
        max_stdout_bytes: manifest.budgets.max_stdout_bytes,
        reject_symlinks: manifest.fs.reject_symlinks,
        warnings,
    })
}

// ============================================================================
// Linux Landlock LSM Compiler (ABI v1–v5)
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LandlockPathRule {
    pub path: String,
    pub access_fs: Vec<String>,
    pub source_rule: String,
}

impl LandlockPathRule {
    pub fn to_json(&self) -> JsonValue {
        let mut obj = JsonValue::object();
        obj.insert("path", JsonValue::String(self.path.clone()));
        obj.insert("access_fs", JsonValue::from_str_array(&self.access_fs));
        obj.insert("source_rule", JsonValue::String(self.source_rule.clone()));
        obj
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LandlockNetRule {
    pub port: u16,
    pub access_net: Vec<String>,
    pub host_constraint_note: String,
}

impl LandlockNetRule {
    pub fn to_json(&self) -> JsonValue {
        let mut obj = JsonValue::object();
        obj.insert("port", JsonValue::Number(self.port as f64));
        obj.insert("access_net", JsonValue::from_str_array(&self.access_net));
        obj.insert(
            "host_constraint_note",
            JsonValue::String(self.host_constraint_note.clone()),
        );
        obj
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LandlockPlan {
    pub profile_name: String,
    pub abi_version: u8,
    pub compat_level: String,
    pub handled_access_fs: Vec<String>,
    pub handled_access_net: Vec<String>,
    pub path_rules: Vec<LandlockPathRule>,
    pub net_rules: Vec<LandlockNetRule>,
    pub dropped_shadowed_rules: Vec<String>,
    pub compat_notes: Vec<String>,
    pub warnings: Vec<String>,
}

impl LandlockPlan {
    pub fn to_json(&self) -> JsonValue {
        let mut obj = JsonValue::object();
        obj.insert("compiler", JsonValue::String("policy-to-landlock".to_string()));
        obj.insert("profile_name", JsonValue::String(self.profile_name.clone()));
        obj.insert(
            "reference_crate",
            JsonValue::String("https://github.com/landlock-lsm/rust-landlock".to_string()),
        );
        obj.insert("abi_version", JsonValue::Number(self.abi_version as f64));
        obj.insert("compat_level", JsonValue::String(self.compat_level.clone()));
        obj.insert(
            "handled_access_fs",
            JsonValue::from_str_array(&self.handled_access_fs),
        );
        obj.insert(
            "handled_access_net",
            JsonValue::from_str_array(&self.handled_access_net),
        );

        let mut pr = JsonValue::array();
        for r in &self.path_rules {
            pr.push(r.to_json());
        }
        obj.insert("path_rules", pr);

        let mut nr = JsonValue::array();
        for r in &self.net_rules {
            nr.push(r.to_json());
        }
        obj.insert("net_rules", nr);

        obj.insert(
            "dropped_shadowed_rules",
            JsonValue::from_str_array(&self.dropped_shadowed_rules),
        );
        obj.insert("compat_notes", JsonValue::from_str_array(&self.compat_notes));
        obj.insert("warnings", JsonValue::from_str_array(&self.warnings));
        obj
    }
}

/// Return full `AccessFs` flag set supported by Landlock ABI `1..=5`.
pub fn handled_access_fs_for_abi(abi: u8) -> Vec<String> {
    let mut flags = vec![
        "Execute",
        "WriteFile",
        "ReadFile",
        "ReadDir",
        "RemoveDir",
        "RemoveFile",
        "MakeChar",
        "MakeDir",
        "MakeReg",
        "MakeSock",
        "MakeFifo",
        "MakeBlock",
        "MakeSym",
    ];
    if abi >= 2 {
        flags.push("Refer");
    }
    if abi >= 3 {
        flags.push("Truncate");
    }
    if abi >= 5 {
        flags.push("IoctlDev");
    }
    flags.into_iter().map(|s| s.to_string()).collect()
}

/// Return full `AccessNet` flag set supported by Landlock ABI `1..=5`.
pub fn handled_access_net_for_abi(abi: u8) -> Vec<String> {
    if abi >= 4 {
        vec!["BindTcp".to_string(), "ConnectTcp".to_string()]
    } else {
        Vec::new()
    }
}

/// Compile a [`CapabilityManifest`] into a Landlock ABI v1–v5 rule plan.
pub fn compile_landlock(
    manifest: &CapabilityManifest,
    abi_version: u8,
) -> Result<LandlockPlan, PolicyError> {
    if !(1..=5).contains(&abi_version) {
        return Err(PolicyError::new(
            "abi_version",
            format!("Landlock ABI {} unsupported (expected 1..=5)", abi_version),
        ));
    }
    let report = manifest.validate();
    if !report.valid {
        return Err(PolicyError::new(
            "manifest",
            format!("cannot compile invalid manifest: {}", report.errors.join("; ")),
        ));
    }

    let handled_access_fs = handled_access_fs_for_abi(abi_version);
    let handled_access_net = handled_access_net_for_abi(abi_version);

    let mut path_rules = Vec::new();
    let mut dropped_shadowed_rules = Vec::new();
    let mut warnings = Vec::new();
    let mut compat_notes = Vec::new();

    if abi_version < 2 {
        compat_notes.push("ABI v1 lacks Refer (cross-directory rename/link control)".to_string());
    }
    if abi_version < 3 {
        compat_notes.push("ABI v1/v2 lacks Truncate (file truncation control)".to_string());
    }
    if abi_version < 4 {
        compat_notes.push(
            "ABI v1-v3 lacks AccessNet TCP port filtering; pair with netns/seccomp/proxy".to_string(),
        );
    } else {
        compat_notes.push(
            "ABI v4+ AccessNet constrains TCP ports only; DNS/SNI/RFC1918 SSRF rules require user-space proxy"
                .to_string(),
        );
    }
    if abi_version < 5 {
        compat_notes.push("ABI v1-v4 lacks IoctlDev device ioctl restriction".to_string());
    }

    for rule in &manifest.fs.allow {
        let host_norm = canonicalize_path(&rule.path).normalized;
        let effective = subtract_covering_denies(&host_norm, &rule.permissions, manifest);

        if effective.is_empty() {
            dropped_shadowed_rules.push(host_norm.clone());
            warnings.push(format!(
                "fs.allow '{}' fully shadowed by deny-wins rule; omitted from Landlock ruleset",
                host_norm
            ));
            continue;
        }

        for deny in &manifest.fs.deny {
            let d_norm = canonicalize_path(&deny.path).normalized;
            if path_is_within(&d_norm, &host_norm) && d_norm != host_norm {
                warnings.push(format!(
                    "nested deny '{}' inside Landlock allow '{}' cannot be expressed as a negative rule; split directories or enforce in host wrapper",
                    d_norm, host_norm
                ));
            }
        }

        let access_fs = map_fs_perms_to_landlock(&effective, abi_version);
        path_rules.push(LandlockPathRule {
            path: host_norm,
            access_fs,
            source_rule: format!("fs.allow:{}", rule.path),
        });
    }

    let mut net_rules = Vec::new();
    if abi_version >= 4 && manifest.net.enabled {
        let mut seen_ports: BTreeSet<u16> = BTreeSet::new();
        for nr in &manifest.net.allow {
            for &port in &nr.ports {
                if seen_ports.insert(port) {
                    net_rules.push(LandlockNetRule {
                        port,
                        access_net: vec!["ConnectTcp".to_string()],
                        host_constraint_note: format!(
                            "host allowlist '{}' (deny_private_ips={}) must be enforced by proxy",
                            nr.host, manifest.net.deny_private_ips
                        ),
                    });
                }
            }
        }
    } else if abi_version >= 4 && !manifest.net.enabled {
        compat_notes.push(
            "Air-gap mode: handled_access_net includes BindTcp+ConnectTcp with zero net_rules (all TCP denied)"
                .to_string(),
        );
    }

    Ok(LandlockPlan {
        profile_name: manifest.profile_name.clone(),
        abi_version,
        compat_level: "BestEffort".to_string(),
        handled_access_fs,
        handled_access_net,
        path_rules,
        net_rules,
        dropped_shadowed_rules,
        compat_notes,
        warnings,
    })
}

fn subtract_covering_denies(
    allow_norm: &str,
    perms: &BTreeSet<FsPerm>,
    manifest: &CapabilityManifest,
) -> BTreeSet<FsPerm> {
    let mut effective = perms.clone();
    for deny in &manifest.fs.deny {
        let d_norm = canonicalize_path(&deny.path).normalized;
        // Only deny rules equal to or strictly above allow_norm cover the entire allow root.
        if path_is_within(allow_norm, &d_norm) {
            if deny.permissions.is_empty() {
                effective.clear();
                break;
            }
            for dp in &deny.permissions {
                effective.remove(dp);
            }
        }
    }
    effective
}

fn map_fs_perms_to_landlock(perms: &BTreeSet<FsPerm>, abi: u8) -> Vec<String> {
    let mut flags: BTreeSet<&'static str> = BTreeSet::new();
    if perms.contains(&FsPerm::Read) {
        flags.insert("ReadFile");
        flags.insert("ReadDir");
    }
    if perms.contains(&FsPerm::Write) {
        flags.insert("WriteFile");
        if abi >= 3 {
            flags.insert("Truncate");
        }
    }
    if perms.contains(&FsPerm::Create) {
        flags.insert("MakeReg");
        flags.insert("MakeDir");
        flags.insert("WriteFile");
        if abi >= 3 {
            flags.insert("Truncate");
        }
    }
    if perms.contains(&FsPerm::Delete) {
        flags.insert("RemoveFile");
        flags.insert("RemoveDir");
    }
    if perms.contains(&FsPerm::Exec) {
        flags.insert("Execute");
    }
    flags.into_iter().map(|s| s.to_string()).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_manifest() -> CapabilityManifest {
        CapabilityManifest::from_json_str(
            r#"{
                "schema_version": "1.0",
                "profile_name": "compiler_test",
                "default_deny": true,
                "target_landlock_abi": 5,
                "fs": {
                    "allow": [
                        {"path": "/opt/corpus", "permissions": ["read"], "guest_path": "/corpus"},
                        {"path": "/opt/blocked", "permissions": ["read", "write"]},
                        {"path": "/opt/rw", "permissions": ["read", "write", "create", "delete"]}
                    ],
                    "deny": [
                        {"path": "/opt/blocked", "permissions": []},
                        {"path": "/opt/rw", "permissions": ["delete"]},
                        {"path": "/opt/corpus/private", "permissions": []}
                    ]
                },
                "net": {
                    "enabled": true,
                    "deny_private_ips": true,
                    "allow": [{"host": "api.example", "ports": [443], "schemes": ["https"]}],
                    "deny": [{"host": "evil.example", "ports": [443], "schemes": ["https"]}]
                },
                "budgets": {"cpu_fuel": 2000000, "wall_timeout_ms": 3000, "memory_mib": 128}
            }"#,
        )
        .unwrap()
    }

    #[test]
    fn compiles_wasi_dropping_shadowed_and_warning_nested_deny() {
        let plan = compile_wasi(&test_manifest()).unwrap();
        assert_eq!(plan.wasi_version, "0.2");
        assert_eq!(plan.dropped_shadowed_rules, vec!["/opt/blocked".to_string()]);
        assert_eq!(plan.preopens.len(), 2);
        assert_eq!(plan.preopens[0].guest_path, "/corpus");
        assert_eq!(plan.max_memory_bytes, 128 * 1024 * 1024);
        assert!(plan.warnings.iter().any(|w| w.contains("nested deny")));
    }

    #[test]
    fn compiles_landlock_abi_v1_through_v5_accurately() {
        let m = test_manifest();
        let v1 = compile_landlock(&m, 1).unwrap();
        assert!(!v1.handled_access_fs.iter().any(|f| f == "Refer"));
        assert!(!v1.handled_access_fs.iter().any(|f| f == "Truncate"));
        assert!(!v1.handled_access_fs.iter().any(|f| f == "IoctlDev"));
        assert!(v1.handled_access_net.is_empty());
        assert!(v1.net_rules.is_empty());

        let v3 = compile_landlock(&m, 3).unwrap();
        assert!(v3.handled_access_fs.iter().any(|f| f == "Refer"));
        assert!(v3.handled_access_fs.iter().any(|f| f == "Truncate"));
        assert!(!v3.handled_access_fs.iter().any(|f| f == "IoctlDev"));
        assert!(v3.handled_access_net.is_empty());

        let v5 = compile_landlock(&m, 5).unwrap();
        assert!(v5.handled_access_fs.iter().any(|f| f == "IoctlDev"));
        assert_eq!(v5.handled_access_net, vec!["BindTcp", "ConnectTcp"]);
        assert_eq!(v5.net_rules.len(), 1);
        assert_eq!(v5.net_rules[0].port, 443);
        assert_eq!(v5.dropped_shadowed_rules, vec!["/opt/blocked".to_string()]);
        // Verify delete permission was subtracted from /opt/rw
        let rw_rule = v5.path_rules.iter().find(|r| r.path == "/opt/rw").unwrap();
        assert!(!rw_rule.access_fs.iter().any(|f| f == "RemoveFile"));
        assert!(rw_rule.access_fs.iter().any(|f| f == "Truncate"));
        assert!(rw_rule.access_fs.iter().any(|f| f == "ReadFile"));
    }

    #[test]
    fn rejects_invalid_landlock_abi() {
        let m = test_manifest();
        assert!(compile_landlock(&m, 0).is_err());
        assert!(compile_landlock(&m, 6).is_err());
    }
}
