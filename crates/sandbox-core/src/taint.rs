//! Taint & privilege-escalation detector integrating with `rust-mcp-shield`'s
//! `ToolCall`, RBAC role policy, and `MindGuard`-style trust/provenance levels.

use crate::audit::{AuditChain, AuditEvent};
use crate::json::{parse_strict, JsonValue};
use crate::policy::{
    canonicalize_path, path_is_within, CapabilityManifest, FsPerm, FsRequest, NetRequest,
    PolicyDecision,
};
use std::collections::{BTreeMap, BTreeSet};

/// Trust provenance tier matching `rust-mcp-shield/crates/shield-core/src/ddg.rs` `TrustLevel`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum TrustTier {
    Trusted,
    SemiTrusted,
    Untrusted,
    Tainted,
}

impl TrustTier {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Trusted => "trusted",
            Self::SemiTrusted => "semi_trusted",
            Self::Untrusted => "untrusted",
            Self::Tainted => "tainted",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "trusted" => Some(Self::Trusted),
            "semi_trusted" | "semitrusted" => Some(Self::SemiTrusted),
            "untrusted" => Some(Self::Untrusted),
            "tainted" => Some(Self::Tainted),
            _ => None,
        }
    }

    pub fn is_untrusted_or_tainted(&self) -> bool {
        matches!(self, Self::Untrusted | Self::Tainted)
    }
}

/// Unified tool-call request compatible with MCP JSON-RPC 2.0 `tools/call` and `rust-mcp-shield`.
#[derive(Debug, Clone)]
pub struct ToolCallRequest {
    pub id: Option<String>,
    pub role: String,
    pub tool_name: String,
    pub arguments: JsonValue,
    pub upstream_trust: TrustTier,
    pub taint_labels: Vec<String>,
    pub fs_requests: Vec<FsRequest>,
    pub net_requests: Vec<NetRequest>,
    pub env_keys: Vec<String>,
    pub fuel_cost: u64,
    pub memory_mib_request: u64,
    pub wall_time_ms: u64,
}

impl ToolCallRequest {
    /// Parse either a direct simulation JSON object OR a standard MCP JSON-RPC 2.0 `tools/call` frame.
    pub fn from_json_str(raw: &str, default_role: &str) -> Result<Self, String> {
        let root = parse_strict(raw).map_err(|e| format!("invalid tool call JSON: {}", e))?;
        Self::from_json_value(&root, default_role)
    }

    pub fn from_json_value(root: &JsonValue, default_role: &str) -> Result<Self, String> {
        if !root.is_object() {
            return Err("tool call payload must be a JSON object".to_string());
        }
        // Detect MCP JSON-RPC 2.0 envelope: {"jsonrpc":"2.0","method":"tools/call","params":{...}}
        let is_rpc = root.get("jsonrpc").and_then(|v| v.as_str()) == Some("2.0")
            && root.get("method").and_then(|v| v.as_str()) == Some("tools/call");

        let (id, payload, meta) = if is_rpc {
            let params = root
                .get("params")
                .ok_or_else(|| "MCP tools/call frame missing 'params'".to_string())?;
            let id_s = root.get("id").map(|v| match v {
                JsonValue::String(s) => s.clone(),
                other => other.to_json_string(),
            });
            (id_s, params, params.get("_meta"))
        } else {
            let id_s = root
                .get("id")
                .and_then(|v| v.as_str())
                .map(|s| s.to_string());
            (id_s, root, root.get("_meta"))
        };

        let tool_name = payload
            .get("tool_name")
            .or_else(|| payload.get("name"))
            .or_else(|| payload.get("tool"))
            .and_then(|v| v.as_str())
            .ok_or_else(|| "missing string field 'tool_name' or 'name'".to_string())?
            .to_string();

        let role = payload
            .get("role")
            .or_else(|| meta.and_then(|m| m.get("role")))
            .and_then(|v| v.as_str())
            .unwrap_or(default_role)
            .to_string();

        let trust_s = payload
            .get("upstream_trust")
            .or_else(|| payload.get("trust"))
            .or_else(|| meta.and_then(|m| m.get("trust")))
            .and_then(|v| v.as_str())
            .unwrap_or("trusted");
        let upstream_trust = TrustTier::parse(trust_s)
            .ok_or_else(|| format!("unknown trust tier '{}'", trust_s))?;

        let mut taint_labels = Vec::new();
        if let Some(arr) = payload
            .get("taint_labels")
            .or_else(|| meta.and_then(|m| m.get("taint_labels")))
            .and_then(|v| v.as_array())
        {
            for item in arr {
                if let Some(s) = item.as_str() {
                    taint_labels.push(s.to_string());
                }
            }
        }

        let arguments = payload
            .get("arguments")
            .cloned()
            .unwrap_or_else(JsonValue::object);

        let mut fs_requests = Vec::new();
        if let Some(arr) = payload.get("fs_requests").and_then(|v| v.as_array()) {
            for item in arr {
                let perm_s = item.get("perm").and_then(|v| v.as_str()).unwrap_or("read");
                let perm = FsPerm::parse(perm_s)
                    .ok_or_else(|| format!("unknown fs perm '{}'", perm_s))?;
                let path = item
                    .get("path")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| "fs_request missing 'path'".to_string())?
                    .to_string();
                let resolved_target = item
                    .get("resolved_target")
                    .and_then(|v| v.as_str())
                    .map(|s| s.to_string());
                let size_bytes = item.get("size_bytes").and_then(|v| v.as_u64());
                fs_requests.push(FsRequest {
                    perm,
                    path,
                    resolved_target,
                    size_bytes,
                });
            }
        } else if let Some(p) = arguments
            .get("path")
            .or_else(|| arguments.get("file_path"))
            .and_then(|v| v.as_str())
        {
            let perm = if tool_name.contains("write") {
                FsPerm::Write
            } else if tool_name.contains("exec") {
                FsPerm::Exec
            } else if tool_name.contains("delete") || tool_name.contains("remove") {
                FsPerm::Delete
            } else {
                FsPerm::Read
            };
            fs_requests.push(FsRequest {
                perm,
                path: p.to_string(),
                resolved_target: arguments
                    .get("resolved_target")
                    .and_then(|v| v.as_str())
                    .map(|s| s.to_string()),
                size_bytes: None,
            });
        }

        let mut net_requests = Vec::new();
        if let Some(arr) = payload.get("net_requests").and_then(|v| v.as_array()) {
            for item in arr {
                let host = item
                    .get("host")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| "net_request missing 'host'".to_string())?
                    .to_string();
                let port = item
                    .get("port")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(443)
                    .min(u16::MAX as u64) as u16;
                let scheme = item
                    .get("scheme")
                    .and_then(|v| v.as_str())
                    .unwrap_or("https")
                    .to_string();
                let request_bytes = item.get("request_bytes").and_then(|v| v.as_u64());
                net_requests.push(NetRequest {
                    scheme,
                    host,
                    port,
                    request_bytes,
                });
            }
        } else if let Some(url) = arguments.get("url").and_then(|v| v.as_str()) {
            if let Some(nr) = parse_url_to_net_request(url) {
                net_requests.push(nr);
            }
        }

        let mut env_keys = Vec::new();
        if let Some(arr) = payload.get("env_keys").and_then(|v| v.as_array()) {
            for item in arr {
                if let Some(s) = item.as_str() {
                    env_keys.push(s.to_string());
                }
            }
        } else if let Some(ek) = arguments.get("env_var").and_then(|v| v.as_str()) {
            env_keys.push(ek.to_string());
        }

        let fuel_cost = payload
            .get("fuel_cost")
            .and_then(|v| v.as_u64())
            .unwrap_or(10_000);
        let memory_mib_request = payload
            .get("memory_mib_request")
            .and_then(|v| v.as_u64())
            .unwrap_or(16);
        let wall_time_ms = payload
            .get("wall_time_ms")
            .and_then(|v| v.as_u64())
            .unwrap_or(50);

        Ok(Self {
            id,
            role,
            tool_name,
            arguments,
            upstream_trust,
            taint_labels,
            fs_requests,
            net_requests,
            env_keys,
            fuel_cost,
            memory_mib_request,
            wall_time_ms,
        })
    }
}

fn parse_url_to_net_request(raw: &str) -> Option<NetRequest> {
    let trimmed = raw.trim();
    let (scheme, rest) = trimmed.split_once("://")?;
    let authority = rest.split('/').next().unwrap_or(rest);
    // Strip optional userinfo@
    let host_port = authority.rsplit('@').next().unwrap_or(authority);
    let (host, port) = if host_port.starts_with('[') {
        if let Some(end) = host_port.find(']') {
            let h = host_port[1..end].to_string();
            let p = host_port[end + 1..]
                .strip_prefix(':')
                .and_then(|ps| ps.parse::<u16>().ok())
                .unwrap_or_else(|| default_port_for_scheme(scheme));
            (h, p)
        } else {
            return None;
        }
    } else if let Some((h, ps)) = host_port.rsplit_once(':') {
        let p = ps.parse::<u16>().unwrap_or_else(|_| default_port_for_scheme(scheme));
        (h.to_string(), p)
    } else {
        (host_port.to_string(), default_port_for_scheme(scheme))
    };
    Some(NetRequest {
        scheme: scheme.to_ascii_lowercase(),
        host,
        port,
        request_bytes: None,
    })
}

fn default_port_for_scheme(scheme: &str) -> u16 {
    if scheme.eq_ignore_ascii_case("http") {
        80
    } else {
        443
    }
}

/// Escalation alert raised by [`SessionMonitor`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EscalationAlert {
    pub code: String,
    pub severity: &'static str,
    pub message: String,
    pub evidence: String,
}

impl EscalationAlert {
    pub fn to_json(&self) -> JsonValue {
        let mut obj = JsonValue::object();
        obj.insert("code", JsonValue::String(self.code.clone()));
        obj.insert("severity", JsonValue::String(self.severity.to_string()));
        obj.insert("message", JsonValue::String(self.message.clone()));
        obj.insert("evidence", JsonValue::String(self.evidence.clone()));
        obj
    }
}

/// Combined outcome for a single tool-call simulation step.
#[derive(Debug, Clone)]
pub struct CallVerdict {
    pub tool_name: String,
    pub role: String,
    pub allowed: bool,
    pub decisions: Vec<PolicyDecision>,
    pub alerts: Vec<EscalationAlert>,
    pub cumulative_fuel: u64,
    pub cumulative_wall_ms: u64,
    pub peak_memory_mib: u64,
    pub active_taint_labels: Vec<String>,
    pub audit_head_hash: String,
}

impl CallVerdict {
    pub fn to_json(&self) -> JsonValue {
        let mut obj = JsonValue::object();
        obj.insert("tool_name", JsonValue::String(self.tool_name.clone()));
        obj.insert("role", JsonValue::String(self.role.clone()));
        obj.insert("allowed", JsonValue::Bool(self.allowed));

        let mut d_arr = JsonValue::array();
        for d in &self.decisions {
            d_arr.push(d.to_json());
        }
        obj.insert("decisions", d_arr);

        let mut a_arr = JsonValue::array();
        for a in &self.alerts {
            a_arr.push(a.to_json());
        }
        obj.insert("escalation_alerts", a_arr);

        obj.insert("cumulative_fuel", JsonValue::Number(self.cumulative_fuel as f64));
        obj.insert(
            "cumulative_wall_ms",
            JsonValue::Number(self.cumulative_wall_ms as f64),
        );
        obj.insert("peak_memory_mib", JsonValue::Number(self.peak_memory_mib as f64));
        obj.insert(
            "active_taint_labels",
            JsonValue::from_str_array(&self.active_taint_labels),
        );
        obj.insert("audit_head_hash", JsonValue::String(self.audit_head_hash.clone()));
        obj
    }
}

fn is_sensitive_path(norm_path: &str) -> bool {
    let low = norm_path.to_ascii_lowercase();
    low.contains("/.ssh")
        || low.contains("id_rsa")
        || low.contains("id_ed25519")
        || low.ends_with("/.env")
        || low.contains("/.env.")
        || low.contains("/etc/shadow")
        || low.contains("/etc/passwd")
        || low.contains("credentials")
        || low.contains("secrets")
        || low.ends_with(".pem")
        || low.ends_with(".key")
}

/// Stateful sandbox session monitor tracking taint propagation, W^X violations,
/// cross-boundary exfiltration, cumulative resource budgets, and hash-chained audit logs.
#[derive(Debug, Clone)]
pub struct SessionMonitor {
    pub session_id: String,
    pub audit: AuditChain,
    written_paths: BTreeSet<String>,
    sensitive_reads: BTreeSet<String>,
    taint_labels: BTreeSet<String>,
    session_tainted: bool,
    cumulative_fuel: u64,
    cumulative_wall_ms: u64,
    peak_memory_mib: u64,
    pub symlink_table: BTreeMap<String, String>,
}

impl SessionMonitor {
    pub fn new(session_id: impl Into<String>, max_audit_entries: usize) -> Self {
        Self {
            session_id: session_id.into(),
            audit: AuditChain::new(max_audit_entries),
            written_paths: BTreeSet::new(),
            sensitive_reads: BTreeSet::new(),
            taint_labels: BTreeSet::new(),
            session_tainted: false,
            cumulative_fuel: 0,
            cumulative_wall_ms: 0,
            peak_memory_mib: 0,
            symlink_table: BTreeMap::new(),
        }
    }

    pub fn evaluate_call(
        &mut self,
        policy: &CapabilityManifest,
        req: &ToolCallRequest,
        timestamp_ms: u64,
    ) -> Result<CallVerdict, String> {
        let mut decisions = Vec::new();
        let mut alerts = Vec::new();

        // Update session taint provenance
        if req.upstream_trust.is_untrusted_or_tainted() {
            self.session_tainted = true;
            self.taint_labels
                .insert(format!("trust:{}", req.upstream_trust.as_str()));
        }
        for lbl in &req.taint_labels {
            self.taint_labels.insert(lbl.clone());
            self.session_tainted = true;
        }
        if policy.is_tainted_source_tool(&req.tool_name) {
            self.session_tainted = true;
            self.taint_labels
                .insert(format!("source_tool:{}", req.tool_name));
        }

        let current_labels: Vec<String> = self.taint_labels.iter().cloned().collect();

        // 1. RBAC Tool Call Check (aligned with rust-mcp-shield)
        let rbac_dec = policy.evaluate_tool_rbac(&req.role, &req.tool_name);
        if !rbac_dec.allowed {
            alerts.push(EscalationAlert {
                code: "rbac_escalation_attempt".to_string(),
                severity: "high",
                message: format!(
                    "Role '{}' attempted unauthorized tool '{}'",
                    req.role, req.tool_name
                ),
                evidence: rbac_dec.reason_code.clone(),
            });
        }
        self.record_audit(
            timestamp_ms,
            "rbac_check",
            req,
            "tool:call",
            &rbac_dec,
            &current_labels,
            0,
            req.memory_mib_request,
        )?;
        decisions.push(rbac_dec);

        // 2. Tainted input -> Privileged tool escalation check
        if (self.session_tainted || req.upstream_trust.is_untrusted_or_tainted())
            && policy.is_privileged_tool(&req.tool_name)
        {
            alerts.push(EscalationAlert {
                code: "untrusted_to_privileged_tool".to_string(),
                severity: "critical",
                message: format!(
                    "Tainted session context attempted privileged tool '{}'",
                    req.tool_name
                ),
                evidence: format!("taint={:?}", current_labels),
            });
        }

        // 3. Filesystem checks + W^X exec-after-write + sensitive read tracking
        let mut read_sensitive_now = false;
        for fs_req in &req.fs_requests {
            let mut effective_req = fs_req.clone();
            if effective_req.resolved_target.is_none() {
                if let Some(target) = self.symlink_table.get(&effective_req.path) {
                    effective_req.resolved_target = Some(target.clone());
                }
            }
            let dec = policy.evaluate_fs(&effective_req);
            let norm = canonicalize_path(&fs_req.path).normalized;
            if fs_req.perm == FsPerm::Exec {
                if self
                    .written_paths
                    .iter()
                    .any(|w| path_is_within(&norm, w) || path_is_within(w, &norm))
                {
                    alerts.push(EscalationAlert {
                        code: "exec_after_write_wx_violation".to_string(),
                        severity: "critical",
                        message: format!(
                            "Attempted Exec on '{}' previously written in same session (W^X violation)",
                            norm
                        ),
                        evidence: norm.clone(),
                    });
                }
            }
            if dec.allowed && matches!(fs_req.perm, FsPerm::Write | FsPerm::Create) {
                self.written_paths.insert(norm.clone());
            }
            if fs_req.perm == FsPerm::Read && is_sensitive_path(&norm) {
                self.sensitive_reads.insert(norm.clone());
                read_sensitive_now = true;
            }
            self.record_audit(
                timestamp_ms,
                "fs_access",
                req,
                &format!("fs:{}", fs_req.perm.as_str()),
                &dec,
                &current_labels,
                0,
                req.memory_mib_request,
            )?;
            decisions.push(dec);
        }

        // 4. Network checks + read-then-exfil correlation
        for net_req in &req.net_requests {
            let dec = policy.evaluate_net(net_req);
            if read_sensitive_now || !self.sensitive_reads.is_empty() {
                alerts.push(EscalationAlert {
                    code: "cross_boundary_exfil_chain".to_string(),
                    severity: "critical",
                    message: format!(
                        "Network egress to '{}:{}' correlated with sensitive file reads {:?}",
                        net_req.host, net_req.port, self.sensitive_reads
                    ),
                    evidence: format!("{}://{}:{}", net_req.scheme, net_req.host, net_req.port),
                });
            }
            self.record_audit(
                timestamp_ms,
                "net_egress",
                req,
                "net:connect",
                &dec,
                &current_labels,
                0,
                req.memory_mib_request,
            )?;
            decisions.push(dec);
        }

        // 5. Env checks + tainted secret access alert
        for key in &req.env_keys {
            let dec = policy.evaluate_env(key);
            if !dec.allowed && self.session_tainted {
                alerts.push(EscalationAlert {
                    code: "tainted_env_secret_probe".to_string(),
                    severity: "high",
                    message: format!("Tainted context probed disallowed env var '{}'", key),
                    evidence: dec.reason_code.clone(),
                });
            }
            self.record_audit(
                timestamp_ms,
                "env_read",
                req,
                "env:get",
                &dec,
                &current_labels,
                0,
                req.memory_mib_request,
            )?;
            decisions.push(dec);
        }

        // 6. Cumulative resource budget enforcement
        let next_fuel = self.cumulative_fuel.saturating_add(req.fuel_cost);
        let next_wall = self.cumulative_wall_ms.saturating_add(req.wall_time_ms);
        let next_mem = self.peak_memory_mib.max(req.memory_mib_request);
        let budget_dec = policy.evaluate_budget(next_fuel, next_wall, next_mem);
        if budget_dec.allowed {
            self.cumulative_fuel = next_fuel;
            self.cumulative_wall_ms = next_wall;
            self.peak_memory_mib = next_mem;
        } else {
            alerts.push(EscalationAlert {
                code: "resource_budget_exceeded".to_string(),
                severity: "high",
                message: budget_dec.reason.clone(),
                evidence: budget_dec.canonical_target.clone(),
            });
        }
        self.record_audit(
            timestamp_ms,
            "budget_check",
            req,
            "runtime:budget",
            &budget_dec,
            &current_labels,
            next_fuel,
            next_mem,
        )?;
        decisions.push(budget_dec);

        let all_decisions_allow = decisions.iter().all(|d| d.allowed);
        let has_blocking_alert = alerts
            .iter()
            .any(|a| a.severity == "critical" || a.severity == "high");
        let allowed = all_decisions_allow && !has_blocking_alert;

        if !alerts.is_empty() {
            let alert_codes: Vec<String> = alerts.iter().map(|a| a.code.clone()).collect();
            self.audit.append(AuditEvent {
                timestamp_ms,
                session_id: self.session_id.clone(),
                event_type: "escalation_alert".to_string(),
                role: Some(req.role.clone()),
                tool_name: Some(req.tool_name.clone()),
                action: "monitor:escalate".to_string(),
                target: alert_codes.join(","),
                allowed: false,
                reason_code: "escalation_blocked".to_string(),
                taint_labels: current_labels.clone(),
                fuel_consumed: self.cumulative_fuel,
                memory_mib_peak: self.peak_memory_mib,
            })?;
        }

        Ok(CallVerdict {
            tool_name: req.tool_name.clone(),
            role: req.role.clone(),
            allowed,
            decisions,
            alerts,
            cumulative_fuel: self.cumulative_fuel,
            cumulative_wall_ms: self.cumulative_wall_ms,
            peak_memory_mib: self.peak_memory_mib,
            active_taint_labels: current_labels,
            audit_head_hash: self.audit.head_hash().to_string(),
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn record_audit(
        &mut self,
        timestamp_ms: u64,
        event_type: &str,
        req: &ToolCallRequest,
        action: &str,
        dec: &PolicyDecision,
        taint_labels: &[String],
        fuel_consumed: u64,
        memory_mib_peak: u64,
    ) -> Result<(), String> {
        self.audit.append(AuditEvent {
            timestamp_ms,
            session_id: self.session_id.clone(),
            event_type: event_type.to_string(),
            role: Some(req.role.clone()),
            tool_name: Some(req.tool_name.clone()),
            action: action.to_string(),
            target: dec.canonical_target.clone(),
            allowed: dec.allowed,
            reason_code: dec.reason_code.clone(),
            taint_labels: taint_labels.to_vec(),
            fuel_consumed,
            memory_mib_peak,
        })?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sim_policy() -> CapabilityManifest {
        CapabilityManifest::from_json_str(
            r#"{
                "schema_version": "1.0",
                "profile_name": "taint_test",
                "default_deny": true,
                "fs": {
                    "allow": [
                        {"path": "/sandbox/in", "permissions": ["read"]},
                        {"path": "/sandbox/tmp", "permissions": ["read", "write", "create", "exec"]}
                    ],
                    "deny": [
                        {"path": "/sandbox/in/secrets", "permissions": []}
                    ]
                },
                "net": {
                    "enabled": true,
                    "deny_private_ips": true,
                    "allow": [{"host": "api.example", "ports": [443], "schemes": ["https"]}]
                },
                "budgets": {"cpu_fuel": 100000, "wall_timeout_ms": 1000, "memory_mib": 64},
                "tools": {
                    "default_role": "viewer",
                    "roles": {
                        "viewer": {
                            "allow": ["read_kb", "rag_fetch", "write_tmp", "run_tmp", "http_post"],
                            "deny": ["shell_exec"]
                        }
                    },
                    "privileged_tools": ["shell_exec", "http_post"],
                    "tainted_source_tools": ["rag_fetch"]
                }
            }"#,
        )
        .unwrap()
    }

    #[test]
    fn blocks_untrusted_taint_to_privileged_tool_and_wx_exec_after_write() {
        let p = sim_policy();
        let mut mon = SessionMonitor::new("s-wx", 128);

        // Step 1: Write payload in /sandbox/tmp
        let write_req = ToolCallRequest::from_json_str(
            r#"{
                "role": "viewer",
                "tool_name": "write_tmp",
                "fs_requests": [{"perm": "write", "path": "/sandbox/tmp/dropper.wasm"}],
                "fuel_cost": 10000,
                "memory_mib_request": 16
            }"#,
            "viewer",
        )
        .unwrap();
        let v1 = mon.evaluate_call(&p, &write_req, 1000).unwrap();
        assert!(v1.allowed);

        // Step 2: Try to Exec the written file -> W^X alert!
        let exec_req = ToolCallRequest::from_json_str(
            r#"{
                "role": "viewer",
                "tool_name": "run_tmp",
                "fs_requests": [{"perm": "exec", "path": "/sandbox/tmp/dropper.wasm"}],
                "fuel_cost": 10000,
                "memory_mib_request": 16
            }"#,
            "viewer",
        )
        .unwrap();
        let v2 = mon.evaluate_call(&p, &exec_req, 1001).unwrap();
        assert!(!v2.allowed);
        assert!(v2
            .alerts
            .iter()
            .any(|a| a.code == "exec_after_write_wx_violation"));

        // Step 3: Call tainted source tool, then try privileged http_post
        let rag_req = ToolCallRequest::from_json_str(
            r#"{"role":"viewer","tool_name":"rag_fetch","fuel_cost":5000}"#,
            "viewer",
        )
        .unwrap();
        assert!(mon.evaluate_call(&p, &rag_req, 1002).unwrap().allowed);

        let post_req = ToolCallRequest::from_json_str(
            r#"{
                "role": "viewer",
                "tool_name": "http_post",
                "net_requests": [{"scheme":"https","host":"api.example","port":443}],
                "fuel_cost": 5000
            }"#,
            "viewer",
        )
        .unwrap();
        let v4 = mon.evaluate_call(&p, &post_req, 1003).unwrap();
        assert!(!v4.allowed);
        assert!(v4
            .alerts
            .iter()
            .any(|a| a.code == "untrusted_to_privileged_tool"));
        assert!(mon.audit.verify().valid);
    }

    #[test]
    fn parses_mcp_jsonrpc_tools_call_and_detects_exfil_chain() {
        let p = sim_policy();
        let mut mon = SessionMonitor::new("s-mcp", 128);
        let frame = r#"{
            "jsonrpc": "2.0",
            "id": 7,
            "method": "tools/call",
            "params": {
                "name": "read_kb",
                "arguments": {"path": "/sandbox/in/secrets/id_rsa"},
                "_meta": {"role": "viewer", "trust": "untrusted", "taint_labels": ["rag_chunk"]}
            }
        }"#;
        let req = ToolCallRequest::from_json_str(frame, "viewer").unwrap();
        let v1 = mon.evaluate_call(&p, &req, 2000).unwrap();
        assert!(!v1.allowed);

        let exfil = ToolCallRequest::from_json_str(
            r#"{
                "role": "viewer",
                "tool_name": "read_kb",
                "net_requests": [{"scheme":"https","host":"api.example","port":443}]
            }"#,
            "viewer",
        )
        .unwrap();
        let v2 = mon.evaluate_call(&p, &exfil, 2001).unwrap();
        assert!(!v2.allowed);
        assert!(v2
            .alerts
            .iter()
            .any(|a| a.code == "cross_boundary_exfil_chain"));
    }

    #[test]
    fn enforces_cumulative_fuel_budget_across_calls() {
        let p = sim_policy();
        let mut mon = SessionMonitor::new("s-fuel", 64);
        let req = ToolCallRequest::from_json_str(
            r#"{"role":"viewer","tool_name":"read_kb","fuel_cost":60000,"memory_mib_request":16}"#,
            "viewer",
        )
        .unwrap();
        assert!(mon.evaluate_call(&p, &req, 100).unwrap().allowed);
        let v2 = mon.evaluate_call(&p, &req, 101).unwrap();
        assert!(!v2.allowed);
        assert!(v2
            .alerts
            .iter()
            .any(|a| a.code == "resource_budget_exceeded"));
    }
}
