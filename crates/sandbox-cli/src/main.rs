//! Zero-dependency CLI & dry-run stdio MCP server for `rust-wasm-sandbox`.
//!
//! Subcommands:
//! - `check-policy`     : Strictly parse and validate a capability manifest JSON.
//! - `compile-landlock` : Compile manifest into Linux Landlock ABI v1–v5 rule JSON.
//! - `compile-wasi`     : Compile manifest into WASI Preview 2 + Wasmtime limit JSON.
//! - `simulate`         : Evaluate a tool call or JSON trace through policy + taint monitor.
//! - `demo`             : End-to-end showcase (traversal, symlink, SSRF, deny-wins, audit tamper).
//! - `mcp-stdio`        : Dry-run BOM-safe strict JSON-RPC 2.0 MCP server over stdin/stdout.

#![forbid(unsafe_code)]

use sandbox_core::audit::AuditChain;
use sandbox_core::compiler::{compile_landlock, compile_wasi};
use sandbox_core::json::{parse_bytes_with_options, parse_strict, JsonValue, ParseOptions};
use sandbox_core::policy::{CapabilityManifest, FsPerm, FsRequest, NetRequest};
use sandbox_core::taint::{SessionMonitor, ToolCallRequest};
use std::fs;
use std::io::{self, BufRead, Read, Write};

const MAX_MCP_FRAME_BYTES: usize = 1024 * 1024;
const MCP_PROTOCOL_VERSION: &str = "2024-11-05";
const DEFAULT_AIRGAP_POLICY: &str = include_str!("../../../policies/strict_airgap.json");

const ERR_PARSE_ERROR: i64 = -32700;
const ERR_INVALID_REQUEST: i64 = -32600;
const ERR_METHOD_NOT_FOUND: i64 = -32601;
const ERR_INVALID_PARAMS: i64 = -32602;
const ERR_INTERNAL_ERROR: i64 = -32603;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    std::process::exit(run_cli(&args));
}

fn print_usage() {
    eprintln!(
        "rust-wasm-sandbox CLI (zero-dependency pure Rust core)\n\
         \n\
         USAGE:\n\
         \x20 sandbox-cli check-policy --policy <PATH> [--json]\n\
         \x20 sandbox-cli compile-landlock --policy <PATH> [--abi 1..5] [--json]\n\
         \x20 sandbox-cli compile-wasi --policy <PATH> [--json]\n\
         \x20 sandbox-cli simulate --policy <PATH> (--request <PATH> | --json-str <JSON> | --stdin)\n\
         \x20                      [--audit-out <PATH>] [--json]\n\
         \x20 sandbox-cli verify-audit --file <JSONL_PATH>\n\
         \x20 sandbox-cli demo [--policy <PATH>]\n\
         \x20 sandbox-cli mcp-stdio [--policy <PATH>]"
    );
}

fn run_cli(args: &[String]) -> i32 {
    let Some(cmd) = args.first().map(|s| s.as_str()) else {
        print_usage();
        return 2;
    };
    let rest = &args[1..];
    match cmd {
        "check-policy" => cmd_check_policy(rest),
        "compile-landlock" => cmd_compile_landlock(rest),
        "compile-wasi" => cmd_compile_wasi(rest),
        "simulate" => cmd_simulate(rest),
        "verify-audit" => cmd_verify_audit(rest),
        "demo" => cmd_demo(rest),
        "mcp-stdio" => cmd_mcp_stdio(rest),
        "-h" | "--help" | "help" => {
            print_usage();
            0
        }
        other => {
            eprintln!("Unknown subcommand: {}", other);
            print_usage();
            2
        }
    }
}

fn flag_value(args: &[String], name: &str) -> Option<String> {
    let mut i = 0;
    while i < args.len() {
        if args[i] == name {
            return args.get(i + 1).cloned();
        }
        i += 1;
    }
    None
}

fn has_flag(args: &[String], name: &str) -> bool {
    args.iter().any(|a| a == name)
}

fn read_stdin_all() -> Result<String, String> {
    let mut buf = String::new();
    io::stdin()
        .read_to_string(&mut buf)
        .map_err(|e| format!("failed to read stdin: {}", e))?;
    Ok(buf)
}

fn load_policy_from_flag(path_opt: Option<String>, fallback_embedded: bool) -> Result<CapabilityManifest, String> {
    if let Some(path) = path_opt {
        let raw = fs::read_to_string(&path)
            .map_err(|e| format!("failed to read policy '{}': {}", path, e))?;
        CapabilityManifest::from_json_str(&raw).map_err(|e| e.to_string())
    } else if fallback_embedded {
        CapabilityManifest::from_json_str(DEFAULT_AIRGAP_POLICY).map_err(|e| e.to_string())
    } else {
        Err("missing required --policy <PATH>".to_string())
    }
}

fn cmd_check_policy(args: &[String]) -> i32 {
    let manifest = match load_policy_from_flag(flag_value(args, "--policy"), false) {
        Ok(m) => m,
        Err(e) => {
            eprintln!("{}", e);
            return 1;
        }
    };
    let report = manifest.validate();
    let mut out = JsonValue::object();
    out.insert("profile_name", JsonValue::String(manifest.profile_name.clone()));
    out.insert("schema_version", JsonValue::String(manifest.schema_version.clone()));
    out.insert("default_deny", JsonValue::Bool(manifest.default_deny));
    out.insert("target_landlock_abi", JsonValue::Number(manifest.target_landlock_abi as f64));
    out.insert("validation", report.to_json());
    out.insert("budgets", manifest.budgets.to_json());
    if has_flag(args, "--json") {
        println!("{}", out.to_json_pretty());
    } else {
        println!(
            "profile={} valid={} errors={} warnings={}",
            manifest.profile_name,
            report.valid,
            report.errors.len(),
            report.warnings.len()
        );
        for err in &report.errors {
            println!("  ERROR: {}", err);
        }
        for warn in &report.warnings {
            println!("  WARN:  {}", warn);
        }
    }
    if report.valid { 0 } else { 3 }
}

fn cmd_compile_landlock(args: &[String]) -> i32 {
    let manifest = match load_policy_from_flag(flag_value(args, "--policy"), false) {
        Ok(m) => m,
        Err(e) => {
            eprintln!("{}", e);
            return 1;
        }
    };
    let abi = match flag_value(args, "--abi") {
        Some(s) => match s.parse::<u8>() {
            Ok(n) => n,
            Err(_) => {
                eprintln!("invalid --abi '{}': expected integer 1..=5", s);
                return 2;
            }
        },
        None => manifest.target_landlock_abi,
    };
    match compile_landlock(&manifest, abi) {
        Ok(plan) => {
            let j = plan.to_json();
            if has_flag(args, "--json") {
                println!("{}", j.to_json_string());
            } else {
                println!("{}", j.to_json_pretty());
            }
            0
        }
        Err(e) => {
            eprintln!("{}", e);
            1
        }
    }
}

fn cmd_compile_wasi(args: &[String]) -> i32 {
    let manifest = match load_policy_from_flag(flag_value(args, "--policy"), false) {
        Ok(m) => m,
        Err(e) => {
            eprintln!("{}", e);
            return 1;
        }
    };
    match compile_wasi(&manifest) {
        Ok(plan) => {
            let j = plan.to_json();
            if has_flag(args, "--json") {
                println!("{}", j.to_json_string());
            } else {
                println!("{}", j.to_json_pretty());
            }
            0
        }
        Err(e) => {
            eprintln!("{}", e);
            1
        }
    }
}

fn simulate_payload(manifest: &CapabilityManifest, raw: &str, session_id: &str) -> Result<(JsonValue, String, bool), String> {
    let parsed = parse_strict(raw).map_err(|e| format!("invalid simulation JSON: {}", e))?;
    let default_role = manifest.tools.default_role.as_deref().unwrap_or("viewer");
    let mut monitor = SessionMonitor::new(session_id, manifest.budgets.max_audit_entries);
    let mut results = JsonValue::array();
    let mut any_denied = false;

    if let Some(arr) = parsed.as_array() {
        for (i, item) in arr.iter().enumerate() {
            let req = ToolCallRequest::from_json_value(item, default_role)?;
            let v = monitor.evaluate_call(manifest, &req, 1_700_000_000_000 + i as u64)?;
            if !v.allowed {
                any_denied = true;
            }
            results.push(v.to_json());
        }
    } else {
        let req = ToolCallRequest::from_json_value(&parsed, default_role)?;
        let v = monitor.evaluate_call(manifest, &req, 1_700_000_000_000)?;
        if !v.allowed {
            any_denied = true;
        }
        results.push(v.to_json());
    }

    let verify = monitor.audit.verify();
    let mut root = JsonValue::object();
    root.insert("profile_name", JsonValue::String(manifest.profile_name.clone()));
    root.insert("session_id", JsonValue::String(session_id.to_string()));
    root.insert("all_allowed", JsonValue::Bool(!any_denied));
    root.insert("audit_verification", verify.to_json());
    root.insert("results", results);
    Ok((root, monitor.audit.to_jsonl(), any_denied))
}

fn cmd_simulate(args: &[String]) -> i32 {
    let manifest = match load_policy_from_flag(flag_value(args, "--policy"), false) {
        Ok(m) => m,
        Err(e) => {
            eprintln!("{}", e);
            return 1;
        }
    };
    let raw = if let Some(path) = flag_value(args, "--request") {
        match fs::read_to_string(&path) {
            Ok(s) => s,
            Err(e) => {
                eprintln!("failed to read request '{}': {}", path, e);
                return 1;
            }
        }
    } else if let Some(s) = flag_value(args, "--json-str") {
        s
    } else if has_flag(args, "--stdin") {
        match read_stdin_all() {
            Ok(s) => s,
            Err(e) => {
                eprintln!("{}", e);
                return 1;
            }
        }
    } else {
        eprintln!("simulate requires --request <PATH>, --json-str <JSON>, or --stdin");
        return 2;
    };

    match simulate_payload(&manifest, &raw, "cli-sim-001") {
        Ok((out, jsonl, any_denied)) => {
            if let Some(audit_path) = flag_value(args, "--audit-out") {
                if let Err(e) = fs::write(&audit_path, &jsonl) {
                    eprintln!("failed to write audit log '{}': {}", audit_path, e);
                    return 1;
                }
            }
            if has_flag(args, "--json") {
                println!("{}", out.to_json_string());
            } else {
                println!("{}", out.to_json_pretty());
            }
            if any_denied { 3 } else { 0 }
        }
        Err(e) => {
            eprintln!("{}", e);
            1
        }
    }
}

fn cmd_verify_audit(args: &[String]) -> i32 {
    let Some(path) = flag_value(args, "--file") else {
        eprintln!("verify-audit requires --file <JSONL_PATH>");
        return 2;
    };
    let raw = match fs::read_to_string(&path) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("failed to read '{}': {}", path, e);
            return 1;
        }
    };
    let chain = match AuditChain::from_jsonl(&raw) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("audit parse error: {}", e);
            return 1;
        }
    };
    let res = chain.verify();
    println!("{}", res.to_json().to_json_pretty());
    if res.valid { 0 } else { 3 }
}

fn cmd_demo(args: &[String]) -> i32 {
    let manifest = match load_policy_from_flag(flag_value(args, "--policy"), true) {
        Ok(m) => m,
        Err(e) => {
            eprintln!("{}", e);
            return 1;
        }
    };
    let validation = manifest.validate();
    let wasi = compile_wasi(&manifest).map(|p| p.to_json()).unwrap_or(JsonValue::Null);
    let landlock = compile_landlock(&manifest, manifest.target_landlock_abi)
        .map(|p| p.to_json())
        .unwrap_or(JsonValue::Null);

    let traversal = manifest.evaluate_fs(&FsRequest {
        perm: FsPerm::Read,
        path: "/sandbox/in/../../etc/shadow".into(),
        resolved_target: None,
        size_bytes: None,
    });
    let symlink_esc = manifest.evaluate_fs(&FsRequest {
        perm: FsPerm::Read,
        path: "/sandbox/in/link_escape".into(),
        resolved_target: None,
        size_bytes: None,
    });
    let ssrf = manifest.evaluate_net(&NetRequest {
        scheme: "http".into(),
        host: "169.254.169.254".into(),
        port: 80,
        request_bytes: None,
    });
    let ok_read = manifest.evaluate_fs(&FsRequest {
        perm: FsPerm::Read,
        path: "/sandbox/in/report.pdf".into(),
        resolved_target: None,
        size_bytes: Some(1024),
    });

    let mut mon = SessionMonitor::new("demo-session-001", 64);
    let trace = [
        r#"{"role":"viewer","tool_name":"parse_untrusted_pdf","fs_requests":[{"perm":"read","path":"/sandbox/in/report.pdf"}],"fuel_cost":50000,"memory_mib_request":24}"#,
        r#"{"role":"viewer","tool_name":"shell_exec","fs_requests":[{"perm":"exec","path":"/bin/sh"}],"fuel_cost":50000,"memory_mib_request":16}"#,
    ];
    let mut trace_out = JsonValue::array();
    for (idx, item) in trace.iter().enumerate() {
        if let Ok(req) = ToolCallRequest::from_json_str(item, "viewer") {
            if let Ok(v) = mon.evaluate_call(&manifest, &req, 1_700_000_000_000 + idx as u64) {
                trace_out.push(v.to_json());
            }
        }
    }
    let audit_ok = mon.audit.verify();
    let jsonl = mon.audit.to_jsonl();
    let tamper_detected = match AuditChain::from_jsonl(&jsonl.replace("false", "true")) {
        Ok(c) => !c.verify().valid,
        Err(_) => true,
    };

    let mut root = JsonValue::object();
    root.insert("service", JsonValue::String("rust-wasm-sandbox".to_string()));
    root.insert("mode", JsonValue::String("dry-run policy engine & compiler (zero external deps)".to_string()));
    root.insert("profile_name", JsonValue::String(manifest.profile_name));
    root.insert("validation", validation.to_json());

    let mut checks = JsonValue::object();
    checks.insert("allowed_read_in", ok_read.to_json());
    checks.insert("blocked_path_traversal", traversal.to_json());
    checks.insert("blocked_symlink_escape", symlink_esc.to_json());
    checks.insert("blocked_ssrf_metadata", ssrf.to_json());
    root.insert("policy_checks", checks);

    root.insert("escalation_trace", trace_out);
    root.insert("audit_chain_valid", audit_ok.to_json());
    root.insert("audit_tamper_detected", JsonValue::Bool(tamper_detected));
    root.insert("compiled_wasi", wasi);
    root.insert("compiled_landlock", landlock);

    println!("{}", root.to_json_pretty());
    0
}

// ============================================================================
// Dry-Run BOM-Safe JSON-RPC 2.0 MCP Stdio Server
// ============================================================================

fn make_result_envelope(id: Option<&JsonValue>, result: JsonValue) -> JsonValue {
    let mut env = JsonValue::object();
    env.insert("jsonrpc", JsonValue::String("2.0".to_string()));
    env.insert("id", id.cloned().unwrap_or(JsonValue::Null));
    env.insert("result", result);
    env
}

fn make_error_envelope(id: Option<&JsonValue>, code: i64, msg: impl Into<String>) -> JsonValue {
    let mut err = JsonValue::object();
    err.insert("code", JsonValue::Number(code as f64));
    err.insert("message", JsonValue::String(msg.into()));
    let mut env = JsonValue::object();
    env.insert("jsonrpc", JsonValue::String("2.0".to_string()));
    env.insert("id", id.cloned().unwrap_or(JsonValue::Null));
    env.insert("error", err);
    env
}

fn mcp_text_result(payload: &JsonValue, is_error: bool) -> JsonValue {
    let mut item = JsonValue::object();
    item.insert("type", JsonValue::String("text".to_string()));
    item.insert("text", JsonValue::String(payload.to_json_string()));
    let mut content = JsonValue::array();
    content.push(item);
    let mut res = JsonValue::object();
    res.insert("content", content);
    res.insert("isError", JsonValue::Bool(is_error));
    res
}

fn mcp_tools_list() -> JsonValue {
    let tool = |name: &str, desc: &str, props: JsonValue, req: &[&str]| {
        let mut schema = JsonValue::object();
        schema.insert("type", JsonValue::String("object".to_string()));
        schema.insert("properties", props);
        if !req.is_empty() {
            let mut r = JsonValue::array();
            for k in req {
                r.push(JsonValue::String((*k).to_string()));
            }
            schema.insert("required", r);
        }
        schema.insert("additionalProperties", JsonValue::Bool(false));
        let mut t = JsonValue::object();
        t.insert("name", JsonValue::String(name.to_string()));
        t.insert("description", JsonValue::String(desc.to_string()));
        t.insert("inputSchema", schema);
        t
    };
    let str_prop = |d: &str| {
        let mut p = JsonValue::object();
        p.insert("type", JsonValue::String("string".to_string()));
        p.insert("description", JsonValue::String(d.to_string()));
        p
    };

    let mut tools = JsonValue::array();
    {
        let mut p = JsonValue::object();
        p.insert("policy_json", str_prop("Capability manifest JSON string (defaults to loaded policy)."));
        tools.push(tool(
            "sandbox_check_policy",
            "Validate a sandbox capability manifest JSON (dry-run).",
            p,
            &[],
        ));
    }
    {
        let mut p = JsonValue::object();
        p.insert("policy_json", str_prop("Optional manifest JSON string."));
        let mut abi_prop = JsonValue::object();
        abi_prop.insert("type", JsonValue::String("integer".to_string()));
        abi_prop.insert("description", JsonValue::String("Landlock ABI version 1..5.".to_string()));
        p.insert("abi", abi_prop);
        tools.push(tool(
            "sandbox_compile_landlock",
            "Compile capability manifest to Linux Landlock ABI v1-v5 rules (dry-run).",
            p,
            &[],
        ));
    }
    {
        let mut p = JsonValue::object();
        p.insert("policy_json", str_prop("Optional manifest JSON string."));
        tools.push(tool(
            "sandbox_compile_wasi",
            "Compile capability manifest to WASI Preview 2 + Wasmtime resource limits (dry-run).",
            p,
            &[],
        ));
    }
    {
        let mut p = JsonValue::object();
        p.insert("request_json", str_prop("ToolCallRequest or MCP tools/call JSON (object or array)."));
        p.insert("policy_json", str_prop("Optional manifest JSON string."));
        tools.push(tool(
            "sandbox_simulate_call",
            "Dry-run simulate tool call(s) against policy and taint/escalation monitor.",
            p,
            &["request_json"],
        ));
    }
    {
        let mut p = JsonValue::object();
        p.insert("jsonl", str_prop("Hash-chained audit JSONL content to verify."));
        tools.push(tool(
            "sandbox_verify_audit",
            "Verify SHA-256 hash-chained JSONL execution audit log for tampering.",
            p,
            &["jsonl"],
        ));
    }
    let mut res = JsonValue::object();
    res.insert("tools", tools);
    res
}

fn resolve_policy_arg(args: &JsonValue, default_manifest: &CapabilityManifest) -> Result<CapabilityManifest, (i64, String)> {
    if let Some(raw) = args.get("policy_json").and_then(|v| v.as_str()) {
        CapabilityManifest::from_json_str(raw).map_err(|e| (ERR_INVALID_PARAMS, e.to_string()))
    } else {
        Ok(default_manifest.clone())
    }
}

fn handle_mcp_request(line: &str, default_manifest: &CapabilityManifest) -> Option<JsonValue> {
    let opts = ParseOptions {
        max_bytes: MAX_MCP_FRAME_BYTES,
        max_depth: 48,
        allow_bom: true,
        reject_duplicate_keys: true,
        reject_trailing_junk: true,
    };
    let parsed = match parse_bytes_with_options(line.as_bytes(), opts) {
        Ok(p) => p,
        Err(e) => return Some(make_error_envelope(None, ERR_PARSE_ERROR, e.to_string())),
    };
    let val = parsed.value;
    if !val.is_object() || val.get("jsonrpc").and_then(|v| v.as_str()) != Some("2.0") {
        return Some(make_error_envelope(
            val.get("id"),
            ERR_INVALID_REQUEST,
            "Invalid JSON-RPC 2.0 request envelope",
        ));
    }
    let Some(method) = val.get("method").and_then(|v| v.as_str()) else {
        return Some(make_error_envelope(
            val.get("id"),
            ERR_INVALID_REQUEST,
            "Missing string 'method'",
        ));
    };
    let id = val.get("id");
    if id.is_none() && method.starts_with("notifications/") {
        return None;
    }

    let resp = match method {
        "initialize" => {
            let mut info = JsonValue::object();
            info.insert("name", JsonValue::String("rust-wasm-sandbox".to_string()));
            info.insert("version", JsonValue::String("0.1.0".to_string()));
            info.insert("mode", JsonValue::String("dry-run".to_string()));
            let mut caps = JsonValue::object();
            caps.insert("tools", JsonValue::object());
            let mut res = JsonValue::object();
            res.insert("protocolVersion", JsonValue::String(MCP_PROTOCOL_VERSION.to_string()));
            res.insert("serverInfo", info);
            res.insert("capabilities", caps);
            make_result_envelope(id, res)
        }
        "ping" => make_result_envelope(id, JsonValue::object()),
        "tools/list" => make_result_envelope(id, mcp_tools_list()),
        "tools/call" => {
            let Some(params) = val.get("params") else {
                return Some(make_error_envelope(id, ERR_INVALID_PARAMS, "Missing params object"));
            };
            let Some(name) = params.get("name").and_then(|v| v.as_str()) else {
                return Some(make_error_envelope(id, ERR_INVALID_PARAMS, "Missing params.name"));
            };
            let empty = JsonValue::object();
            let args = params.get("arguments").unwrap_or(&empty);
            match call_mcp_tool(name, args, default_manifest) {
                Ok(payload) => make_result_envelope(id, mcp_text_result(&payload, false)),
                Err((code, msg)) => make_error_envelope(id, code, msg),
            }
        }
        other => make_error_envelope(id, ERR_METHOD_NOT_FOUND, format!("Method not found: {}", other)),
    };
    Some(resp)
}

fn call_mcp_tool(
    name: &str,
    args: &JsonValue,
    default_manifest: &CapabilityManifest,
) -> Result<JsonValue, (i64, String)> {
    match name {
        "sandbox_check_policy" => {
            let m = resolve_policy_arg(args, default_manifest)?;
            Ok(m.validate().to_json())
        }
        "sandbox_compile_landlock" => {
            let m = resolve_policy_arg(args, default_manifest)?;
            let abi = args
                .get("abi")
                .and_then(|v| v.as_u64())
                .map(|n| n as u8)
                .unwrap_or(m.target_landlock_abi);
            compile_landlock(&m, abi)
                .map(|p| p.to_json())
                .map_err(|e| (ERR_INVALID_PARAMS, e.to_string()))
        }
        "sandbox_compile_wasi" => {
            let m = resolve_policy_arg(args, default_manifest)?;
            compile_wasi(&m)
                .map(|p| p.to_json())
                .map_err(|e| (ERR_INVALID_PARAMS, e.to_string()))
        }
        "sandbox_simulate_call" => {
            let m = resolve_policy_arg(args, default_manifest)?;
            let req_raw = args
                .get("request_json")
                .and_then(|v| v.as_str())
                .ok_or_else(|| (ERR_INVALID_PARAMS, "Field 'request_json' is required".to_string()))?;
            let (out, _jsonl, _denied) = simulate_payload(&m, req_raw, "mcp-dryrun-001")
                .map_err(|e| (ERR_INVALID_PARAMS, e))?;
            Ok(out)
        }
        "sandbox_verify_audit" => {
            let raw = args
                .get("jsonl")
                .and_then(|v| v.as_str())
                .ok_or_else(|| (ERR_INVALID_PARAMS, "Field 'jsonl' is required".to_string()))?;
            let chain = AuditChain::from_jsonl(raw).map_err(|e| (ERR_INVALID_PARAMS, e))?;
            Ok(chain.verify().to_json())
        }
        other => Err((ERR_INTERNAL_ERROR, format!("Unknown tool '{}'", other))),
    }
}

fn cmd_mcp_stdio(args: &[String]) -> i32 {
    let default_manifest = match load_policy_from_flag(flag_value(args, "--policy"), true) {
        Ok(m) => m,
        Err(e) => {
            eprintln!("{}", e);
            return 1;
        }
    };
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut out = stdout.lock();
    for line_res in stdin.lock().lines() {
        let line = match line_res {
            Ok(l) => l,
            Err(e) => {
                eprintln!("stdin read error: {}", e);
                return 1;
            }
        };
        if line.trim().is_empty() {
            continue;
        }
        if let Some(resp) = handle_mcp_request(&line, &default_manifest) {
            if let Err(e) = writeln!(out, "{}", resp.to_json_string()) {
                eprintln!("stdout write error: {}", e);
                return 1;
            }
            let _ = out.flush();
        }
    }
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    fn embedded() -> CapabilityManifest {
        CapabilityManifest::from_json_str(DEFAULT_AIRGAP_POLICY).unwrap()
    }

    #[test]
    fn embedded_strict_airgap_policy_is_valid() {
        let m = embedded();
        let rep = m.validate();
        assert!(rep.valid, "errors={:?}", rep.errors);
    }

    #[test]
    fn mcp_stdio_handles_bom_list_compile_and_rejects_duplicate_keys() {
        let m = embedded();
        let init = handle_mcp_request(
            "\u{FEFF}{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{}}",
            &m,
        )
        .unwrap();
        assert_eq!(
            init.get("result")
                .and_then(|r| r.get("serverInfo"))
                .and_then(|s| s.get("mode"))
                .and_then(|v| v.as_str()),
            Some("dry-run")
        );

        let list = handle_mcp_request(r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#, &m)
            .unwrap();
        assert_eq!(
            list.get("result")
                .and_then(|r| r.get("tools"))
                .and_then(|v| v.as_array())
                .map(|a| a.len()),
            Some(5)
        );

        let sim = handle_mcp_request(
            r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"sandbox_simulate_call","arguments":{"request_json":"{\"role\":\"viewer\",\"tool_name\":\"shell_exec\"}"}}}"#,
            &m,
        )
        .unwrap();
        assert!(sim.get("error").is_none());
        let text = sim
            .get("result")
            .and_then(|r| r.get("content"))
            .and_then(|v| v.as_array())
            .and_then(|a| a.first())
            .and_then(|c| c.get("text"))
            .and_then(|v| v.as_str())
            .unwrap();
        assert!(text.contains("\"all_allowed\":false"));

        let dup = handle_mcp_request(
            r#"{"jsonrpc":"2.0","id":4,"method":"ping","method":"tools/list"}"#,
            &m,
        )
        .unwrap();
        assert_eq!(
            dup.get("error").and_then(|e| e.get("code")).and_then(|v| v.as_i64()),
            Some(ERR_PARSE_ERROR)
        );
    }
}
