//! End-to-end integration tests verifying all shipped policy profiles (`policies/*.json`),
//! compilers (WASI Preview 2 & Landlock ABI v1–v5), taint/escalation monitor, and audit chain.

use sandbox_core::audit::AuditChain;
use sandbox_core::compiler::{compile_landlock, compile_wasi};
use sandbox_core::policy::{CapabilityManifest, FsPerm, FsRequest, NetRequest};
use sandbox_core::taint::{SessionMonitor, ToolCallRequest};

const READONLY_RAG: &str = include_str!("../../../policies/readonly_rag.json");
const ROS2_SIM: &str = include_str!("../../../policies/ros2_sim_tool.json");
const STRICT_AIRGAP: &str = include_str!("../../../policies/strict_airgap.json");

#[test]
fn all_shipped_policies_parse_validate_and_compile() {
    for (name, raw) in [
        ("readonly_rag", READONLY_RAG),
        ("ros2_sim_tool", ROS2_SIM),
        ("strict_airgap", STRICT_AIRGAP),
    ] {
        let m = CapabilityManifest::from_json_str(raw).unwrap();
        let rep = m.validate();
        assert!(rep.valid, "policy {} invalid: {:?}", name, rep.errors);

        let wasi = compile_wasi(&m).unwrap();
        assert_eq!(wasi.profile_name, name);
        assert!(!wasi.preopens.is_empty());

        for abi in 1..=5 {
            let ll = compile_landlock(&m, abi).unwrap();
            assert_eq!(ll.abi_version, abi);
            assert_eq!(ll.path_rules.len(), wasi.preopens.len());
            if abi >= 4 {
                assert_eq!(ll.handled_access_net, vec!["BindTcp", "ConnectTcp"]);
            } else {
                assert!(ll.handled_access_net.is_empty());
            }
        }
    }
}

#[test]
fn readonly_rag_enforces_read_only_and_ssrf_deny() {
    let m = CapabilityManifest::from_json_str(READONLY_RAG).unwrap();
    assert!(m
        .evaluate_fs(&FsRequest {
            perm: FsPerm::Read,
            path: "/opt/rag/corpus/index.bin".into(),
            resolved_target: None,
            size_bytes: Some(2048),
        })
        .allowed);
    assert!(!m
        .evaluate_fs(&FsRequest {
            perm: FsPerm::Write,
            path: "/opt/rag/corpus/index.bin".into(),
            resolved_target: None,
            size_bytes: None,
        })
        .allowed);
    assert_eq!(
        m.evaluate_fs(&FsRequest {
            perm: FsPerm::Read,
            path: "/opt/rag/corpus/secrets/token.txt".into(),
            resolved_target: None,
            size_bytes: None,
        })
        .reason_code,
        "fs_explicit_deny"
    );
    assert!(m
        .evaluate_net(&NetRequest {
            scheme: "https".into(),
            host: "embeddings.api.example".into(),
            port: 443,
            request_bytes: Some(1024),
        })
        .allowed);
    assert_eq!(
        m.evaluate_net(&NetRequest {
            scheme: "http".into(),
            host: "169.254.169.254".into(),
            port: 80,
            request_bytes: None,
        })
        .reason_code,
        "net_ssrf_private_deny"
    );
    assert_eq!(
        m.evaluate_env("OPENAI_API_KEY").reason_code,
        "env_explicit_deny"
    );
    assert!(m.evaluate_env("RAG_INDEX_VERSION").allowed);
}

#[test]
fn ros2_sim_blocks_device_nodes_ld_preload_and_geofence_bypass() {
    let m = CapabilityManifest::from_json_str(ROS2_SIM).unwrap();
    assert_eq!(
        m.evaluate_fs(&FsRequest {
            perm: FsPerm::Write,
            path: "/dev/ttyUSB0".into(),
            resolved_target: None,
            size_bytes: None,
        })
        .reason_code,
        "fs_explicit_deny"
    );
    assert_eq!(
        m.evaluate_env("LD_PRELOAD").reason_code,
        "env_explicit_deny"
    );
    assert!(m.evaluate_env("ROS_DOMAIN_ID").allowed);
    assert!(!m.evaluate_tool_rbac("operator", "disable_geofence").allowed);
    assert!(m.evaluate_tool_rbac("operator", "plan_path").allowed);
}

#[test]
fn strict_airgap_end_to_end_session_and_audit_tamper_check() {
    let m = CapabilityManifest::from_json_str(STRICT_AIRGAP).unwrap();
    let mut mon = SessionMonitor::new("int-airgap-1", 64);

    let ok_call = ToolCallRequest::from_json_str(
        r#"{
            "role": "viewer",
            "tool_name": "parse_untrusted_pdf",
            "fs_requests": [{"perm": "read", "path": "/sandbox/in/sample.pdf"}],
            "fuel_cost": 100000,
            "memory_mib_request": 32,
            "wall_time_ms": 200
        }"#,
        "viewer",
    )
    .unwrap();
    assert!(mon.evaluate_call(&m, &ok_call, 10).unwrap().allowed);

    let net_call = ToolCallRequest::from_json_str(
        r#"{
            "role": "viewer",
            "tool_name": "get_status",
            "net_requests": [{"scheme": "https", "host": "example.com", "port": 443}]
        }"#,
        "viewer",
    )
    .unwrap();
    assert!(!mon.evaluate_call(&m, &net_call, 11).unwrap().allowed);

    let jsonl = mon.audit.to_jsonl();
    let parsed = AuditChain::from_jsonl(&jsonl).unwrap();
    assert!(parsed.verify().valid);

    let tampered_jsonl = jsonl.replace("\"allowed\":false", "\"allowed\":true");
    let tampered = AuditChain::from_jsonl(&tampered_jsonl).unwrap();
    assert!(!tampered.verify().valid);
}
