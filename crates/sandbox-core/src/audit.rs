//! Deterministic SHA-256 hash-chained execution audit log (JSONL).
//!
//! Each entry embeds `prev_hash` (64-hex genesis zeros for `seq == 0`) and `entry_hash`
//! equal to `sha256_hex(canonical_json_without_entry_hash)`. Any edit, insertion, deletion,
//! or reordering breaks chain verification deterministically.

use crate::json::{parse_strict, JsonValue};
use crate::sha256::sha256_hex;

pub const GENESIS_PREV_HASH: &str =
    "0000000000000000000000000000000000000000000000000000000000000000";

/// Single immutable audit log entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditEntry {
    pub seq: u64,
    pub timestamp_ms: u64,
    pub session_id: String,
    pub event_type: String,
    pub role: Option<String>,
    pub tool_name: Option<String>,
    pub action: String,
    pub target: String,
    pub allowed: bool,
    pub reason_code: String,
    pub taint_labels: Vec<String>,
    pub fuel_consumed: u64,
    pub memory_mib_peak: u64,
    pub prev_hash: String,
    pub entry_hash: String,
}

impl AuditEntry {
    fn payload_json_without_hash(&self) -> JsonValue {
        let mut obj = JsonValue::object();
        obj.insert("seq", JsonValue::Number(self.seq as f64));
        obj.insert("timestamp_ms", JsonValue::Number(self.timestamp_ms as f64));
        obj.insert("session_id", JsonValue::String(self.session_id.clone()));
        obj.insert("event_type", JsonValue::String(self.event_type.clone()));
        match &self.role {
            Some(r) => obj.insert("role", JsonValue::String(r.clone())),
            None => obj.insert("role", JsonValue::Null),
        }
        match &self.tool_name {
            Some(t) => obj.insert("tool_name", JsonValue::String(t.clone())),
            None => obj.insert("tool_name", JsonValue::Null),
        }
        obj.insert("action", JsonValue::String(self.action.clone()));
        obj.insert("target", JsonValue::String(self.target.clone()));
        obj.insert("allowed", JsonValue::Bool(self.allowed));
        obj.insert("reason_code", JsonValue::String(self.reason_code.clone()));
        obj.insert("taint_labels", JsonValue::from_str_array(&self.taint_labels));
        obj.insert("fuel_consumed", JsonValue::Number(self.fuel_consumed as f64));
        obj.insert("memory_mib_peak", JsonValue::Number(self.memory_mib_peak as f64));
        obj.insert("prev_hash", JsonValue::String(self.prev_hash.clone()));
        obj
    }

    pub fn compute_hash(&self) -> String {
        let canonical = self.payload_json_without_hash().to_json_string();
        sha256_hex(canonical.as_bytes())
    }

    pub fn to_json(&self) -> JsonValue {
        let mut obj = self.payload_json_without_hash();
        obj.insert("entry_hash", JsonValue::String(self.entry_hash.clone()));
        obj
    }

    pub fn from_json(v: &JsonValue) -> Result<Self, String> {
        let req_s = |k: &str| -> Result<String, String> {
            v.get(k)
                .and_then(|x| x.as_str())
                .map(|s| s.to_string())
                .ok_or_else(|| format!("missing string field '{}'", k))
        };
        let req_u64 = |k: &str| -> Result<u64, String> {
            v.get(k)
                .and_then(|x| x.as_u64())
                .ok_or_else(|| format!("missing u64 field '{}'", k))
        };
        let opt_s = |k: &str| -> Result<Option<String>, String> {
            match v.get(k) {
                None | Some(JsonValue::Null) => Ok(None),
                Some(JsonValue::String(s)) => Ok(Some(s.clone())),
                _ => Err(format!("field '{}' must be string or null", k)),
            }
        };
        let taint_labels = match v.get("taint_labels") {
            Some(JsonValue::Array(arr)) => {
                let mut out = Vec::with_capacity(arr.len());
                for item in arr {
                    let s = item
                        .as_str()
                        .ok_or_else(|| "taint_labels elements must be strings".to_string())?;
                    out.push(s.to_string());
                }
                out
            }
            None => Vec::new(),
            _ => return Err("field 'taint_labels' must be an array".to_string()),
        };
        let allowed = v
            .get("allowed")
            .and_then(|x| x.as_bool())
            .ok_or_else(|| "missing bool field 'allowed'".to_string())?;

        Ok(Self {
            seq: req_u64("seq")?,
            timestamp_ms: req_u64("timestamp_ms")?,
            session_id: req_s("session_id")?,
            event_type: req_s("event_type")?,
            role: opt_s("role")?,
            tool_name: opt_s("tool_name")?,
            action: req_s("action")?,
            target: req_s("target")?,
            allowed,
            reason_code: req_s("reason_code")?,
            taint_labels,
            fuel_consumed: req_u64("fuel_consumed")?,
            memory_mib_peak: req_u64("memory_mib_peak")?,
            prev_hash: req_s("prev_hash")?,
            entry_hash: req_s("entry_hash")?,
        })
    }
}

/// Parameters supplied when appending a new event to [`AuditChain`].
#[derive(Debug, Clone)]
pub struct AuditEvent {
    pub timestamp_ms: u64,
    pub session_id: String,
    pub event_type: String,
    pub role: Option<String>,
    pub tool_name: Option<String>,
    pub action: String,
    pub target: String,
    pub allowed: bool,
    pub reason_code: String,
    pub taint_labels: Vec<String>,
    pub fuel_consumed: u64,
    pub memory_mib_peak: u64,
}

/// Verification report for an audit chain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditVerifyResult {
    pub valid: bool,
    pub entries_checked: usize,
    pub head_hash: String,
    pub broken_at_seq: Option<u64>,
    pub reason: Option<String>,
}

impl AuditVerifyResult {
    pub fn to_json(&self) -> JsonValue {
        let mut obj = JsonValue::object();
        obj.insert("valid", JsonValue::Bool(self.valid));
        obj.insert("entries_checked", JsonValue::Number(self.entries_checked as f64));
        obj.insert("head_hash", JsonValue::String(self.head_hash.clone()));
        match self.broken_at_seq {
            Some(s) => obj.insert("broken_at_seq", JsonValue::Number(s as f64)),
            None => obj.insert("broken_at_seq", JsonValue::Null),
        }
        match &self.reason {
            Some(r) => obj.insert("reason", JsonValue::String(r.clone())),
            None => obj.insert("reason", JsonValue::Null),
        }
        obj
    }
}

/// Append-only SHA-256 hash-chained JSONL audit log.
#[derive(Debug, Clone)]
pub struct AuditChain {
    max_entries: usize,
    entries: Vec<AuditEntry>,
}

impl Default for AuditChain {
    fn default() -> Self {
        Self::new(4_096)
    }
}

impl AuditChain {
    pub fn new(max_entries: usize) -> Self {
        Self {
            max_entries: max_entries.max(1),
            entries: Vec::new(),
        }
    }

    pub fn entries(&self) -> &[AuditEntry] {
        &self.entries
    }

    pub fn head_hash(&self) -> &str {
        self.entries
            .last()
            .map(|e| e.entry_hash.as_str())
            .unwrap_or(GENESIS_PREV_HASH)
    }

    /// Append a new event, hashing over its canonical JSON and previous hash.
    pub fn append(&mut self, ev: AuditEvent) -> Result<&AuditEntry, String> {
        if self.entries.len() >= self.max_entries {
            return Err(format!("audit chain capacity reached ({} entries)", self.max_entries));
        }
        let seq = self.entries.len() as u64;
        let prev_hash = self.head_hash().to_string();
        let mut entry = AuditEntry {
            seq,
            timestamp_ms: ev.timestamp_ms,
            session_id: ev.session_id,
            event_type: ev.event_type,
            role: ev.role,
            tool_name: ev.tool_name,
            action: ev.action,
            target: ev.target,
            allowed: ev.allowed,
            reason_code: ev.reason_code,
            taint_labels: ev.taint_labels,
            fuel_consumed: ev.fuel_consumed,
            memory_mib_peak: ev.memory_mib_peak,
            prev_hash,
            entry_hash: String::new(),
        };
        entry.entry_hash = entry.compute_hash();
        self.entries.push(entry);
        Ok(self.entries.last().expect("just pushed"))
    }

    /// Serialize entire chain as deterministic JSONL (one canonical JSON object per line).
    pub fn to_jsonl(&self) -> String {
        let mut out = String::new();
        for e in &self.entries {
            out.push_str(&e.to_json().to_json_string());
            out.push('\n');
        }
        out
    }

    /// Parse JSONL strictly (rejecting duplicate keys and malformed lines).
    pub fn from_jsonl(raw: &str) -> Result<Self, String> {
        let mut entries = Vec::new();
        for (line_idx, line) in raw.lines().enumerate() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let val = parse_strict(trimmed)
                .map_err(|e| format!("JSONL line {}: {}", line_idx + 1, e))?;
            let entry = AuditEntry::from_json(&val)
                .map_err(|e| format!("JSONL line {}: {}", line_idx + 1, e))?;
            entries.push(entry);
        }
        Ok(Self {
            max_entries: entries.len().max(4_096),
            entries,
        })
    }

    /// Re-verify sequence numbers, genesis anchor, hash linkage, and every SHA-256 digest.
    pub fn verify(&self) -> AuditVerifyResult {
        let mut expected_prev = GENESIS_PREV_HASH.to_string();
        for (idx, entry) in self.entries.iter().enumerate() {
            let expected_seq = idx as u64;
            if entry.seq != expected_seq {
                return AuditVerifyResult {
                    valid: false,
                    entries_checked: idx,
                    head_hash: expected_prev,
                    broken_at_seq: Some(entry.seq),
                    reason: Some(format!(
                        "sequence gap or reorder: expected seq {}, found seq {}",
                        expected_seq, entry.seq
                    )),
                };
            }
            if entry.prev_hash != expected_prev {
                return AuditVerifyResult {
                    valid: false,
                    entries_checked: idx,
                    head_hash: expected_prev.clone(),
                    broken_at_seq: Some(entry.seq),
                    reason: Some(format!(
                        "prev_hash mismatch at seq {}: expected {}, found {}",
                        entry.seq, expected_prev, entry.prev_hash
                    )),
                };
            }
            let recomputed = entry.compute_hash();
            if entry.entry_hash != recomputed {
                return AuditVerifyResult {
                    valid: false,
                    entries_checked: idx,
                    head_hash: expected_prev,
                    broken_at_seq: Some(entry.seq),
                    reason: Some(format!(
                        "entry_hash tamper detected at seq {}: expected {}, found {}",
                        entry.seq, recomputed, entry.entry_hash
                    )),
                };
            }
            expected_prev = entry.entry_hash.clone();
        }
        AuditVerifyResult {
            valid: true,
            entries_checked: self.entries.len(),
            head_hash: expected_prev,
            broken_at_seq: None,
            reason: None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_event(ts: u64, target: &str, allowed: bool, code: &str) -> AuditEvent {
        AuditEvent {
            timestamp_ms: ts,
            session_id: "sess-001".into(),
            event_type: "policy_check".into(),
            role: Some("viewer".into()),
            tool_name: Some("read_kb".into()),
            action: "fs:read".into(),
            target: target.into(),
            allowed,
            reason_code: code.into(),
            taint_labels: vec![],
            fuel_consumed: 1000,
            memory_mib_peak: 16,
        }
    }

    #[test]
    fn verifies_valid_roundtrip_jsonl_chain() {
        let mut chain = AuditChain::new(16);
        chain
            .append(mk_event(1000, "/opt/rag/doc1.md", true, "fs_allowlist_match"))
            .unwrap();
        chain
            .append(mk_event(1001, "/etc/shadow", false, "fs_default_deny"))
            .unwrap();
        let jsonl = chain.to_jsonl();
        let loaded = AuditChain::from_jsonl(&jsonl).unwrap();
        let res = loaded.verify();
        assert!(res.valid);
        assert_eq!(res.entries_checked, 2);
        assert_eq!(res.head_hash, chain.head_hash());
    }

    #[test]
    fn detects_payload_tamper_deletion_and_reordering() {
        let mut chain = AuditChain::new(16);
        chain
            .append(mk_event(1000, "/opt/rag/doc1.md", true, "fs_allowlist_match"))
            .unwrap();
        chain
            .append(mk_event(1001, "/etc/shadow", false, "fs_default_deny"))
            .unwrap();
        chain
            .append(mk_event(1002, "/opt/rag/doc2.md", true, "fs_allowlist_match"))
            .unwrap();

        // 1. Flip allowed=false -> true in entry 1
        let mut tampered = chain.clone();
        tampered.entries[1].allowed = true;
        let r1 = tampered.verify();
        assert!(!r1.valid);
        assert_eq!(r1.broken_at_seq, Some(1));

        // 2. Delete middle entry
        let mut deleted = chain.clone();
        deleted.entries.remove(1);
        let r2 = deleted.verify();
        assert!(!r2.valid);
        assert_eq!(r2.broken_at_seq, Some(2));

        // 3. Reorder entries
        let mut reordered = chain.clone();
        reordered.entries.swap(0, 1);
        let r3 = reordered.verify();
        assert!(!r3.valid);
    }

    #[test]
    fn rejects_duplicate_keys_in_jsonl_import() {
        let bad = r#"{"seq":0,"seq":1,"timestamp_ms":1,"session_id":"s","event_type":"e","action":"a","target":"t","allowed":true,"reason_code":"r","fuel_consumed":0,"memory_mib_peak":0,"prev_hash":"0","entry_hash":"0"}"#;
        assert!(AuditChain::from_jsonl(bad).is_err());
    }
}
