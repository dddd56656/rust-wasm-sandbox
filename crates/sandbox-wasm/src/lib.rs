//! Optional online-only runtime adapter for `rust-wasm-sandbox`.
//!
//! Wires `sandbox-core` compiled plans to real open-source enforcement backends:
//! 1. `bytecodealliance/wasmtime` (`https://github.com/bytecodealliance/wasmtime`) —
//!    instruction fuel metering, epoch interruption watchdog, and linear memory / table limits.
//! 2. `landlock-lsm/rust-landlock` (`https://github.com/landlock-lsm/rust-landlock`) —
//!    unprivileged Linux Security Module (LSM) filesystem (ABI v1–v5) and TCP port (ABI v4+)
//!    sandboxing behind `#[cfg(all(feature = "landlock-linux", target_os = "linux"))]`.
//!
//! NOTE: Excluded from default offline workspace resolution. Must be built and verified
//! on an online host (and Linux kernel >= 5.13 for Landlock enforcement).

#![forbid(unsafe_code)]

use sandbox_core::compiler::{compile_landlock, compile_wasi, LandlockPlan, WasiPlan};
use sandbox_core::policy::{CapabilityManifest, PolicyError};
use serde::{Deserialize, Serialize};
use std::fmt;

/// Adapter error surfaced by Wasmtime or Landlock integration layers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AdapterError {
    Policy(String),
    UnsupportedPlatform(String),
    RuntimeInit(String),
    ExecutionTrapped(String),
    LandlockApply(String),
}

impl From<PolicyError> for AdapterError {
    fn from(e: PolicyError) -> Self {
        Self::Policy(e.to_string())
    }
}

impl fmt::Display for AdapterError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Policy(m) => write!(f, "policy error: {}", m),
            Self::UnsupportedPlatform(m) => write!(f, "unsupported platform: {}", m),
            Self::RuntimeInit(m) => write!(f, "wasmtime init error: {}", m),
            Self::ExecutionTrapped(m) => write!(f, "wasm execution trapped: {}", m),
            Self::LandlockApply(m) => write!(f, "landlock apply error: {}", m),
        }
    }
}

impl std::error::Error for AdapterError {}

/// Portable summary of the runtime enforcement envelope serialized via `serde`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RuntimeEnvelopeSummary {
    pub profile_name: String,
    pub cpu_fuel: u64,
    pub wall_timeout_ms: u64,
    pub memory_mib: u64,
    pub max_table_elements: u32,
    pub landlock_abi: u8,
    pub preopen_count: usize,
    pub http_enabled: bool,
}

impl RuntimeEnvelopeSummary {
    pub fn from_manifest(manifest: &CapabilityManifest) -> Result<Self, AdapterError> {
        let wasi = compile_wasi(manifest)?;
        let ll = compile_landlock(manifest, manifest.target_landlock_abi)?;
        Ok(Self {
            profile_name: manifest.profile_name.clone(),
            cpu_fuel: wasi.cpu_fuel,
            wall_timeout_ms: wasi.wall_timeout_ms,
            memory_mib: wasi.memory_mib,
            max_table_elements: wasi.max_table_elements,
            landlock_abi: ll.abi_version,
            preopen_count: wasi.preopens.len(),
            http_enabled: wasi.http_enabled,
        })
    }

    pub fn to_json_string(&self) -> Result<String, AdapterError> {
        serde_json::to_string_pretty(self).map_err(|e| AdapterError::RuntimeInit(e.to_string()))
    }
}

/// Prepared enforcement bundle derived strictly from a validated [`CapabilityManifest`].
#[derive(Debug, Clone)]
pub struct PreparedSandbox {
    pub wasi: WasiPlan,
    pub landlock: LandlockPlan,
}

impl PreparedSandbox {
    pub fn prepare(manifest: &CapabilityManifest) -> Result<Self, AdapterError> {
        let wasi = compile_wasi(manifest)?;
        let landlock = compile_landlock(manifest, manifest.target_landlock_abi)?;
        Ok(Self { wasi, landlock })
    }
}

// ============================================================================
// Wasmtime Runtime Adapter (`--features wasmtime-runtime`)
// ============================================================================

#[cfg(feature = "wasmtime-runtime")]
pub mod wasmtime_adapter {
    use super::*;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;
    use std::thread;
    use std::time::Duration;
    use wasmtime::{Config, Engine, Linker, Module, ResourceLimiter, Store, StoreLimits, StoreLimitsBuilder};

    /// Store state attaching Wasmtime resource limits to a sandboxed guest invocation.
    pub struct SandboxState {
        limits: StoreLimits,
    }

    impl SandboxState {
        fn new(plan: &WasiPlan) -> Self {
            let limits = StoreLimitsBuilder::new()
                .memory_size(plan.max_memory_bytes as usize)
                .table_elements(plan.max_table_elements as usize)
                .instances(1)
                .memories(1)
                .tables(4)
                .build();
            Self { limits }
        }
    }

    impl ResourceLimiter for SandboxState {
        fn memory_growing(
            &mut self,
            current: usize,
            desired: usize,
            maximum: Option<usize>,
        ) -> wasmtime::Result<bool> {
            self.limits.memory_growing(current, desired, maximum)
        }

        fn table_growing(
            &mut self,
            current: usize,
            desired: usize,
            maximum: Option<usize>,
        ) -> wasmtime::Result<bool> {
            self.limits.table_growing(current, desired, maximum)
        }

        fn instances(&self) -> usize {
            self.limits.instances()
        }

        fn tables(&self) -> usize {
            self.limits.tables()
        }

        fn memories(&self) -> usize {
            self.limits.memories()
        }
    }

    /// Build a Wasmtime [`Engine`] configured with fuel metering and epoch interruption.
    pub fn build_engine() -> Result<Engine, AdapterError> {
        let mut config = Config::new();
        config.consume_fuel(true);
        config.epoch_interruption(true);
        Engine::new(&config).map_err(|e| AdapterError::RuntimeInit(e.to_string()))
    }

    /// Execute a zero-import exported `() -> ()` entry function under strict fuel,
    /// epoch wall-timeout, and memory/table resource caps.
    ///
    /// Note: WASI host imports (`wasi:filesystem`, `wasi:http`) require wiring
    /// `wasmtime-wasi` / `wasmtime-wasi-http` according to `plan.preopens` and `plan.allowed_origins`.
    pub fn run_pure_wasm_export(
        wasm_bytes: &[u8],
        export_name: &str,
        plan: &WasiPlan,
    ) -> Result<u64, AdapterError> {
        let engine = build_engine()?;
        let module =
            Module::new(&engine, wasm_bytes).map_err(|e| AdapterError::RuntimeInit(e.to_string()))?;

        let mut store = Store::new(&engine, SandboxState::new(plan));
        store.limiter(|state| state);
        store
            .set_fuel(plan.cpu_fuel)
            .map_err(|e| AdapterError::RuntimeInit(e.to_string()))?;
        store.set_epoch_deadline(1);

        // Watchdog thread advances engine epoch once wall_timeout_ms elapses.
        let done = Arc::new(AtomicBool::new(false));
        let done_flag = Arc::clone(&done);
        let engine_clone = engine.clone();
        let timeout_ms = plan.wall_timeout_ms.max(1);
        let watchdog = thread::spawn(move || {
            let step = Duration::from_millis(25);
            let mut elapsed = Duration::ZERO;
            let limit = Duration::from_millis(timeout_ms);
            while elapsed < limit {
                if done_flag.load(Ordering::Relaxed) {
                    return;
                }
                thread::sleep(step);
                elapsed = elapsed.saturating_add(step);
            }
            if !done_flag.load(Ordering::Relaxed) {
                engine_clone.increment_epoch();
            }
        });

        let linker: Linker<SandboxState> = Linker::new(&engine);
        let instance = linker
            .instantiate(&mut store, &module)
            .map_err(|e| {
                done.store(true, Ordering::Relaxed);
                let _ = watchdog.join();
                AdapterError::ExecutionTrapped(e.to_string())
            })?;
        let func = instance
            .get_typed_func::<(), ()>(&mut store, export_name)
            .map_err(|e| {
                done.store(true, Ordering::Relaxed);
                let _ = watchdog.join();
                AdapterError::ExecutionTrapped(e.to_string())
            })?;

        let call_res = func.call(&mut store, ());
        done.store(true, Ordering::Relaxed);
        let _ = watchdog.join();

        call_res.map_err(|e| AdapterError::ExecutionTrapped(e.to_string()))?;
        let remaining = store.get_fuel().unwrap_or(0);
        Ok(plan.cpu_fuel.saturating_sub(remaining))
    }
}

// ============================================================================
// Linux Landlock LSM Adapter (`--features landlock-linux`, Linux only)
// ============================================================================

#[cfg(all(feature = "landlock-linux", target_os = "linux"))]
pub mod landlock_adapter {
    use super::*;
    use landlock::{
        path_beneath_rules, Access, AccessFs, AccessNet, CompatLevel, Compatible, NetPort,
        Ruleset, RulesetAttr, RulesetCreatedAttr, RulesetStatus, ABI,
    };

    fn parse_abi(v: u8) -> Result<ABI, AdapterError> {
        match v {
            1 => Ok(ABI::V1),
            2 => Ok(ABI::V2),
            3 => Ok(ABI::V3),
            4 => Ok(ABI::V4),
            5 => Ok(ABI::V5),
            other => Err(AdapterError::Policy(format!("unsupported Landlock ABI {}", other))),
        }
    }

    fn access_fs_from_names(names: &[String], abi: ABI) -> AccessFs {
        let mut mask = AccessFs::empty();
        for n in names {
            mask |= match n.as_str() {
                "Execute" => AccessFs::Execute,
                "WriteFile" => AccessFs::WriteFile,
                "ReadFile" => AccessFs::ReadFile,
                "ReadDir" => AccessFs::ReadDir,
                "RemoveDir" => AccessFs::RemoveDir,
                "RemoveFile" => AccessFs::RemoveFile,
                "MakeChar" => AccessFs::MakeChar,
                "MakeDir" => AccessFs::MakeDir,
                "MakeReg" => AccessFs::MakeReg,
                "MakeSock" => AccessFs::MakeSock,
                "MakeFifo" => AccessFs::MakeFifo,
                "MakeBlock" => AccessFs::MakeBlock,
                "MakeSym" => AccessFs::MakeSym,
                "Refer" if abi >= ABI::V2 => AccessFs::Refer,
                "Truncate" if abi >= ABI::V3 => AccessFs::Truncate,
                "IoctlDev" if abi >= ABI::V5 => AccessFs::IoctlDev,
                _ => AccessFs::empty(),
            };
        }
        mask
    }

    /// Apply a compiled [`LandlockPlan`] to the current Linux thread/process (`restrict_self`).
    ///
    /// Returns the resulting [`RulesetStatus`] so callers can fail closed if the kernel
    /// reports `NotEnforced` when strict isolation is required.
    pub fn apply_landlock_plan(plan: &LandlockPlan) -> Result<RulesetStatus, AdapterError> {
        let abi = parse_abi(plan.abi_version)?;
        let mut ruleset = Ruleset::default()
            .set_compatibility(CompatLevel::BestEffort)
            .handle_access(AccessFs::from_all(abi))
            .map_err(|e| AdapterError::LandlockApply(e.to_string()))?;

        if abi >= ABI::V4 && !plan.handled_access_net.is_empty() {
            ruleset = ruleset
                .handle_access(AccessNet::from_all(abi))
                .map_err(|e| AdapterError::LandlockApply(e.to_string()))?;
        }

        let mut created = ruleset
            .create()
            .map_err(|e| AdapterError::LandlockApply(e.to_string()))?;

        for pr in &plan.path_rules {
            let rights = access_fs_from_names(&pr.access_fs, abi);
            if rights.is_empty() {
                continue;
            }
            created = created
                .add_rules(path_beneath_rules(&[pr.path.as_str()], rights))
                .map_err(|e| AdapterError::LandlockApply(e.to_string()))?;
        }

        if abi >= ABI::V4 {
            for nr in &plan.net_rules {
                let mut net_mask = AccessNet::empty();
                for name in &nr.access_net {
                    match name.as_str() {
                        "BindTcp" => net_mask |= AccessNet::BindTcp,
                        "ConnectTcp" => net_mask |= AccessNet::ConnectTcp,
                        _ => {}
                    }
                }
                if !net_mask.is_empty() {
                    created = created
                        .add_rule(NetPort::new(nr.port, net_mask))
                        .map_err(|e| AdapterError::LandlockApply(e.to_string()))?;
                }
            }
        }

        let status = created
            .restrict_self()
            .map_err(|e| AdapterError::LandlockApply(e.to_string()))?;
        Ok(status.ruleset)
    }
}

/// Non-Linux or disabled-feature fallback stub failing closed with `UnsupportedPlatform`.
#[cfg(not(all(feature = "landlock-linux", target_os = "linux")))]
pub mod landlock_adapter {
    use super::*;

    pub fn apply_landlock_plan(_plan: &LandlockPlan) -> Result<(), AdapterError> {
        Err(AdapterError::UnsupportedPlatform(
            "Landlock enforcement requires Linux (kernel >= 5.13) and --features landlock-linux"
                .to_string(),
        ))
    }
}
