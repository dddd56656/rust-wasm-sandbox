#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

INCLUDE_WASM="${1:-0}"

echo "==> Validating policy JSON files"
python3 -c '
import glob, json
files = sorted(glob.glob("policies/*.json"))
assert len(files) == 3, files
for p in files:
    d = json.load(open(p, encoding="utf-8"))
    assert d["schema_version"] == "1.0" and d["default_deny"] is True
    print("OK:", p, d["profile_name"])
'

echo "==> Checking and testing zero-dependency core & CLI (--offline)"
cargo check --workspace --offline --all-targets
cargo test --workspace --offline

echo "==> Smoke-testing CLI demo & policy compilers"
cargo run --release -p sandbox-cli --offline -- demo > /dev/null
for p in policies/*.json; do
    cargo run --release -p sandbox-cli --offline -- check-policy --policy "$p"
done

if [ "$INCLUDE_WASM" = "--with-wasm" ] || [ "$INCLUDE_WASM" = "1" ]; then
    echo "==> Checking optional sandbox-wasm (online fetch; Linux kernel needed for landlock)"
    cargo check --manifest-path crates/sandbox-wasm/Cargo.toml --features "wasmtime-runtime,landlock-linux"
fi
