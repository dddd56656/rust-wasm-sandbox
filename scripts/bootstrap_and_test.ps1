param(
    [switch]$IncludeWasmAdapter,
    [switch]$Docker
)

$ErrorActionPreference = "Stop"
$RepoRoot = Resolve-Path (Join-Path $PSScriptRoot "..")
Set-Location $RepoRoot

Write-Host "==> Validating policy JSON files"
python -c "import glob, json; files=sorted(glob.glob('policies/*.json')); assert len(files)==3; [print('OK:', p, json.load(open(p, encoding='utf-8'))['profile_name']) for p in files]"

if ($Docker) {
    Write-Host "==> Building and running Docker test stage (rust:1.85-slim)"
    docker build --target builder -t rust-wasm-sandbox:builder .
    docker build -t rust-wasm-sandbox:latest .
    docker run --rm rust-wasm-sandbox:latest demo
    exit $LASTEXITCODE
}

Write-Host "==> Running offline cargo check (all targets)"
cargo check --workspace --offline --all-targets

if (Get-Command link.exe -ErrorAction SilentlyContinue) {
    Write-Host "==> MSVC linker detected; running cargo test --workspace --offline"
    cargo test --workspace --offline
} else {
    Write-Warning "MSVC link.exe not found on PATH. Skipped linking/running cargo test locally; run on Linux/Docker (-Docker) or install MSVC Build Tools."
}

if ($IncludeWasmAdapter) {
    Write-Host "==> Checking optional sandbox-wasm (requires online cargo fetch)"
    cargo check --manifest-path crates/sandbox-wasm/Cargo.toml --features wasmtime-runtime
}
