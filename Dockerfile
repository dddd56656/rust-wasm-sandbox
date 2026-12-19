# Multi-stage container build for rust-wasm-sandbox.
# Default stage builds the zero-dependency `sandbox-cli` (no crates.io fetch needed).
# Pass `--build-arg ENABLE_WASM_ADAPTER=1` on an online Linux host to also check `sandbox-wasm`.

FROM rust:1.85-slim AS builder

ARG ENABLE_WASM_ADAPTER=0
WORKDIR /src

COPY Cargo.toml LICENSE ./
COPY policies ./policies
COPY crates/sandbox-core ./crates/sandbox-core
COPY crates/sandbox-cli ./crates/sandbox-cli
COPY crates/sandbox-wasm ./crates/sandbox-wasm

RUN cargo test --workspace --offline && \
    cargo build --release -p sandbox-cli --offline

RUN if [ "$ENABLE_WASM_ADAPTER" = "1" ]; then \
        cargo check --manifest-path crates/sandbox-wasm/Cargo.toml --features "wasmtime-runtime,landlock-linux"; \
    fi

FROM debian:12-slim AS runtime

RUN apt-get update && \
    apt-get install -y --no-install-recommends ca-certificates && \
    rm -rf /var/lib/apt/lists/* && \
    useradd --system --uid 10001 --no-create-home sandbox

COPY --from=builder /src/target/release/sandbox-cli /usr/local/bin/sandbox-cli
COPY --from=builder /src/policies /opt/rust-wasm-sandbox/policies

USER sandbox
WORKDIR /opt/rust-wasm-sandbox
ENTRYPOINT ["/usr/local/bin/sandbox-cli"]
CMD ["demo"]
