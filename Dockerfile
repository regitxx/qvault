FROM rust:1-bookworm AS builder

RUN rustup target add wasm32-unknown-unknown

WORKDIR /app
COPY Cargo.toml Cargo.lock ./
COPY src ./src
COPY contracts ./contracts
COPY wasm ./wasm
COPY assets ./assets

# Build browser WebAssembly zero-server-trust signer first, then embed into native binary
RUN cd wasm && cargo build --release --target wasm32-unknown-unknown && mkdir -p /app/assets && cp target/wasm32-unknown-unknown/release/qvault_wasm.wasm /app/assets/qvault.wasm
RUN cargo build --release --bin qvault

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates && rm -rf /var/lib/apt/lists/*
COPY --from=builder /app/target/release/qvault /usr/local/bin/qvault

ENV PORT=8090
EXPOSE 8090

ENTRYPOINT ["qvault", "serve", "--host", "0.0.0.0"]
