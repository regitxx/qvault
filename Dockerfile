FROM rust:1-bookworm AS builder

WORKDIR /app
COPY Cargo.toml Cargo.lock ./
COPY src ./src
COPY contracts ./contracts

RUN cargo build --release --bin qvault

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates && rm -rf /var/lib/apt/lists/*
COPY --from=builder /app/target/release/qvault /usr/local/bin/qvault

ENV PORT=8090
EXPOSE 8090

ENTRYPOINT ["qvault", "serve", "--host", "0.0.0.0"]
