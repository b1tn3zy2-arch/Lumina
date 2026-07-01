# Stage 1: Build
FROM rust:1.85-slim-bookworm AS builder

RUN apt-get update && apt-get install -y --no-install-recommends \
    pkg-config \
    libssl-dev \
    protobuf-compiler \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

# Cache dependencies
COPY Cargo.toml Cargo.lock* ./
COPY libs/core/Cargo.toml libs/core/
COPY apps/server/Cargo.toml apps/server/
RUN mkdir -p libs/core/src apps/server/src && \
    echo "fn main() {}" > libs/core/src/lib.rs && \
    echo "fn main() {}" > apps/server/src/main.rs
RUN cargo build --release --package lumina-server 2>/dev/null || true

# Real build
COPY . .
RUN cargo build --release --package lumina-server

# Stage 2: Runtime
FROM debian:bookworm-slim

RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates \
    libssl3 \
    curl \
    && rm -rf /var/lib/apt/lists/*

RUN groupadd --system lumina && \
    useradd --system --gid lumina --create-home lumina

WORKDIR /home/lumina

COPY --from=builder /app/target/release/lumina-server /usr/local/bin/lumina-server

EXPOSE 9443
EXPOSE 9444
EXPOSE 8080

USER lumina

HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
    CMD curl --fail http://localhost:8080/readyz || exit 1

ENTRYPOINT ["lumina-server"]
