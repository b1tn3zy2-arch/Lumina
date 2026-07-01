# Stage 1: Build
FROM rust:1.81-alpine AS builder

RUN apk add --no-cache \
    musl-dev \
    pkgconfig \
    protoc \
    protobuf-dev \
    openssl-dev

WORKDIR /app

# Cache dependencies
COPY Cargo.toml Cargo.lock* ./
COPY libs/core/Cargo.toml libs/core/
COPY apps/server/Cargo.toml apps/server/
RUN mkdir -p libs/core/src apps/server/src && \
    echo "fn main() {}" > libs/core/src/lib.rs && \
    echo "fn main() {}" > apps/server/src/main.rs
RUN cargo build --release --package lumina-server 2>/dev/null || true
RUN cargo build --release --package lumina-core 2>/dev/null || true

# Real build
COPY . .
RUN cargo build --release --package lumina-server

# Stage 2: Runtime
FROM alpine:3.20

RUN apk add --no-cache ca-certificates

COPY --from=builder /app/target/release/lumina-server /usr/local/bin/lumina-server

EXPOSE 8080

ENTRYPOINT ["lumina-server"]
