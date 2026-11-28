# syntax=docker/dockerfile:1

# Multi-architecture build: linux/amd64 + linux/arm64.
# Rust has no CGO, but rusqlite/bundled + ring need a C toolchain at build time.
FROM rust:1-alpine AS builder

ARG TARGETOS=linux
ARG TARGETARCH
ARG TARGETVARIANT

WORKDIR /app

# Lightweight Alpine + musl base. Native target is selected by Buildx/QEMU,
# so no hard-coded x86_64 target is used.
RUN apk add --no-cache \
    ca-certificates \
    clang \
    gcc \
    make \
    cmake \
    musl-dev \
    perl \
    pkgconf

COPY Cargo.toml Cargo.lock ./
COPY src ./src
RUN mkdir -p /app/empty

RUN cargo build --release --locked

# Minimal runtime: no shell, no package manager, no source IP logging.
FROM scratch

COPY --from=builder /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=builder /app/target/release/doh-to-dns /doh-to-dns
COPY config.yml /etc/doh-to-dns/config.yml
COPY --from=builder --chown=65534:65534 /app/empty /data

VOLUME ["/data"]
EXPOSE 53/udp 53/tcp 4000
USER 65534:65534

ENTRYPOINT ["/doh-to-dns", "--config", "/etc/doh-to-dns/config.yml"]
