# ==============================================================================
# Nokyma Web Playground — architecture-aware multi-stage image
# ==============================================================================
# syntax=docker/dockerfile:1
FROM rust:1.85-bookworm AS builder

WORKDIR /src
COPY Cargo.toml Cargo.lock* ./
COPY src ./src
COPY web ./web
COPY snippets ./snippets

RUN cargo build --release

FROM debian:bookworm-slim AS runtime

ARG TARGETARCH
ARG NOKYMA_VERSION=v1.1.1
ARG NOKYMA_SHA256_AMD64=c5348ff36db7aef70d6eb1cac2a5be71affab5c13277cbb89b0dcd886bd59703
ARG NOKYMA_SHA256_ARM64=1a4279081bee631347c8ad2aa3c831f08fc8d62898cc3151c93bbd68658d34ed

RUN apt-get update && \
    apt-get install -y --no-install-recommends ca-certificates curl gcc libc6-dev && \
    rm -rf /var/lib/apt/lists/* && \
    case "$TARGETARCH" in \
      amd64) NOKYMA_ARCH="x86_64-unknown-linux-gnu"; NOKYMA_SHA256="$NOKYMA_SHA256_AMD64" ;; \
      arm64) NOKYMA_ARCH="aarch64-unknown-linux-gnu"; NOKYMA_SHA256="$NOKYMA_SHA256_ARM64" ;; \
      *) echo "Unsupported target architecture: $TARGETARCH" >&2; exit 1 ;; \
    esac && \
    test -n "$NOKYMA_SHA256" || (echo "Missing pinned SHA-256 for $TARGETARCH; set NOKYMA_SHA256_ARM64 after publishing the ARM64 release" >&2; exit 1) && \
    ARCHIVE="nokymac-${NOKYMA_VERSION}-${NOKYMA_ARCH}.tar.gz" && \
    URL="https://github.com/nokyma-lang/nokyma/releases/download/${NOKYMA_VERSION}/${ARCHIVE}" && \
    curl -fsSL "$URL" -o /tmp/nokymac.tar.gz && \
    echo "${NOKYMA_SHA256}  /tmp/nokymac.tar.gz" | sha256sum -c - && \
    mkdir -p /tmp/nokyma-pkg && \
    tar -xzf /tmp/nokymac.tar.gz -C /tmp/nokyma-pkg && \
    install -m 0755 /tmp/nokyma-pkg/nokymac /usr/local/bin/nokymac && \
    rm -rf /tmp/nokymac.tar.gz /tmp/nokyma-pkg && \
    groupadd --system nokyma && \
    useradd --system --gid nokyma --create-home --home-dir /home/nokyma nokyma

COPY --from=builder /src/target/release/nokyma-playground /usr/local/bin/nokyma-playground

ENV PLAYGROUND_BIND=0.0.0.0:8090
ENV NOKYMAC_BIN=/usr/local/bin/nokymac
ENV PETSHOP_URL=http://petshop-api:8080

USER nokyma
WORKDIR /home/nokyma
EXPOSE 8090
ENTRYPOINT ["/usr/local/bin/nokyma-playground"]
CMD ["--bind", "0.0.0.0:8090", "--nokymac", "/usr/local/bin/nokymac", "--petshop", "http://petshop-api:8080"]
