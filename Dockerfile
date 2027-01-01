# ==============================================================================
# Nokyma Web Playground — architecture-aware multi-stage image
# ==============================================================================
# syntax=docker/dockerfile:1
FROM rust:1.88-bookworm AS builder

WORKDIR /src
COPY Cargo.toml Cargo.lock* ./
COPY src ./src
COPY web ./web
COPY snippets ./snippets

RUN cargo build --release

FROM debian:bookworm-slim AS runtime

ARG TARGETARCH
ARG NOKYMA_VERSION=v0.10.0-beta.4
ARG NOKYMA_SHA256_AMD64=9e80b7a3ccc33a1f4b305b2c15cc3d7ece407012c806dce450f6965a7649385a
ARG NOKYMA_SHA256_ARM64=ed90111e455d8423f3b28af7fd24f462c5182a269df0f1905fc454799381bb54

RUN apt-get update && \
    apt-get install -y --no-install-recommends ca-certificates curl gcc libc6-dev && \
    rm -rf /var/lib/apt/lists/* && \
    case "$TARGETARCH" in \
      amd64) NOKYMA_ARCH="x86_64-unknown-linux-gnu"; NOKYMA_SHA256="$NOKYMA_SHA256_AMD64" ;; \
      arm64) NOKYMA_ARCH="aarch64-unknown-linux-gnu"; NOKYMA_SHA256="$NOKYMA_SHA256_ARM64" ;; \
      *) echo "Unsupported target architecture: $TARGETARCH" >&2; exit 1 ;; \
    esac && \
    test -n "$NOKYMA_SHA256" || (echo "Missing pinned SHA-256 for $TARGETARCH" >&2; exit 1) && \
    ARCHIVE="nokymac-${NOKYMA_VERSION}-${NOKYMA_ARCH}.tar.gz" && \
    URL="https://github.com/nokyma-lang/nokyma/releases/download/${NOKYMA_VERSION}/${ARCHIVE}" && \
    curl -fsSL "$URL" -o /tmp/nokymac.tar.gz && \
    echo "${NOKYMA_SHA256}  /tmp/nokymac.tar.gz" | sha256sum -c - && \
    mkdir -p /tmp/nokyma-pkg && \
    tar -xzf /tmp/nokymac.tar.gz -C /tmp/nokyma-pkg && \
    install -m 0755 /tmp/nokyma-pkg/nokymac /usr/local/bin/nokymac && \
    if [ -f /tmp/nokyma-pkg/libnokyma_rt_cabi.a ]; then install -m 0644 /tmp/nokyma-pkg/libnokyma_rt_cabi.a /usr/local/lib/libnokyma_rt_cabi.a; fi && \
    rm -rf /tmp/nokymac.tar.gz /tmp/nokyma-pkg && \
    groupadd --system nokyma && \
    useradd --system --gid nokyma --create-home --home-dir /home/nokyma nokyma

COPY --from=builder /src/target/release/nokyma-playground /usr/local/bin/nokyma-playground

ENV PORT=8090
ENV NOKYMAC_BIN=/usr/local/bin/nokymac
ENV PETSHOP_URL=http://petshop-api:8080

USER nokyma
WORKDIR /home/nokyma
EXPOSE 8090
ENTRYPOINT ["/usr/local/bin/nokyma-playground"]
CMD ["--nokymac", "/usr/local/bin/nokymac"]
