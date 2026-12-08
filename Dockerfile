# ==============================================================================
# Nokyma Web Playground — Standalone Multi-Stage Docker Image (Non-Root, SHA-256 Pinned)
# Consumes pinned nokymac releases from https://github.com/nokyma-lang/nokyma
# ==============================================================================
FROM rust:1.85-bookworm AS builder

WORKDIR /src
COPY Cargo.toml Cargo.lock* ./
COPY src ./src
COPY web ./web
COPY snippets ./snippets

RUN cargo build --release

FROM debian:bookworm-slim AS runtime

ARG NOKYMA_VERSION=v1.0.3
ARG NOKYMA_SHA256=060bfc114e15b2cb6d8eb5f6983b1c6904e6d2ad2940dfb59a30f00c443651c6

RUN apt-get update && \
    apt-get install -y --no-install-recommends ca-certificates curl gcc libc6-dev && \
    rm -rf /var/lib/apt/lists/* && \
    URL="https://github.com/nokyma-lang/nokyma/releases/download/${NOKYMA_VERSION}/nokymac-${NOKYMA_VERSION}-x86_64-unknown-linux-gnu.tar.gz" && \
    curl -fsSL "$URL" -o /tmp/nokymac.tar.gz && \
    echo "${NOKYMA_SHA256}  /tmp/nokymac.tar.gz" | sha256sum -c - && \
    mkdir -p /tmp/nokyma-pkg && \
    tar -xzf /tmp/nokymac.tar.gz -C /tmp/nokyma-pkg && \
    install -m 0755 /tmp/nokyma-pkg/nokymac /usr/local/bin/nokymac && \
    rm -rf /tmp/nokymac.tar.gz /tmp/nokyma-pkg && \
    mkdir -p /etc/nokyma && \
    groupadd --system nokyma && \
    useradd --system --gid nokyma --create-home --home-dir /home/nokyma nokyma

COPY --from=builder /src/target/release/nokyma-playground /usr/local/bin/nokyma-playground
COPY sandbox/nsjail.cfg /etc/nokyma/nsjail.cfg

ENV PLAYGROUND_BIND=0.0.0.0:8090
ENV NOKYMAC_BIN=/usr/local/bin/nokymac
ENV PETSHOP_URL=http://petshop-api:8080

USER nokyma
WORKDIR /home/nokyma
EXPOSE 8090
ENTRYPOINT ["/usr/local/bin/nokyma-playground"]
CMD ["--bind", "0.0.0.0:8090", "--nokymac", "/usr/local/bin/nokymac", "--petshop", "http://petshop-api:8080"]
