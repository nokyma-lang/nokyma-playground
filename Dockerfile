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

ARG NOKYMA_VERSION=v1.1.0
ARG NOKYMA_SHA256=eaa7f597ac5a6ef7d1260eee7760bb0ab068d61739fed3eb7e39260ffc3f569b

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
