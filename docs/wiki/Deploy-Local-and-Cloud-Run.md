# Deploy Local & Cloud Run

## Local Development (`127.0.0.1` Only)

```bash
NOKYMAC_BIN=/path/to/nokymac \
PLAYGROUND_BIND=127.0.0.1:8090 \
cargo run --release
```

## Docker / Cloud Run

See [`DEPLOY_CLOUD_RUN.md`](https://github.com/nokyma-lang/nokyma-playground/blob/main/DEPLOY_CLOUD_RUN.md). Always deploy in an isolated container/VM with strict cgroup quotas and zero access to internal corporate networks or cloud metadata endpoints.
