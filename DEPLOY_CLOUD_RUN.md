# Deploying `nokyma-playground` to Google Cloud Run (0 €/month Free Tier)

`nokyma-playground` is a single self-contained Rust + `nokymac` container that honors Cloud Run's `PORT` environment variable automatically and scales to **zero instances** when idle.

## Prerequisites
- A Google Cloud project with **Cloud Run**, **Cloud Build**, and **Artifact Registry** APIs enabled.
- `gcloud` CLI authenticated (`gcloud auth login`).

## One-Command Deployment

```bash
export GCP_PROJECT_ID="your-gcp-project-id"
export GCP_REGION="europe-west1"   # optional (default: europe-west1)
chmod +x deploy/deploy-cloudrun.sh
./deploy/deploy-cloudrun.sh
```

## Free-Tier Guardrails Applied
- `--min-instances 0`: zero idle billing.
- `--max-instances 2`: caps burst traffic safely within the monthly free tier (2M requests, 360k vCPU-seconds, 180k GiB-seconds).
- `--cpu 1 --memory 512Mi --concurrency 32 --timeout 30`: matches the embedded `nokymac` sandbox resource limits.
- Client-side **Browser WASM** and **WASM Host Plugin Sandbox** execute user code inside the visitor's own browser (`WebAssembly.instantiate`), keeping server CPU near zero!

## Smoke-Testing Your Live Deployment

```bash
URL=$(gcloud run services describe nokyma-playground --region "${GCP_REGION:-europe-west1}" --format 'value(status.url)')
curl -s "${URL}/health"
curl -s "${URL}/api/meta" | head -c 300
```
