#!/usr/bin/env bash
# Zero-cost repeatable Google Cloud Run deployment for nokyma-playground.
# Scales to zero when idle (2M free requests/month, 360k vCPU-s, 180k GiB-s).
set -euo pipefail

PROJECT_ID="${GCP_PROJECT_ID:?Set GCP_PROJECT_ID=<your-gcp-project-id>}"
REGION="${GCP_REGION:-europe-west1}"
SERVICE_NAME="${CLOUD_RUN_SERVICE:-nokyma-playground}"

echo "Deploying ${SERVICE_NAME} to Google Cloud Run (${PROJECT_ID} / ${REGION})..."
gcloud run deploy "${SERVICE_NAME}" \
  --project "${PROJECT_ID}" \
  --region "${REGION}" \
  --source . \
  --platform managed \
  --allow-unauthenticated \
  --min-instances 0 \
  --max-instances 2 \
  --cpu 1 \
  --memory 512Mi \
  --concurrency 32 \
  --timeout 30 \
  --set-env-vars "NOKYMAC_BIN=/usr/local/bin/nokymac"

echo "Done! Your live Nokyma Playground URL is printed above."
