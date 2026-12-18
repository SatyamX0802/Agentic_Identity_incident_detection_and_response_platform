#!/usr/bin/env bash
# RUN IN GOOGLE CLOUD SHELL: bash deploy/enable_vertex_ai.sh
#
# Enables Vertex AI for the project and lets the AIIR Cloud Run service identity call it, then proves it with one
# real request using the configured model. Safe to re-run. Reads no secrets.
set -euo pipefail

PROJECT_ID="${PROJECT_ID:-poc-y-in2505067}"
REGION="${REGION:-us-central1}"
VERTEX_AI_LOCATION="${VERTEX_AI_LOCATION:-global}"
# The global endpoint has no region prefix in its host name.
VERTEX_AI_HOST="$([ "${VERTEX_AI_LOCATION}" = global ] || echo "${VERTEX_AI_LOCATION}-")aiplatform.googleapis.com"
VERTEX_AI_MODEL="${VERTEX_AI_MODEL:-gemini-3.5-flash}"
RUNTIME_SA="${RUNTIME_SA:-aiir-platform-run@${PROJECT_ID}.iam.gserviceaccount.com}"
SERVICE_NAME="${SERVICE_NAME:-aiir-platform}"

gcloud config set project "${PROJECT_ID}" >/dev/null

echo "==> Enabling the Vertex AI API (aiplatform.googleapis.com)"
gcloud services enable aiplatform.googleapis.com --project="${PROJECT_ID}"

echo "==> Granting roles/aiplatform.user to ${RUNTIME_SA}"
gcloud iam service-accounts describe "${RUNTIME_SA}" --project="${PROJECT_ID}" >/dev/null 2>&1 || \
  gcloud iam service-accounts create "${RUNTIME_SA%%@*}" --display-name="AIIR Platform Cloud Run runtime" --project="${PROJECT_ID}"
gcloud projects add-iam-policy-binding "${PROJECT_ID}" \
  --member="serviceAccount:${RUNTIME_SA}" --role="roles/aiplatform.user" --condition=None >/dev/null

echo "==> Test call to ${VERTEX_AI_MODEL} in ${VERTEX_AI_LOCATION} with your Cloud Shell identity"
TOKEN="$(gcloud auth print-access-token)"
HTTP=$(curl -s -o /tmp/aiir-vertex-check.json -w "%{http_code}" \
  -H "Authorization: Bearer ${TOKEN}" -H "Content-Type: application/json" \
  "https://${VERTEX_AI_HOST}/v1/projects/${PROJECT_ID}/locations/${VERTEX_AI_LOCATION}/publishers/google/models/${VERTEX_AI_MODEL}:generateContent" \
  -d '{"contents":[{"role":"user","parts":[{"text":"Reply with the single word ok."}]}]}')
if [ "${HTTP}" = "200" ]; then
  echo "    Vertex AI answered (HTTP 200). Model ${VERTEX_AI_MODEL} is available in ${VERTEX_AI_LOCATION}."
else
  echo "    Vertex AI returned HTTP ${HTTP}:" >&2
  head -c 600 /tmp/aiir-vertex-check.json >&2; echo >&2
  echo "    404 → model not available here: set VERTEX_AI_MODEL to a model your project lists, then re-run." >&2
  echo "    403 → API still propagating (wait a minute) or your account lacks permission." >&2
  exit 1
fi

if gcloud run services describe "${SERVICE_NAME}" --region="${REGION}" --project="${PROJECT_ID}" >/dev/null 2>&1; then
  echo "==> Making sure the running service has Vertex AI switched on"
  gcloud run services update "${SERVICE_NAME}" --region="${REGION}" --project="${PROJECT_ID}" \
    --update-env-vars="VERTEX_AI_ENABLED=true,VERTEX_AI_MODEL=${VERTEX_AI_MODEL},GOOGLE_CLOUD_PROJECT=${PROJECT_ID},GOOGLE_CLOUD_LOCATION=${VERTEX_AI_LOCATION}"
fi
echo "Done. In the app: Integrations → Run connectivity check should show Vertex AI as CONNECTED."
