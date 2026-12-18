#!/usr/bin/env bash
# RUN IN GOOGLE CLOUD SHELL (from the repository root): bash deploy/deploy.sh
#
# Builds the image with Cloud Build, pushes it to Artifact Registry and deploys one Cloud Run instance.
# Idempotent: re-running updates the service. It never reads, prints or stores secret values; secrets must
# already exist in Secret Manager (see docs/TESTING_AND_DEPLOYMENT.md §4).
set -euo pipefail

PROJECT_ID="${PROJECT_ID:-poc-y-in2505067}"
REGION="${REGION:-us-central1}"
SERVICE_NAME="${SERVICE_NAME:-aiir-platform}"
AR_REPO="${AR_REPO:-aiir-platform}"
RUNTIME_SA="${RUNTIME_SA:-aiir-platform-run@${PROJECT_ID}.iam.gserviceaccount.com}"
VERTEX_AI_MODEL="${VERTEX_AI_MODEL:-gemini-3.5-flash}"
VERTEX_AI_LOCATION="${VERTEX_AI_LOCATION:-global}"
# true: one service principal (CLIENT_*) reads and writes when EXECUTOR_* secrets are absent.
ALLOW_SHARED_EXECUTOR_IDENTITY="${ALLOW_SHARED_EXECUTOR_IDENTITY:-false}"
# true: TENANT_ID, CLIENT_ID and CLIENT_SECRET are one service principal used for Sentinel, Log Analytics, Graph,
# Defender and response actions. Set by deploy/deploy-service-principal.sh.
SHARED_SERVICE_PRINCIPAL="${SHARED_SERVICE_PRINCIPAL:-false}"
if [[ "${SHARED_SERVICE_PRINCIPAL}" == "true" ]]; then ALLOW_SHARED_EXECUTOR_IDENTITY=true; fi
BOOTSTRAP_ADMIN_USER="${BOOTSTRAP_ADMIN_USER:-soctest@techmahindra.com}"
IMAGE_TAG="${IMAGE_TAG:-v0.14.0-$(date +%Y%m%d%H%M)}"
IMAGE_URI="${REGION}-docker.pkg.dev/${PROJECT_ID}/${AR_REPO}/${SERVICE_NAME}:${IMAGE_TAG}"

gcloud config set project "${PROJECT_ID}" >/dev/null

echo "==> Enabling required APIs"
gcloud services enable run.googleapis.com artifactregistry.googleapis.com cloudbuild.googleapis.com \
  secretmanager.googleapis.com logging.googleapis.com aiplatform.googleapis.com iamcredentials.googleapis.com --project="${PROJECT_ID}"

echo "==> Artifact Registry repository"
gcloud artifacts repositories describe "${AR_REPO}" --location="${REGION}" --project="${PROJECT_ID}" >/dev/null 2>&1 || \
  gcloud artifacts repositories create "${AR_REPO}" --repository-format=docker --location="${REGION}" \
    --description="AIIR Platform images" --project="${PROJECT_ID}"

echo "==> Runtime service account (least privilege)"
gcloud iam service-accounts describe "${RUNTIME_SA}" --project="${PROJECT_ID}" >/dev/null 2>&1 || \
  gcloud iam service-accounts create "${RUNTIME_SA%%@*}" --display-name="AIIR Platform Cloud Run runtime" --project="${PROJECT_ID}"
for ROLE in roles/aiplatform.user roles/logging.logWriter roles/logging.viewer roles/iam.securityReviewer; do
  gcloud projects add-iam-policy-binding "${PROJECT_ID}" --member="serviceAccount:${RUNTIME_SA}" \
    --role="${ROLE}" --condition=None >/dev/null
done

echo "==> Checking required secrets exist (values are not read)"
# Each setting is read from the Secret Manager secret of the same name, or from the name in SECRET_<SETTING>,
# e.g. SECRET_CLIENT_SECRET=sentinel-sp-secret.
secret_name () { local override="SECRET_$1"; echo "${!override:-$1}"; }
secret_exists () { gcloud secrets describe "$(secret_name "$1")" --project="${PROJECT_ID}" >/dev/null 2>&1; }
SP_SECRETS=(TENANT_ID CLIENT_ID CLIENT_SECRET SUBSCRIPTION_ID RESOURCE_GROUP WORKSPACE_NAME WORKSPACE_ID)
REQUIRED_SECRETS=(APP_SESSION_SECRET BOOTSTRAP_ADMIN_PASSWORD_HASH)
OPTIONAL_SECRETS=("${SP_SECRETS[@]}" DEFENDER_TENANT_ID DEFENDER_CLIENT_ID DEFENDER_CLIENT_SECRET WEBHOOK_SHARED_SECRET \
  EXECUTOR_TENANT_ID EXECUTOR_CLIENT_ID EXECUTOR_CLIENT_SECRET EXECUTOR_GCP_SERVICE_ACCOUNT \
  GTI_API_KEY ABUSEIPDB_API_KEY IPINFO_TOKEN)
if [[ "${SHARED_SERVICE_PRINCIPAL}" == "true" ]]; then
  REQUIRED_SECRETS+=("${SP_SECRETS[@]}")
  # Defender reads and all writes use the same service principal; separate Defender/executor apps are not mounted.
  OPTIONAL_SECRETS=(WEBHOOK_SHARED_SECRET EXECUTOR_GCP_SERVICE_ACCOUNT GTI_API_KEY ABUSEIPDB_API_KEY IPINFO_TOKEN)
fi
SECRET_FLAGS=()
USED_SECRETS=()
mount () { SECRET_FLAGS+=("$1=$(secret_name "$2"):latest"); USED_SECRETS+=("$(secret_name "$2")"); }
for S in "${REQUIRED_SECRETS[@]}"; do
  secret_exists "${S}" || {
    echo "Missing required secret $(secret_name "${S}") (for ${S}). Create it first (docs/TESTING_AND_DEPLOYMENT.md §4)." >&2; exit 1; }
  mount "${S}" "${S}"
done
for S in "${OPTIONAL_SECRETS[@]}"; do
  if secret_exists "${S}"; then
    mount "${S}" "${S}"
    echo "    using optional secret $(secret_name "${S}") for ${S}"
  fi
done
if [[ "${SHARED_SERVICE_PRINCIPAL}" == "true" ]]; then
  for S in TENANT_ID CLIENT_ID CLIENT_SECRET; do mount "DEFENDER_${S}" "${S}"; done
  echo "    one service principal: Defender reads and response actions use TENANT_ID, CLIENT_ID, CLIENT_SECRET"
fi
for S in $(printf '%s\n' "${USED_SECRETS[@]}" | sort -u); do
  gcloud secrets add-iam-policy-binding "${S}" --member="serviceAccount:${RUNTIME_SA}" \
    --role="roles/secretmanager.secretAccessor" --project="${PROJECT_ID}" >/dev/null
done

echo "==> Building ${IMAGE_URI} with Cloud Build"
cat > /tmp/aiir-cloudbuild.yaml <<YAML
steps:
- name: gcr.io/cloud-builders/docker
  args: ["build", "-f", "deploy/Dockerfile", "-t", "${IMAGE_URI}", "."]
images: ["${IMAGE_URI}"]
YAML
gcloud builds submit --config=/tmp/aiir-cloudbuild.yaml --project="${PROJECT_ID}" .

echo "==> Deploying Cloud Run service ${SERVICE_NAME}"
# --max-instances=1 + --min-instances=1: all state is in process memory; one warm instance.
# --no-cpu-throttling: the investigation pipeline runs in background threads after the request returns.
gcloud run deploy "${SERVICE_NAME}" \
  --project="${PROJECT_ID}" --region="${REGION}" --image="${IMAGE_URI}" \
  --service-account="${RUNTIME_SA}" --platform=managed --port=8080 \
  --cpu=1 --memory=1Gi --timeout=300 --concurrency=40 \
  --min-instances=1 --max-instances=1 --no-cpu-throttling \
  --allow-unauthenticated \
  --set-env-vars="APP_ENV=production,ALLOW_SHARED_EXECUTOR_IDENTITY=${ALLOW_SHARED_EXECUTOR_IDENTITY},COOKIE_SECURE=true,LOCAL_SNAPSHOT_ENABLED=false,GOOGLE_CLOUD_PROJECT=${PROJECT_ID},GOOGLE_CLOUD_LOCATION=${VERTEX_AI_LOCATION},GCP_REGION=${REGION},VERTEX_AI_ENABLED=true,VERTEX_AI_MODEL=${VERTEX_AI_MODEL},PIPELINE_EXECUTION=background,AUTO_INVESTIGATE=false,SENTINEL_POLL_INTERVAL_SECONDS=60,SENTINEL_INITIAL_LOOKBACK_HOURS=720,SENTINEL_MAX_INCIDENTS_PER_SYNC=200,BOOTSTRAP_ADMIN_USER=${BOOTSTRAP_ADMIN_USER}" \
  --set-secrets="$(IFS=,; echo "${SECRET_FLAGS[*]}")"

SERVICE_URL=$(gcloud run services describe "${SERVICE_NAME}" --project="${PROJECT_ID}" --region="${REGION}" --format="value(status.url)")
echo "==> Health checks against ${SERVICE_URL}"
curl -fsS "${SERVICE_URL}/healthz"; echo
curl -fsS "${SERVICE_URL}/readyz"; echo
echo "Done. Sign in, open Integrations and run the connectivity check to verify Vertex AI and Sentinel live."
