#!/usr/bin/env bash
# RUN IN GOOGLE CLOUD SHELL (from the repository root):
#   bash deploy/deploy-service-principal.sh   # live: runs approved responses (and session revocation on its own)
#
# Deploys to Cloud Run with one Microsoft service principal for everything: the secrets TENANT_ID, CLIENT_ID,
# CLIENT_SECRET, SUBSCRIPTION_ID, RESOURCE_GROUP, WORKSPACE_NAME and WORKSPACE_ID in Secret Manager.
# Secrets with other names: export SECRET_<SETTING>=<secret name> first, e.g. SECRET_CLIENT_SECRET=sentinel-sp-secret.
set -euo pipefail

export SHARED_SERVICE_PRINCIPAL=true
exec bash "$(dirname "$0")/deploy.sh"
