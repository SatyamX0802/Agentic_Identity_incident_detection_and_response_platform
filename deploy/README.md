# deploy/

| File | Use |
|---|---|
| `Dockerfile` | Single image: React build + FastAPI on Python 3.12, non-root, one worker. Build from repo root: `docker build -f deploy/Dockerfile .` |
| `deploy.sh` | **RUN IN GOOGLE CLOUD SHELL** from the repo root. Enables APIs, creates Artifact Registry + runtime SA with least-privilege roles, checks secrets exist, builds with Cloud Build, deploys to Cloud Run (`poc-y-in2505067`, `us-central1`), runs health checks. |

| `deploy-service-principal.sh` | **RUN IN GOOGLE CLOUD SHELL**: `bash deploy/deploy-service-principal.sh` (live: approved responses run). One service principal for everything, from the secrets `TENANT_ID`, `CLIENT_ID`, `CLIENT_SECRET`, `SUBSCRIPTION_ID`, `RESOURCE_GROUP`, `WORKSPACE_NAME`, `WORKSPACE_ID`. See `docs/TESTING_AND_DEPLOYMENT.md` §4b. |

Full instructions, secrets and live verification: `docs/TESTING_AND_DEPLOYMENT.md`.

## enable_vertex_ai.sh

**RUN IN GOOGLE CLOUD SHELL:** `bash deploy/enable_vertex_ai.sh` — enables the Vertex AI API, grants `roles/aiplatform.user` to the runtime service account, makes one test call to the configured model and sets `VERTEX_AI_ENABLED=true` on the Cloud Run service.
