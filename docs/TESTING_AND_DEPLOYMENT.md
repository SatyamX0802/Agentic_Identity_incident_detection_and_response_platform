# TESTING_AND_DEPLOYMENT.md — AIIR Platform v6

Verification vocabulary used throughout: **Implemented** (code exists) · **Unit/API tested** (automated, external
providers mocked) · **Integration tested** (real component boundary exercised, no tenant) · **Live verified**
(against your Microsoft tenant / GCP project) · **Not verified**.

## 1. Results recorded on 2026-12-03 (build sandbox, no Microsoft/GCP credentials)

| Check | Command | Result |
|---|---|---|
| Backend tests, Python 3.13 | `cd backend && pytest -q` | **142 passed** |
| Backend tests, Python 3.12 (Dockerfile runtime) | same, fresh venv from `requirements.txt` | **142 passed** |
| Lint | `cd backend && ruff check .` | **clean** |
| Frontend typecheck + build | `cd frontend && npm ci && npm run build` | **passed** (tsc strict, Vite 229 kB JS) |
| Frontend lint | — | **Not configured** (no ESLint in the project; TypeScript `strict` + `noUnused*` is the gate) |
| Docker image build | `docker build -f deploy/Dockerfile .` | **NOT VERIFIED** — Docker CLI present, no daemon in sandbox |
| Dockerfile replay | each stage replayed in a clean dir: `npm ci && npm run build`; Python 3.12 venv from `requirements.txt`; app run with the image's `CMD` flags, `STATIC_DIR`, production settings | **passed** — `/healthz` 200, SPA 200, login OK |
| Real Vertex SDK path without ADC | `VERTEX_AI_ENABLED=true`, manual incident | **passed** — case `FAILED / auth_failure`, Integrations `ERROR`, no report fabricated |
| UI walkthrough | headless Chrome against the built UI + backend: sign-in, overview, queue, resolved/review/failed cases, approval request → queue, integrations, 390 px mobile | **passed**, screenshots reviewed |
| Live Sentinel / Graph / Defender / GCP / Vertex | — | **NOT VERIFIED** (see §6) |

Test files: `test_v6_config_lifecycle` (14), `test_v6_sentinel_adapter` (21), `test_v6_collector` (7),
`test_v6_vertex_investigation` (24), `test_v6_pipeline_e2e` (30), `test_v6_endpoint_gaps` (4), plus the
updated v5 suites (37 → 31 tests; obsolete Graph-poll/old-validator tests replaced by v6 equivalents).

## 2. Spec integration scenarios (§16) → evidence

| # | Scenario | Status | Test |
|---|---|---|---|
| 1 | Real Sentinel incident retrieved | API tested (mocked ARM) | `TestSentinelSync.test_sync_ingests_real_incident_with_entities_then_deduplicates` |
| 2 | Deduplicated | API tested | same + `test_duplicate_webhook_is_deduplicated_…` |
| 3 | Enters lifecycle | API tested | `TestSentinelWebhookLifecycle` |
| 4 | Evidence collected | Unit tested (mocked providers) | `test_v6_collector` |
| 5 | Vertex AI investigates evidence | Unit tested (fake SDK); real SDK reached auth boundary | `TestInvestigator`, §1 |
| 6 | Detailed report generated | Unit/API tested | `test_successful_vertex_investigation_…`, `test_low_risk_benign_sentinel_incident_…` |
| 7 | Evidence references validated | Unit tested | `TestValidator` (invented, cross-case, fabricated entity/timestamp) |
| 8 | Recommendations displayed | UI walkthrough + API | screenshots, `TestApprovalWorkflow` |
| 9 | Sentinel stays in analyst review | API tested | `test_low_risk_benign_sentinel_incident_stays_in_analyst_review`, lifecycle guard tests |
| 10 | Never resolved automatically (v0.17) | Unit tested | `TestDispositionPolicyUnit.test_incidents_are_never_resolved_automatically` |
| 13 | Approval appears in queue | API + UI | `test_request_appears_in_queue_…`, screenshot |
| 14 | Analyst approves/rejects | API tested | `test_other_user_can_approve…`, `test_reject_…` |
| 15 | Expired / modified approval rejected | API tested | `test_expired_approval_…`, `test_modified_parameters_invalidate_…` |
| 16 | Failed Vertex shown as failed | API tested + real SDK | `test_vertex_failure_marks_case_failed…`, §1 |
| 17 | Sentinel auth failure displayed | API tested | `TestSentinelSyncFailures` |
| 18 | History shows actual transitions | API tested | `FULL_PIPELINE` sequence assertion |
| 19 | Frontend/backend status consistent | By construction: UI renders backend state only; no client-side status changes | review |
| 20 | Docker image builds | **NOT VERIFIED** (no daemon); replay passed | §1 |

## 3. Run locally

**RUN LOCALLY**
```bash
cd aiir-platform/backend
python3.12 -m venv .venv && . .venv/bin/activate
pip install -r requirements-dev.txt
pytest -q && ruff check .

cp ../.env.example ../.env
python -c "import secrets; print(secrets.token_urlsafe(48))"                          # → APP_SESSION_SECRET
python -c "from app.core.security import hash_password; print(hash_password('choose-a-password'))"
# Put the hash in .env inside single quotes (it contains "$").

uvicorn app.main:create_app --factory --reload --port 8080      # API; finds ../.env automatically

cd ../frontend && npm ci && npm run dev                          # UI on http://localhost:5173 (proxies /api)
```
`python-dotenv` searches upward from `backend/app/config.py`, so `aiir-platform/.env` is found when you run from
`backend/` (verified; inline `# comments` are stripped). Real environment variables take precedence. To use Vertex AI locally run
`gcloud auth application-default login` and set `VERTEX_AI_ENABLED=true`.

Single-process alternative: `cd frontend && npm run build`, then start the backend with `STATIC_DIR=../frontend/dist`.

## 4. Secrets in Google Secret Manager

Never paste values into chat, tickets or Git. Values are read from your terminal with `read -s` and piped in.

**RUN IN GOOGLE CLOUD SHELL**
```bash
export PROJECT_ID=poc-y-in2505067
put_secret () {   # usage: put_secret NAME   (prompts for the value without echoing it)
  gcloud secrets describe "$1" --project="$PROJECT_ID" >/dev/null 2>&1 || \
    gcloud secrets create "$1" --replication-policy=automatic --project="$PROJECT_ID"
  read -r -s -p "Value for $1: " V; echo
  printf '%s' "$V" | gcloud secrets versions add "$1" --data-file=- --project="$PROJECT_ID"; unset V
}

# Required
python3 -c "import secrets; print(secrets.token_urlsafe(48), end='')" | \
  { gcloud secrets describe APP_SESSION_SECRET --project=$PROJECT_ID >/dev/null 2>&1 || \
    gcloud secrets create APP_SESSION_SECRET --replication-policy=automatic --project=$PROJECT_ID; \
    gcloud secrets versions add APP_SESSION_SECRET --data-file=- --project=$PROJECT_ID; }
# Generate the hash from a checkout of this repo, then store it:
python3 -c "import sys; sys.path.insert(0,'backend'); from app.core.security import hash_password; import getpass; print(hash_password(getpass.getpass('Admin password: ')), end='')" | \
  { gcloud secrets describe BOOTSTRAP_ADMIN_PASSWORD_HASH --project=$PROJECT_ID >/dev/null 2>&1 || \
    gcloud secrets create BOOTSTRAP_ADMIN_PASSWORD_HASH --replication-policy=automatic --project=$PROJECT_ID; \
    gcloud secrets versions add BOOTSTRAP_ADMIN_PASSWORD_HASH --data-file=- --project=$PROJECT_ID; }

# Microsoft Sentinel / Entra read-only identity (SENTINEL_INTEGRATION.md §6)
for S in TENANT_ID CLIENT_ID CLIENT_SECRET SUBSCRIPTION_ID RESOURCE_GROUP WORKSPACE_NAME WORKSPACE_ID; do put_secret "$S"; done
# Optional
for S in DEFENDER_TENANT_ID DEFENDER_CLIENT_ID DEFENDER_CLIENT_SECRET WEBHOOK_SHARED_SECRET; do put_secret "$S"; done
```
## 4b. One service principal for Sentinel, Defender and responses

Use this when `TENANT_ID`, `CLIENT_ID` and `CLIENT_SECRET` are one Entra service principal with read and write access.
The secrets `TENANT_ID`, `CLIENT_ID`, `CLIENT_SECRET`, `SUBSCRIPTION_ID`, `RESOURCE_GROUP`, `WORKSPACE_NAME`,
`WORKSPACE_ID`, `APP_SESSION_SECRET` and `BOOTSTRAP_ADMIN_PASSWORD_HASH` must exist (§4).

**RUN IN GOOGLE CLOUD SHELL** from the repository root:
```bash
bash deploy/deploy-service-principal.sh   # live: approved responses and automatic session revocation run
```
- The same three secrets are also mounted as `DEFENDER_TENANT_ID`, `DEFENDER_CLIENT_ID`, `DEFENDER_CLIENT_SECRET`, and
  `ALLOW_SHARED_EXECUTOR_IDENTITY=true` makes response actions use them. `DEFENDER_*` and `EXECUTOR_*` secrets in
  Secret Manager are not mounted in this mode.
- Threat intelligence: `GTI_API_KEY`, `ABUSEIPDB_API_KEY`, `IPINFO_TOKEN` are mounted when they exist.
- Secrets under other names: `export SECRET_CLIENT_SECRET=<your secret name>` (any setting, `SECRET_<SETTING>`) before running.
- Any missing secret stops the script before anything is built.
- `.gcloudignore` keeps `.env` and key files out of the Cloud Build upload.
- The service principal needs the read access in `SENTINEL_INTEGRATION.md` §6 and, for live, the permissions in §7.

`deploy/deploy.sh` mounts every secret that exists and grants the runtime service account
`roles/secretmanager.secretAccessor` on each one.

## 5. Deploy to Cloud Run

**RUN IN GOOGLE CLOUD SHELL** (repository root)
```bash
bash deploy/deploy.sh                       # optional overrides: VERTEX_AI_MODEL=… IMAGE_TAG=… REGION=…
```
The script enables APIs, creates the Artifact Registry repo and the runtime service account
(`roles/aiplatform.user`, `roles/logging.logWriter`, `roles/logging.viewer`, `roles/iam.securityReviewer`), builds with
Cloud Build, deploys with `--min-instances=1 --max-instances=1 --no-cpu-throttling --memory=1Gi --timeout=300`, and
curls `/healthz` and `/readyz`.

Why those flags: all state is in one process (one instance, one worker); investigations run in background threads
after the request returns, which needs CPU outside requests (`--no-cpu-throttling`); `min-instances=1` avoids
losing state to scale-to-zero (it still resets on every new revision or restart).

**Rollback — RUN IN GOOGLE CLOUD SHELL**
```bash
gcloud run revisions list --service=aiir-platform --region=us-central1 --project=poc-y-in2505067
gcloud run services update-traffic aiir-platform --region=us-central1 --project=poc-y-in2505067 --to-revisions=<REVISION>=100
```
(In-memory state from the newer revision is not carried over.)

## 6. Live verification checklist (after deploy)

1. `/healthz` and `/readyz` return 200 (script does this).
2. Sign in as the bootstrap admin → **Integrations → Run connectivity check**. Expected `CONNECTED` for every
   provider whose secrets you created; any `ERROR` shows its category (fix RBAC / IDs accordingly).
3. **Incidents → Sync from Sentinel**: a real incident appears with the blue *Sentinel* label, entities and alerts.
4. Open it: lifecycle reaches *Needs analyst review* (or *Inconclusive*); the report header names the Vertex AI model.
5. Check the gate decision: session revocation runs automatically (when `User.RevokeSessions.All` is granted) and every
   other action waits on **Approvals**. Test approvals on a lab account first, then download the PDF report.

Record results in `docs/05 — QUALITY_GATES.md` (live column).

## 7. Turn on live response (after §6 passes)

**What each response needs.** Grant only the rows you will use, as application permissions with admin consent. The first
permission is the least privileged; the others also work. The source of truth is `REQUIREMENTS` and `OTHER_ACCESS` in
`backend/app/services/write_access.py`.

| Response | Approval | Permission on the executor app | Also needed |
|---|---|---|---|
| Revoke sign-in sessions and refresh tokens | automatic (live) | Graph `User.RevokeSessions.All` + `User.Read.All` | — |
| Mark user compromised | human | Graph `IdentityRiskyUser.ReadWrite.All` | — |
| Disable user account | human | Graph `User.EnableDisableAccount.All` + `User.Read.All` | Entra role *Privileged Authentication Administrator* when the target is an administrator |
| Revoke OAuth consent grant | human | Graph `DelegatedPermissionGrant.ReadWrite.All` | — |
| Disable service principal | human | Graph `Application.ReadWrite.All` (`Application.ReadWrite.OwnedBy` only for apps it owns) | — |
| Rotate app secret | human | Graph `Application.ReadWrite.All` | `EXECUTOR_GCP_SERVICE_ACCOUNT` with Secret Manager Admin (step 3) |
| Isolate device | human | Defender `Machine.Isolate` + `Machine.Read.All` | — |
| Block IP indicator | human | Defender `Ti.ReadWrite.All` | — |
| Disable GCP service-account key | human | — | Service Account Key Admin on `EXECUTOR_GCP_SERVICE_ACCOUNT` (step 3) |
| Comment on and close the Sentinel incident | analyst | — | Azure role *Microsoft Sentinel Responder* on the workspace |

When a permission is missing, nothing is changed and the app shows a **Required access** dialog naming what to grant. The
executor reads the `roles` claim of its token before each write; a token issued before consent is replaced once. Azure and Entra
roles are not in the token, so those show only after the provider refuses (HTTP 403).

**Closing incidents.** Resolving an incident from Sentinel offers *Also close the incident in Microsoft Sentinel* in live mode.
The incident keeps its title, severity, owner and labels and gets status Closed with the analyst's classification and reason.
The case is resolved here even if Sentinel refuses; the case page then shows why.

**One service principal for Sentinel, Defender and writes.** Set `ALLOW_SHARED_EXECUTOR_IDENTITY=true` and leave `EXECUTOR_*`
unset: writes then use `CLIENT_*`. Grant that app the rows above plus its read permissions. Trade-off: whoever holds the
reader secret can also change accounts. A separate executor app (steps 1–4) is still the recommended setup.

1. Create a **new** Entra app registration for the executor, or set `ALLOW_SHARED_EXECUTOR_IDENTITY=true` (above). Grant the
   permissions from the table for the actions you will use and give admin consent.
2. Give that app **Microsoft Sentinel Responder** on the workspace, for incident comments and closing.
3. For secret rotation or Google Cloud key actions only, create the executor service account. This is a new service account
   used only for writes. It is not your own user account and not the runtime account `aiir-platform-run`.

   **RUN IN GOOGLE CLOUD SHELL**
   ```bash
   PROJECT_ID=poc-y-in2505067
   EXEC_SA=aiir-executor@${PROJECT_ID}.iam.gserviceaccount.com
   RUNTIME_SA=aiir-platform-run@${PROJECT_ID}.iam.gserviceaccount.com
   gcloud iam service-accounts create aiir-executor --display-name="AIIR executor (writes only)" --project=$PROJECT_ID
   # Only the Cloud Run identity may act as it, and only for this one account.
   gcloud iam service-accounts add-iam-policy-binding $EXEC_SA --project=$PROJECT_ID \
     --member="serviceAccount:${RUNTIME_SA}" --role=roles/iam.serviceAccountTokenCreator
   # Grant only what the actions you use need:
   gcloud projects add-iam-policy-binding $PROJECT_ID --condition=None \
     --member="serviceAccount:${EXEC_SA}" --role=roles/iam.serviceAccountKeyAdmin   # disable_gcp_sa_key
   gcloud projects add-iam-policy-binding $PROJECT_ID --condition=None \
     --member="serviceAccount:${EXEC_SA}" --role=roles/secretmanager.admin          # rotate_app_secret
   ```
   Then store its e-mail address as `EXECUTOR_GCP_SERVICE_ACCOUNT` with `put_secret` (step 4).
4. Store `EXECUTOR_TENANT_ID`, `EXECUTOR_CLIENT_ID`, `EXECUTOR_CLIENT_SECRET` and, if used, `EXECUTOR_GCP_SERVICE_ACCOUNT` with
   `put_secret` (§4).
5. Add your admin, break-glass and service accounts to the protected targets (`PATCH /api/v1/policy/config`). This setting is
   in memory, so repeat it after each restart.
6. **RUN IN GOOGLE CLOUD SHELL:** `bash deploy/deploy.sh` (add `ALLOW_SHARED_EXECUTOR_IDENTITY=true` in front for one
   service principal). Response is always live.
7. Open **Integrations → Run connectivity check**. The **Write access** panel lists each action as Allowed, Missing (with the
   permission to grant) or Unknown (the executor app could not sign in), and any write permission found on the read-only app.
8. Test each action on a lab account first. The result must show *verified by provider*.

**Workload identity federation (no Microsoft secrets).** On each app registration add a federated credential with issuer
`https://accounts.google.com`, the runtime service account's numeric unique ID as subject, and audience
`api://AzureADTokenExchange`. Then store `workload-identity-federation` as that app's client secret. Cloud Run only.

**Stop everything:** Response actions → *Stop all response actions*. A restart clears the switch; to stop writes for good,
remove the executor credentials (or the write permissions) and redeploy.
