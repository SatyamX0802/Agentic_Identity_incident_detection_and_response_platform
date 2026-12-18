# VERTEX_AI_CONFIGURATION.md — Vertex AI investigation (v6)

## 1. What Vertex AI does here

For every incident, the pipeline sends one **structured, pseudonymized evidence package** to Gemini on Vertex AI and
asks for an `InvestigationReportLLM` JSON report (`backend/app/models/investigation_report.py`). The report is then
validated deterministically and only stored if it is grounded in the evidence. Vertex AI never chooses queries,
never calls APIs, never sees credentials and never authorises an action.

| Concern | Where |
|---|---|
| Only module that calls the LLM | `app/services/vertex_ai.py` (`VertexAIService`) |
| Evidence package + pseudonymization | `app/services/investigation_package.py` |
| Prompt, retry, report assembly | `app/services/investigator.py` (`PROMPT_VERSION = aiir-investigation-v6.1`) |
| Grounding validation | `app/services/report_validator.py` |
| Report schema (also sent as `response_schema`) | `app/models/investigation_report.py` |

## 2. SDK and API (verified)

- Package: `google-genai` (pinned `>=3.7.0,<4`). Verified on 2026-12-03 against v3.7.0 by introspection and
  the Context7 SDK documentation:
  - `genai.Client(vertexai=True, project=…, location=…, http_options=types.HttpOptions(timeout=<ms>, retry_options=types.HttpRetryOptions(...)))`
  - `client.models.generate_content(model=…, contents=…, config=types.GenerateContentConfig(system_instruction=…, response_mime_type="application/json", response_schema=<Pydantic model>, temperature=…, max_output_tokens=…))`
  - Errors: `google.genai.errors.APIError` (`code`, `status`, `message`), subclasses `ClientError` (4xx) / `ServerError` (5xx).
  - `google.genai._transformers.t_schema` converts `InvestigationReportLLM` without error (unit-tested).
- Authentication: Application Default Credentials. On Cloud Run that is the service's runtime service account.
  No API keys, no key files, nothing in the image.

## 3. Configuration

| Variable | Default | Notes |
|---|---|---|
| `VERTEX_AI_ENABLED` | `true` | Vertex AI investigates every incident. `false` makes investigations fail visibly (`vertex_ai_disabled`); there is no substitute analyzer. |
| `GOOGLE_CLOUD_PROJECT` | `poc-y-in2505067` | Legacy fallback `GCP_PROJECT_NAME`. |
| `GOOGLE_CLOUD_LOCATION` | `us-central1` | Legacy fallback `VERTEX_AI_LOCATION`. |
| `VERTEX_AI_MODEL` | `gemini-3.5-flash` | See §4. |
| `VERTEX_AI_TIMEOUT_SECONDS` | `90` | Per request; the SDK retries 429/5xx up to 3 attempts. |
| `VERTEX_AI_MAX_OUTPUT_TOKENS` | `32768` | Includes the model's thinking tokens. If a run fails with `output_truncated`, raise it (Gemini Flash allows up to 65536). |

## 4. Model choice — action required from you

Google's *Model versions and lifecycle* page (read 2026-12-03) lists **`gemini-2.5-flash` (the v5 default) as
retired on 2026-10-20**. Current stable Flash models listed there: `gemini-3.5-flash` (released 2026-05-19) and
`gemini-3.8-flash` (2026-09-02). v6 defaults to `gemini-3.5-flash`.

**NOT VERIFIED:** that `gemini-3.5-flash` is enabled for project `poc-y-in2505067` in `us-central1`, and that it accepts
this response schema. Verify with step 6.3; if it fails with `model_not_found`, set `VERTEX_AI_MODEL` to a model your
project can use.

## 4b. Enable Vertex AI for the project

**RUN IN GOOGLE CLOUD SHELL:** `bash deploy/enable_vertex_ai.sh` — enables `aiplatform.googleapis.com`, grants
`roles/aiplatform.user` to the runtime service account, makes one real `generateContent` call with the configured
model in `us-central1` (fails clearly on 403/404), and switches the running Cloud Run service to `VERTEX_AI_ENABLED=true`.

## 5. IAM

Runtime service account `aiir-platform-run@poc-y-in2505067.iam.gserviceaccount.com` needs **`roles/aiplatform.user`**
on the project (grants `aiplatform.endpoints.predict`). `deploy/deploy.sh` grants it. The
`aiplatform.googleapis.com` API must be enabled (also done by the script).

## 6. Verification

1. **Automated (mocked SDK) — DONE:** `tests/test_v6_vertex_investigation.py` (request shape, error taxonomy, schema,
   grounding validation, retry, failure handling, prompt-injection containment). These tests prove behaviour, not connectivity.
2. **Real SDK path without credentials — DONE (2026-12-03):** with `VERTEX_AI_ENABLED=true` and no ADC, a real incident
   reached the actual `google-genai` client, failed with `auth_failure` ("Application Default Credentials are not
   available."), the case went to `FAILED`, and Integrations showed Vertex AI `ERROR`. No report was fabricated.
3. **Live call — NOT VERIFIED (requires your GCP project).** RUN IN GOOGLE CLOUD SHELL after deploying:
   ```bash
   # Quick model reachability check with your own identity (does not involve the app):
   gcloud auth application-default login   # only if not already authenticated in Cloud Shell
   python3 - <<'PY'
   from google import genai
   c = genai.Client(vertexai=True, project="poc-y-in2505067", location="us-central1")
   print(c.models.generate_content(model="gemini-3.5-flash", contents="Reply with the word ok.").text)
   PY
   ```
   Then in the app: sign in as admin → **Integrations → Run connectivity check**. Vertex AI must show `CONNECTED`.
   Finally investigate a Sentinel incident and confirm its report header says "Written by Vertex AI model …".

## 7. Failure handling (what the analyst sees)

| Category | Typical cause | Case state |
|---|---|---|
| `vertex_ai_disabled` | `VERTEX_AI_ENABLED=false` | `FAILED` (real/manual). Synthetic incidents use the labelled deterministic analyzer instead. |
| `auth_failure` | No ADC / bad credentials | `FAILED` |
| `permission_denied` | Missing `roles/aiplatform.user`, API disabled | `FAILED` |
| `model_not_found` | Model retired or not in region | `FAILED` |
| `quota_exceeded` / `rate_limited` | 429 after SDK retries | `FAILED` |
| `timeout` / `unavailable` | Deadline / 5xx | `FAILED` |
| `safety_blocked` / `empty_response` | Prompt or response blocked / empty | `FAILED` |
| `invalid_model_output` | Output failed validation twice (one correction retry) | `FAILED` with the validator's errors listed |

From `FAILED` the analyst can re-run the investigation, re-collect evidence, return the case to review or resolve
it with a reason. A failed run never produces a report, verdict or recommendation.

## 8. Prompt-injection and data protection controls

- Telemetry is wrapped in `<UNTRUSTED_TELEMETRY_DATA>`; any occurrence of the delimiter inside telemetry is neutralised.
- The system instruction forbids following instructions found in data; the output is data validated by code.
- Identities, IPs, devices and service accounts are replaced by per-case tokens (`USER_001`, `IP_001`…); the
  mapping never leaves process memory. Values in the report must appear in the package, so the model cannot
  introduce real identifiers it was never shown.
- Confidence is computed from evidence by code (`services/correlation.py`); the model does not rate itself.
- Each run makes two calls (investigation, response plan), plus at most one correction for each.

## Why an investigation fails with invalid_model_output (v8.2)

The model's answer was rejected three times by the grounding checks. Open **Why the model output was rejected** on the
incident page to see the exact rules it broke. In v8.1 three normal ways of writing were wrongly rejected; v8.2 accepts them:

- an identifier followed by a description, such as `IP_002 (Mumbai, IN)`; the identifier is checked and the description is
  moved to the role field;
- ATT&CK technique IDs such as `T1110`, which are a classification rather than case data;
- answers that needed a second correction (two corrections are now allowed).

A run that hits the token limit now fails as `output_truncated` instead of `invalid_model_output`.
