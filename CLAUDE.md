# AIIR platform

Identity incident response: Sentinel → evidence → two AI agents → policy gate → executor → verification.
FastAPI (Python 3.12) and React/TypeScript, served as one Cloud Run container.

## Commands

```bash
cd backend && pip install -r requirements-dev.txt
pytest -q && ruff check .                                        # both must be clean
uvicorn app.main:create_app --factory --reload --port 8080       # reads ../.env
cd frontend && npm ci && npm run dev                             # http://localhost:5173, proxies /api
npm run build                                                    # tsc strict + Vite
```

There is no demo, manual intake or shadow mode (v0.17): incidents come only from Sentinel, investigations need Vertex
AI (`VERTEX_AI_ENABLED=false` makes them fail visibly), and approved responses always run live. Tests seed incidents
through the webhook (`tests/helpers.sentinel_incident`, `WorkflowBase.run_incident` with mocked Microsoft and Gemini).

## Where things are

| Stage | Code in `backend/app` |
|---|---|
| 1 Threat | `services/triage.py` (rules, no AI) |
| 2 Telemetry | `services/collector.py`, `services/correlation.py`, `integrations/{sentinel,ms_read,gcp_read}.py` |
| 3 Agents | `services/investigator.py`, `services/response_planner.py`, checked by `services/report_validator.py` |
| 4 Gate | `services/policy.py` (each action), `services/incident_policy.py` (the case) |
| 5-6 Execute, verify | `services/executor.py`, `integrations/write_adapters.py` |

`services/pipeline.py` connects the stages. `services/lifecycle.py` is the only module that may set `case.status`.

## Rules

- Agents never write. Models pick an action and a target token; `resolve_parameters` derives IDs from evidence.
- Only `revoke_signin_sessions` may run without a person. Adding another needs the owner's decision.
- The system never resolves an incident; only a person, or a close mirrored from Sentinel, does.
- KQL is code-owned (`KQL_TEMPLATES`) and every parameter is validated.
- Provider writes are sent once. A timeout is recorded as `unknown`, never retried.
- No database and no agent framework (owner decisions). One instance, one worker.
- Reports contain case data only. No canned findings.

## Gotchas

- `privileged_roles` missing from evidence means "unknown" and blocks the automatic lane; `[]` means "none".
- The evidence package is pseudonymized (`USER_001`). Compare against `package.corpus`, not real values.
- A new catalog action needs: `ACTION_CATALOG`, `CatalogActionId`, `resolve_parameters`, and write, read-back and
  `_contained` cases in `write_adapters.py`, `REQUIREMENTS` in `services/write_access.py`, plus an entry in `ACTIONS`
  in `tests/test_v8_executor.py` and the catalog count in `test_v6_endpoint_gaps.py`.
- A permission refusal (403, or a token lacking the role) puts `required_access` and `identity` into the execution's
  `observed_state` (or `resolution.sentinel_close`); the frontend `AccessDialog` reads only that. Never write before the check.
- `ALLOW_SHARED_EXECUTOR_IDENTITY=true` copies `CLIENT_*` into empty `EXECUTOR_*` in `AppConfig.from_env`; without it a shared
  app is a config error in live mode.
- Live evidence also covers identity depth (`group_memberships`, `directory_role_assignments`, `eligible_roles`,
  `authentication_methods`, `service_principal_*`, `application_credentials`, `azure_rbac_assignments`) and threat intel
  (`gti_ip_report`, `abuseipdb_ip_check`, `ipinfo_ip`; public IPs only, `TI_CACHE` 6 h). Credential evidence is
  metadata only (`_credentials` in `ms_read.py`); never copy `secretText` or `hint`. Threat-intel sources count once
  for corroboration (`TI_SOURCES`).
- `identity_analysis` (permissions, persistence, non_human) is computed by `services/identity_analysis.py` on the
  package's included evidence. Changes are always `unreviewed`; never mark one authorised or malicious in code.
- Stage 3 (`identity_graph.py`, `behavior.py`, `timeline.py`, `blast_levels`) adds `attack_paths`, `behavior` and
  `blast_levels` to `identity_analysis`. A path or reachable resource is never "confirmed"; behaviour is never a signal.
- Hypotheses (stage 4): `checks_needed` is a `FollowUpCheck` enum; `services/follow_up.py` maps it to code-owned KQL.
  One follow-up round (`MAX_FOLLOW_UP_ROUNDS`) runs before widening; follow-up evidence never supersedes earlier evidence.
- Stage 5: `report["analysis"]` (`stored_analysis` in `investigation_package.py`) holds the unmasked analysis, graph,
  timeline, threat-intel summary and follow-up rounds. The portal (`InvestigationWorkspace.tsx`) and the PDF read only
  that; investigations from before v0.14 have none and show "Not available". `tests/fixtures/analysis_fixture.json` is
  an invented test fixture, never production data.
- Sentinel status is mirrored only through `lc.PROVIDER_ROLE` in `mirror_sentinel_status`
  (`services/sentinel_ingest.py`); never use that role for anything the platform decides.
- `close_in_sentinel` is refused with 409 before any change unless the case is from Sentinel, live response is on and the kill
  switch is off. Closing re-sends the incident's writable fields with its etag (`INCIDENT_WRITABLE`).
- Put the admin password hash in `.env` in single quotes; it contains `$`.
- v0.15 privilege comes from the tenant: directory roles use `isPrivileged`, Azure roles their definition's actions
  (`azure_role_is_privileged`). `app/rules/risk_rules.json` decides only when the tenant gives no answer, and lists the
  high-impact app permissions. Never hardcode a privilege list in code again.
- Defender hunting (`integrations/hunting.py`) runs only `HUNTING_TEMPLATES`; row keys come from the response `schema`
  because Microsoft's row key casing varies. A 403 or missing sign-in stops the rest (`_run_rows` returns `"stop"`).
- UI accent is the `sentinel` colour token (indigo); it is also the Sentinel source colour. Overview figures come only
  from `/dashboard` and `/cases`; "Investigations running" is `investigating_incidents - not_investigated`, because the
  backend counts untouched `TRIAGE_PENDING` incidents as pipeline states.
- `services/capabilities.py` (`CAPABILITIES`) is the read-permission registry shown on the Integrations page; when a
  collector read needs a new permission, add its row there and to `docs/PERMISSIONS_REQUEST.md`.
