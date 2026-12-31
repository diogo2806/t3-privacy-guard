# Privacy Guard

A control layer between AI agents and the systems they act on. The agent may propose an action; a policy engine the agent cannot influence decides whether it is allowed, strips it to the minimum data, waits for an authenticated human, performs it with credentials the agent never sees, and only calls it done after reading the result back from the target system.

It is demonstrated on security incident response (revoke a leaked credential, notify the security contact), but the pattern applies wherever an agent can trigger something with sensitive data or privileged access: identity and HR workflows, finance and compliance operations, support agents, autonomous enterprise agents.

## Why

Agents get enough context and credentials to be useful. That couples two things that should be separate: whoever proposes an action is also trusted to authorize it. A prompt injection, a compromised model or a bad instruction then becomes data access or a real side effect.

Privacy Guard breaks that coupling:

- The model gets a narrow proposal surface: action, resource, purpose, destination host, field names, logical private references. It cannot set a decision, an identity, a capability, payload values or a secret.
- Policy is evaluated by the guard runtime, which the model never talks to.
- Private values travel as references (`verified_email`) and are resolved only in the outbound call.
- Payload values are derived from the stored incident and the approved resource (`credential:<id>`, `account:<id>`), not written by the model.
- An HTTP 2xx is not completion. `COMPLETED` requires an independent read-back of the expected state.

## Architecture

Two containers: a **frontend** (the dashboard) and a **backend** (the API, with the guard runtime inside it). Production adds a PostgreSQL database; evaluation uses an H2 file in the backend's volume.

```text
        browser (dashboard)              external agents (MCP)
                \                               /
                 v                             v
   +--------------------------------------------------------------+
   | frontend  (nginx, frontend/Dockerfile)                       |
   |  dashboard static files                                      |
   |  forwards /api, /mcp, sign-in and /actuator to the backend   |
   +--------------------------------------------------------------+
                                  |
                                  v
   +--------------------------------------------------------------+
   | backend  (Spring Boot, backend/Dockerfile, one process)      |
   |                                                              |
   |  operator sessions · incidents · AI proposals                |
   |  human authorization · audit · MCP endpoint /mcp             |
   |                         |                                    |
   |                         v  in-process calls                  |
   |  guard runtime (module)                                      |
   |   policy · capability verification · replay protection       |
   |   minimized protected egress · independent read-back         |
   |   private config: security API URL/key, verified email       |
   |   hash-chained activity log                                  |
   +--------------------------------------------------------------+
                                  |
                                  v
                      security API (your tooling)
```

- `backend/`: the API, the MCP endpoint, the AI client and the guard runtime module (`br.com.privacyguard.runtime`), which holds the policy, the private values and the security API credentials and is the only code that can cause a side effect.
- `frontend/`: the dashboard. Its image serves the built files with nginx and forwards every backend path to the backend container, so the browser and external agents use one address and the backend needs no public port.

Inside the process the guard runtime keeps its own boundary: the rest of the app reaches it only through three internal callers with fixed grants (the proposal caller may only evaluate, the executor may only execute and verify, the policy administrator may only manage the policy), every call is recorded in its activity log, and an execution needs a one-time signed capability bound to what the human approved.

What this does **not** give you is process isolation: the guard runtime and the rest of the app share one process, one environment and one operator. The security API key and the verified email are kept out of the database, the AI prompt, the API responses and the logs, but anyone who controls the process or its environment can read them. See [Limits](#limits).

## Two scenarios

**Compromised agent.** A prompt injection makes the model propose sending `api_key` to `attacker.example`. The guard runtime returns `DENY` with a reason code. Nothing leaves; there is no override the model can send.

**Legitimate remediation.**

```text
AI proposes the minimum action + destination A
  -> guard runtime policy: ALLOW, or REDACT that drops unnecessary fields
  -> authenticated human authorizes the exact action and destination A
  -> app signs a short-lived one-time capability bound to: action, decision, destination A,
     field set, trusted payload hash, private references, policy version/hash, executor id
  -> guard runtime: verifies the capability, checks the configured destination still equals A,
     re-checks the current policy, burns the nonce, sends only surviving fields
  -> independent read-back
       expected state observed  -> COMPLETED
       ambiguous / mismatch     -> UNVERIFIED (never re-executed automatically)
       refused before sending   -> FAILED with the reason (nothing left the app)
```

For `revoke-credential` the expected state is `REVOKED`; for `notify-security` it is `DELIVERED` with `recipient_resolved=true`. A `FAILED` action is final: nothing is retried, and trying again means proposing and authorizing a new action.

## The AI agent

"Analyze with agent" sends the operator's prompt to any OpenAI-compatible chat-completions endpoint: OpenAI, Azure OpenAI, a proxy in front of Claude or Gemini, or a local model behind Ollama or vLLM. The call forces one structured tool call, `propose_privacy_guard_action`; the result is validated strictly (allowed keys only; `decision`, `allow`, `credential`, identities and similar keys are rejected) before anything is stored. A prompt that contains a literal credential, token or personal data is rejected before it reaches the provider.

The AI is optional. Scenarios and manual proposals work with `AI_PROVIDER=disabled`.

### MCP

Agents you already run (Claude, Copilot, internal agents) can use Privacy Guard as their safety check through MCP at `POST /mcp` (Streamable HTTP, JSON responses, `Authorization: Bearer <MCP_TOKEN>`):

| Tool | What it does |
|---|---|
| `privacy.contract_identity` | Guard runtime id and version |
| `privacy.evaluate_action` | Policy decision for a proposed action, with redactions and reason code |
| `privacy.verify_remediation` | Independent read-back of a remediation |

MCP exposes evaluation and read-back only. Human authorization and protected execution stay in the dashboard flow.

On an interrupted analysis in an existing incident, the dashboard reloads proposals, history, queue and impact without retrying inference. Verify the selected pending proposal before evaluating it.

Scenario associations are scoped to the incident and proposal in the current session. Free-form additions do not inherit demo context. Late errors from a previous selection are ignored except for session expiry.

Prepare without AI uses structured synthetic examples. Saving the incident pre-fills the proposal. The analyst selects the approved destination when required and explicitly saves and evaluates each proposal. The adversarial example contains the name api_key only. After DENY its alternative stays in the same case.

The aiProviderEnabled flag in system status reports local configuration only. A disabled or unknown provider blocks inference but leaves manual case entry, proposals and policy evaluation available to analysts.

## Private data

The application carries the logical reference `verified_email`, never the address:

| Where | Sees the plaintext |
|---|---|
| AI model | no |
| Browser | no |
| Database, audit trail, API responses, logs | no |
| Guard runtime module | only while building the outbound request |
| Security API | yes, as the intended recipient |

Upstream responses are reduced to bounded metadata; an `operation_id` must be an opaque ASCII identifier and an observed state a short closed token, so a reflected address cannot come back disguised as metadata. This does not cover free text an operator types: the prompt guard is a best-effort filter for obvious literals.

## Policy

The policy is a JSON document enforced by the guard runtime (example: [`deploy/local/policy.json`](deploy/local/policy.json); the image's seed is [`backend/policy/privacy-guard-policy.json`](backend/policy/privacy-guard-policy.json)). Each action declares its purpose, allowed fields, allowed hosts, allowed private references, whether a host is required and whether human authorization is required. Every decision carries `policyVersion` and `policyHash`, and the capability binds them, so an approval cannot be reused after the policy changes: the guard runtime refuses it before any external call and the remediation ends as `FAILED` with `POLICY_CHANGED_AFTER_AUTHORIZATION`.

### Policy editor

With `GUARD_RUNTIME_POLICY_DIR` set (the image's default), the policy is kept as immutable versions plus a hash-chained history (checked at startup), and the dashboard's **Policy** tab is an editor:

- edit the rules per action, see the changes against the active version, validate the draft, then publish it under a new version name;
- publishing sends the hash of the version being edited, so two administrators cannot overwrite each other's change;
- any earlier version can be made active again with a rollback, after its content is checked against the hash recorded when it was published;
- the history records each change and the human who requested it.

Without a policy directory, the file is the policy and the tab is read-only; with one, the file only seeds a version that was never published, so keeping policy in Git and restarting still works.

Some rules cannot be relaxed by the document: secret fields (`api_key`, passwords, tokens, private keys) are always denied, unknown actions, purposes, hosts and references fail closed, and sizes are bounded.

Current vocabulary:

| Action | Purpose | Minimum fields | Private reference | Protected execution |
|---|---|---|---|---|
| `revoke-credential` | `incident-remediation` | `incident_id`, `credential_id`, `reason` | none | yes |
| `notify-security` | `incident-notification` | `incident_id`, `severity`, `summary` | exactly `verified_email` | yes |
| `isolate-account` | `incident-remediation` | `incident_id`, `account_id`, `reason` | none | evaluation only |
| `create-incident` | `incident-recording` | `incident_id`, `severity`, `summary`, `source` | none | evaluation only |

Concurrent evaluations of one proposal return the same stored decision. Only the first committed decision increments the decision counter.

Each allowed field is one literal value, including commas and embedded line breaks. Only destination hosts use comma or line separators.

The draft preview trims Unicode White_Space, folds ASCII A–Z only and uses the validated document when available. Action names retain their typed case for validation.

The editor suggests an unused decimal suffix using exact integer arithmetic and the loaded history. Names are limited to 64 ASCII letters, digits or . _ : -. The server checks the full version store.

The policy tab keeps unpublished input in memory until discard, publish or session end. On return, it reloads the reference and invalidates confirmations and validation. A failed reload disables changes until the next successful read.

The editor retains the problem code. POLICY_CHANGED refreshes the comparison base. VERSION_EXISTS requires a new name and VERSION_INTEGRITY_FAILED stops the operation without fallback.

Publishing, restoring or detecting a concurrent policy change invalidates dashboard readiness. Only the latest status request can restore it. Existing decisions retain their original version.

Auditors and policy administrators can read stored rules by exact version using GET /api/policy/versions/{version}, including entries outside recent history. Comparisons use the active document. Restoring requires a separate administrator confirmation with the active hash.

## Human governance

Five application roles: `ANALYST` (incidents, agent analysis, proposals), `APPROVER` (authorizes remediation), `EXECUTOR` (executes and verifies), `AUDITOR` (read-only, including the policy) and `POLICY_ADMIN` (publishes and rolls back policy versions). With single sign-on (OpenID Connect: Entra ID, Okta, Keycloak...) the roles come from the provider's groups through `OIDC_ROLE_MAPPING`, MFA is the provider's, and local accounts can be switched off. With `ENTERPRISE_SOD_ENABLED=true` the account that authorized a remediation can never execute or verify it, whatever roles it holds; with local accounts each role is then a distinct account (the policy administrator is optional). Without it, a single operator account may hold all roles; the dashboard labels that mode as local/demo.

Concurrent approvals of the same proposal are serialized. The first approval binds the operator and timestamp. Repeating it as that operator returns the recorded approval without a second audit event. A different approver gets HTTP 409.

The dashboard withholds execution controls and outcome summaries until a status read succeeds or a missing execution is confirmed against an active proposal. Reload action performs reads only.

For EXECUTING, Check execution status calls verify-remediation even without an operation ID. The server determines when the claim expires. UNVERIFIED without an operation ID needs operator review.

Eligibility in the queue and dashboard requires a nonblank destination, the exact action purpose, a policy version and a 64-character lowercase hexadecimal policy hash in addition to the payload and private reference contract.

Queue and detail treat authorization as bound only with both operator and timestamp. Partial provenance requires review. Existing execution history takes precedence.

The panel distinguishes proof issuance from runtime verification and shows the current separation rule separately from recorded operator identities. A claim by itself proves neither issuance nor compliance.

The accessible case name includes severity, time and position. Proposal controls expose the readable resource, timestamp and position, preserving selection and masking internal identifiers.

COMPLETED describes an independent read of the configured endpoint record. The built-in simulator records a result without changing external systems. Retained metrics can include such records. Neither the current host nor a scenario establishes where a historical action ran.

## Audit

- **App:** every audit event is chained per incident with HMAC-SHA-256 (`AUDIT_INTEGRITY_KEY`), with an authenticated chain head, so edits, insertions, reordering and tail deletion in the database are detected. This is tamper-evident, not tamper-proof: someone holding both the database and the key can forge it.
- **Guard runtime:** an append-only, hash-chained activity log of every function call; a broken chain stops startup.
- The incident's audit view reconciles both: each local event that claims a runtime call must match that call's sequence, function, hash and caller.

Server logs carry `[trace=<id>]`, the same id returned in the `X-Trace-Id` response header, and never include request bodies, secrets or the verified email.

`GET /api/business-impact?window=retained|24h|7d` reports measured outcomes only: blocked rate, verified completion rate, median decision and verified-outcome latency, redacted field counts. Missing data is shown as not observed, never as zero, and nothing is converted into money.

Impact includes only incidents with expiresAt strictly after the observation time. Evaluation, authorization and last execution attempt use inclusive window bounds. Cleanup timing does not affect counters or latency samples.

Audit evidence is scoped to the selected incident and latest local event. A refresh invalidates the previous verdict immediately, including on read errors.

GET /api/incidents/{incidentId}/audit-evidence accepts a limit of 1–200 and an optional positive beforeSeq exclusive cursor. Follow nextSequence for older activity. Each page reconciles all local events against only its own runtime entries.

A successful full workspace refresh removes an expired selection and its detail from the dashboard. Filters and failed reads do not change the selection.

Application and External describe incident origin only. The AGENT_PROPOSAL trace stage is displayed as Action proposal for both manual and agent requests. Only the provider response identifies an AI result.

Hashes and readable payload values longer than 120 characters can be expanded by keyboard, pointer or touch. The closed preview retains the original abbreviation. Internal identifiers remain masked.

## Running

With Docker (two containers, backend and frontend):

```bash
cd deploy/local
./init-env.sh
docker compose up --build
```

Then open http://localhost:8088. See [`deploy/local/README.md`](deploy/local/README.md).

Without Docker, the end-to-end check builds everything, starts the backend and drives both remediations to `COMPLETED` through its API:

```bash
scripts/selfhosted-e2e.sh
```

For dashboard development, run the backend on port 8080 and the Vite dev server, which forwards `/api` and the sign-in paths to it (`VITE_BACKEND_URL` overrides the target):

```bash
npm --prefix frontend run dev
```

All settings, with comments, are in [`.env.example`](.env.example). For production read the
[production guide](docs/production.md) (PostgreSQL, single sign-on, secrets, metrics, backups);
the [EasyPanel guide](deploy/easypanel/README.md) walks through one concrete deployment, and the
[security API contract](docs/security-api.md) is what connects Privacy Guard to your own tooling.

## API

| Path | Who | Purpose |
|---|---|---|
| `/api/auth/*` | browser | Login, session, CSRF, logout |
| `/api/incidents/**` | operator roles | Incidents, proposals, evaluation, authorization, execution, verification, trace, audit evidence |
| `/api/agent/analyze` | `ANALYST` | Ask the AI agent for a proposal |
| `/api/system/status` | operators | Guard runtime readiness, policy and integration readiness |
| `/api/business-impact`, `/api/incident-workspace` | operators | Measured outcomes and the incident queue |
| `/api/policy/**` | `POLICY_ADMIN` (`AUDITOR` reads) | Active policy, history, validate, publish, roll back |
| `/api/integrations/incidents` | intake token | Machine-to-machine incident intake (off by default) |
| `/api/security/remediation/{execute,verify}` | `SECURITY_API_KEY` | Built-in security API simulator used by the local stack |
| `/mcp` | `MCP_TOKEN` | MCP endpoint for external agents |
| `/actuator/health` | open | Backend health |
| `/actuator/prometheus` | `METRICS_TOKEN` | Metrics |
| `/healthz` | open | Health of the frontend container alone |

GET /api/system/status separates enterpriseCredentialConfigured from enterpriseReadyActions (null when unknown). Only private notification needs the verified profile.

ANALYST can use New incident to POST title, severity, summary and source to /api/incidents using the operator session and CSRF. This records the case without invoking the agent or external intake.

The manual proposal form submits only the CreateActionRequest fields to POST /api/incidents/{incidentId}/actions. Each form keeps its request ID across retries and checks stored proposals after a conflict or transport error. Evaluation is a separate analyst action.

## Repository

| Path | Contents |
|---|---|
| `backend/` | App API, MCP, AI client and the guard runtime module (Java 21, Spring Boot) |
| `backend/policy/` | Seed policy packaged in the image |
| `frontend/` | Dashboard (React, TypeScript, Vite) |
| `privacy-conformance/` | Corpus of sensitive literals (and near misses) the data minimizer is tested against |
| `deploy/local/` | Compose stack, local policy and secret generator |
| `deploy/easypanel/` | EasyPanel walkthrough |
| `docs/` | Production guide and security API contract |
| `scripts/selfhosted-e2e.sh` | End-to-end check without Docker |
| `backend/Dockerfile` | Backend image: the jar and the seed policy |
| `frontend/Dockerfile` | Frontend image: the dashboard build behind nginx (`frontend/nginx/`) |

## Build and test

Requirements: Java 21, Maven, Node 22+.

```bash
mvn -f backend/pom.xml test
npm --prefix frontend ci
npm --prefix frontend test
npm --prefix frontend run typecheck
docker build -t privacy-guard-backend backend
docker build -t privacy-guard-frontend frontend
```

## Limits

- The backend process holds everything but the dashboard files. The guard runtime is a module, not a separate service: there is no process, credential or network boundary between it and the code that talks to the AI model. Controlling the process or its environment means controlling the policy engine and its secrets.
- One instance per tenant: the replay store, activity log and policy versions are local files. Horizontal scaling needs a shared transactional store.
- One private value (`verified_email`) and one security API, and two executable actions (`revoke-credential`, `notify-security`). Your tooling connects through the [security API contract](docs/security-api.md); a new kind of executable action needs code in the guard runtime.
- The built-in security API is a simulator: it records the expected state and changes nothing outside the app. Real remediation needs your own security API.
- No independent penetration test has been run yet.
- An idempotency key is sent with every protected call, but exactly-once delivery depends on the target system honouring it.

## History

The project started as a competition entry running its policy as a Rust/WASM contract on Terminal 3 (git tags `competition-final` and `dual-runtime`), then ran the policy engine as a separate Java service, which is now a module of the backend. Some wire and storage field names (`agent_did`, `executor_did`, `contract_id`) were kept from those versions so existing activity logs and audit chains stay readable.
