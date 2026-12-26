# EasyPanel

Privacy Guard runs as two **App** services in an EasyPanel project, both built from this GitHub repository:
`backend` (the API, with the guard runtime as a module of the same process) and `frontend` (the dashboard). Besides
them there is only, optionally, PostgreSQL.

## Service `backend`

| Setting | Value |
|---|---|
| Source | GitHub, this repository, branch `main` |
| Build | Dockerfile, build path `/backend`, file `Dockerfile` |
| Domain | none: only the frontend reaches it, on port `8080` of the internal network |
| Mounts | volume `app-data` at `/data` (policy versions, replay store, activity log, and the H2 database when used) |

Environment:

```env
GUARD_RUNTIME_TENANT_ID=your-organization
GUARD_RUNTIME_VERIFIED_EMAIL=security-contact@your-company.com
SECURITY_API_URL=https://<your-security-api>/remediation/execute
SECURITY_VERIFICATION_URL=https://<your-security-api>/remediation/verify
SECURITY_API_KEY=<SECURITY_API_KEY>
AUDIT_INTEGRITY_KEY=<AUDIT_INTEGRITY_KEY>
OPERATOR_USERNAME=operator
OPERATOR_PASSWORD=<OPERATOR_PASSWORD>
# Optional
MCP_TOKEN=<MCP_TOKEN>
METRICS_TOKEN=<METRICS_TOKEN>
AI_PROVIDER=openai-compatible
AI_API_URL=https://api.openai.com/v1/chat/completions
AI_API_KEY=<provider key>
AI_MODEL=<model>
```

`SECURITY_API_*` point at your own security tooling (see [the security API contract](../../docs/security-api.md)).
To try the product before that exists, point them at the backend's built-in simulator through the public address,
`https://<app-domain>/api/security/remediation/execute` and `.../verify`; it records the expected state and changes
nothing outside the app.

The image starts from a seed policy (`backend/policy/privacy-guard-policy.json`). Its remediation actions allow the
hosts `api-privacy.iforce.com.br` and `security-api.internal`; open the dashboard's **Policy** tab after the first
deploy, add the hostname of your `SECURITY_API_URL` to the hosts of `revoke-credential` and `notify-security` and
publish. Until then the status bar reports the integration as not ready.

Every other setting (separation of duties, SSO, PostgreSQL, retention, incident intake) is described in
[`.env.example`](../../.env.example) and the [production guide](../../docs/production.md).

## Service `frontend`

| Setting | Value |
|---|---|
| Source | GitHub, this repository, branch `main` |
| Build | Dockerfile, build path `/frontend`, file `Dockerfile` |
| Domain | `https://<app-domain>` → port `8080` (EasyPanel terminates TLS) |
| Mounts | none |

Environment:

```env
# The backend service's internal hostname in this project, as EasyPanel shows it.
BACKEND_HOST=<project>_backend
BACKEND_PORT=8080
```

The frontend holds no secret. It serves the dashboard and forwards `/api`, `/mcp`, the sign-in paths and
`/actuator` to the backend, so `https://<app-domain>` is the one address for operators, external agents and the
metrics scraper. If the dashboard loads but every request fails with 502, `BACKEND_HOST` does not match the backend
service's hostname.

## PostgreSQL

Add a PostgreSQL service to the project (EasyPanel template) and give the backend:

```env
SPRING_PROFILES_ACTIVE=postgres
DATABASE_URL=jdbc:postgresql://<project>_postgres:5432/<database>
DATABASE_USERNAME=<user>
DATABASE_PASSWORD=<password>
```

The schema is created by the backend's migrations on the first start. Existing H2 data is not copied over; switch while
the incidents you still need are within retention, or start fresh.

## Secrets

Run once on any machine with OpenSSL and keep the output in your password manager:

```bash
for name in SECURITY_API_KEY AUDIT_INTEGRITY_KEY OPERATOR_PASSWORD MCP_TOKEN METRICS_TOKEN; do echo "$name=$(openssl rand -hex 32)"; done
```

## Moving from the two-service deployment

Earlier releases had an `app` service built from the root `Dockerfile` and a second service, `guard-runtime`.
Neither Dockerfile exists any more, so those builds fail and EasyPanel keeps the last running containers until you
switch. Follow [Moving from the two-service layout](../../docs/production.md#moving-from-the-two-service-layout) in
the production guide: the `app` service becomes `backend` (build path `/backend`, no domain), the new `frontend`
service takes the domain, and the `guard-runtime` service is deleted.
