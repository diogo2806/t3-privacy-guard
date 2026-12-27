# Production guide

What a production deployment of Privacy Guard needs beyond the local stack. Every variable named here is described in
[`.env.example`](../.env.example); the EasyPanel walkthrough is in [`deploy/easypanel`](../deploy/easypanel/README.md).

## 1. Topology

- **backend** (`backend/Dockerfile`): the API and MCP, with the guard runtime as a module of the same process. It
  takes every setting in `.env.example` and owns the `/data` volume. Give it no public address.
- **frontend** (`frontend/Dockerfile`): the dashboard's static files behind nginx on port 8080. It forwards `/api`,
  `/mcp`, `/oauth2`, `/login/oauth2` and `/actuator` to the backend, so one public address serves the browser,
  external agents and the metrics scraper. Its only settings are `BACKEND_HOST` (default `backend`) and
  `BACKEND_PORT` (default `8080`): the backend's name and port on the internal network. `/healthz` answers for the
  frontend alone.
- **PostgreSQL** for the backend.
- **Your security API**, reachable from the backend over HTTPS (see [the contract](security-api.md)).

Put the frontend behind a TLS-terminating proxy (EasyPanel/Traefik, a cloud load balancer). The frontend passes the
proxy's `X-Forwarded-Proto` and `X-Forwarded-Host` on, and the backend honours them when they arrive from a private
address (`SERVER_FORWARD_HEADERS_STRATEGY`, default `native`), so sign-in redirects carry the public `https` URL.
Session cookies are `Secure` by default; keep `SESSION_COOKIE_SECURE=true`. In this guide "the app" means the
backend unless the dashboard is named.

There is no service-to-service credential to manage: the frontend holds no secret. The guard runtime shares the
backend's process: the security API key and the verified email live in the same environment as the rest of the
configuration, so restrict who can read the backend container's environment and its `/data` volume.

Run one backend instance. The guard runtime's replay store, activity log and policy versions are local files guarded
by an in-process lock.

Configuration is checked at startup: the app does not start with a security API URL that is not plain HTTPS, a
verified email that is not one address, an out-of-range egress timeout or a `replace-with-` placeholder. If the
`/data` directories are not writable, it starts but the status bar reports the guard runtime as unavailable.

## 2. Database

Use PostgreSQL with the `postgres` profile:

```env
SPRING_PROFILES_ACTIVE=postgres
DATABASE_URL=jdbc:postgresql://<host>:5432/privacyguard
DATABASE_USERNAME=privacyguard
DATABASE_PASSWORD=<secret>
```

The schema comes only from the Flyway migrations in `backend/src/main/resources/db/migration/postgresql`, applied at
startup; Hibernate then validates it against the code and the app refuses to start if they differ. Back up with your
usual PostgreSQL tooling (`pg_dump` or managed snapshots). The H2 default is for evaluation only.

## 3. Guard runtime data

The `/data` volume holds three things besides the H2 file; back it up as one unit:

| Path | Content | If lost |
|---|---|---|
| `/data/policy` | Policy versions and their hash-chained history | Policy falls back to the seed file; history is gone |
| `/data/replay` | Consumed one-time capability nonces | Nothing to replay after a restart: the capability key is regenerated at startup |
| `/data/activity` | Hash-chained activity log | Audit reconciliation in the dashboard shows events as local-only |

The app stops at startup if the activity log or policy history chain was edited. Restore a consistent backup instead
of editing files.

The image's seed policy (`backend/policy/privacy-guard-policy.json`) is published as a new version when its `version`
was never seen in `/data/policy`. An image upgrade that ships a seed with a new version therefore becomes the active
policy; check the Policy tab after upgrading, or mount your own file over `GUARD_RUNTIME_POLICY_FILE`.

## 4. Secrets

Generate every secret once (commands in the EasyPanel guide) and keep them in a secret manager. Tokens are 32-512
characters; the app refuses to start on the `replace-with-` placeholders from `.env.example`, and when two of
`MCP_TOKEN`, `METRICS_TOKEN`, `SECURITY_API_KEY`, `AUDIT_INTEGRITY_KEY`, `OIDC_CLIENT_SECRET` and the intake tokens
share a value.

| Secret | Rotation |
|---|---|
| `SECURITY_API_KEY` | Change it here and in your security API together |
| `AUDIT_INTEGRITY_KEY` | New key id; keep `oldId=oldKey` in `AUDIT_INTEGRITY_PREVIOUS_KEYS` while old events are retained |
| `MCP_TOKEN`, `METRICS_TOKEN` | Change and restart; update the agent or scraper |
| `OIDC_CLIENT_SECRET` | Rotate in the identity provider, then here |
| Intake tokens | Change `INCIDENT_INTAKE_INTEGRATIONS_JSON` and restart, or edit the credentials file (re-read on every request) |

The key that signs the one-time remediation capability is generated in memory at every start; there is nothing to
store or rotate.

## 5. Sign-in

Use single sign-on, turn local accounts off and turn separation of duties on:

```env
OIDC_ISSUER_URI=https://login.example.com/...
OIDC_CLIENT_ID=<client id>
OIDC_CLIENT_SECRET=<secret>
OIDC_ROLE_MAPPING={"ANALYST":["..."],"APPROVER":["..."],"EXECUTOR":["..."],"AUDITOR":["..."],"POLICY_ADMIN":["..."]}
LOCAL_LOGIN_ENABLED=false
ENTERPRISE_SOD_ENABLED=true
```

Register the redirect URI `https://<app-domain>/login/oauth2/code/sso` in the provider and enforce MFA there.

| Provider | Issuer | Roles claim |
|---|---|---|
| Microsoft Entra ID | `https://login.microsoftonline.com/<tenant-id>/v2.0` | `groups` (group object ids; enable the groups claim in the app registration) |
| Okta | `https://<org>.okta.com/oauth2/default` | `groups` (add a groups claim to the authorization server) |
| Keycloak | `https://<host>/realms/<realm>` | `realm_access.roles` or a groups mapper |
| Google Workspace | `https://accounts.google.com` | no groups in the token; map through a custom claim or use another provider |

Map APPROVER and EXECUTOR to different groups. With `ENTERPRISE_SOD_ENABLED=true` the app also refuses to let the
person who approved a remediation execute or verify it, whatever groups they hold. Without that flag (the default)
one person holding both roles can approve and execute.

## 6. Monitoring

The app serves Prometheus metrics at `/actuator/prometheus` to a scraper presenting `METRICS_TOKEN` as a bearer
token, including the guard runtime's call counters. `/actuator/health` is open for uptime checks.

```yaml
scrape_configs:
  - job_name: privacy-guard
    scheme: https
    metrics_path: /actuator/prometheus
    authorization: { credentials: <METRICS_TOKEN> }
    static_configs: [{ targets: ['<app-domain>'] }]
```

Suggested alerts:

| Alert | Expression |
|---|---|
| Service down | `up{job="privacy-guard"} == 0` |
| Remediation not verified | `increase(privacy_guard_remediations_total{outcome=~"UNVERIFIED\|FAILED"}[15m]) > 0` |
| Guard runtime refusing calls | `increase(guard_runtime_calls_total{outcome=~"error\|denied"}[15m]) > 10` |
| Unusual blocking | `increase(privacy_guard_decisions_total{decision="DENY"}[1h]) > 20` (tune to your baseline) |
| Sign-in attacks | `increase(privacy_guard_login_failures_total[15m]) > 20` |

Every `UNVERIFIED` remediation needs a person: it is never retried automatically.

## 7. Retention

`INCIDENT_RETENTION_DAYS` (1-3650, default 7) applies to incidents, their audit trail and the simulator's records
of their remediations, which are deleted together. The guard runtime's activity log is not purged. Choose the shortest
period your obligations allow; export what you must keep longer before it expires.

## 8. Upgrades

Each release is the two images built from one commit; deploy the backend first. Database migrations run when the
backend starts. To roll back, redeploy the previous images. A database migration is never undone automatically, so
restore the backup taken before the upgrade if a release with a migration has to be rolled back.

### Moving from the two-service layout

Earlier releases ran an `app` service (API and dashboard in one image, built from the root `Dockerfile`) and the
guard runtime as a second container. Now the `app` service is the backend, built from `backend/`, and the dashboard
is its own service. To move an existing deployment:

1. Stop both services and copy the guard runtime volume's `policy/`, `replay/` and `activity/` directories into the
   app's `/data` volume (same paths under `/data`). The file formats did not change.
2. Point the `app` service's build at the `backend` folder (the root `Dockerfile` no longer exists) and add the guard
   runtime settings it now owns: `SECURITY_API_URL`, `SECURITY_VERIFICATION_URL`,
   `GUARD_RUNTIME_VERIFIED_EMAIL`, `GUARD_RUNTIME_TENANT_ID` (and `SECURITY_API_KEY`, which it already had).
3. Remove what no longer exists: `GUARD_RUNTIME_URL`, `GUARD_RUNTIME_*_TOKEN`, `GUARD_RUNTIME_CALLERS_JSON`,
   `GUARD_RUNTIME_TLS_*`, `GUARD_RUNTIME_METRICS_TOKEN`, `REMEDIATION_AUTH_*`.
4. Create the frontend service from the `frontend` folder with `BACKEND_HOST` set to the backend service's internal
   name, and move the public domain from the backend to the frontend (port 8080).
5. Start both, check the status bar and the Policy tab, then delete the guard runtime service.

### Java runtime and CVE-2026-114938

The backend image runs on `eclipse-temurin:21.0.13.1_2-jre`, the Temurin build of the 21.0.13.1 release that fixes
CVE-2026-114938 (heap overflow in HotSpot's AVX-512 Base64 intrinsic). The `ENTRYPOINT` still passes
`-XX:-UseBASE64Intrinsics` as defence in depth; it disables only the accelerated Base64 intrinsic and may reduce
Base64 throughput.

A Dockerfile tag does not establish what a host is running. After deploying, record for the running
backend container (the frontend has no JVM):

```sh
docker inspect --format 'image={{.Config.Image}} image_id={{.Image}} entrypoint={{json .Config.Entrypoint}}' <container>
docker exec <container> java -version
docker exec <container> sh -c 'tr "\000" " " </proc/1/cmdline; echo'
```

Once `java -version` in the deployed container reports 21.0.13.1 or later, the flag can be removed from the
`ENTRYPOINT` in a separate change.

## 9. Before real data

- Connect your own security API. The built-in one (`/api/security/remediation/*`) is a simulator for the local stack:
  it records the expected state and revokes or delivers nothing.
- Run an independent penetration test against your deployment.
- Decide what may be sent to the AI provider: prompts leave your network unless `AI_API_URL` points to a model you host.
  The prompt guard blocks obvious secrets and personal data but is not a complete classifier.
- Read the limits in the [README](../README.md#limits).
