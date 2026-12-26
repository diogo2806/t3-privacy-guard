# Local stack

Runs the whole product on one machine in two containers: the **backend** (API, MCP endpoint and the guard runtime: policy, capability check, protected execution, read-back) and the **frontend** (the dashboard behind nginx, which forwards API calls to the backend). Only the frontend publishes a port.

## With Docker

```bash
cd deploy/local
./init-env.sh
docker compose up --build
```

`init-env.sh` writes `.env` with fresh random secrets; it refuses to overwrite an existing `.env`. Open http://localhost:8088 and sign in as `operator` with the `OPERATOR_PASSWORD` from `.env`.

- `policy.json` seeds the local policy: remediation destinations are `localhost` and `app`. After the first start, change the policy in the dashboard's **Policy** tab; versions and their history live in the `app-data` volume. Editing `policy.json` with a new `version` and restarting publishes that version too.
- The backend's built-in security API simulator plays the external security API, so revocation and notification complete and are read back inside the stack. It records the expected state and changes nothing else. In a real deployment `SECURITY_API_URL` and `SECURITY_VERIFICATION_URL` point to your own security tooling.
- The verified email behind `verified_email` is `GUARD_RUNTIME_VERIFIED_EMAIL` (default `soc@example.test`).
- Agents can call `http://localhost:8088/mcp` with `Authorization: Bearer <MCP_TOKEN>`; the frontend forwards it to the backend.
- "Analyze with agent" needs an OpenAI-compatible provider: set `AI_PROVIDER=openai-compatible`, `AI_API_URL`, `AI_API_KEY` and `AI_MODEL` in `.env`. Scenarios and manual actions work without it.

This setup is for development: the guard runtime calls the simulator over plain HTTP on localhost (`GUARD_RUNTIME_ALLOW_INSECURE_HTTP=true`). A production deployment needs an HTTPS security API, that flag off, `SESSION_COOKIE_SECURE=true`, a persistent volume backed up, and secrets from a secret manager instead of `.env`.

## Without Docker

```bash
scripts/selfhosted-e2e.sh
```

Builds the dashboard and the jar, starts the backend as a local process (Java 21, Maven, Node 22+), then drives a credential revocation and a private notification through the API until both are `COMPLETED`. It then publishes a new policy version and checks that an approval made under the previous version is refused, that publishing with a stale hash conflicts and that rollback restores the version. It also checks that the dashboard bundle was built, that the backend itself serves no dashboard, that MCP denies an unsafe proposal and rejects calls without a token, and that no secret and no verified email shows up in the logs. The frontend container's nginx is not exercised: that needs Docker. The port defaults to 8080; override it with `BACKEND_PORT`. `SKIP_BUILD=1` reuses existing builds, `KEEP_WORK=1` keeps the logs.

To use the dashboard without Docker, run the backend on port 8080 and `npm --prefix frontend run dev`; the Vite dev server forwards `/api` to it.
