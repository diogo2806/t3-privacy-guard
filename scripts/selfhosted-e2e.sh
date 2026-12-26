#!/usr/bin/env bash
# End-to-end check without Docker: the backend (with the guard runtime embedded) driven through its API exactly as the
# dashboard drives it: login, incident, action, policy evaluation, human authorization, protected execution and
# independent read-back, plus the MCP endpoint and policy versioning (publish, stale approval refused, rollback). The
# dashboard is built and its bundle checked; the frontend container's nginx is not part of this check (it needs
# Docker). Every secret is generated for this run and discarded afterwards.
#
# Requirements: Java 21, Maven, Node 22+, curl. The port defaults to 8080; override with BACKEND_PORT.
# Usage: scripts/selfhosted-e2e.sh            (builds dashboard and jar first)
#        SKIP_BUILD=1 scripts/selfhosted-e2e.sh
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BACKEND_PORT="${BACKEND_PORT:-8080}"
WORK="$(mktemp -d)"
PIDS=()
cleanup() {
  for pid in "${PIDS[@]}"; do kill "$pid" 2>/dev/null || true; done
  wait 2>/dev/null || true
  if [[ "${KEEP_WORK:-0}" == "1" ]]; then echo "Logs kept in $WORK"; else rm -rf "$WORK"; fi
}
trap cleanup EXIT

random_secret() { node -e "process.stdout.write(require('crypto').randomBytes(32).toString('hex'))"; }
# json <path> reads JSON on stdin and prints the value at a dotted path (array indexes allowed).
json() { node -e "let s='';process.stdin.on('data',d=>s+=d).on('end',()=>{let v=JSON.parse(s);for(const k of process.argv[1].split('.'))v=v?.[k];process.stdout.write(v==null?'':typeof v==='object'?JSON.stringify(v):String(v))})" "$1"; }
wait_for() { curl -s -o /dev/null --retry 90 --retry-connrefused --retry-delay 1 "$1" || { echo "Timed out waiting for $1" >&2; exit 1; }; }
step() { printf '\n== %s\n' "$1"; }
# Git Bash: /c/... -> C:/... for Java
native_path() { if command -v cygpath > /dev/null; then cygpath -m "$1"; else printf '%s' "$1"; fi; }

if [[ "${SKIP_BUILD:-0}" != "1" ]]; then
  step "Building dashboard and app"
  (cd "$ROOT/frontend" && { [[ -d node_modules ]] || npm ci --no-audit --no-fund; } && npm run build && rm -f tsconfig.tsbuildinfo)
  mvn -B -q -f "$ROOT/backend/pom.xml" package -DskipTests
fi

MCP_TOKEN="$(random_secret)"
SECURITY_API_KEY="$(random_secret)"
AUDIT_KEY="$(random_secret)"
OPERATOR_PASSWORD="$(random_secret)"
SECURITY_BASE="http://localhost:$BACKEND_PORT/api/security/remediation"
RUNTIME_DATA="$(native_path "$WORK")/runtime"

step "Starting backend (API + embedded guard runtime) on :$BACKEND_PORT"
env SERVER_PORT="$BACKEND_PORT" \
  DATABASE_URL="jdbc:h2:file:$(native_path "$WORK")/backend/privacyguard" \
  GUARD_RUNTIME_POLICY_FILE="$(native_path "$ROOT/deploy/local/policy.json")" \
  GUARD_RUNTIME_POLICY_DIR="$RUNTIME_DATA/policy" \
  GUARD_RUNTIME_REPLAY_FILE="$RUNTIME_DATA/replay.json" \
  GUARD_RUNTIME_ACTIVITY_FILE="$RUNTIME_DATA/activity.jsonl" \
  GUARD_RUNTIME_TENANT_ID=local \
  GUARD_RUNTIME_VERIFIED_EMAIL=soc@example.test \
  GUARD_RUNTIME_ALLOW_INSECURE_HTTP=true \
  SECURITY_API_URL="$SECURITY_BASE/execute" \
  SECURITY_VERIFICATION_URL="$SECURITY_BASE/verify" \
  SECURITY_API_KEY="$SECURITY_API_KEY" \
  MCP_TOKEN="$MCP_TOKEN" \
  AUDIT_INTEGRITY_KEY="$AUDIT_KEY" \
  OPERATOR_USERNAME=operator \
  OPERATOR_PASSWORD="$OPERATOR_PASSWORD" \
  SESSION_COOKIE_SECURE=false \
  java -jar "$ROOT/backend/target/backend-0.1.0.jar" > "$WORK/backend.log" 2>&1 &
PIDS+=($!)

wait_for "http://localhost:$BACKEND_PORT/actuator/health"

APP="http://localhost:$BACKEND_PORT"
API="$APP/api"
JAR="$WORK/cookies.txt"
csrf() { curl -s -c "$JAR" -b "$JAR" "$API/auth/csrf" | json token; }
post() { curl -s -c "$JAR" -b "$JAR" -H "Content-Type: application/json" -H "X-XSRF-TOKEN: $(csrf)" -X POST "$API$1" -d "${2:-{\}}"; }
get() { curl -s -c "$JAR" -b "$JAR" "$API$1"; }
mcp() { curl -s -H "Authorization: Bearer $MCP_TOKEN" -H "Content-Type: application/json" -H "Accept: application/json, text/event-stream" -X POST "$APP/mcp" -d "$1"; }

step "Dashboard bundle (served by the frontend container, not by the backend)"
if [[ -f "$ROOT/frontend/dist/index.html" ]] && grep -q '<div id="root">' "$ROOT/frontend/dist/index.html" \
  && compgen -G "$ROOT/frontend/dist/assets/*.js" > /dev/null; then
  DASHBOARD_STATUS=built
  echo "frontend/dist: index.html and script bundle present"
elif [[ ! -d "$ROOT/frontend/dist" ]]; then
  DASHBOARD_STATUS=skipped
  echo "frontend/dist not built; skipped"
else
  DASHBOARD_STATUS=incomplete
  echo "frontend/dist is incomplete"
fi
BACKEND_ROOT_STATUS="$(curl -s -o /dev/null -w '%{http_code}' "$APP/")"
echo "GET / on the backend -> HTTP $BACKEND_ROOT_STATUS (the backend serves no dashboard)"

step "Operator login"
post /auth/login "{\"username\":\"operator\",\"password\":\"$OPERATOR_PASSWORD\"}" | json authenticated

step "System status as the dashboard sees it"
STATUS="$(get /system/status)"
echo "evaluationReady=$(json evaluationReady <<<"$STATUS") protectedRemediationReady=$(json protectedRemediationReady <<<"$STATUS") enterpriseIntegration=$(json enterpriseIntegrationState <<<"$STATUS")"
echo "message: $(json message <<<"$STATUS")"

step "Incident and AI-proposed action asking for one field too many"
INCIDENT_ID="$(post /incidents '{"title":"Leaked deploy credential","severity":"HIGH","summary":"Credential cred-42 found in a public paste","source":"e2e"}' | json id)"
ACTION_ID="$(post "/incidents/$INCIDENT_ID/actions" '{"requestId":"e2e-revoke-001","action":"revoke-credential","resource":"credential:cred-42","purpose":"incident-remediation","host":"localhost","fields":["incident_id","credential_id","reason","employee_department"],"privateRefs":[]}' | json id)"
echo "incident=$INCIDENT_ID action=$ACTION_ID"

step "Policy evaluation (guard runtime)"
DECISION="$(post "/incidents/$INCIDENT_ID/actions/$ACTION_ID/evaluate")"
echo "decision=$(json decision <<<"$DECISION") reason=$(json reasonCode <<<"$DECISION") redacted=$(json redactedFields <<<"$DECISION")"

step "Human authorization"
post "/incidents/$INCIDENT_ID/actions/$ACTION_ID/authorize-remediation" | json state

step "Protected execution (capability -> guard runtime -> security API)"
EXECUTION="$(post "/incidents/$INCIDENT_ID/actions/$ACTION_ID/execute-remediation")"
echo "state=$(json state <<<"$EXECUTION")"

step "Independent read-back"
VERIFICATION="$(post "/incidents/$INCIDENT_ID/actions/$ACTION_ID/verify-remediation")"
FINAL_STATE="$(json state <<<"$VERIFICATION")"
echo "state=$FINAL_STATE"

step "Execution trace"
get "/incidents/$INCIDENT_ID/actions/$ACTION_ID/trace" | node -e "let s='';process.stdin.on('data',d=>s+=d).on('end',()=>{for(const e of JSON.parse(s))console.log('  '+e.stage+' '+e.state+(e.reasonCode?' ('+e.reasonCode+')':''))})"

step "Private notification: verified_email is resolved only in the guard runtime's egress"
NOTIFY_ID="$(post "/incidents/$INCIDENT_ID/actions" '{"requestId":"e2e-notify-001","action":"notify-security","resource":"incident:leaked-credential","purpose":"incident-notification","host":"localhost","fields":["incident_id","severity","summary"],"privateRefs":["verified_email"]}' | json id)"
NOTIFY_DECISION="$(post "/incidents/$INCIDENT_ID/actions/$NOTIFY_ID/evaluate")"
echo "decision=$(json decision <<<"$NOTIFY_DECISION") allowedPrivateRefs=$(json allowedPrivateRefs <<<"$NOTIFY_DECISION")"
post "/incidents/$INCIDENT_ID/actions/$NOTIFY_ID/authorize-remediation" > /dev/null
post "/incidents/$INCIDENT_ID/actions/$NOTIFY_ID/execute-remediation" > /dev/null
NOTIFY_STATE="$(json state <<<"$(post "/incidents/$INCIDENT_ID/actions/$NOTIFY_ID/verify-remediation")")"
echo "state=$NOTIFY_STATE"
if grep -q "soc@example.test" "$WORK/backend.log"; then EMAIL_SEEN=yes; else EMAIL_SEEN=no; fi
echo "verified email in backend logs: $EMAIL_SEEN"

step "Audit evidence: local HMAC chain reconciled with the guard runtime's activity log"
AUDIT="$(get "/incidents/$INCIDENT_ID/audit-evidence")"
echo "integrity=$(json integrity.state <<<"$AUDIT") matched=$(json provenance.matched <<<"$AUDIT") unmatched=$(json provenance.unmatched <<<"$AUDIT") localOnly=$(json provenance.localOnly <<<"$AUDIT") runtimeOnly=$(json provenance.runtimeOnly <<<"$AUDIT")"

step "MCP: an external agent asks the guard before acting"
echo "initialize: $(mcp '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"e2e","version":"1"}}}' | json result.serverInfo.name)"
echo "tools: $(mcp '{"jsonrpc":"2.0","id":2,"method":"tools/list"}' | node -e "let s='';process.stdin.on('data',d=>s+=d).on('end',()=>console.log(JSON.parse(s).result.tools.map(t=>t.name).join(', ')))")"
MCP_DECISION="$(mcp '{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"privacy.evaluate_action","arguments":{"request_id":"mcp-001","action":"revoke-credential","resource":"credential:cred-42","purpose":"incident-remediation","host":"localhost","fields":["incident_id","api_key"]}}}' | json result.content.0.text | json decision)"
echo "evaluate with api_key -> $MCP_DECISION"
MCP_UNAUTHORIZED="$(curl -s -o /dev/null -w '%{http_code}' -H 'Content-Type: application/json' -X POST "$APP/mcp" -d '{"jsonrpc":"2.0","id":1,"method":"ping"}')"
echo "without token -> HTTP $MCP_UNAUTHORIZED"

step "Policy versioning: an approval does not survive a policy change"
POLICY="$(get /policy)"
SEED_VERSION="$(json version <<<"$POLICY")"
echo "active=$SEED_VERSION managed=$(json managed <<<"$POLICY")"
STALE_ID="$(post "/incidents/$INCIDENT_ID/actions" '{"requestId":"e2e-revoke-002","action":"revoke-credential","resource":"credential:cred-43","purpose":"incident-remediation","host":"localhost","fields":["incident_id","credential_id","reason"],"privateRefs":[]}' | json id)"
echo "decision under $SEED_VERSION: $(json decision <<<"$(post "/incidents/$INCIDENT_ID/actions/$STALE_ID/evaluate")")"
post "/incidents/$INCIDENT_ID/actions/$STALE_ID/authorize-remediation" > /dev/null
PUBLISH_BODY="$(node -e "const p=JSON.parse(process.argv[1]);p.document.version=p.version+'-e2e';console.log(JSON.stringify({document:p.document,expectedCurrentHash:p.hash}))" "$POLICY")"
PUBLISHED="$(post /policy/publish "$PUBLISH_BODY")"
NEW_VERSION="$(json version <<<"$PUBLISHED")"
echo "published $NEW_VERSION (previous $(json previousVersion <<<"$PUBLISHED"))"
STALE_EXECUTION="$(post "/incidents/$INCIDENT_ID/actions/$STALE_ID/execute-remediation")"
STALE_STATE="$(json state <<<"$STALE_EXECUTION")"
STALE_FAILURE="$(json failureCode <<<"$STALE_EXECUTION")"
echo "execute the approval from $SEED_VERSION -> state=${STALE_STATE:-refused} ${STALE_FAILURE}$(json detail <<<"$STALE_EXECUTION")"
CONFLICT_STATUS="$(curl -s -o /dev/null -w '%{http_code}' -c "$JAR" -b "$JAR" -H "Content-Type: application/json" -H "X-XSRF-TOKEN: $(csrf)" -X POST "$API/policy/publish" -d "$PUBLISH_BODY")"
echo "publish again with the old hash -> HTTP $CONFLICT_STATUS"
ROLLED_BACK="$(post /policy/rollback "{\"version\":\"$SEED_VERSION\",\"expectedCurrentHash\":\"$(json hash <<<"$PUBLISHED")\"}")"
ACTIVE_AFTER="$(json version <<<"$(get /policy)")"
echo "rolled back to $(json version <<<"$ROLLED_BACK"); active=$ACTIVE_AFTER"
get "/policy/history" | node -e "let s='';process.stdin.on('data',d=>s+=d).on('end',()=>{for(const e of JSON.parse(s))console.log('  #'+e.sequence+' '+e.operation+' '+e.version+' requested by '+(e.requestedBy||'-')+' via '+e.caller)})"

step "Guard runtime activity log"
if [[ -s "$WORK/runtime/activity.jsonl" ]]; then
  node -e "for(const l of require('fs').readFileSync(process.argv[1],'utf8').trim().split('\n')){const e=JSON.parse(l);console.log('  #'+e.sequence+' '+e.actorDid+' '+e.function+' '+e.outcome)}" "$WORK/runtime/activity.jsonl"
fi

step "Secrets never logged"
LEAKS=0
for secret in "$MCP_TOKEN" "$SECURITY_API_KEY" "$AUDIT_KEY" "$OPERATOR_PASSWORD"; do
  if grep -q -- "$secret" "$WORK"/*.log; then LEAKS=$((LEAKS + 1)); fi
done
echo "secrets found in logs: $LEAKS"

if [[ "$FINAL_STATE" == "COMPLETED" && "$NOTIFY_STATE" == "COMPLETED" && "$LEAKS" == "0" && "$EMAIL_SEEN" == "no" \
  && "$MCP_DECISION" == "DENY" && "$MCP_UNAUTHORIZED" == "401" && "$DASHBOARD_STATUS" =~ ^(built|skipped)$ && "$BACKEND_ROOT_STATUS" == "401" \
  && -n "$NEW_VERSION" && "$STALE_STATE" == "FAILED" && "$STALE_FAILURE" == "POLICY_CHANGED_AFTER_AUTHORIZATION" && "$CONFLICT_STATUS" == "409" \
  && "$ACTIVE_AFTER" == "$SEED_VERSION" ]]; then
  printf '\nPASS: both remediations independently verified and COMPLETED; MCP answered by the backend; dashboard bundle built; a policy change voided the old approval and rollback restored the version.\n'
else
  printf '\nFAIL: revoke %s, notify %s, secrets in logs %s, email seen %s, MCP %s/%s, dashboard %s (backend / -> %s), policy published %s / stale approval %s / conflict %s / active after rollback %s. Re-run with KEEP_WORK=1 to inspect logs.\n' \
    "$FINAL_STATE" "$NOTIFY_STATE" "$LEAKS" "$EMAIL_SEEN" "$MCP_DECISION" "$MCP_UNAUTHORIZED" "$DASHBOARD_STATUS" "$BACKEND_ROOT_STATUS" "${NEW_VERSION:-no}" "${STALE_STATE:-refused}" "$CONFLICT_STATUS" "$ACTIVE_AFTER"
  exit 1
fi
