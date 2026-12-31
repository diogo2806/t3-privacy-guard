export type Severity = 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';
type DecisionType = 'ALLOW' | 'REDACT' | 'DENY';
type ProposalStatus = 'PENDING' | 'EVALUATED' | 'REMEDIATION_AUTHORIZED' | 'REMEDIATED';
export type DelegationState = 'ACTIVE' | 'NOT_GRANTED' | 'UNKNOWN';
export type EffectiveDelegationState = 'ACTIVE' | 'DENIED' | 'UNKNOWN';
export type EnterpriseIntegrationState = 'READY' | 'INCOMPLETE' | 'MISMATCH' | 'UNKNOWN';
export type EnterpriseIntegrationDiagnosticCode =
  | 'NONE'
  | 'POLICY_UNAVAILABLE'
  | 'POLICY_INVALID'
  | 'PRIVATE_CONFIGURATION_UNAVAILABLE'
  | 'ENDPOINT_CONFIGURATION_INVALID'
  | 'DELEGATION_UNAVAILABLE'
  | 'TRUST_RUNTIME_UNAVAILABLE';
type RemediationState = 'EXECUTING' | 'PENDING_VERIFICATION' | 'COMPLETED' | 'UNVERIFIED' | 'FAILED';
export type AuditReconciliationStatus = 'LOCAL_ONLY' | 'RUNTIME_ONLY' | 'MATCHED' | 'UNMATCHED';
export type AuditIntegrityState = 'VERIFIED' | 'BROKEN' | 'KEY_MISMATCH' | 'LEGACY_UNVERIFIED';
export type HumanAuthority = 'ANALYST' | 'APPROVER' | 'EXECUTOR' | 'AUDITOR' | 'POLICY_ADMIN';
export type BusinessImpactWindow = 'retained' | '24h' | '7d';
type IncidentOriginType = 'APPLICATION' | 'EXTERNAL';
export type IncidentWorkspaceStage =
  | 'NEEDS_ANALYSIS'
  | 'POLICY_EVALUATION_REQUIRED'
  | 'POLICY_BLOCKED'
  | 'HUMAN_APPROVAL_REQUIRED'
  | 'POLICY_REVIEWED'
  | 'AUTHORIZED_EXECUTION_PENDING'
  | 'EXECUTION_IN_PROGRESS'
  | 'VERIFICATION_PENDING'
  | 'VERIFIED_COMPLETE'
  | 'UNVERIFIED_REVIEW_REQUIRED'
  | 'FAILED_REVIEW_REQUIRED'
  | 'STATE_UNAVAILABLE';

export type IncidentInput = Pick<Incident, 'title' | 'severity' | 'summary' | 'source'>;
export interface Incident { id: string; title: string; severity: Severity; summary: string; source: string; status: string; createdAt: string; expiresAt: string; }
export interface IncidentWorkspaceItem {
  id: string;
  title: string;
  severity: Severity;
  source: string;
  originType: IncidentOriginType;
  incidentStatus: string;
  createdAt: string;
  latestActionId?: string | null;
  latestAction?: string | null;
  latestActionStatus?: ProposalStatus | null;
  policyDecision?: DecisionType | null;
  remediationState?: RemediationState | null;
  stage: IncidentWorkspaceStage;
  nextRequiredAction: string;
  requiresAttention: boolean;
}
export interface IncidentWorkspace { generatedAt: string; attentionCount: number; incidents: IncidentWorkspaceItem[]; }
export type ProposalInput = Pick<ActionProposal, 'requestId' | 'action' | 'resource' | 'purpose' | 'host' | 'fields' | 'privateRefs'>;
export interface ActionProposal { id: string; incidentId: string; requestId: string; action: string; resource: string; purpose: string; host?: string | null; fields: string[]; normalPayload?: Record<string, string>; privateRefs: string[]; status: ProposalStatus; createdAt: string; remediationAuthorizedBy?: string | null; remediationAuthorizedAt?: string | null; }
export interface PolicyDecision {
  id: string;
  actionProposalId: string;
  decision: DecisionType;
  reasonCode: string;
  reason: string;
  allowedFields: string[];
  redactedFields: string[];
  allowedPrivateRefs: string[];
  redactedPrivateRefs: string[];
  policyVersion?: string | null;
  policyHash?: string | null;
  requiresHumanAuthorization?: boolean | null;
  evaluatedAt: string;
}
export interface AuditEvent { id: string; incidentId: string; type: string; message: string; createdAt: string; }
export interface LocalAuditEvidence extends AuditEvent { status: AuditReconciliationStatus; runtimeSequence?: number | null; runtimeFunction?: string | null; matchedSequence?: number | null; }
interface RuntimeActivityEvidence { sequence: number; hash: string; timestamp: string; callerType: string; actorDid: string; onBehalfOfDid: string; contractId: string; function: string; outcome: string; status: AuditReconciliationStatus; }
interface AuditProvenance { localAvailable: boolean; runtimeAvailable: boolean; runtimeComplete: boolean; matched: number; unmatched: number; localOnly: number; runtimeOnly: number; message: string; }
export interface AuditIntegrity { state: AuditIntegrityState; eventsChecked: number; head?: string | null; version?: string | null; detail: string; }
export interface AuditEvidence { localEvents: LocalAuditEvidence[]; runtimeEvents: RuntimeActivityEvidence[]; provenance: AuditProvenance; integrity: AuditIntegrity; nextSequence?: number | null; limit: number; }
export interface ExecutionTraceEvent { id: string; incidentId: string; actionId: string; traceId: string; requestId: string; stage: string; state: string; reasonCode?: string | null; durationMs?: number | null; createdAt: string; }
export interface OperatorSession { authenticated: boolean; username?: string | null; authorities?: HumanAuthority[]; enterpriseSeparationOfDuties?: boolean; ssoEnabled?: boolean; localLoginEnabled?: boolean; }
export interface AgentAnalysis { provider: string; model: string; incident: Incident; action: ActionProposal; decision: PolicyDecision; }
export interface RemediationExecution { incidentId: string; actionId: string; requestId: string; state: RemediationState; httpCode?: number | null; operationId?: string | null; verificationAttempts: number; failureCode?: string | null; startedAt: string; completedAt?: string | null; executionPrincipal?: string | null; }
export interface BusinessImpact {
  window: 'RETAINED' | '24H' | '7D';
  from: string;
  to: string;
  retentionLimited: boolean;
  evaluatedActions: number;
  deniedBeforeEgress: number;
  minimizedDecisions: number;
  redactedNormalFieldNames: number;
  redactedPrivateRefs: number;
  humanAuthorizedRemediations: number;
  verifiedCompleted: number;
  unverified: number;
  failed: number;
  finalizedExecutions: number;
  blockedRatePct?: number | null;
  verifiedCompletionRatePct?: number | null;
  medianDecisionMs?: number | null;
  medianVerifiedOutcomeMs?: number | null;
}
interface EnterpriseVerificationContract { action: string; expectedState: string; }
/** Field names follow the backend contract; several keep their historical names and must not be renamed here. */
export interface SystemStatus {
  aiProviderEnabled?: boolean;
  runtimeReachable: boolean;
  tenantAuthenticated: boolean;
  tenantDid?: string | null;
  agentConfigured: boolean;
  agentAuthenticated: boolean;
  agentDid?: string | null;
  executorConfigured: boolean;
  executorAuthenticated: boolean;
  executorDid?: string | null;
  contractResolved: boolean;
  evaluationReady: boolean;
  protectedRemediationReady: boolean;
  enterpriseIntegrationState: EnterpriseIntegrationState;
  enterpriseIntegrationDiagnosticCode?: EnterpriseIntegrationDiagnosticCode;
  enterpriseIntegrationReady: boolean;
  enterpriseReadyActions?: string[] | null;
  firstPartyRemediationAdapterConfigured: boolean;
  enterpriseExecutionConfigured: boolean | null;
  enterpriseVerificationConfigured: boolean | null;
  enterpriseCredentialConfigured: boolean | null;
  enterpriseExecutionHost?: string | null;
  enterpriseVerificationHost?: string | null;
  enterprisePolicyAllowsExecutionHost: boolean | null;
  enterprisePolicyAllowsVerificationHost: boolean | null;
  enterpriseExecutorDelegationAllowsExecutionHost: boolean | null;
  enterpriseExecutorDelegationAllowsVerificationHost: boolean | null;
  enterpriseSupportedExecutableActions: string[];
  enterpriseSupportedVerifiedActions: string[];
  enterpriseVerificationContracts: EnterpriseVerificationContract[];
  enterpriseEvaluationOnlyActions: string[];
  enterpriseIntegrationCheckedAt?: string | null;
  delegationMemberState: DelegationState;
  delegationEffectiveState: EffectiveDelegationState;
  delegatedFunctions: string[];
  allowedHosts: string[];
  delegationCheckedFunctions: string[];
  executorDelegationMemberState: DelegationState;
  executorDelegationEffectiveState: EffectiveDelegationState;
  executorDelegatedFunctions: string[];
  executorAllowedHosts: string[];
  executorDelegationCheckedFunctions: string[];
  message: string;
}

export interface PolicyActionRule {
  purpose: string;
  allowed_fields: string[];
  allowed_hosts: string[];
  allowed_private_refs: string[];
  requires_host: boolean;
  requires_human_authorization: boolean;
}
export interface PolicyDocument { version: string; actions: Record<string, PolicyActionRule>; }
export interface PolicyVersion { version: string; hash: string; document: PolicyDocument; }
export interface PolicyView {
  /** True when the server keeps policy versions in a policy directory; false when the policy is a single read-only file. */
  managed: boolean;
  state: 'AVAILABLE' | 'UNAVAILABLE' | 'INVALID' | 'UNKNOWN';
  version?: string | null;
  hash?: string | null;
  document?: PolicyDocument | null;
  reason?: string | null;
}
export interface PolicyHistoryEntry {
  sequence: number;
  operation: 'seed' | 'publish' | 'rollback';
  version: string;
  hash: string;
  previousVersion?: string | null;
  previousHash?: string | null;
  caller: string;
  requestedBy?: string | null;
  timestamp: string;
}
export interface PolicyValidation { valid: boolean; reason?: string | null; version?: string | null; hash?: string | null; document?: PolicyDocument | null; }
interface PolicyChange { changed: boolean; version: string; hash: string; previousVersion?: string | null; previousHash?: string | null; }

interface CsrfState { token: string; headerName: string; }
let csrfState: CsrfState | null = null;

/** Most calls answer from the database; anything slower than this is treated as a failure the operator can retry. */
const DEFAULT_TIMEOUT_MS = 30_000;
/** Agent analysis waits on a model provider and protected execution waits on an external system. */
const LONG_TIMEOUT_MS = 120_000;

export type PrivacyGuardApiErrorKind = 'http' | 'network' | 'timeout' | 'invalid-response';

export class PrivacyGuardApiError extends Error {
  /**
   * `status` is the HTTP status, or 0 when no HTTP response was received.
   * `title` is the problem title the backend sent, which names the kind of refusal (for example "Sensitive prompt rejected").
   */
  constructor(
    message: string,
    readonly status: number,
    readonly retryAfterSeconds?: number,
    readonly kind: PrivacyGuardApiErrorKind = 'http',
    readonly title?: string,
    readonly code?: string,
  ) { super(message); this.name = 'PrivacyGuardApiError'; }
}

async function httpError(response: Response): Promise<PrivacyGuardApiError> {
  let message = `Request failed with status ${response.status}.`;
  let title: string | undefined;
  let code: string | undefined;
  try {
    const problem = await response.json() as { detail?: string; title?: string; error?: string; code?: string };
    message = problem.detail || problem.title || problem.error || message;
    title = problem.title || undefined;
    if (typeof problem.code === 'string') code = problem.code;
  } catch { /* Keep sanitized generic status message. */ }
  return new PrivacyGuardApiError(message, response.status, retryAfterSeconds(response), 'http', title, code);
}

function retryAfterSeconds(response: Response): number | undefined {
  const raw = response.headers.get('Retry-After');
  if (!raw) return undefined;
  const seconds = Number(raw);
  return Number.isInteger(seconds) && seconds > 0 && seconds <= 3600 ? seconds : undefined;
}

/** crypto.randomUUID exists only in secure contexts; the panel may be opened over plain HTTP on an internal host. */
export function newTraceId(): string {
  const source = globalThis.crypto;
  if (typeof source?.randomUUID === 'function') return source.randomUUID();
  const bytes = new Uint8Array(16);
  if (typeof source?.getRandomValues === 'function') source.getRandomValues(bytes);
  else for (let index = 0; index < bytes.length; index += 1) bytes[index] = Math.floor(Math.random() * 256);
  bytes[6] = (bytes[6] & 0x0f) | 0x40;
  bytes[8] = (bytes[8] & 0x3f) | 0x80;
  const hex = Array.from(bytes, (value) => value.toString(16).padStart(2, '0')).join('');
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;
}

function transportError(cause: unknown, timedOut: boolean): PrivacyGuardApiError {
  if (cause instanceof PrivacyGuardApiError) return cause;
  if (timedOut) {
    return new PrivacyGuardApiError('The server took too long to respond. The request was cancelled here, but it may still finish on the server; refresh before trying again.', 0, undefined, 'timeout');
  }
  if (cause instanceof SyntaxError) {
    return new PrivacyGuardApiError('The server returned a response this panel could not read. Try again; if it persists, check that the backend is running.', 0, undefined, 'invalid-response');
  }
  return new PrivacyGuardApiError('The server could not be reached. Check your connection and that the backend is running, then try again.', 0, undefined, 'network');
}

async function ensureCsrf(signal: AbortSignal): Promise<CsrfState> {
  if (csrfState) return csrfState;
  const response = await fetch('/api/auth/csrf', { credentials: 'same-origin', signal });
  if (!response.ok) throw await httpError(response);
  csrfState = await response.json() as CsrfState;
  return csrfState;
}

interface ApiInit extends Omit<RequestInit, 'signal'> { timeoutMs?: number; }

async function api<T>(path: string, init: ApiInit = {}): Promise<T> {
  const { timeoutMs = DEFAULT_TIMEOUT_MS, ...requestInit } = init;
  const method = (requestInit.method ?? 'GET').toUpperCase();
  const headers = new Headers(requestInit.headers);
  if (!headers.has('X-Trace-Id')) headers.set('X-Trace-Id', newTraceId());
  if (requestInit.body && !headers.has('Content-Type')) headers.set('Content-Type', 'application/json');

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    if (!['GET', 'HEAD', 'OPTIONS'].includes(method)) {
      const csrf = await ensureCsrf(controller.signal);
      headers.set(csrf.headerName, csrf.token);
    }
    const response = await fetch(path, { ...requestInit, method, headers, credentials: 'same-origin', signal: controller.signal });
    if (!response.ok) {
      // The token is bound to the session: after a lost session or a rejected token the next write fetches a new one.
      if (response.status === 401 || response.status === 403) csrfState = null;
      throw await httpError(response);
    }
    if (response.status === 204) return undefined as T;
    return await response.json() as T;
  } catch (cause) {
    throw transportError(cause, controller.signal.aborted);
  } finally {
    clearTimeout(timer);
  }
}

function actionPath(incidentId: string, actionId: string, suffix: string): string {
  return `/api/incidents/${encodeURIComponent(incidentId)}/actions/${encodeURIComponent(actionId)}/${suffix}`;
}

export const privacyGuardApi = {
  session: () => api<OperatorSession>('/api/auth/session'),
  // Signing in or out replaces the server session, and the CSRF token with it.
  login: async (input: { username: string; password: string }) => { const session = await api<OperatorSession>('/api/auth/login', { method: 'POST', body: JSON.stringify(input) }); csrfState = null; return session; },
  logout: async () => { await api<void>('/api/auth/logout', { method: 'POST' }); csrfState = null; },
  systemStatus: () => api<SystemStatus>('/api/system/status'),
  businessImpact: (window: BusinessImpactWindow = 'retained') => api<BusinessImpact>(`/api/business-impact?window=${encodeURIComponent(window)}`),
  createIncident: (input: IncidentInput) => api<Incident>('/api/incidents', { method: 'POST', body: JSON.stringify(input) }),
  incidentWorkspace: () => api<IncidentWorkspace>('/api/incident-workspace'),
  /** Creates a new incident from the prompt and evaluates the agent proposal. */
  analyzeAgent: (prompt: string) => api<AgentAnalysis>('/api/agent/analyze', { method: 'POST', body: JSON.stringify({ prompt }), timeoutMs: LONG_TIMEOUT_MS }),
  /** Adds an agent proposal to an incident that already exists. */
  analyzeAgentInIncident: (incidentId: string, prompt: string) => api<AgentAnalysis>(`/api/incidents/${encodeURIComponent(incidentId)}/agent-proposals`, { method: 'POST', body: JSON.stringify({ prompt }), timeoutMs: LONG_TIMEOUT_MS }),
  getIncident: (id: string) => api<Incident>(`/api/incidents/${encodeURIComponent(id)}`),
  addAction: (incidentId: string, input: ProposalInput) => api<ActionProposal>(`/api/incidents/${encodeURIComponent(incidentId)}/actions`, { method: 'POST', body: JSON.stringify(input) }),
  listActions: (incidentId: string) => api<ActionProposal[]>(`/api/incidents/${encodeURIComponent(incidentId)}/actions`),
  evaluate: (incidentId: string, actionId: string) => api<PolicyDecision>(actionPath(incidentId, actionId, 'evaluate'), { method: 'POST' }),
  getDecision: (incidentId: string, actionId: string) => api<PolicyDecision>(actionPath(incidentId, actionId, 'decision')),
  authorizeRemediation: (incidentId: string, actionId: string) => api<{ incidentId: string; actionId: string; requestId: string; state: ProposalStatus; authorizedBy: string; authorizedAt: string }>(actionPath(incidentId, actionId, 'authorize-remediation'), { method: 'POST' }),
  getRemediation: (incidentId: string, actionId: string) => api<RemediationExecution>(actionPath(incidentId, actionId, 'remediation')),
  executeRemediation: (incidentId: string, actionId: string) => api<RemediationExecution>(actionPath(incidentId, actionId, 'execute-remediation'), { method: 'POST', timeoutMs: LONG_TIMEOUT_MS }),
  verifyRemediation: (incidentId: string, actionId: string) => api<RemediationExecution>(actionPath(incidentId, actionId, 'verify-remediation'), { method: 'POST', timeoutMs: LONG_TIMEOUT_MS }),
  executionTrace: (incidentId: string, actionId: string) => api<ExecutionTraceEvent[]>(actionPath(incidentId, actionId, 'trace')),
  history: (incidentId: string) => api<AuditEvent[]>(`/api/incidents/${encodeURIComponent(incidentId)}/history`),
  auditEvidence: (incidentId: string, limit = 100, beforeSeq?: number) => api<AuditEvidence>(`/api/incidents/${encodeURIComponent(incidentId)}/audit-evidence?limit=${encodeURIComponent(String(limit))}${beforeSeq == null ? '' : '&beforeSeq=' + encodeURIComponent(String(beforeSeq))}`),
  policy: () => api<PolicyView>('/api/policy'),
  policyVersion: (version: string) => api<PolicyVersion>(`/api/policy/versions/${encodeURIComponent(version)}`),
  policyHistory: (limit = 50) => api<PolicyHistoryEntry[]>(`/api/policy/history?limit=${encodeURIComponent(String(limit))}`),
  validatePolicy: (document: PolicyDocument) => api<PolicyValidation>('/api/policy/validate', { method: 'POST', body: JSON.stringify({ document }) }),
  publishPolicy: (document: PolicyDocument, expectedCurrentHash: string | null) => api<PolicyChange>('/api/policy/publish', { method: 'POST', body: JSON.stringify({ document, expectedCurrentHash }) }),
  rollbackPolicy: (version: string, expectedCurrentHash: string | null) => api<PolicyChange>('/api/policy/rollback', { method: 'POST', body: JSON.stringify({ version, expectedCurrentHash }) }),
};
