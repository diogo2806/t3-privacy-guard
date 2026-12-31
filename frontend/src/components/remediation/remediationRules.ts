import type { ActionProposal, PolicyDecision, SystemStatus } from '../../services/privacyGuardApi';

/**
 * Single source for "can this action be executed" and "is it authorized" on the dashboard.
 * It mirrors the protected execution contract enforced by the backend; the backend remains the authority.
 */

/** Narrow the aggregate integration indicator to the selected protected action. Never grants authority. */
export function forAction(status: SystemStatus | null, action: ActionProposal | null): SystemStatus | null {
  if (!status || !action || !hasProtectedExecutor(action) || status.enterpriseReadyActions === undefined) return status;
  const ready = status.enterpriseReadyActions?.includes(action.action) ?? false;
  return { ...status, enterpriseIntegrationReady: ready,
    enterpriseIntegrationState: ready ? 'READY' : status.enterpriseReadyActions === null ? 'UNKNOWN' :
      status.enterpriseIntegrationState === 'READY' ? 'INCOMPLETE' : status.enterpriseIntegrationState };
}

/** Minimum trusted fields each protected executor needs. */
const REQUIRED_FIELDS: Readonly<Record<string, readonly string[]>> = {
  'revoke-credential': ['incident_id', 'credential_id', 'reason'],
  'notify-security': ['incident_id', 'severity', 'summary'],
};

/** Logical private references each protected executor requires, exactly. */
const REQUIRED_PRIVATE_REFS: Readonly<Record<string, readonly string[]>> = {
  'revoke-credential': [],
  'notify-security': ['verified_email'],
};

export type HumanAuthorizationState =
  /** No proposal or no policy decision yet. */
  | 'WAITING'
  /** A human authorization is recorded for this action. */
  | 'AUTHORIZED'
  | 'REAUTHORIZE'
  | 'INCOMPLETE'
  /** The policy result is executable and a human must authorize it. */
  | 'REQUIRED'
  /** Policy denied the proposal: there is nothing to authorize. */
  | 'NOT_APPLICABLE'
  /** Policy did not deny, but the result cannot enter protected execution. */
  | 'NOT_EXECUTABLE';

/** The action name comes from the model: look it up as an own key, never through the prototype chain. */
function contractOf(table: Readonly<Record<string, readonly string[]>>, action: ActionProposal | null): readonly string[] | null {
  return action && Object.hasOwn(table, action.action) ? table[action.action] : null;
}

export function requiredFields(action: ActionProposal | null): readonly string[] {
  return contractOf(REQUIRED_FIELDS, action) ?? [];
}

/** True when a protected executor and an independent verifier exist for the action. */
export function hasProtectedExecutor(action: ActionProposal | null): boolean {
  return contractOf(REQUIRED_FIELDS, action) !== null;
}

export function isHumanAuthorized(action: ActionProposal | null): boolean {
  return Boolean(action && ['REMEDIATION_AUTHORIZED', 'REMEDIATED'].includes(action.status)
    && action.remediationAuthorizedBy?.trim() && action.remediationAuthorizedAt?.trim());
}

/** The policy result (ALLOW or REDACT) still carries every field the protected executor needs. */
export function keepsRequiredFields(action: ActionProposal | null, decision: PolicyDecision | null): boolean {
  const required = requiredFields(action);
  return Boolean(action && decision
    && decision.decision !== 'DENY'
    && required.length > 0
    && required.every((field) => decision.allowedFields.includes(field)));
}

/** The action requests exactly the private references its executor needs, and policy still allows them. */
export function keepsPrivateReferenceContract(action: ActionProposal | null, decision: PolicyDecision | null): boolean {
  const required = contractOf(REQUIRED_PRIVATE_REFS, action);
  if (!action || !required) return false;
  if (action.privateRefs.length !== required.length) return false;
  return required.every((reference) => action.privateRefs.includes(reference) && Boolean(decision?.allowedPrivateRefs.includes(reference)));
}

export function executionBlock(action: ActionProposal | null, decision: PolicyDecision | null): string | null {
  if (!action || !decision || decision.decision === 'DENY' || !hasProtectedExecutor(action)) return null;
  if (!action.host?.trim()) return 'No approved destination. Propose a new action.';
  if (action.purpose !== (action.action === 'notify-security' ? 'incident-notification' : 'incident-remediation')) {
    return 'Purpose does not match this action. Propose a new action.';
  }
  if (!decision.policyVersion?.trim() || !/^[a-f0-9]{64}$/.test(decision.policyHash ?? '')) {
    return 'Policy version unavailable. Propose a new action.';
  }
  return null;
}

/**
 * An action is executable when policy did not deny it, the minimized result keeps the executor's minimum,
 * the trusted backend holds a value for each required field, and the private-reference contract holds.
 * REDACT is executable under the same rule as ALLOW; ALLOW for an action without an executor is not.
 */
export function isExecutableDecision(action: ActionProposal | null, decision: PolicyDecision | null): boolean {
  if (!action || executionBlock(action, decision) || !keepsRequiredFields(action, decision)) return false;
  const payload = action.normalPayload ?? {};
  return requiredFields(action).every((field) => Object.hasOwn(payload, field)) && keepsPrivateReferenceContract(action, decision);
}

export function humanAuthorizationState(action: ActionProposal | null, decision: PolicyDecision | null): HumanAuthorizationState {
  if (isHumanAuthorized(action)) return 'AUTHORIZED';
  if (action?.status === 'REMEDIATION_AUTHORIZED' && action.remediationAuthorizedBy == null &&
      action.remediationAuthorizedAt == null && isExecutableDecision(action, decision)) return 'REAUTHORIZE';
  if (action && (action.status === 'REMEDIATION_AUTHORIZED' || action.status === 'REMEDIATED'
    || action.remediationAuthorizedBy != null || action.remediationAuthorizedAt != null)) return 'INCOMPLETE';
  if (!action || !decision) return 'WAITING';
  if (decision.decision === 'DENY') return 'NOT_APPLICABLE';
  return isExecutableDecision(action, decision) ? 'REQUIRED' : 'NOT_EXECUTABLE';
}

/**
 * Policy can state that an action does not demand human authorization. Protected execution in this
 * application still needs a recorded authorization, so the flag only changes how the requirement is explained.
 */
export function humanAuthorizationReason(decision: PolicyDecision | null): string {
  if (decision?.requiresHumanAuthorization === false) {
    return 'The active policy does not demand human authorization for this action, but protected execution still requires a recorded authorization.';
  }
  if (decision?.requiresHumanAuthorization === true) {
    return 'The active policy requires human authorization before the Protected Executor may be invoked.';
  }
  return 'A human must authorize before the Protected Executor may be invoked.';
}
