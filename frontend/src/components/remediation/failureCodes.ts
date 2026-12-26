/**
 * What a remediation failure code means for the operator. The codes are stable names written by the server;
 * the sentence is what the screens show, with the code beside it in small type for support and audit.
 */

/**
 * Codes of an execution that ended FAILED: Guard runtime refused it before sending anything to the external system.
 * Each sentence says why; the common ending ("nothing was sent, propose a new action") is added by the caller.
 */
const REFUSED_BEFORE_SENDING: Readonly<Record<string, string>> = {
  REQUEST_INVALID: 'Guard runtime refused the execution request because it was malformed or broke a fixed rule.',
  REQUEST_TOO_LARGE: 'Guard runtime refused the execution request because it is larger than the accepted limit.',
  EXECUTOR_NOT_GRANTED: 'The Protected Executor is not granted the function this execution needs.',
  AUTHORIZATION_INVALID: 'The one-time authorization proof was missing, expired or did not match this request.',
  AUTHORIZATION_REPLAYED: 'The one-time authorization proof had already been used.',
  AUTHORIZATION_STATE_UNAVAILABLE: 'Guard runtime could not record the use of the one-time authorization proof, so it did not proceed.',
  POLICY_UNAVAILABLE: 'Guard runtime had no readable, valid policy at the moment of execution.',
  POLICY_DENIED: 'The active policy no longer allows this request.',
  POLICY_CHANGED: 'A newer policy version became active after this remediation was approved.',
  POLICY_CHANGED_AFTER_AUTHORIZATION: 'A newer policy version became active after this remediation was approved.',
  EXECUTION_DESTINATION_CHANGED: 'The configured destination is no longer the one that was approved.',
  CONFIGURATION_MISSING: 'The security endpoint address or its credential is not configured on the server.',
  ENDPOINT_INVALID: 'The configured security endpoint address cannot be used.',
  PRIVATE_VALUE_UNAVAILABLE: 'The private value this action needs (the verified email) is not configured on the server.',
  EXECUTION_PREPARATION_FAILED: 'The server could not prepare the protected execution; the details are in the server log.',
  INTERNAL_ERROR: 'Guard runtime failed unexpectedly before sending anything; the details are in the server log.',
};

/** Codes of an execution that ended UNVERIFIED: something may have been sent, and completion was not proven. */
const OUTCOME_NOT_PROVEN: Readonly<Record<string, string>> = {
  REQUEST_ID_MISMATCH: 'The external system acknowledged a different request, so this one is not treated as accepted.',
  EXECUTION_RESULT_UNKNOWN: 'The answer of the external system did not arrive or could not be trusted, so the outcome is unknown.',
  RECOVERY_EXECUTION_OUTCOME_UNKNOWN: 'An interrupted execution was recovered without a reference that could be verified.',
  MISSING_OPERATION_ID: 'The external system accepted the request without a reference that could be verified afterwards.',
  VERIFICATION_REQUEST_ID_MISMATCH: 'The verification answer referred to a different request.',
  EXTERNAL_STATE_NOT_VERIFIED: 'Independent read-back did not confirm the expected external state.',
  VERIFICATION_UNAVAILABLE: 'The external verification could not be reached.',
};

/** Codes of a policy evaluation that did not happen. GATEWAY_UNAVAILABLE is the older name of RUNTIME_UNAVAILABLE. */
const NOT_EVALUATED: Readonly<Record<string, string>> = {
  RUNTIME_UNAVAILABLE: 'Guard runtime was not available, so this proposal was not evaluated. Retry the evaluation.',
  GATEWAY_UNAVAILABLE: 'Guard runtime was not available, so this proposal was not evaluated. Retry the evaluation.',
  REQUEST_ID_MISMATCH: 'The evaluation answer referred to a different request, so it was discarded. Retry the evaluation.',
};

const NOTHING_SENT = 'Nothing was sent to the external system. Propose and authorize a new action to try again.';
const UNKNOWN_REFUSAL = 'Guard runtime refused this execution before sending anything.';
const UNKNOWN_UNPROVEN = 'The outcome could not be proven.';
const NOT_RESENT = 'The system will not send it again automatically.';

function lookup(table: Readonly<Record<string, string>>, code: string | null | undefined): string | null {
  return code && Object.hasOwn(table, code) ? table[code] : null;
}

/** True when the code names a refusal decided before anything left the application. */
export function isRefusalBeforeSending(code: string | null | undefined): boolean {
  return lookup(REFUSED_BEFORE_SENDING, code) !== null;
}

/** Sentence for an execution in state FAILED. An unknown or missing code gets a generic but still accurate text. */
export function refusalExplanation(code: string | null | undefined): string {
  return `${lookup(REFUSED_BEFORE_SENDING, code) ?? UNKNOWN_REFUSAL} ${NOTHING_SENT}`;
}

/** Sentence for an execution in state UNVERIFIED. */
export function unprovenExplanation(code: string | null | undefined): string {
  return `${lookup(OUTCOME_NOT_PROVEN, code) ?? UNKNOWN_UNPROVEN} ${NOT_RESENT}`;
}

/**
 * Sentence for the reason code of an execution-trace event, or null when the code is not a remediation failure at
 * that stage. The stage matters: POLICY_UNAVAILABLE on a policy evaluation is a decision reason, not a refused
 * execution, and policy reason codes are already meaningful names that are shown as they are.
 */
export function traceFailureExplanation(stage: string, state: string, code: string | null | undefined): string | null {
  if (!code) return null;
  if (stage === 'PROTECTED_EGRESS' && state === 'DENIED') return refusalExplanation(code);
  if (stage === 'POLICY_EVALUATION' && (state === 'UNAVAILABLE' || state === 'FAILED')) return lookup(NOT_EVALUATED, code);
  const afterSending = stage === 'EXTERNAL_ACCEPTANCE' || stage === 'EXTERNAL_VERIFICATION';
  return afterSending && lookup(OUTCOME_NOT_PROVEN, code) !== null ? unprovenExplanation(code) : null;
}
