import { describe, expect, it } from 'vitest';
import { isRefusalBeforeSending, refusalExplanation, traceFailureExplanation, unprovenExplanation } from './failureCodes';

/** Codes with which the server ends an execution as FAILED before anything is sent. */
const REFUSAL_CODES = [
  'REQUEST_INVALID', 'REQUEST_TOO_LARGE', 'EXECUTOR_NOT_GRANTED', 'AUTHORIZATION_INVALID', 'AUTHORIZATION_REPLAYED',
  'AUTHORIZATION_STATE_UNAVAILABLE', 'POLICY_UNAVAILABLE', 'POLICY_DENIED', 'POLICY_CHANGED_AFTER_AUTHORIZATION',
  'EXECUTION_DESTINATION_CHANGED', 'CONFIGURATION_MISSING', 'ENDPOINT_INVALID', 'PRIVATE_VALUE_UNAVAILABLE', 'INTERNAL_ERROR',
  'EXECUTION_PREPARATION_FAILED',
];

describe('remediation failure codes', () => {
  it.each(REFUSAL_CODES)('explains %s, says nothing was sent and asks for a new action', (code) => {
    const text = refusalExplanation(code);

    expect(isRefusalBeforeSending(code)).toBe(true);
    expect(text).toMatch(/Nothing was sent to the external system\. Propose and authorize a new action to try again\.$/);
    expect(text).not.toContain(code);
    expect(text).not.toMatch(/^Guard runtime refused this execution before sending anything\./);
  });

  it('gives each refusal its own sentence', () => {
    expect(new Set(REFUSAL_CODES.map(refusalExplanation)).size).toBe(REFUSAL_CODES.length);
  });

  it.each(['SOME_FUTURE_CODE', 'REJECTED', 'toString', '', null, undefined])('falls back to a generic refusal for %s', (code) => {
    expect(isRefusalBeforeSending(code)).toBe(false);
    expect(refusalExplanation(code)).toBe('Guard runtime refused this execution before sending anything. Nothing was sent to the external system. Propose and authorize a new action to try again.');
  });

  it('never tells the operator nothing was sent when the outcome is only unproven', () => {
    for (const code of ['EXECUTION_RESULT_UNKNOWN', 'EXTERNAL_STATE_NOT_VERIFIED', 'VERIFICATION_UNAVAILABLE', 'MISSING_OPERATION_ID', 'SOME_FUTURE_CODE', null]) {
      const text = unprovenExplanation(code);
      expect(text, String(code)).not.toMatch(/Nothing was sent/);
      expect(text, String(code)).toMatch(/will not send it again automatically\.$/);
    }
  });

  it('explains a refused egress and an unproven outcome in the trace', () => {
    expect(traceFailureExplanation('PROTECTED_EGRESS', 'DENIED', 'POLICY_DENIED')).toMatch(/active policy no longer allows this request\. Nothing was sent/);
    expect(traceFailureExplanation('PROTECTED_EGRESS', 'DENIED', 'SOME_FUTURE_CODE')).toMatch(/^Guard runtime refused this execution before sending anything\./);
    expect(traceFailureExplanation('EXTERNAL_ACCEPTANCE', 'UNAVAILABLE', 'EXECUTION_RESULT_UNKNOWN')).toMatch(/outcome is unknown/);
    expect(traceFailureExplanation('EXTERNAL_VERIFICATION', 'FAILED', 'EXTERNAL_STATE_NOT_VERIFIED')).toMatch(/did not confirm the expected external state/);
  });

  it('explains an evaluation that did not happen, under the current code and under its older name', () => {
    const text = 'Guard runtime was not available, so this proposal was not evaluated. Retry the evaluation.';
    expect(traceFailureExplanation('POLICY_EVALUATION', 'UNAVAILABLE', 'RUNTIME_UNAVAILABLE')).toBe(text);
    expect(traceFailureExplanation('POLICY_EVALUATION', 'UNAVAILABLE', 'GATEWAY_UNAVAILABLE')).toBe(text);
    expect(traceFailureExplanation('POLICY_EVALUATION', 'FAILED', 'REQUEST_ID_MISMATCH')).toMatch(/different request, so it was discarded/);
    // The same word as a policy decision reason is not an outage of the evaluation.
    expect(traceFailureExplanation('POLICY_EVALUATION', 'DENIED', 'RUNTIME_UNAVAILABLE')).toBeNull();
  });

  it('leaves the reason codes of other stages alone, even when the name is shared', () => {
    // POLICY_UNAVAILABLE is also a policy decision reason: nothing was being executed at that stage.
    expect(traceFailureExplanation('POLICY_EVALUATION', 'DENIED', 'POLICY_UNAVAILABLE')).toBeNull();
    expect(traceFailureExplanation('POLICY_EVALUATION', 'ACCEPTED', 'POLICY_ALLOW')).toBeNull();
    expect(traceFailureExplanation('EXTERNAL_ACCEPTANCE', 'ACCEPTED', 'HTTP_202')).toBeNull();
    expect(traceFailureExplanation('PROTECTED_EGRESS', 'SENT', null)).toBeNull();
    expect(traceFailureExplanation('POLICY_DECISION_REPLAY', 'ACCEPTED', 'PERSISTED_DECISION')).toBeNull();
  });
});
