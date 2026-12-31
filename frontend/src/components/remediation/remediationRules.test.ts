import { describe, expect, it } from 'vitest';
import type { ActionProposal, PolicyDecision } from '../../services/privacyGuardApi';
import {
  hasProtectedExecutor,
  humanAuthorizationReason,
  humanAuthorizationState,
  isExecutableDecision,
  isHumanAuthorized,
  keepsPrivateReferenceContract,
  keepsRequiredFields,
} from './remediationRules';

const REVOKE: ActionProposal = {
  id: 'action-1', incidentId: 'incident-1', requestId: 'request-1', action: 'revoke-credential', resource: 'credential:test', purpose: 'incident-remediation',
  host: 'security.example', fields: ['incident_id', 'credential_id', 'reason'],
  normalPayload: { incident_id: 'inc-1', credential_id: 'cred-1', reason: 'compromise' }, privateRefs: [], status: 'EVALUATED', createdAt: '2026-10-01T10:00:00Z',
};

const NOTIFY: ActionProposal = {
  ...REVOKE, action: 'notify-security', purpose: 'incident-notification', fields: ['incident_id', 'severity', 'summary'],
  normalPayload: { incident_id: 'inc-1', severity: 'high', summary: 'Credential exposure' }, privateRefs: ['verified_email'],
};

function decision(type: PolicyDecision['decision'], overrides: Partial<PolicyDecision> = {}): PolicyDecision {
  return {
    id: 'decision-1', actionProposalId: 'action-1', decision: type, reasonCode: type, reason: type,
    allowedFields: type === 'DENY' ? [] : ['incident_id', 'credential_id', 'reason'], redactedFields: [], allowedPrivateRefs: [], redactedPrivateRefs: [],
    policyVersion: 'v1', policyHash: 'a'.repeat(64), evaluatedAt: '2026-10-01T10:00:01Z', ...overrides,
  };
}

it('rejects missing destinations, wrong purposes and unversioned policies', () => {
  expect(isExecutableDecision({ ...REVOKE, host: '  ' }, decision('ALLOW'))).toBe(false);
  expect(isExecutableDecision({ ...REVOKE, purpose: 'other' }, decision('ALLOW'))).toBe(false);
  expect(isExecutableDecision(REVOKE, decision('REDACT', { policyHash: 'abc' }))).toBe(false);
});

describe('remediationRules', () => {
  it('knows which actions have a protected executor', () => {
    expect(hasProtectedExecutor(REVOKE)).toBe(true);
    expect(hasProtectedExecutor(NOTIFY)).toBe(true);
    expect(hasProtectedExecutor({ ...REVOKE, action: 'isolate-account' })).toBe(false);
    expect(hasProtectedExecutor({ ...REVOKE, action: 'toString' })).toBe(false);
    expect(hasProtectedExecutor(null)).toBe(false);
  });

  it.each(['ALLOW', 'REDACT'] as const)('treats %s as executable when the minimum the executor needs survives', (type) => {
    expect(isExecutableDecision(REVOKE, decision(type))).toBe(true);
    expect(humanAuthorizationState(REVOKE, decision(type))).toBe('REQUIRED');
  });

  it('never treats DENY as executable, whatever fields it lists', () => {
    const deny = decision('DENY', { allowedFields: ['incident_id', 'credential_id', 'reason'] });
    expect(keepsRequiredFields(REVOKE, deny)).toBe(false);
    expect(isExecutableDecision(REVOKE, deny)).toBe(false);
    expect(humanAuthorizationState(REVOKE, deny)).toBe('NOT_APPLICABLE');
  });

  it('is not executable when minimization removed a field the executor needs', () => {
    const redact = decision('REDACT', { allowedFields: ['incident_id', 'reason'], redactedFields: ['credential_id'] });
    expect(isExecutableDecision(REVOKE, redact)).toBe(false);
    expect(humanAuthorizationState(REVOKE, redact)).toBe('NOT_EXECUTABLE');
  });

  it('is not executable when the application holds no value for a required field', () => {
    expect(isExecutableDecision({ ...REVOKE, normalPayload: { incident_id: 'inc-1', reason: 'compromise' } }, decision('ALLOW'))).toBe(false);
    expect(isExecutableDecision({ ...REVOKE, normalPayload: undefined }, decision('ALLOW'))).toBe(false);
  });

  it('is not executable for an allowed action that has no protected executor', () => {
    const isolate = { ...REVOKE, action: 'isolate-account' };
    expect(isExecutableDecision(isolate, decision('ALLOW'))).toBe(false);
    expect(humanAuthorizationState(isolate, decision('ALLOW'))).toBe('NOT_EXECUTABLE');
  });

  it('requires exactly the private references of the executor, still allowed by policy', () => {
    const allowed = decision('ALLOW', { allowedFields: NOTIFY.fields, allowedPrivateRefs: ['verified_email'] });
    expect(isExecutableDecision(NOTIFY, allowed)).toBe(true);
    expect(keepsPrivateReferenceContract(NOTIFY, decision('ALLOW', { allowedFields: NOTIFY.fields, redactedPrivateRefs: ['verified_email'] }))).toBe(false);
    expect(keepsPrivateReferenceContract({ ...NOTIFY, privateRefs: [] }, allowed)).toBe(false);
    expect(keepsPrivateReferenceContract({ ...NOTIFY, privateRefs: ['verified_email', 'other_ref'] }, allowed)).toBe(false);
    // revoke-credential takes no private reference at all.
    expect(keepsPrivateReferenceContract({ ...REVOKE, privateRefs: ['verified_email'] }, decision('ALLOW', { allowedPrivateRefs: ['verified_email'] }))).toBe(false);
  });

  it('reads authorization from the recorded status of the action, not from the policy decision', () => {
    expect(isHumanAuthorized(REVOKE)).toBe(false);
    expect(isHumanAuthorized({ ...REVOKE, status: 'REMEDIATION_AUTHORIZED' })).toBe(false);
    expect(isHumanAuthorized({ ...REVOKE, status: 'REMEDIATED' })).toBe(false);
    expect(humanAuthorizationState({ ...REVOKE, status: 'REMEDIATION_AUTHORIZED' }, decision('ALLOW'))).toBe('REAUTHORIZE');
    const partial = { ...REVOKE, status: 'REMEDIATION_AUTHORIZED' as const, remediationAuthorizedBy: 'ops' };
    expect(humanAuthorizationState(partial, decision('ALLOW'))).toBe('INCOMPLETE');
    expect(isHumanAuthorized({ ...partial, remediationAuthorizedAt: '2026-10-01T12:01:00Z' })).toBe(true);
  });

  it('waits while there is no proposal or no decision', () => {
    expect(humanAuthorizationState(null, null)).toBe('WAITING');
    expect(humanAuthorizationState(REVOKE, null)).toBe('WAITING');
  });

  it('still asks for a recorded authorization when the policy does not demand one', () => {
    const notDemanded = decision('ALLOW', { requiresHumanAuthorization: false });
    expect(humanAuthorizationState(REVOKE, notDemanded)).toBe('REQUIRED');
    expect(humanAuthorizationReason(notDemanded)).toMatch(/does not demand human authorization.*still requires a recorded authorization/);
    expect(humanAuthorizationReason(decision('ALLOW', { requiresHumanAuthorization: true }))).toMatch(/active policy requires human authorization/);
    expect(humanAuthorizationReason(decision('ALLOW'))).toMatch(/A human must authorize/);
  });
});
