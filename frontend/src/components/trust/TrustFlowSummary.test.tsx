import '@testing-library/jest-dom/vitest';
import type { ComponentProps } from 'react';
import { render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it, vi } from 'vitest';
import type { ActionProposal, PolicyDecision, RemediationExecution, SystemStatus } from '../../services/privacyGuardApi';
import { TrustFlowSummary } from './TrustFlowSummary';

const READY_STATUS: SystemStatus = {
  runtimeReachable: true,
  tenantAuthenticated: true,
  tenantDid: 'tenant:acme',
  agentConfigured: true,
  agentAuthenticated: true,
  agentDid: 'agent:proposal',
  executorConfigured: true,
  executorAuthenticated: true,
  executorDid: 'agent:executor',
  contractResolved: true,
  evaluationReady: true,
  protectedRemediationReady: true,
  enterpriseIntegrationState: 'READY',
  enterpriseIntegrationReady: true,
  firstPartyRemediationAdapterConfigured: true,
  enterpriseExecutionConfigured: true,
  enterpriseVerificationConfigured: true,
  enterpriseCredentialConfigured: true,
  enterpriseExecutionHost: 'security.example',
  enterpriseVerificationHost: 'verification.example',
  enterprisePolicyAllowsExecutionHost: true,
  enterprisePolicyAllowsVerificationHost: true,
  enterpriseExecutorDelegationAllowsExecutionHost: true,
  enterpriseExecutorDelegationAllowsVerificationHost: true,
  enterpriseSupportedExecutableActions: ['revoke-credential'],
  enterpriseSupportedVerifiedActions: ['revoke-credential'],
  enterpriseVerificationContracts: [{ action: 'revoke-credential', expectedState: 'REVOKED' }],
  enterpriseEvaluationOnlyActions: ['create-incident', 'isolate-account', 'notify-security'],
  enterpriseIntegrationCheckedAt: '2026-09-13T21:00:00Z',
  delegationMemberState: 'ACTIVE',
  delegationEffectiveState: 'ACTIVE',
  delegatedFunctions: ['evaluate-action'],
  allowedHosts: [],
  delegationCheckedFunctions: ['evaluate-action'],
  executorDelegationMemberState: 'ACTIVE',
  executorDelegationEffectiveState: 'ACTIVE',
  executorDelegatedFunctions: ['execute-remediation', 'verify-remediation'],
  executorAllowedHosts: ['example.com'],
  executorDelegationCheckedFunctions: ['execute-remediation', 'verify-remediation'],
  message: 'Ready',
};

const INCOMPLETE_EXTERNAL_STATUS: SystemStatus = {
  ...READY_STATUS,
  enterpriseIntegrationState: 'INCOMPLETE',
  enterpriseIntegrationReady: false,
  firstPartyRemediationAdapterConfigured: false,
  enterpriseExecutionConfigured: false,
  enterpriseVerificationConfigured: false,
  enterpriseCredentialConfigured: false,
  enterpriseExecutionHost: null,
  enterpriseVerificationHost: null,
  enterprisePolicyAllowsExecutionHost: false,
  enterprisePolicyAllowsVerificationHost: false,
  enterpriseExecutorDelegationAllowsExecutionHost: false,
  enterpriseExecutorDelegationAllowsVerificationHost: false,
  executorAllowedHosts: [],
};

const ACTION: ActionProposal = {
  id: 'action-1', incidentId: 'incident-1', requestId: 'request-1', action: 'revoke-credential', resource: 'credential:1',
  purpose: 'incident-remediation', host: 'example.com', fields: ['incident_id', 'credential_id', 'reason'],
  normalPayload: { incident_id: 'inc-1', credential_id: 'cred-1', reason: 'suspected compromise' }, privateRefs: [],
  status: 'EVALUATED', createdAt: '2026-09-12T00:00:00Z',
};

/** A decision that keeps every field of the proposal unless DENY, as Guard runtime returns for an executable result. */
function decision(value: PolicyDecision['decision'], overrides: Partial<PolicyDecision> = {}): PolicyDecision {
  return { id: 'decision-1', actionProposalId: ACTION.id, decision: value, reasonCode: value, reason: value, allowedFields: value === 'DENY' ? [] : ACTION.fields, redactedFields: [], allowedPrivateRefs: [], redactedPrivateRefs: [], policyVersion: 'v1', policyHash: 'a'.repeat(64), evaluatedAt: '2026-09-12T00:00:01Z', ...overrides };
}

function execution(state: RemediationExecution['state']): RemediationExecution {
  return { incidentId: ACTION.incidentId, actionId: ACTION.id, requestId: ACTION.requestId, state, verificationAttempts: state === 'COMPLETED' ? 1 : 0, startedAt: '2026-09-12T00:00:02Z', completedAt: state === 'COMPLETED' ? '2026-09-12T00:00:03Z' : null };
}

function renderSummary(overrides: Partial<ComponentProps<typeof TrustFlowSummary>> = {}) {
  render(<TrustFlowSummary agentAnalysis={null} decision={null} selectedAction={null} remediationExecution={null} systemStatus={READY_STATUS} statusLoading={false} {...overrides} />);
}

describe('TrustFlowSummary', () => {
  it('starts with a compact waiting flow and states that AI has no authority', () => {
    renderSummary();
    expect(screen.getAllByText('WAITING')).toHaveLength(3);
    expect(screen.getByText(/AI can propose, but it cannot authorize or execute/i)).toBeInTheDocument();
    expect(screen.getByText('Current result')).toBeInTheDocument();
    expect(screen.getByText('Guard runtime + external execution ready')).toBeInTheDocument();
  });

  it('attributes a pending decision to Guard runtime policy', () => {
    renderSummary({ selectedAction: ACTION });
    expect(screen.getByText('A proposal exists, but Guard runtime policy has not produced a decision yet.')).toBeInTheDocument();
  });

  it('keeps ALLOW separate from human authorization and protected execution', () => {
    renderSummary({ selectedAction: ACTION, decision: decision('ALLOW') });
    expect(screen.getByText('ALLOW')).toBeInTheDocument();
    expect(screen.getByText('REQUIRED')).toBeInTheDocument();
    expect(screen.getByText(/Human authorization is the next required action/i)).toBeInTheDocument();
  });

  it('keeps policy retry inside the Policy step only while pending', async () => {
    const user = userEvent.setup();
    const onRetryEvaluation = vi.fn();
    renderSummary({ selectedAction: { ...ACTION, status: 'PENDING' }, onRetryEvaluation });
    expect(screen.getByText('The proposal is waiting for Guard runtime policy evaluation.')).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'Retry Guard runtime evaluation' }));
    expect(onRetryEvaluation).toHaveBeenCalledTimes(1);
  });

  it('shows accepted execution as pending verification rather than completed', () => {
    renderSummary({ selectedAction: { ...ACTION, status: 'REMEDIATION_AUTHORIZED', remediationAuthorizedBy: 'ops', remediationAuthorizedAt: '2026-10-01T12:01:00Z' }, decision: decision('ALLOW'), remediationExecution: execution('PENDING_VERIFICATION') });
    expect(screen.getByText('ACCEPTED')).toBeInTheDocument();
    expect(screen.getByText('PENDING')).toBeInTheDocument();
    expect(screen.getByText(/Independent verification is the next required action/i)).toBeInTheDocument();
  });

  it('explains a refused execution: why, that nothing was sent, and that a new action is needed', () => {
    renderSummary({ selectedAction: { ...ACTION, status: 'REMEDIATION_AUTHORIZED', remediationAuthorizedBy: 'ops', remediationAuthorizedAt: '2026-10-01T12:01:00Z' }, decision: decision('ALLOW'), remediationExecution: { ...execution('FAILED'), failureCode: 'POLICY_DENIED' } });
    expect(screen.getByText('FAILED')).toBeInTheDocument();
    expect(screen.getAllByText('The active policy no longer allows this request. Nothing was sent to the external system. Propose and authorize a new action to try again.').length).toBeGreaterThanOrEqual(1);
  });

  it('shows COMPLETED only after independent verification', () => {
    renderSummary({ selectedAction: { ...ACTION, status: 'REMEDIATED' }, decision: decision('ALLOW'), remediationExecution: execution('COMPLETED') });
    expect(screen.getByText('VERIFIED')).toBeInTheDocument();
    expect(screen.getByText(/Remediation is COMPLETED/i)).toBeInTheDocument();
  });

  it('explicit Proposal denial fails closed', () => {
    const { container } = render(<TrustFlowSummary agentAnalysis={null} decision={null} selectedAction={null} remediationExecution={null} systemStatus={{ ...READY_STATUS, evaluationReady: false, protectedRemediationReady: false, delegationEffectiveState: 'DENIED' }} statusLoading={false} />);
    expect(screen.getByText('Effective access denied')).toBeInTheDocument();
    expect(screen.getByText(/Guard runtime denied the effective access required for evaluation/i)).toBeInTheDocument();
    expect(container.querySelector('.trust-readiness-ready')).not.toBeInTheDocument();
  });

  it('unknown Proposal verdict fails closed', () => {
    const { container } = render(<TrustFlowSummary agentAnalysis={null} decision={null} selectedAction={null} remediationExecution={null} systemStatus={{ ...READY_STATUS, evaluationReady: false, protectedRemediationReady: false, delegationEffectiveState: 'UNKNOWN' }} statusLoading={false} />);
    expect(screen.getByText('Effective access unknown')).toBeInTheDocument();
    expect(screen.getByText(/could not be confirmed/i)).toBeInTheDocument();
    expect(container.querySelector('.trust-readiness-ready')).not.toBeInTheDocument();
  });

  it('keeps evaluation ready while Executor denial blocks execution', () => {
    const { container } = render(<TrustFlowSummary agentAnalysis={null} decision={null} selectedAction={null} remediationExecution={null} systemStatus={{ ...READY_STATUS, protectedRemediationReady: false, executorDelegationEffectiveState: 'DENIED' }} statusLoading={false} />);
    expect(screen.getByText('Evaluation ready · execution blocked')).toBeInTheDocument();
    expect(screen.getByText(/Guard runtime denied Protected Executor access/i)).toBeInTheDocument();
    expect(container.querySelector('.trust-readiness-ready')).not.toBeInTheDocument();
  });

  it('separates ready Guard runtime authorization from absent external integration', () => {
    const { container } = render(<TrustFlowSummary agentAnalysis={null} decision={null} selectedAction={null} remediationExecution={null} systemStatus={INCOMPLETE_EXTERNAL_STATUS} statusLoading={false} />);
    expect(screen.getByText('Guard runtime authorization ready · external execution not configured')).toBeInTheDocument();
    expect(screen.getByText(/Guard runtime Proposal and Protected Executor authorization are ready/i)).toBeInTheDocument();
    expect(screen.getByText(/External execution remains blocked/i)).toBeInTheDocument();
    expect(container.querySelector('.trust-readiness-ready')).not.toBeInTheDocument();
  });

  it('keeps Execute blocked after human authorization when external integration is incomplete', () => {
    render(<TrustFlowSummary
      agentAnalysis={null}
      decision={decision('ALLOW')}
      selectedAction={{ ...ACTION, status: 'REMEDIATION_AUTHORIZED', remediationAuthorizedBy: 'ops', remediationAuthorizedAt: '2026-10-01T12:01:00Z' }}
      remediationExecution={null}
      systemStatus={INCOMPLETE_EXTERNAL_STATUS}
      statusLoading={false}
    />);
    expect(screen.getByText('AUTHORIZED')).toBeInTheDocument();
    expect(screen.getByText('BLOCKED')).toBeInTheDocument();
    expect(screen.queryByText('READY')).not.toBeInTheDocument();
    expect(screen.getByText(/external execution integration is not configured or not ready/i)).toBeInTheDocument();
  });

  it('asks for human authorization when REDACT leaves an executable minimum', () => {
    renderSummary({ selectedAction: { ...ACTION, fields: [...ACTION.fields, 'raw_log'] }, decision: decision('REDACT', { redactedFields: ['raw_log'], requiresHumanAuthorization: true }) });
    expect(screen.getByText('REDACT')).toBeInTheDocument();
    expect(screen.getByText('REQUIRED')).toBeInTheDocument();
    expect(screen.getByText(/minimized the request to an executable minimum\. Human authorization is the next required action/i)).toBeInTheDocument();
    expect(screen.queryByText(/Data minimization is required before the action may continue/i)).not.toBeInTheDocument();
  });

  it('keeps REDACT blocked when the minimum the action needs did not survive', () => {
    renderSummary({ selectedAction: ACTION, decision: decision('REDACT', { allowedFields: ['incident_id'], redactedFields: ['credential_id', 'reason'] }) });
    expect(screen.getByText('NOT AVAILABLE')).toBeInTheDocument();
    expect(screen.queryByText('REQUIRED')).not.toBeInTheDocument();
    expect(screen.getByText('Data minimization is required before the action may continue.')).toBeInTheDocument();
  });

  it('does not ask for authorization when ALLOW names an action without a protected executor', () => {
    renderSummary({ selectedAction: { ...ACTION, action: 'isolate-account', fields: ['incident_id'], normalPayload: { incident_id: 'inc-1' } }, decision: decision('ALLOW', { allowedFields: ['incident_id'] }) });
    expect(screen.getByText('ALLOW')).toBeInTheDocument();
    expect(screen.getByText('NOT AVAILABLE')).toBeInTheDocument();
    expect(screen.queryByText('REQUIRED')).not.toBeInTheDocument();
    expect(screen.getByText(/this action has no protected executor\. Nothing can be authorized or executed for it/i)).toBeInTheDocument();
    expect(screen.queryByText(/Human authorization is the next required action/i)).not.toBeInTheDocument();
  });

  it('keeps a Proposal function that is not granted out of the ready state', () => {
    const { container } = render(<TrustFlowSummary agentAnalysis={null} decision={null} selectedAction={null} remediationExecution={null} systemStatus={{ ...READY_STATUS, evaluationReady: false, protectedRemediationReady: false, delegationMemberState: 'NOT_GRANTED', delegationEffectiveState: 'DENIED', delegationCheckedFunctions: [] }} statusLoading={false} />);
    expect(screen.getByText('Effective access denied')).toBeInTheDocument();
    expect(container.querySelector('.trust-readiness-ready')).not.toBeInTheDocument();
  });
});
