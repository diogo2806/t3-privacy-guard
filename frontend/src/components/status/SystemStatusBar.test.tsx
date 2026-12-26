import '@testing-library/jest-dom/vitest';
import { render, screen } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';
import type { SystemStatus } from '../../services/privacyGuardApi';
import { SystemStatusBar } from './SystemStatusBar';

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
  enterpriseIntegrationDiagnosticCode: 'NONE',
  enterpriseIntegrationReady: true,
  firstPartyRemediationAdapterConfigured: true,
  enterpriseExecutionConfigured: true,
  enterpriseVerificationConfigured: true,
  enterpriseCredentialConfigured: true,
  enterpriseExecutionHost: 'security.company.example',
  enterpriseVerificationHost: 'verify.company.example',
  enterprisePolicyAllowsExecutionHost: true,
  enterprisePolicyAllowsVerificationHost: true,
  enterpriseExecutorDelegationAllowsExecutionHost: true,
  enterpriseExecutorDelegationAllowsVerificationHost: true,
  enterpriseSupportedExecutableActions: ['revoke-credential'],
  enterpriseSupportedVerifiedActions: ['revoke-credential'],
  enterpriseVerificationContracts: [{ action: 'revoke-credential', expectedState: 'REVOKED' }],
  enterpriseEvaluationOnlyActions: ['create-incident', 'isolate-account', 'notify-security'],
  enterpriseIntegrationCheckedAt: '2026-10-28T11:00:00Z',
  delegationMemberState: 'ACTIVE',
  delegationEffectiveState: 'ACTIVE',
  delegatedFunctions: ['evaluate-action'],
  allowedHosts: [],
  delegationCheckedFunctions: ['evaluate-action'],
  executorDelegationMemberState: 'ACTIVE',
  executorDelegationEffectiveState: 'ACTIVE',
  executorDelegatedFunctions: ['execute-remediation', 'verify-remediation'],
  executorAllowedHosts: ['security.company.example', 'verify.company.example'],
  executorDelegationCheckedFunctions: ['execute-remediation', 'verify-remediation'],
  message: 'Observed status.',
};

describe('SystemStatusBar', () => {
  it('shows function grants, effective access and independent Guard runtime readiness', () => {
    render(<SystemStatusBar status={READY_STATUS} loading={false} onRefresh={vi.fn()} />);
    expect(screen.getByRole('region', { name: 'Live Guard runtime operational status' })).toBeInTheDocument();
    expect(screen.getByText('Technical Guard runtime authorization')).toBeInTheDocument();
    expect(screen.getByText('Proposal function grant')).toBeInTheDocument();
    expect(screen.getByText('Proposal effective Guard runtime access')).toBeInTheDocument();
    expect(screen.getByText('Executor function grant')).toBeInTheDocument();
    expect(screen.getByText('Executor effective Guard runtime access')).toBeInTheDocument();
    expect(screen.getByText('Proposal evaluation')).toBeInTheDocument();
    expect(screen.getByText('Protected remediation')).toBeInTheDocument();
    expect(screen.getByText('Guard runtime controls ready')).toBeInTheDocument();
    expect(screen.getByText(/Guard runtime confirmed the exact function grants/)).toBeInTheDocument();
    expect(screen.getByText('Ready · evaluate only')).toBeInTheDocument();
    expect(screen.getByText('Ready · execute + verify')).toBeInTheDocument();
    expect(screen.getAllByText('Granted')).toHaveLength(2);
    expect(screen.getAllByText('Confirmed')).toHaveLength(2);
    // Internal identifiers of the tenant and of the callers are not operator information and are not printed.
    for (const identifier of ['tenant:acme', 'agent:proposal', 'agent:executor']) expect(document.body.textContent).not.toContain(identifier);
    expect(document.body.textContent).not.toMatch(/Tenant id|agent identity|executor identity|Authenticated/i);
    expect(screen.getAllByText('evaluate-action').length).toBeGreaterThanOrEqual(2);
    expect(screen.getAllByText('execute-remediation, verify-remediation').length).toBeGreaterThanOrEqual(2);
    expect(screen.getByText('Enterprise integration')).toBeInTheDocument();
    expect(screen.getByText('Operational protected workflow')).toBeInTheDocument();
  });

  it('leaves out rows the server always answers with the same value', () => {
    render(<SystemStatusBar status={READY_STATUS} loading={false} onRefresh={vi.fn()} />);
    expect(document.body.textContent).not.toMatch(/scopes|selfhosted|Contract v|1\.0\.0/i);
  });

  it('keeps evaluation ready while executor denial blocks protected remediation', () => {
    render(<SystemStatusBar status={{ ...READY_STATUS, protectedRemediationReady: false, executorDelegationEffectiveState: 'DENIED' }} loading={false} onRefresh={vi.fn()} />);
    expect(screen.getByText('Evaluation ready · execution blocked')).toHaveClass('status-pill-pending');
    expect(screen.getByText('Denied')).toHaveClass('status-pill-off');
    expect(screen.queryByText('Guard runtime controls ready')).not.toBeInTheDocument();
  });

  it('fails closed when Proposal effective access is denied', () => {
    render(<SystemStatusBar status={{ ...READY_STATUS, evaluationReady: false, protectedRemediationReady: false, delegationEffectiveState: 'DENIED' }} loading={false} onRefresh={vi.fn()} />);
    expect(screen.getAllByText('Denied').length).toBeGreaterThan(0);
    expect(screen.queryByText('Guard runtime controls ready')).not.toBeInTheDocument();
  });

  it('fails closed with the runtime name when Proposal effective verdict is unknown', () => {
    render(<SystemStatusBar status={{ ...READY_STATUS, evaluationReady: false, protectedRemediationReady: false, delegationEffectiveState: 'UNKNOWN' }} loading={false} onRefresh={vi.fn()} />);
    expect(screen.getAllByText('Unknown').length).toBeGreaterThan(0);
    expect(screen.getByText('Guard runtime controls incomplete')).toBeInTheDocument();
    expect(screen.getByText(/One or more Guard runtime controls are unavailable or denied/)).toBeInTheDocument();
    expect(screen.queryByText('Guard runtime controls ready')).not.toBeInTheDocument();
  });

  it('shows a function that is not granted in words, with nothing checked', () => {
    render(<SystemStatusBar status={{ ...READY_STATUS, evaluationReady: false, protectedRemediationReady: false, delegationMemberState: 'NOT_GRANTED', delegationEffectiveState: 'DENIED', delegatedFunctions: [], delegationCheckedFunctions: [], message: 'Proposal function is not granted.' }} loading={false} onRefresh={vi.fn()} />);
    expect(screen.getByText('Not granted')).toHaveClass('status-pill-off');
    expect(screen.getAllByText('Not checked').length).toBeGreaterThanOrEqual(1);
    expect(screen.queryByText('Guard runtime controls ready')).not.toBeInTheDocument();
  });
});
