import '@testing-library/jest-dom/vitest';
import { render, screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it, vi } from 'vitest';
import type { ActionProposal, PolicyDecision, RemediationExecution } from '../../services/privacyGuardApi';
import { RemediationPanel } from './RemediationPanel';

const action: ActionProposal = {
  id: 'action-1', incidentId: 'incident-1', requestId: 'request-1', action: 'revoke-credential',
  resource: 'credential:test', purpose: 'incident-remediation', host: 'security-api.internal',
  fields: ['incident_id', 'credential_id', 'reason'],
  normalPayload: { incident_id: 'inc-demo-001', credential_id: 'cred-demo-001', reason: 'suspected compromise' },
  privateRefs: [], status: 'REMEDIATION_AUTHORIZED', createdAt: '2026-09-12T18:00:00Z',
  remediationAuthorizedBy: 'ops-reviewer', remediationAuthorizedAt: '2026-09-12T18:00:01Z',
};

const decision: PolicyDecision = {
  id: 'decision-1', actionProposalId: action.id, decision: 'ALLOW', reasonCode: 'POLICY_ALLOW', reason: 'Allowed',
  allowedFields: action.fields, redactedFields: [], allowedPrivateRefs: [], redactedPrivateRefs: [], policyVersion: 'v1', policyHash: 'a'.repeat(64), evaluatedAt: '2026-09-12T18:00:01Z',
};

function execution(state: RemediationExecution['state'], overrides: Partial<RemediationExecution> = {}): RemediationExecution {
  return {
    incidentId: action.incidentId,
    actionId: action.id,
    requestId: action.requestId,
    state,
    httpCode: 202,
    operationId: 'op-1',
    verificationAttempts: 1,
    startedAt: '2026-09-12T18:00:02Z',
    ...overrides,
  };
}

function renderPanel(
  current: RemediationExecution | null,
  onVerify = vi.fn(),
  currentAction: ActionProposal = action,
  currentDecision: PolicyDecision = { ...decision, actionProposalId: currentAction.id },
) {
  render(
    <RemediationPanel
      action={currentAction}
      decision={currentDecision}
      execution={current}
      busy={false}
      onAuthorize={vi.fn()}
      onExecute={vi.fn()}
      onVerify={onVerify}
    />,
  );
  return onVerify;
}

it('checks an interrupted claim without submitting it again', async () => {
  const check = vi.fn();
  const send = vi.fn();
  render(<RemediationPanel session={{ authenticated: true, username: 'other', authorities: ['EXECUTOR'] }}
    action={action} decision={decision} execution={execution('EXECUTING', { operationId: null, httpCode: null })}
    busy={false} onAuthorize={vi.fn()} onExecute={send} onVerify={check} />);
  await userEvent.click(screen.getByRole('button', { name: 'Check execution status' }));
  expect(check).toHaveBeenCalledOnce();
  expect(screen.queryByText('ISSUED FOR EXECUTION')).not.toBeInTheDocument();
  expect(send).not.toHaveBeenCalled();
});

function notificationAction(overrides: Partial<ActionProposal> = {}): ActionProposal {
  return {
    ...action,
    id: 'action-notify',
    requestId: 'request-notify',
    action: 'notify-security',
    resource: 'incident:test',
    purpose: 'incident-notification',
    fields: ['incident_id', 'severity', 'summary'],
    normalPayload: { incident_id: 'inc-demo-001', severity: 'critical', summary: 'synthetic security incident' },
    privateRefs: ['verified_email'],
    ...overrides,
  };
}

function notificationDecision(currentAction: ActionProposal): PolicyDecision {
  return {
    ...decision,
    id: 'decision-notify',
    actionProposalId: currentAction.id,
    allowedFields: currentAction.fields,
    allowedPrivateRefs: ['verified_email'],
  };
}

describe('RemediationPanel', () => {
  it('shows destination, human provenance, proof boundary and trusted payload before execution', () => {
    renderPanel(null);
    expect(screen.getByText('Approved destination')).toBeInTheDocument();
    expect(screen.getByText('security-api.internal')).toBeInTheDocument();
    expect(screen.getByText('Authorized by')).toBeInTheDocument();
    expect(screen.getByText('ops-reviewer')).toBeInTheDocument();
    expect(screen.getByText('Authorized at')).toBeInTheDocument();
    expect(screen.getByText('One-time authorization proof')).toBeInTheDocument();
    expect(screen.getByText('REQUIRED ON EXECUTE')).toBeInTheDocument();
    expect(screen.getByText('Guard runtime execution proof check')).toBeInTheDocument();
    expect(screen.getByText('NOT RUN')).toBeInTheDocument();
    expect(screen.getByRole('region', { name: 'Guard runtime payload minimization' })).toBeInTheDocument();
    expect(screen.getByText('Requested fields')).toBeInTheDocument();
    expect(screen.getByText('Allowed for egress')).toBeInTheDocument();
    expect(screen.getByText('Trusted values from the incident')).toBeInTheDocument();
    expect(document.body.textContent).not.toMatch(/synthetic/i);
    expect(screen.getByText('Protected egress payload')).toBeInTheDocument();
    expect(screen.getAllByText('reason=suspected compromise').length).toBeGreaterThanOrEqual(2);
    expect(screen.getByText(/Human authorization is bound to the authenticated approver/i)).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Execute protected credential revocation' })).toBeInTheDocument();
  });

  it('does not invent identity for a legacy authorization and requires explicit re-authorization', () => {
    const legacyAction: ActionProposal = { ...action, remediationAuthorizedBy: null, remediationAuthorizedAt: null };
    renderPanel(null, vi.fn(), legacyAction);
    expect(screen.getAllByText('REAUTHORIZATION REQUIRED').length).toBeGreaterThanOrEqual(1);
    expect(screen.getByRole('alert')).toHaveTextContent(/predates operator provenance binding/i);
    expect(screen.getByRole('button', { name: 'Re-authorize credential revocation' })).toBeInTheDocument();
    expect(screen.queryByText('Authorized by')).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Execute protected credential revocation' })).not.toBeInTheDocument();
  });

  it('shows REDACT as executable minimization when all action-specific required fields remain allowed', () => {
    const redactedAction: ActionProposal = {
      ...action,
      status: 'EVALUATED',
      remediationAuthorizedBy: null,
      remediationAuthorizedAt: null,
      fields: [...action.fields, 'employee_department'],
      normalPayload: { ...action.normalPayload, employee_department: 'finance' },
    };
    const redactedDecision: PolicyDecision = {
      ...decision,
      actionProposalId: redactedAction.id,
      decision: 'REDACT',
      reasonCode: 'DATA_MINIMIZED',
      redactedFields: ['employee_department'],
      allowedFields: ['incident_id', 'credential_id', 'reason'],
    };
    renderPanel(null, vi.fn(), redactedAction, redactedDecision);
    expect(screen.getByText('Removed before egress')).toBeInTheDocument();
    expect(screen.getByText('employee_department=finance')).toBeInTheDocument();
    const protectedPayload = screen.getByText('Protected egress payload').closest('.field-list');
    expect(protectedPayload).not.toBeNull();
    expect(within(protectedPayload as HTMLElement).queryByText('employee_department=finance')).not.toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Authorize credential revocation' })).toBeInTheDocument();
  });

  it('blocks authorization when minimization removes a required field', () => {
    const currentAction = { ...action, status: 'EVALUATED' as const, remediationAuthorizedBy: null, remediationAuthorizedAt: null };
    const currentDecision = { ...decision, decision: 'REDACT' as const, allowedFields: ['incident_id', 'reason'], redactedFields: ['credential_id'] };
    renderPanel(null, vi.fn(), currentAction, currentDecision);
    expect(screen.getByText(/no longer satisfies all required fields/i)).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Authorize credential revocation' })).not.toBeInTheDocument();
  });

  it('blocks authorization and execution when a supported action has no approved destination', () => {
    renderPanel(null, vi.fn(), { ...action, host: null, status: 'EVALUATED', remediationAuthorizedBy: null, remediationAuthorizedAt: null });
    expect(screen.queryByText('Approved destination')).not.toBeInTheDocument();
    expect(screen.getByRole('alert')).toHaveTextContent(/no approved destination/i);
    expect(screen.queryByRole('button', { name: /Authorize credential revocation/i })).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /Execute protected credential revocation/i })).not.toBeInTheDocument();
  });

  it('shows only the logical private reference and Guard runtime resolution boundary for notify-security', () => {
    const notifyAction = notificationAction();
    renderPanel(null, vi.fn(), notifyAction, notificationDecision(notifyAction));
    expect(screen.getByText('Logical private reference')).toBeInTheDocument();
    expect(screen.getAllByText('verified_email').length).toBeGreaterThanOrEqual(1);
    expect(screen.getByText('Resolution boundary')).toBeInTheDocument();
    expect(screen.getByText('GUARD RUNTIME PROTECTED EXECUTION')).toBeInTheDocument();
    expect(screen.getByText('Plaintext visible to app')).toBeInTheDocument();
    expect(screen.getByText('NO')).toBeInTheDocument();
    expect(screen.getByText(/Guard runtime resolves the private recipient inside protected execution/i)).toBeInTheDocument();
    expect(screen.getByText(/plaintext recipient is not returned to the browser or stored by the application/i)).toBeInTheDocument();
    expect(screen.getByText('One-time authorization proof')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Execute protected security notification' })).toBeInTheDocument();
    expect(document.body.textContent).not.toContain('@');
  });

  it('blocks notify-security when verified_email is not the exact policy-allowed private reference', () => {
    const notifyAction = notificationAction({ status: 'EVALUATED', remediationAuthorizedBy: null, remediationAuthorizedAt: null, privateRefs: ['other_ref'] });
    const notifyDecision = { ...notificationDecision(notifyAction), allowedPrivateRefs: ['other_ref'] };
    renderPanel(null, vi.fn(), notifyAction, notifyDecision);
    expect(screen.getByRole('alert')).toHaveTextContent(/requires exactly the logical private reference verified_email/i);
    expect(screen.queryByRole('button', { name: /Authorize security notification/i })).not.toBeInTheDocument();
  });

  it('labels notify-security completed only after independent DELIVERED verification', () => {
    const notifyAction = notificationAction({ status: 'REMEDIATED' });
    renderPanel(execution('COMPLETED', {
      actionId: notifyAction.id,
      requestId: notifyAction.requestId,
      completedAt: '2026-09-12T18:00:03Z',
    }), vi.fn(), notifyAction, notificationDecision(notifyAction));
    expect(screen.getByText('DELIVERED')).toBeInTheDocument();
    expect(screen.getByText('DELIVERED + RESOLUTION VERIFIED')).toBeInTheDocument();
    expect(screen.getByText(/confirmed private-recipient resolution inside Guard runtime/i)).toBeInTheDocument();
    expect(document.body.textContent).not.toContain('@');
  });

  it('explains destination substitution as nothing sent and a new action, not a generic outage', () => {
    renderPanel(execution('FAILED', { failureCode: 'EXECUTION_DESTINATION_CHANGED', operationId: null, httpCode: null }));
    const alert = screen.getByRole('alert');
    expect(alert).toHaveTextContent(/configured destination is no longer the one that was approved/i);
    expect(alert).toHaveTextContent(/Nothing was sent to the external system/i);
    expect(alert).toHaveTextContent(/Propose and authorize a new action/i);
  });

  it('explains a policy change after approval as nothing sent and a new action', () => {
    renderPanel(execution('FAILED', { failureCode: 'POLICY_CHANGED_AFTER_AUTHORIZATION', operationId: null, httpCode: null }));
    const alert = screen.getByRole('alert');
    expect(alert).toHaveTextContent(/newer policy version became active after this remediation was approved/i);
    expect(alert).toHaveTextContent(/Nothing was sent to the external system/i);
    expect(screen.getAllByRole('alert')).toHaveLength(1);
  });

  it.each([
    ['AUTHORIZATION_REPLAYED', /one-time authorization proof had already been used/i],
    ['EXECUTOR_NOT_GRANTED', /Protected Executor is not granted the function/i],
    ['CONFIGURATION_MISSING', /security endpoint address or its credential is not configured/i],
    ['PRIVATE_VALUE_UNAVAILABLE', /verified email\) is not configured/i],
  ])('explains the refusal %s in a sentence and keeps the code small beside it', (failureCode, sentence) => {
    renderPanel(execution('FAILED', { failureCode, operationId: null, httpCode: null }));

    const alert = screen.getByRole('alert');
    expect(alert).toHaveTextContent(sentence);
    expect(alert).toHaveTextContent(/Nothing was sent to the external system\. Propose and authorize a new action to try again\./);
    expect(within(alert).getByText(failureCode).closest('small')).toHaveClass('technical-code');
    expect(screen.queryByText(/Last state/)).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /Execute protected/ })).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Verify external state' })).not.toBeInTheDocument();
  });

  it('explains a refusal code it does not know with a generic sentence, still showing the code', () => {
    renderPanel(execution('FAILED', { failureCode: 'SOME_FUTURE_CODE', operationId: null, httpCode: null }));

    const alert = screen.getByRole('alert');
    expect(alert).toHaveTextContent(/Guard runtime refused this execution before sending anything\. Nothing was sent to the external system/);
    expect(within(alert).getByText('SOME_FUTURE_CODE')).toBeInTheDocument();
  });

  it('explains a failed execution that carries no code at all', () => {
    renderPanel(execution('FAILED', { failureCode: null, operationId: null, httpCode: null }));

    expect(screen.getByRole('alert')).toHaveTextContent(/Guard runtime refused this execution before sending anything/);
    expect(screen.getByRole('alert').querySelector('.technical-code')).toBeNull();
  });

  it('shortens a long real value on screen and keeps it whole on hover', () => {
    const summary = `Privileged activity outside the change window. ${'Detail of the observed sequence. '.repeat(12)}`.trim();
    renderPanel(null, vi.fn(), { ...action, fields: [...action.fields, 'summary'], normalPayload: { ...action.normalPayload, summary } },
      { ...decision, allowedFields: [...action.fields, 'summary'] });

    const shown = screen.getAllByTitle(summary);
    expect(shown).toHaveLength(2);
    expect(shown[0]).toHaveTextContent(`summary=${summary.slice(0, 120)}…`);
    expect(document.body.textContent).not.toContain(summary);
  });

  it('never prints a machine-generated payload value', () => {
    const uuid = '3f2b8c1e-9a4d-4e7b-8c2f-1a2b3c4d5e6f';
    renderPanel(null, vi.fn(), { ...action, normalPayload: { ...action.normalPayload, incident_id: uuid } });

    expect(document.body.textContent).not.toContain(uuid);
    expect(screen.getAllByText('incident_id=internal reference')).toHaveLength(2);
    expect(screen.getAllByText('credential_id=cred-demo-001')).toHaveLength(2);
  });

  it('marks the Guard runtime proof boundary verified only after protected execution returns an HTTP result', () => {
    renderPanel(execution('PENDING_VERIFICATION'));
    const proofRegion = screen.getByRole('region', { name: 'Approved remediation destination and authorization proof status' });
    expect(within(proofRegion).getByText('VERIFIED')).toBeInTheDocument();
    expect(within(proofRegion).getByText('BOUND TO VERIFIED PROOF')).toBeInTheDocument();
  });

  it('does not call accepted execution completed while verification is pending', () => {
    renderPanel(execution('PENDING_VERIFICATION'));
    expect(screen.getByText('PENDING')).toBeInTheDocument();
    expect(screen.getByText('IN PROGRESS')).toBeInTheDocument();
    expect(screen.queryByText('COMPLETED')).not.toBeInTheDocument();
  });

  it('offers read-back without offering a second execution for an unverified result', async () => {
    const user = userEvent.setup();
    const onVerify = renderPanel(execution('UNVERIFIED', { failureCode: 'VERIFICATION_UNAVAILABLE' }));
    expect(screen.getAllByText('UNVERIFIED')).toHaveLength(2);
    // An unproven outcome is never described as "nothing was sent": something may have reached the external system.
    expect(screen.getByText(/external verification could not be reached\. The system will not send it again automatically\./i)).toBeInTheDocument();
    expect(screen.getByText('VERIFICATION_UNAVAILABLE').closest('small')).toHaveClass('technical-code');
    expect(document.body.textContent).not.toMatch(/Nothing was sent/);
    expect(screen.queryByRole('button', { name: 'Execute protected credential revocation' })).not.toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'Verify external state' }));
    expect(onVerify).toHaveBeenCalledTimes(1);
  });

  it('labels credential revocation completed only after verified read-back', () => {
    renderPanel(execution('COMPLETED', { completedAt: '2026-09-12T18:00:03Z' }));
    expect(screen.getAllByText('VERIFIED').length).toBeGreaterThanOrEqual(2);
    expect(screen.getByText('COMPLETED')).toBeInTheDocument();
    expect(screen.getByText(/The built-in simulator records a result without changing external systems/)).toBeInTheDocument();
    expect(screen.getByText(/Independent endpoint read-back verified REVOKED/i)).toBeInTheDocument();
  });

  it('does not offer authorization or execution for actions without a verified completion contract', () => {
    const unsupported: ActionProposal = {
      ...action,
      id: 'action-isolate',
      action: 'isolate-account',
      resource: 'account:demo',
      fields: ['incident_id', 'account_id', 'reason'],
      status: 'EVALUATED',
      remediationAuthorizedBy: null,
      remediationAuthorizedAt: null,
    };
    renderPanel(null, vi.fn(), unsupported);
    expect(screen.getByText(/can be evaluated by the Guard runtime policy/i)).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /Authorize/i })).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /Execute protected/i })).not.toBeInTheDocument();
  });
});
