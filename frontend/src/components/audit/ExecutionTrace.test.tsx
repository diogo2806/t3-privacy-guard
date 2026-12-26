import '@testing-library/jest-dom/vitest';
import { render, screen, within } from '@testing-library/react';
import { describe, expect, it } from 'vitest';
import type { ActionProposal, ExecutionTraceEvent } from '../../services/privacyGuardApi';
import { ExecutionTrace } from './ExecutionTrace';

const ACTION: ActionProposal = {
  id: 'action-1', incidentId: 'incident-1', requestId: 'request-77', action: 'revoke-credential', resource: 'credential:test', purpose: 'incident-remediation',
  host: 'security.example', fields: ['incident_id'], privateRefs: [], status: 'REMEDIATED', createdAt: '2026-10-01T10:00:00Z',
};

function event(id: string, overrides: Partial<ExecutionTraceEvent> = {}): ExecutionTraceEvent {
  return {
    id, incidentId: ACTION.incidentId, actionId: ACTION.id, traceId: `trace-${id}`, requestId: ACTION.requestId,
    stage: 'POLICY_EVALUATION', state: 'COMPLETED', createdAt: '2026-10-01T10:00:01Z', ...overrides,
  };
}

describe('ExecutionTrace', () => {
  it('asks for an action before showing anything about a request', () => {
    render(<ExecutionTrace events={[event('e1')]} action={null} />);

    expect(screen.getByText('Select an action to inspect its technical execution trace.')).toBeInTheDocument();
    expect(screen.queryByRole('list')).not.toBeInTheDocument();
    expect(screen.queryByText('trace-e1')).not.toBeInTheDocument();
  });

  it('names the request and says when nothing was recorded for it', () => {
    render(<ExecutionTrace events={[]} action={ACTION} />);

    expect(screen.getByText('request-77')).toBeInTheDocument();
    expect(screen.getByText('No execution trace has been recorded for this action yet.')).toBeInTheDocument();
  });

  it('shows each stage in order with a readable name, its state, time and duration, without the technical trace id', () => {
    render(<ExecutionTrace action={ACTION} events={[
      event('e1', { durationMs: 42 }),
      event('e2', { stage: 'PROTECTED_EXECUTION', state: 'PENDING_VERIFICATION', createdAt: '2026-10-01T10:00:05Z' }),
    ]} />);

    const items = within(screen.getByRole('list')).getAllByRole('listitem');
    expect(items).toHaveLength(2);
    expect(within(items[0]).getByText('Policy Evaluation')).toBeInTheDocument();
    expect(within(items[0]).getByText('Completed')).toHaveAttribute('data-state', 'COMPLETED');
    expect(within(items[0]).getByText('42 ms')).toBeInTheDocument();
    expect(within(items[0]).queryByText('trace-e1')).not.toBeInTheDocument();
    expect(items[0].querySelector('time')).toHaveAttribute('dateTime', '2026-10-01T10:00:01Z');
    expect(within(items[1]).getByText('Protected Execution')).toBeInTheDocument();
    expect(within(items[1]).getByText('Pending Verification')).toHaveAttribute('data-state', 'PENDING_VERIFICATION');
    // No duration was measured for the second stage, so none is invented.
    expect(within(items[1]).queryByText(/ ms$/)).not.toBeInTheDocument();
  });

  it('shows the reason code only for the stages that have one', () => {
    render(<ExecutionTrace action={ACTION} events={[event('e1'), event('e2', { state: 'FAILED', reasonCode: 'ENDPOINT_TIMEOUT' })]} />);

    const items = within(screen.getByRole('list')).getAllByRole('listitem');
    expect(within(items[0]).queryByText(/Reason code/)).not.toBeInTheDocument();
    expect(within(items[1]).getByText('ENDPOINT_TIMEOUT')).toBeInTheDocument();
  });

  it('shows a readable request reference and hides a machine-generated one', () => {
    const { unmount } = render(<ExecutionTrace events={[]} action={ACTION} />);
    expect(screen.getByText('request-77')).toBeInTheDocument();
    unmount();

    const uuid = '3f2b8c1e-9a4d-4e7b-8c2f-1a2b3c4d5e6f';
    render(<ExecutionTrace events={[event('e1', { requestId: `ai-${uuid}` })]} action={{ ...ACTION, requestId: `ai-${uuid}` }} />);
    expect(document.body.textContent).not.toContain(uuid);
    expect(document.body.textContent).not.toMatch(/Request\s/);
    // The action is still named, so the operator knows which proposal the trace belongs to.
    expect(screen.getByText('revoke-credential')).toBeInTheDocument();
  });

  it('explains a refused protected egress in a sentence, with the code small beside it', () => {
    render(<ExecutionTrace action={ACTION} events={[event('e1', { stage: 'PROTECTED_EGRESS', state: 'DENIED', reasonCode: 'AUTHORIZATION_REPLAYED' })]} />);

    const item = within(screen.getByRole('list')).getByRole('listitem');
    expect(item).toHaveTextContent(/one-time authorization proof had already been used\. Nothing was sent to the external system\. Propose and authorize a new action to try again\./);
    expect(within(item).getByText('AUTHORIZATION_REPLAYED').closest('small')).toHaveClass('technical-code');
    expect(within(item).queryByText(/Reason code/)).not.toBeInTheDocument();
  });

  it('does not claim that nothing was sent for a policy reason code or an unproven outcome', () => {
    render(<ExecutionTrace action={ACTION} events={[
      event('e1', { stage: 'POLICY_EVALUATION', state: 'DENIED', reasonCode: 'POLICY_UNAVAILABLE' }),
      event('e2', { stage: 'EXTERNAL_ACCEPTANCE', state: 'UNAVAILABLE', reasonCode: 'EXECUTION_RESULT_UNKNOWN' }),
    ]} />);

    const items = within(screen.getByRole('list')).getAllByRole('listitem');
    expect(items[0]).toHaveTextContent('Reason code POLICY_UNAVAILABLE');
    expect(items[1]).toHaveTextContent(/outcome is unknown\. The system will not send it again automatically\./);
    expect(document.body.textContent).not.toMatch(/Nothing was sent/);
  });
});
