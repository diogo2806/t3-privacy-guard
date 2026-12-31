import '@testing-library/jest-dom/vitest';
import { render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { PrivacyGuardApiError, privacyGuardApi, type AuditEvidence, type AuditEvent } from '../../services/privacyGuardApi';
import { AuditTrail } from './AuditTrail';

const localEvent: AuditEvent = {
  id: 'local-1',
  incidentId: 'incident-1',
  type: 'POLICY_DECISION',
  message: 'Policy decision ALLOW with reason POLICY_ALLOW',
  createdAt: '2026-09-12T20:00:00Z',
};

const RUNTIME_HASH = '0123456789abcdef'.repeat(4);

const matchedEvidence: AuditEvidence = {
  localEvents: [{
    ...localEvent,
    status: 'MATCHED',
    runtimeSequence: 42,
    runtimeFunction: 'evaluate-action',
    matchedSequence: 42,
  }],
  runtimeEvents: [{
    sequence: 42,
    hash: RUNTIME_HASH,
    timestamp: '2026-09-12T20:00:01Z',
    callerType: 'agent',
    actorDid: 'agent:proposal',
    onBehalfOfDid: 'tenant:acme',
    contractId: 'privacy-guard',
    function: 'evaluate-action',
    outcome: 'success',
    status: 'MATCHED',
  }],
  provenance: {
    localAvailable: true,
    runtimeAvailable: true,
    runtimeComplete: true,
    matched: 1,
    unmatched: 0,
    localOnly: 0,
    runtimeOnly: 0,
    message: 'Guard runtime activity is available. Reconciliation requires exact sequence, hash, contract, function and the canonical actor for that function.',
  },
  integrity: {
    state: 'VERIFIED',
    eventsChecked: 1,
    head: 'a'.repeat(64),
    version: 'v1',
    detail: 'HMAC chain verified.',
  },
  nextSequence: null,
  limit: 100,
};

afterEach(() => vi.restoreAllMocks());

describe('AuditTrail', () => {
  it('shows local HMAC integrity independently from Guard runtime provenance and preserves the actor boundary', async () => {
    vi.spyOn(privacyGuardApi, 'auditEvidence').mockResolvedValue(matchedEvidence);
    render(<AuditTrail incidentId="incident-1" events={[localEvent]} />);

    expect(await screen.findByText('Guard runtime Activity Log')).toBeInTheDocument();
    expect(screen.getByText('Sanitized business audit')).toBeInTheDocument();
    expect(screen.getByLabelText('Local audit integrity: Integrity verified')).toBeInTheDocument();
    expect(screen.getByText(/Local HMAC integrity and Guard runtime activity provenance are independent signals/)).toBeInTheDocument();
    expect(screen.getByText(/Proposal Agent for evaluation, Protected Executor for execution and verification/)).toBeInTheDocument();
    expect(screen.getAllByText('Matched')).toHaveLength(3);
    expect(screen.getByText('Sequence 42 · success')).toBeInTheDocument();
    expect(screen.getByText(/Expected Guard runtime function:/)).toBeInTheDocument();
    // The actor is named the way the rest of the screen names it; the raw caller id and the contract id are not printed.
    expect(screen.getByText('Actor: Proposal Agent')).toBeInTheDocument();
    expect(document.body.textContent).not.toContain('agent:proposal');
    expect(document.body.textContent).not.toContain('privacy-guard');
    expect(document.body.textContent).not.toMatch(/Contract\s/);
  });

  it('abbreviates the runtime entry hash and keeps the complete value for the auditor on hover', async () => {
    vi.spyOn(privacyGuardApi, 'auditEvidence').mockResolvedValue(matchedEvidence);
    render(<AuditTrail incidentId="incident-1" events={[localEvent]} />);

    const hash = await screen.findByText('01234567…');
    expect(hash).toHaveAttribute('title', RUNTIME_HASH);
    expect(document.body.textContent).not.toContain(RUNTIME_HASH);
  });

  it('removes machine-generated request references from server-written audit messages', async () => {
    const uuid = '3f2b8c1e-9a4d-4e7b-8c2f-1a2b3c4d5e6f';
    vi.spyOn(privacyGuardApi, 'auditEvidence').mockResolvedValue({
      ...matchedEvidence,
      localEvents: [{ ...matchedEvidence.localEvents[0], id: 'local-2', type: 'ACTION_PROPOSED', message: `Action revoke-credential proposed as request ai-${uuid}` }],
    });
    render(<AuditTrail incidentId="incident-1" events={[localEvent]} />);

    expect(await screen.findByText('Action revoke-credential proposed')).toBeInTheDocument();
    expect(document.body.textContent).not.toContain(uuid);
  });

  it('labels runtime activity without a local match as runtime only', async () => {
    vi.spyOn(privacyGuardApi, 'auditEvidence').mockResolvedValue({
      ...matchedEvidence,
      runtimeEvents: [{ ...matchedEvidence.runtimeEvents[0], status: 'RUNTIME_ONLY' }],
      provenance: { ...matchedEvidence.provenance, matched: 0, runtimeOnly: 1 },
    });
    render(<AuditTrail incidentId="incident-1" events={[localEvent]} />);

    expect(await screen.findByText('Sequence 42 · success')).toBeInTheDocument();
    expect(screen.getAllByText('Runtime only')).toHaveLength(2);
    expect(screen.getByText('Runtime only', { selector: '.audit-status' })).toHaveClass('audit-status-runtime-only');
  });

  it('keeps verified local integrity positive when Guard runtime provenance is unavailable', async () => {
    vi.spyOn(privacyGuardApi, 'auditEvidence').mockResolvedValue({
      localEvents: [{ ...localEvent, status: 'UNMATCHED', runtimeFunction: 'evaluate-action' }],
      runtimeEvents: [],
      provenance: {
        localAvailable: true,
        runtimeAvailable: false,
        runtimeComplete: false,
        matched: 0,
        unmatched: 1,
        localOnly: 0,
        runtimeOnly: 0,
        message: 'Guard runtime activity temporarily unavailable. Local business audit remains available; runtime provenance was not verified.',
      },
      integrity: {
        state: 'VERIFIED',
        eventsChecked: 1,
        head: 'b'.repeat(64),
        version: 'v1',
        detail: 'HMAC chain verified.',
      },
      nextSequence: null,
      limit: 100,
    });
    render(<AuditTrail incidentId="incident-1" events={[localEvent]} />);

    expect(await screen.findByText(/Guard runtime activity temporarily unavailable/)).toBeInTheDocument();
    expect(screen.getByLabelText('Local audit integrity: Integrity verified')).toBeInTheDocument();
    expect(screen.getByText('Policy decision ALLOW with reason POLICY_ALLOW')).toBeInTheDocument();
    expect(screen.getByText('Runtime unavailable')).toBeInTheDocument();
    expect(screen.getByText(/Runtime provenance was not verified/)).toBeInTheDocument();
  });

  it('shows broken local integrity as an alert even when the Guard runtime event matches', async () => {
    vi.spyOn(privacyGuardApi, 'auditEvidence').mockResolvedValue({
      ...matchedEvidence,
      integrity: {
        state: 'BROKEN',
        eventsChecked: 0,
        head: null,
        version: 'v1',
        detail: 'Stored content no longer matches its MAC.',
      },
    });
    render(<AuditTrail incidentId="incident-1" events={[localEvent]} />);

    const integrity = await screen.findByLabelText('Local audit integrity: Integrity broken');
    expect(integrity).toHaveAttribute('role', 'alert');
    expect(screen.getByText(/Protected changes are blocked/)).toBeInTheDocument();
    expect(screen.getByText('Sequence 42 · success')).toBeInTheDocument();
  });

  it('refreshes audit evidence without mutating the local event list', async () => {
    const spy = vi.spyOn(privacyGuardApi, 'auditEvidence').mockResolvedValue(matchedEvidence);
    const user = userEvent.setup();
    render(<AuditTrail incidentId="incident-1" events={[localEvent]} />);
    await screen.findByText('Sequence 42 · success');

    await user.click(screen.getByRole('button', { name: 'Refresh audit evidence' }));

    expect(spy).toHaveBeenCalledTimes(2);
    expect(screen.getByText('Policy decision ALLOW with reason POLICY_ALLOW')).toBeInTheDocument();
  });

  it('discards a previous match after a failed refresh of the same incident', async () => {
    vi.spyOn(privacyGuardApi, 'auditEvidence').mockResolvedValueOnce(matchedEvidence).mockRejectedValue(new Error('Offline'));
    render(<AuditTrail incidentId="incident-1" events={[localEvent]} />);
    await screen.findByText('Sequence 42 · success');
    await userEvent.click(screen.getByRole('button', { name: 'Refresh audit evidence' }));
    expect(await screen.findByRole('alert')).toHaveTextContent('unconfirmed');
    expect(screen.queryByText('Sequence 42 · success')).not.toBeInTheDocument();
    expect(screen.getByText(localEvent.message)).toBeInTheDocument();
  });

  it('uses the exclusive cursor and returns to the latest activity', async () => {
    const spy = vi.spyOn(privacyGuardApi, 'auditEvidence').mockResolvedValueOnce({ ...matchedEvidence, nextSequence: 42 })
      .mockResolvedValue(matchedEvidence);
    render(<AuditTrail incidentId="incident-1" events={[localEvent]} />);
    await userEvent.click(await screen.findByRole('button', { name: 'Older activity' }));
    expect(spy).toHaveBeenLastCalledWith('incident-1', 100, 42);
    await userEvent.click(await screen.findByRole('button', { name: 'Latest activity' }));
    expect(spy).toHaveBeenLastCalledWith('incident-1');
  });

  it('drops the evidence of the previous incident and ignores its late answer', async () => {
    let answerFirst: (evidence: AuditEvidence) => void = () => undefined;
    const otherEvent: AuditEvent = { ...localEvent, id: 'local-2', incidentId: 'incident-2', message: 'Incident two event' };
    const spy = vi.spyOn(privacyGuardApi, 'auditEvidence').mockImplementation((incidentId) => incidentId === 'incident-1'
      ? new Promise<AuditEvidence>((resolve) => { answerFirst = resolve; })
      : Promise.resolve({ ...matchedEvidence, localEvents: [{ ...otherEvent, status: 'LOCAL_ONLY' }], runtimeEvents: [], provenance: { ...matchedEvidence.provenance, matched: 0, localOnly: 1 } }));
    const view = render(<AuditTrail incidentId="incident-1" events={[localEvent]} />);

    view.rerender(<AuditTrail incidentId="incident-2" events={[otherEvent]} />);
    expect(await screen.findByText('Local only', { selector: '.audit-status' })).toBeInTheDocument();
    expect(spy).toHaveBeenCalledWith('incident-2');

    answerFirst(matchedEvidence);
    await waitFor(() => expect(screen.getByText('Incident two event')).toBeInTheDocument());
    expect(screen.queryByText('Sequence 42 · success')).not.toBeInTheDocument();
    expect(screen.queryByText('Policy decision ALLOW with reason POLICY_ALLOW')).not.toBeInTheDocument();
  });

  it('asks for nothing without an incident and reports a failed load without hiding the local events', async () => {
    const spy = vi.spyOn(privacyGuardApi, 'auditEvidence').mockRejectedValue(new PrivacyGuardApiError('Audit evidence is unavailable.', 503));
    const view = render(<AuditTrail incidentId={null} events={[]} />);
    expect(spy).not.toHaveBeenCalled();
    expect(screen.getByRole('button', { name: 'Refresh audit evidence' })).toBeDisabled();

    view.rerender(<AuditTrail incidentId="incident-1" events={[localEvent]} />);
    expect(await screen.findByRole('alert')).toHaveTextContent('Audit evidence is unavailable.');
    expect(screen.getByText('Policy decision ALLOW with reason POLICY_ALLOW')).toBeInTheDocument();
    expect(screen.getByText('Policy decision ALLOW with reason POLICY_ALLOW').closest('li')?.querySelector('time')).toHaveAttribute('dateTime', '2026-09-12T20:00:00Z');
  });

  it('hands an expired session back instead of showing it as an audit failure', async () => {
    vi.spyOn(privacyGuardApi, 'auditEvidence').mockRejectedValue(new PrivacyGuardApiError('expired', 401));
    const expired = vi.fn();
    render(<AuditTrail incidentId="incident-1" events={[localEvent]} onSessionExpired={expired} />);

    await waitFor(() => expect(expired).toHaveBeenCalledTimes(1));
    expect(screen.queryByRole('alert')).not.toBeInTheDocument();
  });
});
