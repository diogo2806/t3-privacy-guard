import '@testing-library/jest-dom/vitest';
import { render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it } from 'vitest';
import { DecisionPanel } from './DecisionPanel';

const baseDecision = {
  id: 'd1',
  actionProposalId: 'a1',
  decision: 'ALLOW' as const,
  reasonCode: 'POLICY_ALLOW',
  reason: 'Action and requested data satisfy the active versioned policy',
  allowedFields: ['incident_id'],
  redactedFields: [],
  allowedPrivateRefs: [],
  redactedPrivateRefs: [],
  policyVersion: '2026-09-12.1',
  policyHash: 'a'.repeat(64),
  requiresHumanAuthorization: true,
  evaluatedAt: new Date().toISOString(),
};

it('expands and collapses the policy hash from the keyboard', async () => {
  const user = userEvent.setup();
  render(<DecisionPanel decision={baseDecision} />);
  const summary = screen.getByText('aaaaaaaa…').closest('summary')!;
  summary.focus();
  await user.keyboard('{Enter}');
  await screen.findByText('a'.repeat(64));
  await user.keyboard('{Enter}');
  expect(summary.closest('details')).not.toHaveAttribute('open');
});

describe('DecisionPanel', () => {
  it('attributes the awaiting state to Guard runtime', () => {
    render(<DecisionPanel decision={null} />);
    expect(screen.getByText('Guard runtime policy decision')).toBeInTheDocument();
    expect(screen.getByRole('heading', { name: 'Awaiting evaluation' })).toBeInTheDocument();
  });

  it('renders the policy version, hash and human-authorization requirement of the decision', () => {
    render(<DecisionPanel decision={baseDecision} />);
    expect(screen.getByText('Guard runtime policy decision')).toBeInTheDocument();
    expect(screen.getByRole('heading', { name: 'ALLOW' })).toBeInTheDocument();
    expect(screen.getByText('2026-09-12.1')).toBeInTheDocument();
    // The hash is abbreviated on screen; the complete value stays available to the auditor on hover.
    expect(screen.getByText('aaaaaaaa…')).toHaveAttribute('title', 'a'.repeat(64));
    expect(document.body.textContent).not.toContain('a'.repeat(64));
    expect(screen.getByText('REQUIRED')).toBeInTheDocument();
  });

  it('renders the reason code of a denial', () => {
    render(<DecisionPanel decision={{ ...baseDecision, decision: 'DENY', reasonCode: 'SECRET_DISCLOSURE_FORBIDDEN', reason: 'Direct disclosure is forbidden', allowedFields: [] }} />);
    expect(screen.getByRole('heading', { name: 'DENY' })).toBeInTheDocument();
    expect(screen.getByText('SECRET_DISCLOSURE_FORBIDDEN')).toBeInTheDocument();
  });

  it('marks legacy decisions without policy metadata as unable to authorize remediation', () => {
    render(<DecisionPanel decision={{ ...baseDecision, policyVersion: null, policyHash: null, requiresHumanAuthorization: null }} />);
    expect(screen.getByText(/no verifiable policy metadata/i)).toBeInTheDocument();
    expect(screen.getByText('Unavailable (legacy/fail-closed)')).toBeInTheDocument();
  });
});
