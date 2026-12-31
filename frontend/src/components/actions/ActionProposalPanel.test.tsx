import '@testing-library/jest-dom/vitest';
import { render, screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it, vi } from 'vitest';
import type { ActionProposal } from '../../services/privacyGuardApi';
import { ActionProposalPanel } from './ActionProposalPanel';

function proposal(id: string, overrides: Partial<ActionProposal> = {}): ActionProposal {
  return {
    id, incidentId: 'incident-1', requestId: `request-${id}`, action: 'revoke-credential', resource: 'credential:test', purpose: 'incident-remediation',
    host: 'security.example', fields: ['incident_id'], privateRefs: [], status: 'EVALUATED', createdAt: '2026-10-01T10:00:00Z', ...overrides,
  };
}

describe('ActionProposalPanel', () => {
  it('says so when the agent has proposed nothing', () => {
    render(<ActionProposalPanel actions={[]} selectedActionId={null} onSelect={vi.fn()} />);

    expect(screen.getByText('No proposals yet.')).toBeInTheDocument();
    expect(screen.queryByRole('list')).not.toBeInTheDocument();
  });

  it('lists each proposal with its action, destination and status', () => {
    render(<ActionProposalPanel actions={[proposal('a1'), proposal('a2', { action: 'create-incident', host: null, status: 'PENDING' })]} selectedActionId="a1" onSelect={vi.fn()} />);

    const items = within(screen.getByRole('list', { name: 'Proposals in this incident' })).getAllByRole('listitem');
    expect(items).toHaveLength(2);
    expect(items[0]).toHaveTextContent('revoke-credential');
    expect(items[0]).toHaveTextContent('security.example');
    expect(items[0]).toHaveTextContent('EVALUATED');
    expect(items[1]).toHaveTextContent('create-incident');
    expect(items[1]).toHaveTextContent('No outbound host');
    expect(items[1]).toHaveTextContent('PENDING');
  });

  it('exposes which proposal is selected to assistive technology, not only by color', () => {
    render(<ActionProposalPanel actions={[proposal('a1'), proposal('a2')]} selectedActionId="a2" onSelect={vi.fn()} />);

    const [first, second] = screen.getAllByRole('button');
    expect(first).toHaveAccessibleName(/credential:test.*Proposal 1 of 2/);
    expect(second).toHaveAccessibleName(/credential:test.*Proposal 2 of 2/);
    expect(first).toHaveAttribute('aria-pressed', 'false');
    expect(second).toHaveAttribute('aria-pressed', 'true');
    expect(second).toHaveClass('action-row-selected');
    expect(first).not.toHaveClass('action-row-selected');
  });

  it('hands the chosen proposal to the parent', async () => {
    const onSelect = vi.fn();
    const second = proposal('a2', { action: 'notify-security' });
    const user = userEvent.setup();
    render(<ActionProposalPanel actions={[proposal('a1'), second]} selectedActionId="a1" onSelect={onSelect} />);

    await user.click(screen.getByRole('button', { name: /notify-security/ }));

    expect(onSelect).toHaveBeenCalledTimes(1);
    expect(onSelect).toHaveBeenCalledWith(second);
  });

  it('treats every destination alike: any outbound host is marked as egress', () => {
    const { container } = render(<ActionProposalPanel actions={[proposal('a1', { host: 'attacker.example' }), proposal('a2', { host: 'security.example' })]} selectedActionId={null} onSelect={vi.fn()} />);

    const icons = [...container.querySelectorAll('.action-row-icon svg')].map((icon) => icon.getAttribute('class'));
    expect(icons).toHaveLength(2);
    expect(icons[0]).toBe(icons[1]);
  });
});
