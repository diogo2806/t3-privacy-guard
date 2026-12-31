import { render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { PrivacyGuardApiError, privacyGuardApi, type PolicyDocument, type PolicyHistoryEntry, type PolicyView } from '../../services/privacyGuardApi';
import { PolicyEditor } from './PolicyEditor';

const HASH = 'a'.repeat(64);
const DOCUMENT: PolicyDocument = {
  version: 'v1',
  actions: {
    'revoke-credential': {
      purpose: 'incident-remediation', allowed_fields: ['credential_id', 'incident_id', 'reason'], allowed_hosts: ['app'],
      allowed_private_refs: [], requires_host: true, requires_human_authorization: true,
    },
  },
};
const VIEW: PolicyView = { managed: true, state: 'AVAILABLE', version: 'v1', hash: HASH, document: DOCUMENT };
const HISTORY: PolicyHistoryEntry[] = [
  { sequence: 2, operation: 'publish', version: 'v1', hash: HASH, caller: 'agent:policy-admin', requestedBy: 'alice', timestamp: '2026-10-28T12:00:00Z' },
  { sequence: 1, operation: 'seed', version: 'v0', hash: 'b'.repeat(64), caller: 'seed-file', timestamp: '2026-10-28T11:00:00Z' },
];

function mockApi(view: PolicyView = VIEW, history: PolicyHistoryEntry[] = HISTORY) {
  vi.spyOn(privacyGuardApi, 'policy').mockResolvedValue(view);
  vi.spyOn(privacyGuardApi, 'policyHistory').mockResolvedValue(history);
}

describe('PolicyEditor', () => {
  afterEach(() => vi.restoreAllMocks());

  it('shows the active version and history read-only to auditors', async () => {
    mockApi();
    render(<PolicyEditor canEdit={false} onSessionExpired={vi.fn()} />);

    expect(await screen.findByText('Your role can read the policy. Publishing and rollback need the POLICY_ADMIN role.')).toBeInTheDocument();
    expect(screen.getByLabelText('Action name')).toBeDisabled();
    expect(screen.queryByRole('button', { name: /publish version/i })).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /roll back/i })).not.toBeInTheDocument();
    expect(screen.getByText(/requested by alice/)).toBeInTheDocument();
  });

  it('is read-only, even for a policy admin, when the server keeps the policy as a single file', async () => {
    mockApi({ ...VIEW, managed: false }, []);
    render(<PolicyEditor canEdit onSessionExpired={vi.fn()} />);

    expect(await screen.findByText(/keeps the policy as a single file, so this tab is read-only.*Set GUARD_RUNTIME_POLICY_DIR/)).toBeInTheDocument();
    // The rules of the file are still shown, with nothing to edit, publish, roll back or list.
    expect(screen.getByRole('heading', { name: 'Action rules' })).toBeInTheDocument();
    expect(screen.getByLabelText('Field 1 for revoke-credential')).toBeDisabled();
    expect(privacyGuardApi.policyHistory).not.toHaveBeenCalled();
    expect(screen.queryByRole('heading', { name: 'Version history' })).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /publish version/i })).not.toBeInTheDocument();
    expect(screen.queryByLabelText('New version')).not.toBeInTheDocument();
    expect(document.body.textContent).not.toMatch(/GUARD_RUNTIME_POLICY_ADMIN_TOKEN|not available on this server/);
  });

  it('says that every evaluation is denied when the server has no readable policy', async () => {
    mockApi({ managed: false, state: 'UNAVAILABLE' }, []);
    render(<PolicyEditor canEdit onSessionExpired={vi.fn()} />);

    expect(await screen.findByText(/Guard runtime has no readable policy\. Every evaluation is denied until one is available\./)).toBeInTheDocument();
    expect(screen.queryByRole('heading', { name: 'Action rules' })).not.toBeInTheDocument();
  });

  it('abbreviates the policy hash and names who made each version without internal caller ids', async () => {
    mockApi();
    render(<PolicyEditor canEdit onSessionExpired={vi.fn()} />);

    expect(await screen.findByText(`${HASH.slice(0, 8)}…`)).toHaveAttribute('title', HASH);
    expect(document.body.textContent).not.toContain(HASH);
    expect(screen.getByText(/requested by alice · via Policy administration/)).toBeInTheDocument();
    expect(screen.getByText(/no requester recorded · via Policy file at startup/)).toBeInTheDocument();
    expect(document.body.textContent).not.toMatch(/agent:policy-admin|seed-file/);
  });

  it('lets a policy admin review, validate and publish a change with the current hash', async () => {
    mockApi();
    const validate = vi.spyOn(privacyGuardApi, 'validatePolicy').mockResolvedValue({ valid: true, version: 'v2', hash: 'c'.repeat(64) });
    const publish = vi.spyOn(privacyGuardApi, 'publishPolicy').mockResolvedValue({ changed: true, version: 'v2', hash: 'c'.repeat(64), previousVersion: 'v1', previousHash: HASH });
    const user = userEvent.setup();
    const changed = vi.fn();
    render(<PolicyEditor canEdit onSessionExpired={vi.fn()} onPolicyChanged={changed} />);

    const publishButton = await screen.findByRole('button', { name: 'Publish version v2' });
    expect(publishButton).toBeDisabled();
    await user.click(screen.getByRole('button', { name: 'Remove field 3 for revoke-credential' }));

    const review = screen.getByRole('heading', { name: 'Changes against version v1' }).parentElement as HTMLElement;
    expect(within(review).getByText('fields removed: reason')).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'Validate' }));
    expect(await screen.findByText(/Guard runtime accepts version v2/)).toBeInTheDocument();
    expect(validate.mock.calls[0]?.[0].actions['revoke-credential'].allowed_fields).toEqual(['credential_id', 'incident_id']);

    // Publishing replaces the policy of every new decision, so the first click only asks.
    await user.click(publishButton);
    expect(publish).not.toHaveBeenCalled();
    expect(screen.getByText('Make version v2 the active policy?')).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'Confirm publish' }));
    await waitFor(() => expect(publish).toHaveBeenCalledTimes(1));
    await waitFor(() => expect(changed).toHaveBeenCalledOnce());
    expect(publish.mock.calls[0]?.[0].version).toBe('v2');
    expect(publish.mock.calls[0]?.[1]).toBe(HASH);
    expect(await screen.findByText('Version v2 is now the active policy.')).toBeInTheDocument();
  });

  it('shows the runtime reason when a change is refused', async () => {
    mockApi();
    vi.spyOn(privacyGuardApi, 'validatePolicy').mockResolvedValue({ valid: false, reason: 'policy attempts to allow a contract-forbidden secret field' });
    const user = userEvent.setup();
    render(<PolicyEditor canEdit onSessionExpired={vi.fn()} />);

    await user.click(await screen.findByRole('button', { name: 'Add field for revoke-credential' }));
    await user.type(screen.getByLabelText('Field 4 for revoke-credential'), 'api_key');
    await user.click(screen.getByRole('button', { name: 'Validate' }));

    expect(await screen.findByRole('alert')).toHaveTextContent('Guard runtime rejects this policy: policy attempts to allow a contract-forbidden secret field');
  });

  it('rolls back to an earlier version but not to the active one', async () => {
    mockApi();
    const rollback = vi.spyOn(privacyGuardApi, 'rollbackPolicy').mockResolvedValue({ changed: true, version: 'v0', hash: 'b'.repeat(64) });
    const user = userEvent.setup();
    render(<PolicyEditor canEdit onSessionExpired={vi.fn()} />);

    expect(await screen.findByRole('button', { name: 'Roll back to version v0' })).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Roll back to version v1' })).not.toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'Roll back to version v0' }));
    expect(rollback).not.toHaveBeenCalled();
    expect(screen.getByText('Make version v0 active again?')).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'Confirm roll back' }));

    await waitFor(() => expect(rollback).toHaveBeenCalledWith('v0', HASH));
  });

  it('changes nothing when the confirmation is cancelled', async () => {
    mockApi();
    const publish = vi.spyOn(privacyGuardApi, 'publishPolicy');
    const rollback = vi.spyOn(privacyGuardApi, 'rollbackPolicy');
    const user = userEvent.setup();
    render(<PolicyEditor canEdit onSessionExpired={vi.fn()} />);

    await user.click(await screen.findByRole('button', { name: 'Add field for revoke-credential' }));
    await user.type(screen.getByLabelText('Field 4 for revoke-credential'), 'summary');
    await user.click(screen.getByRole('button', { name: 'Publish version v2' }));
    await user.click(screen.getByRole('button', { name: 'Cancel' }));
    expect(screen.queryByRole('button', { name: 'Confirm publish' })).not.toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: 'Roll back to version v0' }));
    await user.click(screen.getByRole('button', { name: 'Cancel' }));
    expect(screen.getByRole('button', { name: 'Roll back to version v0' })).toBeInTheDocument();

    expect(publish).not.toHaveBeenCalled();
    expect(rollback).not.toHaveBeenCalled();
    expect(screen.getByLabelText('Field 4 for revoke-credential')).toHaveValue('summary');
  });

  it('reads the active policy again after a concurrent change and keeps the draft', async () => {
    const OTHER_HASH = 'd'.repeat(64);
    const policy = vi.spyOn(privacyGuardApi, 'policy').mockResolvedValue(VIEW);
    vi.spyOn(privacyGuardApi, 'policyHistory').mockResolvedValue(HISTORY);
    const publish = vi.spyOn(privacyGuardApi, 'publishPolicy')
      .mockRejectedValueOnce(new PrivacyGuardApiError('The policy changed since you opened it.', 409, undefined, 'http', undefined, 'POLICY_CHANGED'))
      .mockResolvedValue({ changed: true, version: 'v3', hash: 'e'.repeat(64) });
    const user = userEvent.setup();
    render(<PolicyEditor canEdit onSessionExpired={vi.fn()} />);

    await user.click(await screen.findByRole('button', { name: 'Add field for revoke-credential' }));
    await user.type(screen.getByLabelText('Field 4 for revoke-credential'), 'summary');
    // Someone else published v2 in the meantime.
    policy.mockResolvedValue({ ...VIEW, version: 'v2', hash: OTHER_HASH, document: { ...DOCUMENT, version: 'v2' } });
    await user.click(screen.getByRole('button', { name: 'Publish version v2' }));
    await user.click(screen.getByRole('button', { name: 'Confirm publish' }));

    const alert = await screen.findByRole('alert');
    expect(alert).toHaveTextContent('The policy changed since you opened it.');
    expect(alert).toHaveTextContent('your draft was kept');
    // The draft survives, is compared against the new active version, and no longer reuses its name.
    expect(screen.getByLabelText('Field 4 for revoke-credential')).toHaveValue('summary');
    expect(screen.getByRole('heading', { name: 'Changes against version v2' })).toBeInTheDocument();
    const retry = screen.getByRole('button', { name: 'Publish version v3' });
    expect(retry).toBeEnabled();

    await user.click(retry);
    await user.click(screen.getByRole('button', { name: 'Confirm publish' }));
    await waitFor(() => expect(publish).toHaveBeenCalledTimes(2));
    expect(publish.mock.calls[1]?.[1]).toBe(OTHER_HASH);
  });

  it('preserves a version-only edit across tab changes and reload', async () => {
    mockApi();
    const props = { canEdit: true, onSessionExpired: vi.fn() };
    const panel = render(<PolicyEditor {...props} />);
    const version = await screen.findByLabelText('New version');
    await userEvent.type(version, '-draft');
    panel.rerender(<PolicyEditor {...props} visible={false} />);
    panel.rerender(<PolicyEditor {...props} visible />);
    await waitFor(() => expect(version).toBeEnabled());
    expect(version).toHaveValue('v2-draft');
    await userEvent.click(screen.getByRole('button', { name: 'Reload' }));
    await waitFor(() => expect(version).toBeEnabled());
    expect(version).toHaveValue('v2-draft');
  });

  it('reads a version beyond the visible history without allowing auditors to restore it', async () => {
    mockApi();
    vi.spyOn(privacyGuardApi, 'policyVersion').mockResolvedValue({ version: 'old', hash: HASH, document: { ...DOCUMENT, version: 'old' } });
    render(<PolicyEditor canEdit={false} onSessionExpired={vi.fn()} />);
    await userEvent.type(await screen.findByLabelText('Exact version name'), 'old');
    await userEvent.click(screen.getByRole('button', { name: 'View version' }));
    await screen.findByText('Stored version old');
    expect(screen.queryByText('Restore inspected version')).not.toBeInTheDocument();
  });

  it('hands an expired session back', async () => {
    vi.spyOn(privacyGuardApi, 'policy').mockRejectedValue(new PrivacyGuardApiError('expired', 401));
    const expired = vi.fn();
    render(<PolicyEditor canEdit onSessionExpired={expired} />);
    await waitFor(() => expect(expired).toHaveBeenCalled());
  });
});
