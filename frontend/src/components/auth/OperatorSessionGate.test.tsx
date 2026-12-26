import '@testing-library/jest-dom/vitest';
import { render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it, vi } from 'vitest';
import { OperatorSessionGate } from './OperatorSessionGate';

describe('OperatorSessionGate', () => {
  it('keeps machine credentials out of the human authority login copy and clears the password after submit', async () => {
    const user = userEvent.setup();
    const onLogin = vi.fn(async () => undefined);
    render(
      <OperatorSessionGate
        session={{ authenticated: false, authorities: [], enterpriseSeparationOfDuties: false }}
        loading={false}
        busy={false}
        error={null}
        onLogin={onLogin}
        onLogout={vi.fn(async () => undefined)}
      />,
    );

    const username = screen.getByLabelText('Username');
    const password = screen.getByLabelText('Password');
    await user.type(username, 'operator');
    await user.type(password, 'secret-value');
    await user.click(screen.getByRole('button', { name: 'Sign in' }));

    expect(onLogin).toHaveBeenCalledWith({ username: 'operator', password: 'secret-value' });
    expect(password).toHaveValue('');
    expect(screen.getByText(/Machine credentials of integrations are never used for this login/i)).toBeInTheDocument();
  });

  it('shows the signed-in principal, effective authorities and whether separation of duties is enforced', () => {
    render(
      <OperatorSessionGate
        session={{ authenticated: true, username: 'approver-01', authorities: ['APPROVER'], enterpriseSeparationOfDuties: true }}
        loading={false}
        busy={false}
        error={null}
        onLogin={vi.fn(async () => undefined)}
        onLogout={vi.fn(async () => undefined)}
      />,
    );

    expect(screen.getByText('approver-01')).toBeInTheDocument();
    expect(screen.getByText('APPROVER')).toBeInTheDocument();
    expect(screen.getByText('SEPARATION OF DUTIES ENFORCED')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Sign out' })).toBeInTheDocument();
  });

  it('describes a single sign-on session by what the server reports, not as a local demo account', () => {
    render(
      <OperatorSessionGate
        session={{ authenticated: true, username: 'ana@company.example', authorities: ['ANALYST'], enterpriseSeparationOfDuties: false, ssoEnabled: true, localLoginEnabled: false }}
        loading={false}
        busy={false}
        error="Sign out did not complete. The server could not be reached."
        onLogin={vi.fn(async () => undefined)}
        onLogout={vi.fn(async () => undefined)}
      />,
    );

    expect(screen.getByText('SEPARATION OF DUTIES NOT ENFORCED')).toBeInTheDocument();
    expect(document.body.textContent).not.toMatch(/LOCAL|DEMO/);
    // A failed sign-out is reported where the operator is, in the session bar.
    expect(screen.getByRole('alert')).toHaveTextContent('Sign out did not complete. The server could not be reached.');
  });

  it('reports a sign-in error when single sign-on is the only method on screen', () => {
    render(
      <OperatorSessionGate
        session={{ authenticated: false, ssoEnabled: true, localLoginEnabled: false }}
        loading={false}
        busy={false}
        error="Your operator session has expired. Sign in again to continue."
        onLogin={vi.fn(async () => undefined)}
        onLogout={vi.fn(async () => undefined)}
      />,
    );

    expect(screen.getByRole('alert')).toHaveTextContent('Your operator session has expired.');
    expect(screen.getByRole('link', { name: 'Sign in with single sign-on' })).toBeInTheDocument();
  });

  it('does not offer sign-in when the session could not be checked, and lets the operator retry', async () => {
    const user = userEvent.setup();
    const onRetry = vi.fn();
    render(
      <OperatorSessionGate
        session={null}
        loading={false}
        busy={false}
        error={null}
        sessionCheckError="The server could not be reached."
        onRetrySessionCheck={onRetry}
        onLogin={vi.fn(async () => undefined)}
        onLogout={vi.fn(async () => undefined)}
      />,
    );

    expect(screen.getByRole('alert')).toHaveTextContent('The server could not be reached.');
    expect(screen.queryByLabelText('Password')).not.toBeInTheDocument();
    expect(screen.queryByRole('link', { name: /single sign-on/i })).not.toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'Try again' }));
    expect(onRetry).toHaveBeenCalledTimes(1);
  });

  it('announces the backend cooldown and disables only sign-in submission', () => {
    render(
      <OperatorSessionGate
        session={{ authenticated: false, authorities: [], enterpriseSeparationOfDuties: false }}
        loading={false}
        busy={false}
        error={null}
        retryAfterSeconds={30}
        onLogin={vi.fn(async () => undefined)}
        onLogout={vi.fn(async () => undefined)}
      />,
    );

    expect(screen.getByRole('alert')).toHaveTextContent('Too many failed attempts. Try again in 30 seconds.');
    expect(screen.getByRole('button', { name: 'Try again in 30s' })).toBeDisabled();
    expect(screen.getByLabelText('Username')).not.toBeDisabled();
    expect(screen.getByLabelText('Password')).not.toBeDisabled();
  });

  it('offers single sign-on and hides the password form when local sign-in is off', () => {
    render(
      <OperatorSessionGate
        session={{ authenticated: false, authorities: [], ssoEnabled: true, localLoginEnabled: false }}
        loading={false}
        busy={false}
        error={null}
        onLogin={vi.fn(async () => undefined)}
        onLogout={vi.fn(async () => undefined)}
      />,
    );

    expect(screen.getByRole('link', { name: 'Sign in with single sign-on' })).toHaveAttribute('href', '/oauth2/authorization/sso');
    expect(screen.queryByLabelText('Password')).not.toBeInTheDocument();
  });

  it('explains a refused single sign-on and keeps local sign-in when it is enabled', () => {
    window.history.pushState({}, '', '/?sso=error');
    render(
      <OperatorSessionGate
        session={{ authenticated: false, authorities: [], ssoEnabled: true, localLoginEnabled: true }}
        loading={false}
        busy={false}
        error={null}
        onLogin={vi.fn(async () => undefined)}
        onLogout={vi.fn(async () => undefined)}
      />,
    );

    expect(screen.getByRole('alert')).toHaveTextContent(/no Privacy Guard role/i);
    expect(screen.getByLabelText('Password')).toBeInTheDocument();
    // The marker is shown once and leaves the address, so a reload or a shared link does not repeat the error.
    expect(window.location.search).toBe('');
    expect(window.location.pathname).toBe('/');
  });

  it('keeps other query parameters when it removes the single sign-on marker', () => {
    window.history.pushState({}, '', '/?view=policy&sso=error#top');
    render(
      <OperatorSessionGate
        session={{ authenticated: false, ssoEnabled: true, localLoginEnabled: false }}
        loading={false}
        busy={false}
        error={null}
        onLogin={vi.fn(async () => undefined)}
        onLogout={vi.fn(async () => undefined)}
      />,
    );

    expect(`${window.location.search}${window.location.hash}`).toBe('?view=policy#top');
    window.history.pushState({}, '', '/');
  });
});
