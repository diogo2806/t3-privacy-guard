import { type FormEvent, useEffect, useState } from 'react';
import { KeyRound, LogIn, LogOut, RefreshCw, UserRoundCheck } from 'lucide-react';
import type { OperatorSession } from '../../services/privacyGuardApi';
import { Button } from '../ui/Button';

interface Props {
  session: OperatorSession | null;
  loading: boolean;
  busy: boolean;
  error: string | null;
  retryAfterSeconds?: number;
  /** Set when the server could not say whether a session exists; the sign-in form is not offered in that case. */
  sessionCheckError?: string | null;
  onRetrySessionCheck?: () => void;
  onLogin: (credentials: { username: string; password: string }) => Promise<void>;
  onLogout: () => Promise<void>;
}

/** The backend returns to the panel with ?sso=error when single sign-on fails. Read it once, then clean the address. */
function consumeSsoError(): boolean {
  const url = new URL(window.location.href);
  if (url.searchParams.get('sso') !== 'error') return false;
  url.searchParams.delete('sso');
  window.history.replaceState(window.history.state, '', `${url.pathname}${url.search}${url.hash}`);
  return true;
}

export function OperatorSessionGate({ session, loading, busy, error, retryAfterSeconds = 0, sessionCheckError = null, onRetrySessionCheck, onLogin, onLogout }: Props) {
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [cooldownSeconds, setCooldownSeconds] = useState(0);
  const [ssoReturnedError, setSsoReturnedError] = useState(false);

  useEffect(() => {
    if (consumeSsoError()) setSsoReturnedError(true);
  }, []);

  useEffect(() => {
    setCooldownSeconds(Math.max(0, Math.floor(retryAfterSeconds)));
  }, [retryAfterSeconds]);

  useEffect(() => {
    if (cooldownSeconds <= 0) return undefined;
    const timer = window.setTimeout(() => setCooldownSeconds((current) => Math.max(0, current - 1)), 1000);
    return () => window.clearTimeout(timer);
  }, [cooldownSeconds]);

  const submit = async (event: FormEvent) => {
    event.preventDefault();
    if (cooldownSeconds > 0) return;
    await onLogin({ username, password });
    setPassword('');
  };

  if (loading) {
    return <section className="auth-panel auth-panel-single" aria-live="polite">Checking operator session…</section>;
  }

  if (session?.authenticated) {
    const authorities = session.authorities ?? [];
    return (
      <section className="operator-session-bar" aria-label="Operator session">
        <div className="operator-session-identity">
          <UserRoundCheck aria-hidden="true" />
          <div>
            <span>Operator session</span>
            <strong>{session.username ?? 'authenticated'}</strong>
            <span>{authorities.length > 0 ? authorities.join(' · ') : 'NO HUMAN AUTHORITY REPORTED'}</span>
            <span>{session.enterpriseSeparationOfDuties ? 'SEPARATION OF DUTIES ENFORCED' : 'SEPARATION OF DUTIES NOT ENFORCED'}</span>
          </div>
        </div>
        <div className="operator-session-actions">
          {error && <div className="feedback feedback-error" role="alert">{error}</div>}
          <Button variant="ghost" onClick={() => void onLogout()} disabled={busy}>
            <LogOut aria-hidden="true" />{busy ? 'Signing out…' : 'Sign out'}
          </Button>
        </div>
      </section>
    );
  }

  if (sessionCheckError || !session) {
    return (
      <section className="auth-panel auth-panel-single" aria-labelledby="operator-session-unavailable-title">
        <div>
          <p className="eyebrow">Application access</p>
          <h2 id="operator-session-unavailable-title">The operator session could not be checked</h2>
          <div className="feedback feedback-error" role="alert">{sessionCheckError ?? 'The server did not report the session state.'}</div>
          <p className="auth-help">Sign-in is not offered until the server answers, because it decides which sign-in methods exist.</p>
        </div>
        {onRetrySessionCheck && <Button variant="primary" onClick={onRetrySessionCheck}><RefreshCw aria-hidden="true" />Try again</Button>}
      </section>
    );
  }

  const rateLimited = cooldownSeconds > 0;
  const ssoEnabled = session.ssoEnabled === true;
  const localLoginEnabled = session.localLoginEnabled !== false;
  const ssoFailed = ssoEnabled && ssoReturnedError;
  return (
    <section className="auth-panel" aria-labelledby="operator-login-title">
      <div>
        <p className="eyebrow">Application access</p>
        <h2 id="operator-login-title">Human authority sign in</h2>
        <p className="auth-help">
          {ssoEnabled
            ? 'Sign in with your company account; your groups decide which Privacy Guard roles you hold.'
            : 'Use the application credentials assigned to your human authority.'} Machine credentials of integrations are never used for this login.
        </p>
      </div>
      <div className="auth-methods">
        {rateLimited ? (
          <div className="feedback feedback-error" role="alert" aria-live="assertive">Too many failed attempts. Try again in {cooldownSeconds} {cooldownSeconds === 1 ? 'second' : 'seconds'}.</div>
        ) : error ? (
          <div className="feedback feedback-error" role="alert">{error}</div>
        ) : null}
        {ssoEnabled && (
          <div className="auth-form">
            {ssoFailed && <div className="feedback feedback-error" role="alert">Single sign-on did not complete, or your account has no Privacy Guard role. Ask your administrator to map one of your groups to a role.</div>}
            <a className="button button-primary" href="/oauth2/authorization/sso"><KeyRound aria-hidden="true" />Sign in with single sign-on</a>
          </div>
        )}
        {localLoginEnabled && <form className="auth-form" onSubmit={(event) => void submit(event)}>
          <label>Username<input name="username" value={username} onChange={(event) => setUsername(event.target.value)} autoComplete="username" required disabled={busy} /></label>
          <label>Password<input name="password" type="password" value={password} onChange={(event) => setPassword(event.target.value)} autoComplete="current-password" required disabled={busy} /></label>
          <Button type="submit" variant="primary" disabled={busy || rateLimited || !username.trim() || !password}>
            <LogIn aria-hidden="true" />{busy ? 'Signing in…' : rateLimited ? `Try again in ${cooldownSeconds}s` : 'Sign in'}
          </Button>
        </form>}
        {!ssoEnabled && !localLoginEnabled && <div className="feedback feedback-error" role="alert">No sign-in method is enabled on this server. Ask your administrator to enable single sign-on or local accounts.</div>}
      </div>
    </section>
  );
}
