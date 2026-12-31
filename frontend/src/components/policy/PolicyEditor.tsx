import { FileClock, ListChecks, Plus, RefreshCw, RotateCcw, ShieldCheck, Trash2, Upload } from 'lucide-react';
import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  PrivacyGuardApiError,
  privacyGuardApi,
  type PolicyDocument,
  type PolicyHistoryEntry,
  type PolicyValidation,
  type PolicyView,
  type PolicyVersion,
} from '../../services/privacyGuardApi';
import { abbreviateHash, callerLabel } from '../../shared/identifiers';
import { Button } from '../ui/Button';
import { InlineNotice } from '../ui/InlineNotice';
import { SectionHeader } from '../ui/SectionHeader';
import { Surface } from '../ui/Surface';
import { PolicyFields } from './PolicyFields';
import { PolicyChanges } from './PolicyChanges';
import { validVersion, diffPolicies, draftProblems, emptyDraftAction, fromDraft, suggestNextVersion, toDraft, type DraftAction, type PolicyDraft } from './policyDraft';

interface Props {
  /** POLICY_ADMIN may publish and roll back; other roles that reach this tab (AUDITOR) only read. */
  canEdit: boolean;
  visible?: boolean;
  onPolicyChanged?: () => void;
  onSessionExpired: () => void;
}

/**
 * Versions can be published only when the server keeps the policy in a policy directory (`managed`). Without one the
 * policy is a single file read at startup: this screen shows it and changes nothing.
 */
function readOnlyReason(view: PolicyView, canEdit: boolean): string | null {
  if (!view.managed) return 'This server keeps the policy as a single file, so this tab is read-only: there are no versions to publish or roll back. Set GUARD_RUNTIME_POLICY_DIR on the server to manage versions from here.';
  if (!canEdit) return 'Your role can read the policy. Publishing and rollback need the POLICY_ADMIN role.';
  return null;
}

function PolicyHash({ hash }: { hash?: string | null }) {
  const short = abbreviateHash(hash);
  return short ? <code title={hash ?? undefined}>{short}</code> : <>not available</>;
}

function formatTime(timestamp: string): string {
  const date = new Date(timestamp);
  return Number.isNaN(date.getTime()) ? timestamp : date.toLocaleString();
}

const OPERATION_LABEL: Record<PolicyHistoryEntry['operation'], string> = { seed: 'Seeded from file', publish: 'Published', rollback: 'Rolled back' };

/** A change waiting for the operator's explicit confirmation. Both kinds replace the policy every new decision uses. */
type PendingChange = { kind: 'publish' } | { kind: 'rollback'; version: string };

export function PolicyEditor({ canEdit, visible = true, onPolicyChanged, onSessionExpired }: Props) {
  const [view, setView] = useState<PolicyView | null>(null);
  const [history, setHistory] = useState<PolicyHistoryEntry[]>([]);
  const [draft, setDraft] = useState<PolicyDraft | null>(null);
  const [validation, setValidation] = useState<PolicyValidation | null>(null);
  const [loading, setLoading] = useState(true);
  const [saving, setBusy] = useState(false);
  const [stale, setStale] = useState(false);
  const [lookup, setLookup] = useState('');
  const [inspected, setInspected] = useState<PolicyVersion | null>(null);
  const [reading, setReading] = useState(false);
  const lookupId = useRef(0);
  const resetInspection = useCallback(() => {
    lookupId.current++;
    setInspected(null);
    setReading(false);
    setPendingChange(null);
  }, []);
  const inspect = async (version: string) => {
    resetInspection();
    if (!validVersion(version)) return;
    const request = lookupId.current;
    setLookup(version);
    setReading(true);
    setError(null);
    try {
      const result = await privacyGuardApi.policyVersion(version);
      if (request !== lookupId.current) return;
      const entry = history.find(item => item.version === version);
      if (result.version !== version || result.document?.version !== version || !result.document.actions ||
          !/^[a-f0-9]{64}$/.test(result.hash) || (entry && result.hash !== entry.hash)) {
        setError('The stored version does not match the requested policy. Reload the history.');
        return;
      }
      setInspected(result);
    } catch (cause) {
      if (cause instanceof PrivacyGuardApiError && cause.status === 401) { onSessionExpired(); return; }
      if (request !== lookupId.current) return;
      if (cause instanceof PrivacyGuardApiError && cause.status === 404) setError('Version not found. Check the exact version name.');
      else handleError(cause, 'Unable to read this version.');
    } finally {
      if (request === lookupId.current) setReading(false);
    }
  };
  const dirty = useRef(false);
  const [taken, setTaken] = useState<string | null>(null);
  const readGeneration = useRef(0);
  const busy = saving || loading || stale;
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [pendingChange, setPendingChange] = useState<PendingChange | null>(null);

  const handleError = useCallback((cause: unknown, fallback: string) => {
    if (cause instanceof PrivacyGuardApiError && cause.status === 401) { onSessionExpired(); return; }
    setError(cause instanceof Error ? cause.message : fallback);
  }, [onSessionExpired]);

  /** Reads the active policy. With keepDraft the operator's unpublished rules stay; only the server state is replaced. */
  const load = useCallback(async ({ keepDraft = false }: { keepDraft?: boolean } = {}): Promise<boolean> => {
    resetInspection();
    const request = ++readGeneration.current;
    setPendingChange(null);
    setValidation(null);
    setLoading(true);
    setError(null);
    try {
      const current = await privacyGuardApi.policy();
      const active = current.document;
      const entries = current.managed ? await privacyGuardApi.policyHistory() : [];
      const used = entries.map(item => item.version);
      if (request !== readGeneration.current) return false;
      setStale(false);
      setView(current);
      setDraft((previous) => {
        if (!active) return keepDraft ? previous : null;
        if (!keepDraft || !previous) return toDraft(active, suggestNextVersion(active.version, used));
        // The version name must differ from the active one, which may have moved while the draft was open.
        return previous.version.trim() === active.version ? { ...previous, version: suggestNextVersion(active.version, used) } : previous;
      });
      setValidation(null);
      setPendingChange(null);
      setHistory(entries);
      return true;
    } catch (cause) {
      if (request !== readGeneration.current) return false;
      setStale(true);
      handleError(cause, 'The policy could not be loaded.');
      return false;
    } finally {
      if (request === readGeneration.current) setLoading(false);
    }
  }, [handleError, resetInspection]);

  useEffect(() => {
    setPendingChange(null);
    setValidation(null);
    if (visible) void load({ keepDraft: dirty.current });
    return () => { readGeneration.current++; lookupId.current++; };
  }, [visible, load]);

  const editable = Boolean(view && canEdit && view.managed && view.document);
  const candidate = useMemo<PolicyDocument | null>(() => (draft ? fromDraft(draft) : null), [draft]);
  const preview = validation?.valid && validation.document ? validation.document : candidate;
  const changes = useMemo(() => (view?.document && preview ? diffPolicies(view.document, preview) : []), [view, preview]);
  const known = [taken ?? '', view?.version ?? '', ...history.map(item => item.version)];
  const problems = draft ? draftProblems(draft, known) : [];

  const updateDraft = (next: PolicyDraft) => { dirty.current = true; setDraft(next); setValidation(null); setNotice(null); setPendingChange(null); };
  const updateAction = (key: string, patch: Partial<DraftAction>) => {
    if (!draft) return;
    updateDraft({ ...draft, actions: draft.actions.map((action) => (action.key === key ? { ...action, ...patch } : action)) });
  };

  const validate = async () => {
    if (!candidate) return;
    setBusy(true);
    setError(null);
    try {
      setValidation(null);
      setValidation(await privacyGuardApi.validatePolicy(candidate));
    } catch (cause) {
      handleError(cause, 'The policy could not be validated.');
    } finally {
      setBusy(false);
    }
  };

  /**
   * POLICY_CHANGED means the active policy is no longer the one this screen compared against. Read it again so the next attempt
   * carries the current hash, and keep the draft: the operator reviews it against the new active version.
   */
  const recoverFromConflict = async (cause: unknown, fallback: string): Promise<boolean> => {
    setValidation(null);
    if (!(cause instanceof PrivacyGuardApiError) || cause.status !== 409) return false;
    if (cause.code === 'VERSION_EXISTS') {
      setTaken(draft?.version ?? null);
      setError('Choose a new version name. This name is already in use.');
      return true;
    }
    if (cause.code === 'VERSION_INTEGRITY_FAILED') {
      setError('The stored version failed its integrity check. No other version was selected.');
      return true;
    }
    if (cause.code !== 'POLICY_CHANGED') return false;
    onPolicyChanged?.();
    const reason = cause.message || fallback;
    const reloaded = await load({ keepDraft: true });
    setError(reloaded
      ? `${reason} The active policy was read again and your draft was kept: review the changes against the active version before trying again.`
      : `${reason} The active policy could not be read again; use Reload before trying again.`);
    return true;
  };

  const publish = async () => {
    if (!candidate || !view) return;
    setBusy(true);
    setError(null);
    setPendingChange(null);
    try {
      const change = await privacyGuardApi.publishPolicy(candidate, view.hash ?? null);
      if (change.changed) onPolicyChanged?.();
      dirty.current = false;
      await load();
      setNotice(change.changed ? `Version ${change.version} is now the active policy.` : `Version ${change.version} was already active; nothing changed.`);
    } catch (cause) {
      if (!(await recoverFromConflict(cause, 'The policy changed while you were editing.'))) handleError(cause, 'The policy could not be published.');
    } finally {
      setBusy(false);
    }
  };

  const rollback = async (version: string) => {
    if (!view) return;
    setBusy(true);
    setError(null);
    setPendingChange(null);
    try {
      const change = await privacyGuardApi.rollbackPolicy(version, view.hash ?? null);
      if (change.changed) onPolicyChanged?.();
      // An unpublished draft survives a rollback; it is then compared against the version that became active.
      await load({ keepDraft: dirty.current });
      setNotice(`Version ${change.version} is active again.`);
    } catch (cause) {
      if (!(await recoverFromConflict(cause, 'The policy changed before the rollback.'))) handleError(cause, 'The policy could not be rolled back.');
    } finally {
      setBusy(false);
    }
  };

  const reload = async () => {
    const keepDraft = dirty.current;
    setNotice(null);
    if (await load({ keepDraft }) && keepDraft) setNotice('Active policy read again. Your unpublished draft was kept; use Discard changes to drop it.');
  };

  if (loading && !view) return <Surface aria-busy="true"><p className="card-copy">Loading policy…</p></Surface>;
  if (!view) {
    return (
      <Surface>
        {error && <div className="feedback feedback-error" role="alert">{error}</div>}
        <Button onClick={() => void load()}><RefreshCw aria-hidden="true" />Retry</Button>
      </Surface>
    );
  }

  const reason = readOnlyReason(view, canEdit);
  const seen = new Set<string>();

  return (
    <div className="policy-editor">
      {error && <div className="feedback feedback-error" role="alert">{error}</div>}
      {stale && <InlineNotice>Active policy unknown. These are the last loaded rules. Reload to resume editing.</InlineNotice>}
      {notice && <div className="feedback feedback-success" role="status">{notice}</div>}

      <Surface aria-labelledby="policy-current-title">
        <SectionHeader
          eyebrow="Enforced by Guard runtime"
          title="Active policy"
          titleId="policy-current-title"
          icon={<ShieldCheck aria-hidden="true" />}
          trailing={<Button className="audit-refresh" onClick={() => void reload()} disabled={saving || loading}><RefreshCw aria-hidden="true" />Reload</Button>}
        />
        <dl className="policy-identity">
          <div><dt>Version</dt><dd><code>{view.version ?? 'none'}</code></dd></div>
          <div><dt>Hash</dt><dd><PolicyHash hash={view.hash} /></dd></div>
          <div><dt>State</dt><dd>{view.state}</dd></div>
        </dl>
        <p className="card-copy">
          Every decision records this version and hash, and an approval is bound to them: after a new version is published, a remediation approved
          under the previous one no longer runs and has to be proposed and approved again as a new action. Secret fields, unknown private references and malformed hosts are refused by Guard runtime
          whatever the document says.
        </p>
        {view.state === 'INVALID' && view.reason && <InlineNotice>Guard runtime reports the stored policy as invalid: {view.reason}</InlineNotice>}
        {!view.document && view.state !== 'INVALID' && <InlineNotice>Guard runtime has no readable policy. Every evaluation is denied until one is available.</InlineNotice>}
        {reason && <InlineNotice>{reason}</InlineNotice>}
      </Surface>

      {draft && (
        <Surface aria-labelledby="policy-rules-title">
          <SectionHeader eyebrow={editable ? 'Draft' : 'Read only'} title="Action rules" titleId="policy-rules-title" icon={<ListChecks aria-hidden="true" />} />
          {editable && (
            <div className="policy-version-row">
              <label className="agent-prompt-label" htmlFor="policy-version">New version</label>
              <input id="policy-version" aria-invalid={taken === draft.version} aria-describedby={taken === draft.version ? 'policy-name-error' : undefined} className="policy-input" value={draft.version} maxLength={64} disabled={busy}
                onChange={(event) => updateDraft({ ...draft, version: event.target.value })} />
              {taken === draft.version && <span id="policy-name-error">Choose a new version name.</span>}
            </div>
          )}
          <div className="policy-action-list">
            {draft.actions.map((action) => (
              <fieldset key={action.key} className="policy-action" disabled={!editable || busy}>
                <legend>{action.name || 'New action'}</legend>
                <div className="policy-field-grid">
                  <label>Action name<input className="policy-input" value={action.name} maxLength={80} onChange={(event) => updateAction(action.key, { name: event.target.value })} /></label>
                  <label>Purpose<input className="policy-input" value={action.purpose} maxLength={80} onChange={(event) => updateAction(action.key, { purpose: event.target.value })} /></label>
                  <PolicyFields action={action.name || 'new action'} fields={action.fields} editable={editable}
                    onChange={fields => updateAction(action.key, { fields })} />
                  <label>Allowed destination hosts<textarea className="policy-input" rows={2} value={action.hosts} disabled={!action.requiresHost}
                    onChange={(event) => updateAction(action.key, { hosts: event.target.value })} /></label>
                </div>
                <div className="policy-flags">
                  <label><input type="checkbox" checked={action.requiresHost} onChange={(event) => updateAction(action.key, { requiresHost: event.target.checked })} />Sends data to a destination host</label>
                  <label><input type="checkbox" checked={action.requiresHumanAuthorization} onChange={(event) => updateAction(action.key, { requiresHumanAuthorization: event.target.checked })} />Requires human authorization</label>
                  <label><input type="checkbox" checked={action.verifiedEmail} onChange={(event) => updateAction(action.key, { verifiedEmail: event.target.checked })} />May use the verified email reference</label>
                </div>
                {editable && (
                  <Button variant="ghost" className="policy-remove" aria-label={`Remove action ${action.name || 'new action'}`}
                    onClick={() => updateDraft({ ...draft, actions: draft.actions.filter((candidateAction) => candidateAction.key !== action.key) })}>
                    <Trash2 aria-hidden="true" />Remove
                  </Button>
                )}
              </fieldset>
            ))}
          </div>
          {editable && (
            <>
              <p className="card-copy policy-list-hint">Use one box per field. Separate hosts with commas or new lines. Only ASCII A–Z are converted to lowercase.</p>
              <div className="agent-prompt-actions">
                <Button onClick={() => updateDraft({ ...draft, actions: [...draft.actions, emptyDraftAction()] })} disabled={busy}><Plus aria-hidden="true" />Add action</Button>
                <Button variant="ghost" onClick={() => {
                  if (view.document) {
                    updateDraft(toDraft(view.document, suggestNextVersion(view.document.version, known)));
                    dirty.current = false;
                  }
                }} disabled={busy}>Discard changes</Button>
              </div>

              <div className="policy-review" aria-live="polite">
                <h3>Changes against version {view.version}</h3>
                <PolicyChanges changes={changes} />
                {problems.map((problem) => <InlineNotice key={problem}>{problem}</InlineNotice>)}
                {validation && (validation.valid
                  ? <div className="feedback feedback-success" role="status">Guard runtime accepts version {validation.version} (hash <PolicyHash hash={validation.hash} />).</div>
                  : <div className="feedback feedback-error" role="alert">Guard runtime rejects this policy: {validation.reason}</div>)}
              </div>
              <div className="agent-prompt-actions">
                <Button onClick={() => void validate()} disabled={busy || problems.length > 0}><ShieldCheck aria-hidden="true" />Validate</Button>
                <Button variant="primary" onClick={() => setPendingChange({ kind: 'publish' })} disabled={busy || problems.length > 0 || changes.length === 0 || pendingChange?.kind === 'publish'}><Upload aria-hidden="true" />Publish version {draft.version.trim()}</Button>
              </div>
              {pendingChange?.kind === 'publish' && (
                <div className="policy-confirm" role="group" aria-labelledby="policy-confirm-publish-title">
                  <p id="policy-confirm-publish-title"><strong>Make version {draft.version.trim()} the active policy?</strong> It applies to every new decision at once, and a remediation approved under version {view.version} no longer runs: it has to be proposed and approved again as a new action.</p>
                  <div className="agent-prompt-actions">
                    <Button variant="primary" autoFocus onClick={() => void publish()} disabled={busy}><Upload aria-hidden="true" />Confirm publish</Button>
                    <Button variant="ghost" onClick={() => setPendingChange(null)} disabled={busy}>Cancel</Button>
                  </div>
                </div>
              )}
            </>
          )}
        </Surface>
      )}

      {view.managed && (
        <Surface aria-labelledby="policy-history-title">
          <SectionHeader eyebrow="Hash-chained by Guard runtime" title="Version history" titleId="policy-history-title" icon={<FileClock aria-hidden="true" />} />
          {history.length === 50 && <p>Latest 50 changes</p>}
          <div className="policy-version-row">
            <label htmlFor="history-lookup">Exact version name</label>
            <input className="policy-input" id="history-lookup" value={lookup} maxLength={64} disabled={busy}
              onChange={event => { resetInspection(); setLookup(event.target.value); }} />
            <Button disabled={busy || !validVersion(lookup)} onClick={() => void inspect(lookup)}>View version</Button>
          </div>
          {lookup && !validVersion(lookup) && <InlineNotice>Use up to 64 ASCII letters, digits or . _ : -.</InlineNotice>}
          {reading && <p role="status">Reading version…</p>}
          {inspected && <section aria-label="Stored policy">
            <h3>Stored version {inspected.version}</h3>
            <div>Hash <PolicyHash hash={inspected.hash} /></div>
            {Object.entries(inspected.document.actions).map(([name, rule]) => (
              <details key={name} className="technical-disclosure">
                <summary>{name}</summary>
                <p>Purpose: {rule.purpose}</p>
                <p>Allowed fields: {JSON.stringify(rule.allowed_fields)}</p>
                <p>Destination hosts: {JSON.stringify(rule.allowed_hosts)}</p>
                <p>Private references: {JSON.stringify(rule.allowed_private_refs)}</p>
                <p>Host required: {rule.requires_host ? 'Yes' : 'No'} · Human approval required: {rule.requires_human_authorization ? 'Yes' : 'No'}</p>
              </details>
            ))}
            {view.document && <><h3>Differences from active version {view.version}</h3>
              <PolicyChanges changes={diffPolicies(view.document, inspected.document)} /></>}
            {editable && inspected.version !== view.version && pendingChange?.kind !== 'rollback' &&
              <Button disabled={busy} onClick={() => setPendingChange({ kind: 'rollback', version: inspected.version })}>Restore inspected version</Button>}
          </section>}
          {editable && pendingChange?.kind === 'rollback' && pendingChange.version !== view.version && (
            <div className="policy-confirm" role="group" aria-label={`Confirm roll back to version ${pendingChange.version}`}>
                        <p><strong>Make version {pendingChange.version} active again?</strong> Approvals given under version {view.version} must be repeated.</p>
                        <div className="agent-prompt-actions">
                          <Button variant="primary" autoFocus onClick={() => void rollback(pendingChange.version)} disabled={busy}><RotateCcw aria-hidden="true" />Confirm roll back</Button>
                          <Button variant="ghost" onClick={() => setPendingChange(null)} disabled={busy}>Cancel</Button>
                        </div>
                      </div>
          )}
          {history.length === 0 ? <p className="card-copy">No versions recorded yet.</p> : (
            <ol className="policy-history">
              {history.map((entry) => {
                const firstForVersion = !seen.has(entry.version);
                seen.add(entry.version);
                const canRollBack = editable && firstForVersion && entry.version !== view.version;
                const confirmingRollBack = pendingChange?.kind === 'rollback' && pendingChange.version === entry.version;
                return (
                  <li key={entry.sequence}>
                    <div>
                      <strong>{OPERATION_LABEL[entry.operation] ?? entry.operation} <code>{entry.version}</code></strong>
                      <span><time dateTime={entry.timestamp}>{formatTime(entry.timestamp)}</time> · {entry.requestedBy ? `requested by ${entry.requestedBy}` : 'no requester recorded'} · via {callerLabel(entry.caller)}</span>
                    </div>
                    <Button disabled={busy} onClick={() => void inspect(entry.version)}
                      aria-label={`View version ${entry.version}, event ${entry.sequence}`}>View version</Button>
                    {canRollBack && !confirmingRollBack && (
                      <Button onClick={() => { resetInspection(); setPendingChange({ kind: 'rollback', version: entry.version }); }} disabled={busy} aria-label={`Roll back to version ${entry.version}`}>
                        <RotateCcw aria-hidden="true" />Roll back
                      </Button>
                    )}
                  </li>
                );
              })}
            </ol>
          )}
        </Surface>
      )}
    </div>
  );
}
