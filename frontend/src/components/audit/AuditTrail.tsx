import { useCallback, useEffect, useRef, useState } from 'react';
import { FileClock, Network, RefreshCw } from 'lucide-react';
import { PrivacyGuardApiError, privacyGuardApi, type AuditEvent, type AuditEvidence, type AuditReconciliationStatus, type LocalAuditEvidence } from '../../services/privacyGuardApi';
import { HashValue } from '../ui/ExpandableValue';
import { callerLabel, withoutMachineIdentifiers } from '../../shared/identifiers';
import { Button } from '../ui/Button';
import { SectionHeader } from '../ui/SectionHeader';
import { Surface } from '../ui/Surface';
import { AuditIntegrityStatus } from './AuditIntegrityStatus';

interface Props {
  /** Incident on screen. The evidence belongs to it and is discarded as soon as another incident is opened. */
  incidentId: string | null;
  /** Business events already loaded with the incident; shown until the reconciled evidence arrives. */
  events: AuditEvent[];
  onSessionExpired?: () => void;
}

function statusLabel(status: AuditReconciliationStatus, runtimeAvailable: boolean) {
  if (!runtimeAvailable && status === 'UNMATCHED') return 'Runtime unavailable';
  if (status === 'LOCAL_ONLY') return 'Local only';
  if (status === 'RUNTIME_ONLY') return 'Runtime only';
  if (status === 'MATCHED') return 'Matched';
  return 'Unmatched';
}

function statusClass(status: AuditReconciliationStatus, runtimeAvailable: boolean) {
  if (!runtimeAvailable && status === 'UNMATCHED') return 'audit-status-unavailable';
  return `audit-status-${status.toLowerCase().replace('_', '-')}`;
}

function eventTypeLabel(type: string): string {
  if (type === 'REMEDIATION_AUTHORIZED') return 'HUMAN AUTHORIZATION';
  return type.replaceAll('_', ' ');
}

function isLocalAuditEvidence(event: AuditEvent): event is LocalAuditEvidence {
  return 'status' in event;
}

export function AuditTrail({ incidentId, events, onSessionExpired }: Props) {
  const auditVersion = events.at(-1)?.id ?? '';
  const [snapshot, setEvidence] = useState<{ incidentId: string; auditVersion: string; beforeSeq?: number; result: AuditEvidence } | null>(null);
  const evidence = snapshot && snapshot.incidentId === incidentId && snapshot.auditVersion === auditVersion ? snapshot.result : null;
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  /** Identifies the newest request; an answer to an older one (another incident, an earlier refresh) is ignored. */
  const latestRequest = useRef(0);

  const refresh = useCallback(async (beforeSeq?: number) => {
    const request = ++latestRequest.current;
    if (!incidentId) { setEvidence(null); setError(null); setLoading(false); return; }
    setEvidence(null);
    setLoading(true); setError(null);
    try {
      const result = beforeSeq === undefined ? await privacyGuardApi.auditEvidence(incidentId)
        : await privacyGuardApi.auditEvidence(incidentId, 100, beforeSeq);
      if (latestRequest.current === request) setEvidence({ incidentId, auditVersion, beforeSeq, result });
    } catch (cause) {
      if (latestRequest.current !== request) return;
      if (cause instanceof PrivacyGuardApiError && cause.status === 401 && onSessionExpired) { onSessionExpired(); return; }
      setEvidence(null);
      setError((cause instanceof Error ? cause.message : 'Audit evidence could not be loaded.') + ' Local events remain visible. Integrity and runtime provenance are unconfirmed.');
    } finally {
      if (latestRequest.current === request) setLoading(false);
    }
  }, [incidentId, auditVersion, onSessionExpired]);

  useEffect(() => { void refresh(); }, [refresh]);
  useEffect(() => () => { latestRequest.current += 1; }, []);

  const runtimeAvailable = evidence?.provenance.runtimeAvailable ?? false;
  const localEvents = evidence?.localEvents ?? events;
  return (
    <Surface className="audit-card" aria-labelledby="audit-provenance-title">
      <SectionHeader
        eyebrow="Audit evidence"
        title="Local integrity + Guard runtime provenance"
        titleId="audit-provenance-title"
        icon={<FileClock aria-hidden="true" />}
        trailing={(
          <Button className="audit-refresh" onClick={() => void refresh()} disabled={loading || !incidentId}>
            <RefreshCw aria-hidden="true" /><span>{loading ? 'Refreshing…' : 'Refresh audit evidence'}</span>
          </Button>
        )}
      />
      <p className="card-copy">Local HMAC integrity and Guard runtime activity provenance are independent signals. A Guard runtime match still requires exact sequence, hash, contract, function and its canonical actor: Proposal Agent for evaluation, Protected Executor for execution and verification.</p>

      {error && <div className="audit-provenance-note audit-provenance-note-error" role="alert">{error}</div>}
      {loading && !evidence && <p className="empty-copy" role="status">Checking local integrity and runtime provenance. Stored business events remain visible below.</p>}

      {evidence && <>
        <AuditIntegrityStatus integrity={evidence.integrity} />
        <div className={`audit-provenance-note ${evidence.provenance.runtimeAvailable ? '' : 'audit-provenance-note-warning'}`} role={evidence.provenance.runtimeAvailable ? 'status' : 'alert'}>
          {evidence.provenance.message}
        </div>
        <p>Reconciliation for this page</p>
        <div className="audit-summary-grid" aria-label="Audit reconciliation summary">
          <div><span>Matched</span><strong>{evidence.provenance.matched}</strong></div>
          <div><span>Unmatched</span><strong>{evidence.provenance.unmatched}</strong></div>
          <div><span>Local only</span><strong>{evidence.provenance.localOnly}</strong></div>
          <div><span>Runtime only</span><strong>{evidence.provenance.runtimeOnly}</strong></div>
        </div>
      </>}

      <section className="audit-source" aria-labelledby="local-audit-title">
        <div className="audit-source-heading"><FileClock aria-hidden="true" /><div><h3 id="local-audit-title">Sanitized business audit</h3><p>Application events persisted by the incident workflow. Integrity is reported separately above.</p></div></div>
        {localEvents.length === 0 ? <p className="empty-copy">No business audit events yet.</p> : (
          <ol className="audit-list">
            {localEvents.map((event) => {
              const reconciled = isLocalAuditEvidence(event) ? event : null;
              return <li key={event.id}>
                <span className="audit-dot" />
                <div className="audit-event-body">
                  <div className="audit-event-title">
                    <strong>{eventTypeLabel(event.type)}</strong>
                    {reconciled && <span className={`audit-status ${statusClass(reconciled.status, runtimeAvailable)}`}>{statusLabel(reconciled.status, runtimeAvailable)}</span>}
                  </div>
                  <p>{withoutMachineIdentifiers(event.message)}</p>
                  {reconciled?.runtimeFunction && <small>Expected Guard runtime function: <code>{reconciled.runtimeFunction}</code>{reconciled.matchedSequence != null ? ` · sequence ${reconciled.matchedSequence}` : ''}</small>}
                  <time dateTime={event.createdAt}>{new Date(event.createdAt).toLocaleString()}</time>
                </div>
              </li>;
            })}
          </ol>
        )}
      </section>

      <section className="audit-source" aria-labelledby="runtime-activity-title">
        <div className="audit-source-heading"><Network aria-hidden="true" /><div><h3 id="runtime-activity-title">Guard runtime Activity Log</h3><p>Independent sanitized entries from the hash-chained runtime activity log for this incident window, canonical contract and function-specific actor boundary.</p></div></div>
        {!evidence ? <p className="empty-copy">Runtime provenance has not been loaded yet.</p> : !evidence.provenance.runtimeAvailable ? <p className="empty-copy">Runtime provenance was not verified. This does not change the separately reported local integrity state.</p> : evidence.runtimeEvents.length === 0 ? (
          <p className="empty-copy">No relevant Guard runtime operations were observed in this bounded incident window.</p>
        ) : (
          <ol className="audit-list audit-list-network">
            {evidence.runtimeEvents.map((event) => <li key={event.sequence}>
              <span className="audit-dot audit-dot-network" />
              <div className="audit-event-body">
                <div className="audit-event-title"><strong>{event.function}</strong><span className={`audit-status ${statusClass(event.status, true)}`}>{statusLabel(event.status, true)}</span></div>
                <p>Sequence {event.sequence} · {event.outcome}</p>
                <small>Actor: {callerLabel(event.actorDid)}</small>
                <div>Entry hash <HashValue hash={event.hash} fallback="not recorded" /></div>
                <time dateTime={event.timestamp}>{new Date(event.timestamp).toLocaleString()}</time>
              </div>
            </li>)}
          </ol>
        )}
        {evidence?.provenance.runtimeAvailable && (!evidence.provenance.runtimeComplete || snapshot?.beforeSeq != null) &&
          <p className="audit-window-note">Partial activity window. An unmatched event may be on another page.</p>}
        {evidence?.nextSequence != null && evidence.nextSequence > 0 && Number.isSafeInteger(evidence.nextSequence)
          && (snapshot?.beforeSeq == null || evidence.nextSequence < snapshot.beforeSeq) &&
          <Button disabled={loading} onClick={() => void refresh(evidence.nextSequence ?? undefined)}>Older activity</Button>}
        {evidence && snapshot?.beforeSeq != null && <Button disabled={loading} onClick={() => void refresh()}>Latest activity</Button>}
      </section>
    </Surface>
  );
}
