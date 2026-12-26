import { AlertTriangle, Clock } from 'lucide-react';
import type { Incident } from '../../services/privacyGuardApi';
import { SectionHeader } from '../ui/SectionHeader';
import { StatusBadge, type StatusBadgeTone } from '../ui/StatusBadge';
import { Surface } from '../ui/Surface';

export function IncidentSummary({ incident }: { incident: Incident }) {
  const expiresAt = new Date(incident.expiresAt).toLocaleString();
  const severityTone = incident.severity.toLowerCase() as StatusBadgeTone;

  return (
    <Surface aria-labelledby="incident-summary-title">
      <SectionHeader eyebrow="Incident" title={incident.title} titleId="incident-summary-title" icon={<AlertTriangle aria-hidden="true" />} tone="danger" trailing={<StatusBadge tone={severityTone}>{incident.severity}</StatusBadge>} />
      <p className="card-copy">{incident.summary}</p>
      <dl className="detail-grid"><div><dt>Source</dt><dd>{incident.source}</dd></div><div><dt>Status</dt><dd>{incident.status}</dd></div><div><dt>Received at</dt><dd><time dateTime={incident.createdAt}>{new Date(incident.createdAt).toLocaleString()}</time></dd></div></dl>
      <div className="retention-panel" role="group" aria-label="Data retention">
        <div className="retention-heading">
          <div className="section-icon"><Clock aria-hidden="true" /></div>
          <div><p className="eyebrow">Data retention</p><strong>Expires automatically on <time dateTime={incident.expiresAt}>{expiresAt}</time></strong></div>
        </div>
        <p className="retention-copy">Sensitive values are rejected before local storage. Accepted text is normalized and minimized; it is not anonymous data.</p>
      </div>
    </Surface>
  );
}
