import { useState } from 'react';
import { abbreviateHash } from '../../shared/identifiers';

interface Props { label: string; preview: string; value: string; }

export function ExpandableValue({ label, preview, value }: Props) {
  const [expanded, setExpanded] = useState(false);
  return (
    <details className="technical-disclosure expandable-value" onToggle={event => setExpanded(event.currentTarget.open)}>
      <summary><code title={value}>{preview}</code> · {expanded ? 'Hide' : 'Show'} full {label}</summary>
      {expanded && <code>{value}</code>}
    </details>
  );
}

export function HashValue({ hash, fallback = 'Unavailable' }: { hash?: string | null; fallback?: string }) {
  const preview = abbreviateHash(hash);
  if (!preview || !hash) return <>{fallback}</>;
  return <ExpandableValue key={hash} label="hash" preview={preview} value={hash} />;
}
