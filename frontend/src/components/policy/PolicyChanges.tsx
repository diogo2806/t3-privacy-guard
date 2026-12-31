import type { PolicyActionDiff } from './policyDraft';

export function PolicyChanges({ changes }: { changes: PolicyActionDiff[] }) {
  return <>{changes.length === 0 ? <p className="card-copy">No rule changes yet.</p> : (
    <ul className="policy-diff">
      {changes.map((change) => (
        <li key={change.action} className={`policy-diff-${change.kind}`}>
          <strong>{change.action}</strong> {change.kind}
          {change.details.length > 0 && <ul>{change.details.map((detail) => <li key={detail}>{detail}</li>)}</ul>}
        </li>
      ))}
    </ul>
  )}</>;
}
