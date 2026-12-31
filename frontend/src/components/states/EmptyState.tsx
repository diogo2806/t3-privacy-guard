import { ShieldAlert } from 'lucide-react';

export function EmptyState({ analyst = false }: { analyst?: boolean }) {
  return (
    <section className="empty-state" aria-labelledby="empty-state-title">
      <ShieldAlert aria-hidden="true" />
      <h2 id="empty-state-title">No incident open</h2>
      <p>Open an active incident from the workspace.{analyst && ' Use New incident to record a case without AI, or review a synthetic scenario.'}</p>
    </section>
  );
}
