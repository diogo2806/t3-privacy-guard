import { ShieldAlert } from 'lucide-react';

export function EmptyState() {
  return (
    <section className="empty-state" aria-labelledby="empty-state-title">
      <ShieldAlert aria-hidden="true" />
      <h2 id="empty-state-title">No incident open</h2>
      <p>Open an active incident from the workspace, or choose a scenario, review or edit its synthetic prompt, then use Analyze with agent. Scenario selection alone never calls an API, authorizes an action or predicts the Guard runtime policy decision.</p>
    </section>
  );
}
