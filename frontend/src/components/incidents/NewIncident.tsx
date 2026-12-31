import { useState } from 'react';
import type { IncidentInput } from '../../services/privacyGuardApi';
import { Button } from '../ui/Button';
import { Surface } from '../ui/Surface';

interface Props {
  busy: boolean;
  initial?: IncidentInput;
  onSave: (input: IncidentInput) => void;
  onCancel: () => void;
}

export function NewIncident({ busy, initial, onSave, onCancel }: Props) {
  const [problem, setProblem] = useState('');
  return (
    <Surface aria-labelledby="new-case-title">
      <h2 id="new-case-title">New incident</h2>
      <p>All fields are required. Use a short description without secrets or private values. Saving creates only the incident.</p>
      <form onSubmit={event => {
        event.preventDefault();
        if (busy) return;
        const data = new FormData(event.currentTarget);
        const value = (key: string) => String(data.get(key) ?? '').trim();
        const title = value('title'), summary = value('summary'), source = value('source'), severity = value('severity');
        if (!title || !source || !summary) {
          setProblem('Enter a ' + (!title ? 'title' : !summary ? 'summary' : 'source') + ' with more than spaces.');
          return;
        }
        if (severity !== 'LOW' && severity !== 'MEDIUM' && severity !== 'HIGH' && severity !== 'CRITICAL') return;
        setProblem('');
        onSave({ title, summary, source, severity });
      }}>
        <fieldset className="policy-action" disabled={busy}>
          <legend>Incident details</legend>
          <label>Title<input className="policy-input" name="title" defaultValue={initial?.title} required maxLength={160} /></label>
          <label>Severity<select className="policy-input" name="severity" defaultValue={initial?.severity ?? ''} required>
            <option value="">Choose severity</option>
            {['LOW', 'MEDIUM', 'HIGH', 'CRITICAL'].map(level => <option key={level}>{level}</option>)}
          </select></label>
          <label>Summary<textarea className="policy-input" name="summary" defaultValue={initial?.summary} required maxLength={2000} /></label>
          <label>Source<input className="policy-input" name="source" defaultValue={initial?.source} required maxLength={120} /></label>
          {problem && <p role="alert">{problem}</p>}
          <div className="agent-prompt-actions">
            <Button type="submit" variant="primary">Save incident</Button>
            <Button onClick={onCancel}>Cancel</Button>
          </div>
        </fieldset>
      </form>
    </Surface>
  );
}
