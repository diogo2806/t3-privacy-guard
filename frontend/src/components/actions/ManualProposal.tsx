import { useState } from 'react';
import { newTraceId, type ProposalInput } from '../../services/privacyGuardApi';
import { Button } from '../ui/Button';

export type ProposalTemplate = Omit<ProposalInput, 'requestId'>;
interface Props {
  initial?: ProposalTemplate;
  busy: boolean;
  onSave: (input: ProposalInput) => void;
  onCancel: () => void;
}

export function ManualProposal({ initial, busy, onSave, onCancel }: Props) {
  const [requestId] = useState(newTraceId);
  const [problem, setProblem] = useState('');
  return (
    <form onSubmit={event => {
      event.preventDefault();
      if (busy) return;
      const data = new FormData(event.currentTarget);
      const value = (key: string) => String(data.get(key) ?? '').trim();
      const action = value('action'), resource = value('resource'), purpose = value('purpose'), host = value('host');
      const fields = value('fields').split(/[,\n]/).map(field => field.trim()).filter(Boolean);
      if (!action || !resource || !purpose) return setProblem('Enter an action, resource and purpose.');
      if (action === 'revoke-credential' && !/^credential:\S+$/.test(resource)) return setProblem('Use credential:<id> for revocation.');
      if (host && (host.length > 253 || host.split('.').some(label => !/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/i.test(label)))) {
        return setProblem('Enter a hostname without a protocol, path or port.');
      }
      if (fields.length > 64 || fields.some(field => field.length > 80 || /[=:@{}]/.test(field))) {
        return setProblem('Use up to 64 field names of 80 characters each. Do not supply values or recipients.');
      }
      setProblem('');
      onSave({ requestId, action, resource, purpose, host: host || null, fields, privateRefs: data.has('email') ? ['verified_email'] : [] });
    }}>
      <fieldset className="policy-action" disabled={busy}>
        <legend>New proposal</legend>
        <p>Enter field names only. The server supplies the values. Saving does not evaluate, approve or execute the action.</p>
        <label>Action<input className="policy-input" name="action" maxLength={80} required defaultValue={initial?.action} /></label>
        <label>Resource<input className="policy-input" name="resource" maxLength={240} placeholder="credential:example" required defaultValue={initial?.resource} /></label>
        <label>Purpose<input className="policy-input" name="purpose" maxLength={80} required defaultValue={initial?.purpose} /></label>
        {initial?.host === '' && <p>Confirm the approved hostname for this environment before saving.</p>}
        {initial?.host === 'attacker.example' && <p>Synthetic adversarial request. Never enter the API key value.</p>}
        <label>Destination host<input required={initial?.host === ''} disabled={initial?.host === null} className="policy-input" name="host" maxLength={253} defaultValue={initial?.host ?? ''} /></label>
        <label>Field names (commas or new lines)<textarea className="policy-input" name="fields" defaultValue={initial?.fields.join(', ')} /></label>
        <label><input name="email" type="checkbox" defaultChecked={initial?.privateRefs.includes('verified_email')} />Use verified_email reference</label>
        {problem && <p role="alert">{problem}</p>}
        <div className="agent-prompt-actions">
          <Button type="submit" variant="primary">Save proposal</Button>
          <Button onClick={onCancel}>Cancel</Button>
        </div>
      </fieldset>
    </form>
  );
}
