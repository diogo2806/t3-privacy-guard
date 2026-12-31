import { Button } from '../ui/Button';
import { draftField, type DraftField } from './policyDraft';

interface Props {
  action: string;
  fields: DraftField[];
  editable: boolean;
  onChange: (fields: DraftField[]) => void;
}

export function PolicyFields({ action, fields, editable, onChange }: Props) {
  return (
    <div role="group" aria-label={`Allowed fields for ${action}`}>
      <strong>Allowed fields</strong>
      {fields.map((field, index) => (
        <div key={field.key}>
          <label>Field {index + 1} for {action}
            <textarea className="policy-input" rows={2} value={field.value}
              onChange={event => onChange(fields.map(item => item.key === field.key ? { ...item, value: event.target.value } : item))} />
          </label>
          {editable && <Button variant="ghost" aria-label={`Remove field ${index + 1} for ${action}`}
            onClick={() => onChange(fields.filter(item => item.key !== field.key))}>Remove field</Button>}
        </div>
      ))}
      {editable && <Button aria-label={`Add field for ${action}`} onClick={() => onChange([...fields, draftField()])}>Add field</Button>}
    </div>
  );
}
