import type { ReactNode } from 'react';
import { ListChecks, ExternalLink, FileText } from 'lucide-react';
import type { ActionProposal } from '../../services/privacyGuardApi';
import { readableReference, withoutMachineIdentifiers } from '../../shared/identifiers';
import { SectionHeader } from '../ui/SectionHeader';
import { Surface } from '../ui/Surface';

interface Props { children?: ReactNode; actions: ActionProposal[]; selectedActionId: string | null; onSelect: (action: ActionProposal) => void; }

export function ActionProposalPanel({ children, actions, selectedActionId, onSelect }: Props) {
  return (
    <Surface aria-labelledby="action-proposals-title">
      <SectionHeader eyebrow="Proposals" title="Requested actions" titleId="action-proposals-title" icon={<ListChecks aria-hidden="true" />} />
      {children}
      {actions.length === 0 ? <p className="empty-copy">No proposals yet.</p> : (
        <ul className="action-list" aria-label="Proposals in this incident">
          {actions.map((action, index) => {
            const resource = readableReference(action.resource);
            const created = new Date(action.createdAt);
            const time = Number.isNaN(created.getTime()) ? 'Time unavailable' : created.toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'medium' });
            const selected = selectedActionId === action.id;
            return (
              <li key={action.id}>
                <button type="button" className={`action-row${selected ? ' action-row-selected' : ''}`} aria-pressed={selected} onClick={() => onSelect(action)}>
                  {/* The icon tells whether the proposal asks for outbound egress, whatever the destination is. */}
                  <span className="action-row-icon">{action.host ? <ExternalLink aria-hidden="true" /> : <FileText aria-hidden="true" />}</span>
                  <span className="action-row-main"><strong>{action.action}</strong><small>{action.host ?? 'No outbound host'}</small>
                    <small>{resource ? withoutMachineIdentifiers(resource) : 'Internal reference'}</small>
                    <small>Proposal {index + 1} of {actions.length} · <time dateTime={action.createdAt}>{time}</time></small>
                  </span>
                  <span className="action-row-status">{action.status}</span>
                </button>
              </li>
            );
          })}
        </ul>
      )}
    </Surface>
  );
}
