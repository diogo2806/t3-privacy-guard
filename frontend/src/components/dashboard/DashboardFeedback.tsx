import { X } from 'lucide-react';
import { withoutMachineIdentifiers } from '../../shared/identifiers';
import { IconButton } from '../ui/Button';

interface Props {
  error: string | null;
  notice: string | null;
  onDismissError: () => void;
  onDismissNotice: () => void;
}

/**
 * Result of the last operation. The dashboard is long and its actions sit far apart, so the region stays pinned to
 * the top of the viewport: the outcome is visible from wherever the action was triggered.
 */
export function DashboardFeedback({ error, notice, onDismissError, onDismissNotice }: Props) {
  if (!error && !notice) return null;
  return (
    <div className="feedback-region">
      {error && (
        <div className="feedback feedback-error feedback-dismissible" role="alert">
          {/* An error can carry text written by the server; internal identifiers in it are not shown. */}
          <span>{withoutMachineIdentifiers(error)}</span>
          <IconButton aria-label="Dismiss error" title="Dismiss error" onClick={onDismissError}><X aria-hidden="true" /></IconButton>
        </div>
      )}
      {notice && (
        <div className="feedback feedback-success feedback-dismissible" role="status">
          <span>{notice}</span>
          <IconButton aria-label="Dismiss notice" title="Dismiss notice" onClick={onDismissNotice}><X aria-hidden="true" /></IconButton>
        </div>
      )}
    </div>
  );
}
