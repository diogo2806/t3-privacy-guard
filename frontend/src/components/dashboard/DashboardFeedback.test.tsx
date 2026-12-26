import '@testing-library/jest-dom/vitest';
import { render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it, vi } from 'vitest';
import { DashboardFeedback } from './DashboardFeedback';

describe('DashboardFeedback', () => {
  it('takes no room while there is nothing to report', () => {
    const { container } = render(<DashboardFeedback error={null} notice={null} onDismissError={vi.fn()} onDismissNotice={vi.fn()} />);
    expect(container).toBeEmptyDOMElement();
  });

  it('announces a failure as an alert and a result as a status, each dismissible on its own', async () => {
    const onDismissError = vi.fn();
    const onDismissNotice = vi.fn();
    const user = userEvent.setup();
    render(<DashboardFeedback error="The operation failed." notice="Human authorization recorded." onDismissError={onDismissError} onDismissNotice={onDismissNotice} />);

    expect(screen.getByRole('alert')).toHaveTextContent('The operation failed.');
    expect(screen.getByRole('status')).toHaveTextContent('Human authorization recorded.');

    await user.click(screen.getByRole('button', { name: 'Dismiss notice' }));
    expect(onDismissNotice).toHaveBeenCalledTimes(1);
    expect(onDismissError).not.toHaveBeenCalled();
    await user.click(screen.getByRole('button', { name: 'Dismiss error' }));
    expect(onDismissError).toHaveBeenCalledTimes(1);
  });

  it('does not print an internal identifier that a server error message carries', () => {
    const uuid = '3f2b8c1e-9a4d-4e7b-8c2f-1a2b3c4d5e6f';
    render(<DashboardFeedback error={`Action ${uuid} is not in a state that allows execution`} notice={null} onDismissError={vi.fn()} onDismissNotice={vi.fn()} />);

    expect(screen.getByRole('alert')).toHaveTextContent('Action an internal reference is not in a state that allows execution');
    expect(document.body.textContent).not.toContain(uuid);
  });
});
