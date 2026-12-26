import '@testing-library/jest-dom/vitest';
import { render, screen } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { AppErrorBoundary } from './AppErrorBoundary';

function Broken(): never {
  throw new Error('render defect with internal detail');
}

afterEach(() => vi.restoreAllMocks());

describe('AppErrorBoundary', () => {
  it('renders the application untouched while nothing fails', () => {
    render(<AppErrorBoundary><p>Dashboard content</p></AppErrorBoundary>);

    expect(screen.getByText('Dashboard content')).toBeInTheDocument();
    expect(screen.queryByRole('alert')).not.toBeInTheDocument();
  });

  it('replaces a blank page with an explanation and a way to reload, without quoting the error', () => {
    const consoleError = vi.spyOn(console, 'error').mockImplementation(() => undefined);
    render(<AppErrorBoundary><Broken /></AppErrorBoundary>);

    const alert = screen.getByRole('alert');
    expect(alert).toHaveTextContent('The dashboard stopped unexpectedly');
    expect(alert).toHaveTextContent(/Nothing was authorized, executed or verified by this failure/);
    expect(alert).not.toHaveTextContent('render defect with internal detail');
    expect(screen.getByRole('button', { name: 'Reload the dashboard' })).toBeInTheDocument();
    expect(screen.getAllByRole('main')).toHaveLength(1);
    expect(screen.getAllByRole('heading', { level: 1 })).toHaveLength(1);
    expect(consoleError).toHaveBeenCalled();
  });
});
