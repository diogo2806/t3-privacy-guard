import '@testing-library/jest-dom/vitest';
import { render, screen } from '@testing-library/react';
import { describe, expect, it } from 'vitest';
import type { Incident } from '../../services/privacyGuardApi';
import { IncidentSummary } from './IncidentSummary';

const incident: Incident = {
  id: 'incident-1',
  title: 'Synthetic incident',
  severity: 'HIGH',
  summary: 'Only minimized operational text is shown.',
  source: 'Approved integration: Security automation',
  status: 'OPEN',
  createdAt: '2026-09-12T12:00:00Z',
  expiresAt: '2026-09-19T12:00:00Z',
};

const severities = ['LOW', 'MEDIUM', 'HIGH', 'CRITICAL'] as const;

describe('IncidentSummary', () => {
  it('shows source and received time without exposing integration credentials', () => {
    render(<IncidentSummary incident={incident} />);

    expect(screen.getByText('Source')).toBeInTheDocument();
    expect(screen.getByText('Approved integration: Security automation')).toBeInTheDocument();
    expect(screen.getByText('Received at')).toBeInTheDocument();
    expect(screen.queryByText(/Bearer/i)).not.toBeInTheDocument();
  });

  it('shows when the incident expires, from the server date, without claiming anonymity', () => {
    render(<IncidentSummary incident={incident} />);

    const retention = screen.getByLabelText('Data retention');
    expect(screen.getByText(/Expires automatically on/i)).toBeInTheDocument();
    expect(retention.querySelector('time')).toHaveAttribute('dateTime', incident.expiresAt);
    expect(screen.getByText('Received at').nextElementSibling?.querySelector('time')).toHaveAttribute('dateTime', incident.createdAt);
    expect(screen.getByText(/Sensitive values are rejected before local storage/i)).toBeInTheDocument();
    expect(screen.getByText(/it is not anonymous data/i)).toBeInTheDocument();
  });

  it.each(severities)('uses the shared visual patterns for %s severity', (severity) => {
    const { container } = render(<IncidentSummary incident={{ ...incident, severity }} />);

    const badge = screen.getByText(severity, { selector: 'span' });
    expect(badge).toHaveClass('severity-badge', `severity-badge-${severity.toLowerCase()}`);
    expect(container.querySelector('.card-heading > .section-icon')).toBeInTheDocument();
  });
});
