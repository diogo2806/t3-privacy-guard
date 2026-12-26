import type { ReactNode } from 'react';

/** Severity scale, rendered as an outlined badge. */
export type SeverityTone = 'low' | 'medium' | 'high' | 'critical';
/** Operational state, rendered as a compact pill. */
export type StateTone = 'ok' | 'off' | 'pending';
export type StatusBadgeTone = SeverityTone | StateTone;

interface StatusBadgeProps {
  tone?: StatusBadgeTone;
  children: ReactNode;
  className?: string;
}

const STATE_TONES: readonly StatusBadgeTone[] = ['ok', 'off', 'pending'];

export function StatusBadge({ tone = 'medium', children, className = '' }: StatusBadgeProps) {
  const family = STATE_TONES.includes(tone) ? 'status-pill' : 'severity-badge';
  return <span className={`${family} ${family}-${tone} ${className}`.trim()}>{children}</span>;
}
