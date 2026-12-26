import type { ReactNode } from 'react';

export type SectionHeaderTone = 'default' | 'danger' | 'success';

interface SectionHeaderProps {
  eyebrow: string;
  title: ReactNode;
  titleId?: string;
  icon?: ReactNode;
  /** Badge or control aligned to the end of the heading row. */
  trailing?: ReactNode;
  tone?: SectionHeaderTone;
}

export function SectionHeader({ eyebrow, title, titleId, icon, trailing, tone = 'default' }: SectionHeaderProps) {
  const iconClasses = ['section-icon', tone !== 'default' ? `section-icon-${tone}` : ''].filter(Boolean).join(' ');
  // The heading grid reserves a third column only when something is placed there.
  const classes = trailing ? 'card-heading' : 'card-heading compact';
  return (
    <div className={classes}>
      {icon && <div className={iconClasses}>{icon}</div>}
      <div><p className="eyebrow">{eyebrow}</p><h2 id={titleId}>{title}</h2></div>
      {trailing}
    </div>
  );
}
