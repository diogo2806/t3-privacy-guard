import type { ComponentPropsWithoutRef } from 'react';

export function Surface({ className = '', ...props }: ComponentPropsWithoutRef<'section'>) {
  return <section className={`card ${className}`.trim()} {...props} />;
}
