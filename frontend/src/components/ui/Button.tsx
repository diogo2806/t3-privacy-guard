import type { ComponentProps } from 'react';

export type ButtonVariant = 'primary' | 'secondary' | 'ghost';

interface ButtonProps extends ComponentProps<'button'> {
  variant?: ButtonVariant;
}

export function Button({ variant = 'secondary', className = '', type = 'button', ...props }: ButtonProps) {
  return <button type={type} className={`button button-${variant} ${className}`.trim()} {...props} />;
}

export function IconButton({ className = '', type = 'button', ...props }: ComponentProps<'button'>) {
  return <button type={type} className={`icon-button ${className}`.trim()} {...props} />;
}
