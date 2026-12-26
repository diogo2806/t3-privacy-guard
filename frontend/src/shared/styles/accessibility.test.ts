// @vitest-environment node
// The stylesheets are read from disk; under jsdom Vite rewrites new URL(..., import.meta.url) to an http asset URL.
import { readdirSync, readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';

const stylesDirectory = new URL('./', import.meta.url);
const readStyle = (file: string) => readFileSync(new URL(file, stylesDirectory), 'utf8');
const styleFiles = readdirSync(stylesDirectory).filter((file) => file.endsWith('.css')).sort();
const tokensCss = readStyle('tokens.css');
const indexCss = readStyle('index.css');
/** tokens.css is where colors are defined; every other stylesheet must refer to them by name. */
const componentStyleFiles = styleFiles.filter((file) => file !== 'tokens.css' && file !== 'index.css');
const componentCss = componentStyleFiles.map(readStyle).join('\n');

function tokenHex(name: string): string {
  const match = tokensCss.match(new RegExp(`--${name}:\\s*(#[0-9a-fA-F]{6})`));
  if (!match) throw new Error(`Missing hexadecimal token --${name}`);
  return match[1];
}

function relativeLuminance(hex: string): number {
  const channels = [1, 3, 5].map((start) => Number.parseInt(hex.slice(start, start + 2), 16) / 255);
  const [red, green, blue] = channels.map((channel) => channel <= 0.04045 ? channel / 12.92 : ((channel + 0.055) / 1.055) ** 2.4);
  return 0.2126 * red + 0.7152 * green + 0.0722 * blue;
}

function contrastRatio(foreground: string, background: string): number {
  const foregroundLuminance = relativeLuminance(foreground);
  const backgroundLuminance = relativeLuminance(background);
  const lighter = Math.max(foregroundLuminance, backgroundLuminance);
  const darker = Math.min(foregroundLuminance, backgroundLuminance);
  return (lighter + 0.05) / (darker + 0.05);
}

describe('critical visual accessibility tokens', () => {
  it('keeps tertiary technical text at WCAG AA contrast on every opaque surface', () => {
    const foreground = tokenHex('text-tertiary');
    const surfaces = ['canvas', 'surface-1', 'surface-2', 'surface-raised', 'interactive-surface'];

    for (const surface of surfaces) {
      expect(contrastRatio(foreground, tokenHex(surface)), `${surface} contrast`).toBeGreaterThanOrEqual(4.5);
    }
  });

  it('renders audit timestamps and details in the tertiary text color', () => {
    expect(readStyle('dashboard.css')).toContain('.audit-list time, .audit-list small { display: block; color: var(--text-tertiary);');
  });

  it('imports every stylesheet of this directory exactly once', () => {
    const imported = [...indexCss.matchAll(/@import "\.\/([^"]+)";/g)].map((match) => match[1]).sort();
    expect(imported).toEqual(styleFiles.filter((file) => file !== 'index.css'));
  });

  it('keeps every component stylesheet free from ad hoc color literals', () => {
    expect(componentStyleFiles.length).toBeGreaterThanOrEqual(11);
    for (const file of componentStyleFiles) {
      const css = readStyle(file);
      expect(css, `${file} color function`).not.toMatch(/\b(?:rgba?|hsla?|hwb|lab|lch|oklab|oklch|color)\(/i);
      expect(css, `${file} hex literal`).not.toMatch(/#[0-9a-fA-F]{3,8}\b/);
    }
  });

  it('defines every token the stylesheets use, and uses every token it defines', () => {
    const defined = new Set([...tokensCss.matchAll(/(--[a-z0-9-]+)\s*:/g)].map((match) => match[1]));
    const used = new Set([...`${tokensCss}\n${componentCss}`.matchAll(/var\((--[a-z0-9-]+)/g)].map((match) => match[1]));

    expect([...used].filter((token) => !defined.has(token)), 'tokens used but never defined').toEqual([]);
    expect([...defined].filter((token) => !used.has(token)), 'tokens defined but never used').toEqual([]);
  });
});
