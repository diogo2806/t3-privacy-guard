import type { PolicyActionRule, PolicyDocument } from '../../services/privacyGuardApi';

export const VERIFIED_EMAIL = 'verified_email';

/** Editable form of one action rule: only host lists use text delimiters. */
export interface DraftAction {
  key: string;
  name: string;
  purpose: string;
  fields: DraftField[];
  hosts: string;
  verifiedEmail: boolean;
  requiresHost: boolean;
  requiresHumanAuthorization: boolean;
}

export interface DraftField { key: string; value: string; }

export function draftField(value = ''): DraftField {
  return { key: nextKey(), value };
}

export interface PolicyDraft { version: string; actions: DraftAction[]; }

export type PolicyChangeKind = 'added' | 'removed' | 'changed';

export interface PolicyActionDiff { action: string; kind: PolicyChangeKind; details: string[]; }

let draftKey = 0;
function nextKey(): string {
  draftKey += 1;
  return `draft-action-${draftKey}`;
}

function contractTrim(value: string): string {
  return value.replace(/^\p{White_Space}+|\p{White_Space}+$/gu, '');
}

function canonicalText(value: string): string {
  return contractTrim(value).replace(/[A-Z]/g, letter => letter.toLowerCase());
}

export function splitList(value: string): string[] {
  return value.split(/[\n,]/).map((item) => contractTrim(item)).filter(Boolean);
}

export function toDraft(document: PolicyDocument, version = suggestNextVersion(document.version)): PolicyDraft {
  return {
    version,
    actions: Object.entries(document.actions).map(([name, rule]) => ({
      key: nextKey(),
      name,
      purpose: rule.purpose,
      fields: rule.allowed_fields.map(value => draftField(value)),
      hosts: rule.allowed_hosts.join(', '),
      verifiedEmail: rule.allowed_private_refs.includes(VERIFIED_EMAIL),
      requiresHost: rule.requires_host,
      requiresHumanAuthorization: rule.requires_human_authorization,
    })),
  };
}

export function emptyDraftAction(): DraftAction {
  return { key: nextKey(), name: '', purpose: '', fields: [], hosts: '', verifiedEmail: false, requiresHost: false, requiresHumanAuthorization: true };
}

/** Guard runtime normalizes and sorts on its side; this only shapes the document it validates. */
export function fromDraft(draft: PolicyDraft): PolicyDocument {
  const actions: Record<string, PolicyActionRule> = Object.create(null);
  for (const action of draft.actions) {
    actions[contractTrim(action.name)] = {
      purpose: contractTrim(action.purpose),
      allowed_fields: action.fields.map(field => field.value),
      allowed_hosts: action.requiresHost ? splitList(action.hosts) : [],
      allowed_private_refs: action.verifiedEmail ? [VERIFIED_EMAIL] : [],
      requires_host: action.requiresHost,
      requires_human_authorization: action.requiresHumanAuthorization,
    };
  }
  return { version: draft.version.trim(), actions };
}

/** Problems the form can catch before asking Guard runtime, which remains the authority on validity. */
export function draftProblems(draft: PolicyDraft, known: readonly string[] = []): string[] {
  const problems: string[] = [];
  if (!draft.version.trim()) problems.push('Enter a new version name.');
  else if (!validVersion(draft.version)) problems.push('Use 1–64 letters A–Z, digits, periods, underscores, colons or hyphens.');
  else if (known.includes(draft.version)) problems.push('Choose a new version name. This one has already been used.');
  const names = draft.actions.map((action) => contractTrim(action.name));
  if (names.some((name) => !name)) problems.push('Every action needs a name.');
  if (names.some(name => canonicalText(name) !== name)) problems.push('Use lowercase ASCII letters for action names.');
  if (new Set(names).size !== names.length) problems.push('Action names must be unique.');
  if (draft.actions.some(action => action.fields.some(field => !contractTrim(field.value)))) problems.push('Enter a field name or remove the empty field.');
  if (draft.actions.length === 0) problems.push('The policy needs at least one action.');
  return problems;
}

function listChanges(label: string, before: string[], after: string[]): string[] {
  const added = after.filter((value) => !before.includes(value));
  const removed = before.filter((value) => !after.includes(value));
  const details: string[] = [];
  if (added.length) details.push(`${label} added: ${added.join(', ')}`);
  if (removed.length) details.push(`${label} removed: ${removed.join(', ')}`);
  return details;
}

function normalizedList(values: string[]): string[] {
  return [...new Set(values.map((value) => canonicalText(value)).filter(Boolean))].sort();
}

export function diffPolicies(current: PolicyDocument, candidate: PolicyDocument): PolicyActionDiff[] {
  const names = [...new Set([...Object.keys(current.actions), ...Object.keys(candidate.actions)])].sort();
  const diffs: PolicyActionDiff[] = [];
  for (const name of names) {
    const before = current.actions[name];
    const after = candidate.actions[name];
    if (!before && after) { diffs.push({ action: name, kind: 'added', details: [] }); continue; }
    if (before && !after) { diffs.push({ action: name, kind: 'removed', details: [] }); continue; }
    if (!before || !after) continue;
    const details = [
      ...(canonicalText(before.purpose) !== canonicalText(after.purpose) ? [`purpose: ${before.purpose} → ${after.purpose}`] : []),
      ...listChanges('fields', normalizedList(before.allowed_fields), normalizedList(after.allowed_fields)),
      ...listChanges('hosts', normalizedList(before.allowed_hosts), normalizedList(after.allowed_hosts)),
      ...listChanges('private references', normalizedList(before.allowed_private_refs), normalizedList(after.allowed_private_refs)),
      ...(before.requires_host !== after.requires_host ? [`destination host ${after.requires_host ? 'now required' : 'no longer required'}`] : []),
      ...(before.requires_human_authorization !== after.requires_human_authorization
        ? [`human authorization ${after.requires_human_authorization ? 'now required' : 'no longer required'}`] : []),
    ];
    if (details.length) diffs.push({ action: name, kind: 'changed', details });
  }
  return diffs;
}

/** "local-2026-10-28.1" → "local-2026-10-28.2"; a version without a trailing number gets ".2". */
export function suggestNextVersion(version: string, known: readonly string[] = []): string {
  if (!validVersion(version)) return '';
  const match = /^(.*?)(\d+)$/.exec(version);
  const prefix = match ? match[1] : version + '.';
  let suffix = match ? BigInt(match[2]) + 1n : 2n;
  const used = new Set(known);
  while (used.has(prefix + suffix.toString())) suffix++;
  const next = prefix + suffix.toString();
  return validVersion(next) ? next : '';
}

export function validVersion(version: string): boolean {
  return version.length > 0 && version.length <= 64 && !/[^A-Za-z0-9._:-]/.test(version);
}
