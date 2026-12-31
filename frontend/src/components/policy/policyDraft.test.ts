import { describe, expect, it } from 'vitest';
import type { PolicyDocument } from '../../services/privacyGuardApi';
import { draftField, diffPolicies, draftProblems, emptyDraftAction, fromDraft, splitList, suggestNextVersion, toDraft } from './policyDraft';

const POLICY: PolicyDocument = {
  version: 'local-2026-10-28.1',
  actions: {
    'notify-security': {
      purpose: 'incident-notification', allowed_fields: ['incident_id', 'severity'], allowed_hosts: ['app'],
      allowed_private_refs: ['verified_email'], requires_host: true, requires_human_authorization: true,
    },
    'create-incident': {
      purpose: 'incident-recording', allowed_fields: ['incident_id'], allowed_hosts: [], allowed_private_refs: [],
      requires_host: false, requires_human_authorization: false,
    },
  },
};

describe('policyDraft', () => {
  it('preserves literal commas and line breaks in a single field', () => {
    const draft = toDraft(POLICY);
    draft.actions[0].fields = [draftField('a,b\nc')];
    const value = fromDraft(draft);
    expect(fromDraft(toDraft(value)).actions['notify-security'].allowed_fields).toEqual(['a,b\nc']);
  });

  it('round-trips a policy through the editable draft with the next version suggested', () => {
    const draft = toDraft(POLICY);

    expect(draft.version).toBe('local-2026-10-28.2');
    expect(fromDraft({ ...draft, version: POLICY.version })).toEqual(POLICY);
  });

  it('splits lists on commas and new lines and drops hosts when no destination is used', () => {
    expect(splitList(' incident_id,\nseverity , ,summary ')).toEqual(['incident_id', 'severity', 'summary']);
    const draft = toDraft(POLICY);
    draft.actions[0] = { ...draft.actions[0], requiresHost: false };

    expect(fromDraft(draft).actions['notify-security'].allowed_hosts).toEqual([]);
  });

  it('describes field, host, reference and flag changes per action', () => {
    const draft = toDraft(POLICY);
    draft.actions[0] = { ...draft.actions[0], fields: [draftField('incident_id'), draftField('summary')], hosts: 'app, security.example', verifiedEmail: false, requiresHumanAuthorization: false };
    draft.actions = draft.actions.filter((action) => action.name !== 'create-incident');
    draft.actions.push({ ...emptyDraftAction(), name: 'isolate-account', purpose: 'incident-remediation' });

    expect(diffPolicies(POLICY, fromDraft(draft))).toEqual([
      { action: 'create-incident', kind: 'removed', details: [] },
      { action: 'isolate-account', kind: 'added', details: [] },
      {
        action: 'notify-security',
        kind: 'changed',
        details: [
          'fields added: summary',
          'fields removed: severity',
          'hosts added: security.example',
          'private references removed: verified_email',
          'human authorization no longer required',
        ],
      },
    ]);
  });

  it('ignores case and order differences that Guard runtime normalizes away', () => {
    const draft = toDraft(POLICY);
    draft.actions[0] = { ...draft.actions[0], fields: [draftField('SEVERITY'), draftField('incident_id')] };

    expect(diffPolicies(POLICY, fromDraft(draft))).toEqual([]);
  });

  it('preserves non-ASCII case and follows Unicode White_Space', () => {
    const draft = toDraft(POLICY);
    draft.actions[0].purpose = '\u0085INCIDENT-NOTIFICATION\u00a0';
    expect(diffPolicies(POLICY, fromDraft(draft))).toEqual([]);
    draft.actions[0].purpose = 'É';
    const first = fromDraft(draft);
    draft.actions[0].purpose = 'é';
    expect(diffPolicies(first, fromDraft(draft))).toHaveLength(1);
  });

  it('flags drafts the runtime would reject for obvious reasons', () => {
    const draft = toDraft(POLICY);
    expect(draftProblems(draft)).toEqual([]);
    expect(draftProblems({ version: ' ', actions: [] })).toEqual(['Enter a new version name.', 'The policy needs at least one action.']);
    expect(draftProblems({ ...draft, actions: [...draft.actions, { ...draft.actions[0], key: 'copy' }] })).toContain('Action names must be unique.');
  });

  it('suggests the next version from a trailing number', () => {
    expect(suggestNextVersion('local-2026-10-28.1')).toBe('local-2026-10-28.2');
    expect(suggestNextVersion('v9007199254740992')).toBe('v9007199254740993');
    expect(suggestNextVersion('v1', ['v2', 'v3'])).toBe('v4');
    expect(suggestNextVersion('a'.repeat(64))).toBe('');
    expect(draftProblems(toDraft(POLICY, 'v1'), ['v1'])).toHaveLength(1);
    expect(suggestNextVersion('v9')).toBe('v10');
    expect(suggestNextVersion('release')).toBe('release.2');
  });
});
