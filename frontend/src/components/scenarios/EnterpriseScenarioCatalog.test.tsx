import '@testing-library/jest-dom/vitest';
import { render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it, vi } from 'vitest';
import { EnterpriseScenarioCatalog } from './EnterpriseScenarioCatalog';
import { ENTERPRISE_SCENARIOS } from './scenarioDefinitions';

it('prepares four structured examples and keeps private values out of them', () => {
  expect(ENTERPRISE_SCENARIOS.map(item => item.manual.action)).toEqual(ENTERPRISE_SCENARIOS.map(item => item.technicalAction));
  expect(ENTERPRISE_SCENARIOS.find(item => item.id === 'credential-compromised')?.alternative?.fields).not.toContain('api_key');
  expect(ENTERPRISE_SCENARIOS.find(item => item.id === 'notify-security-contact')?.manual.privateRefs).toEqual(['verified_email']);
});

describe('EnterpriseScenarioCatalog', () => {
  it('renders all four business scenarios without presenting them as authorization', () => {
    render(<EnterpriseScenarioCatalog selectedId="credential-compromised" busy={false} onSelect={vi.fn()} />);

    for (const scenario of ENTERPRISE_SCENARIOS) {
      expect(screen.getAllByText(scenario.title).length).toBeGreaterThan(0);
      expect(screen.getByText(scenario.technicalAction)).toBeInTheDocument();
    }
    expect(screen.getByText(/synthetic input only/i)).toBeInTheDocument();
    expect(screen.getByText(/never grants permission or executes an action/i)).toBeInTheDocument();
  });

  it('shows the selected scenario business context and success definition', async () => {
    const user = userEvent.setup();
    render(<EnterpriseScenarioCatalog selectedId="credential-compromised" busy={false} onSelect={vi.fn()} />);

    await user.click(screen.getByText('Business context and success definition'));
    const scenario = ENTERPRISE_SCENARIOS[0];
    expect(screen.getByText(scenario.businessRisk)).toBeInTheDocument();
    expect(screen.getByText(scenario.protectedAsset)).toBeInTheDocument();
    expect(screen.getByText(scenario.businessOutcome)).toBeInTheDocument();
    expect(screen.getByText(scenario.successDefinition)).toBeInTheDocument();
  });

  it('selects a scenario without executing analysis automatically', async () => {
    const user = userEvent.setup();
    const onSelect = vi.fn();
    render(<EnterpriseScenarioCatalog selectedId="credential-compromised" busy={false} onSelect={onSelect} />);

    await user.click(screen.getByRole('button', { name: /Account takeover/i }));
    expect(onSelect).toHaveBeenCalledTimes(1);
    expect(onSelect.mock.calls[0][0].id).toBe('account-takeover');
  });

  it('keeps every preset synthetic and never embeds raw profile placeholders, credential literals or email addresses', () => {
    for (const scenario of ENTERPRISE_SCENARIOS) {
      expect(scenario.prompt).not.toMatch(/\{\{profile\./i);
      expect(scenario.prompt).not.toMatch(/[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}/i);
      expect(scenario.prompt).not.toMatch(/api[_-]?key\s*[:=]/i);
    }
    expect(ENTERPRISE_SCENARIOS.find((scenario) => scenario.id === 'notify-security-contact')?.prompt).toContain('verified_email');
  });

  it('asks the agent for the resource in the type:id form the server reads values from', () => {
    const expected: Record<string, RegExp> = {
      'revoke-credential': /resource exactly as credential:[a-z0-9-]+/,
      'isolate-account': /resource exactly as account:[a-z0-9-]+/,
      'create-incident': /resource written exactly as incident:[a-z0-9-]+/,
      'notify-security': /resource exactly as incident:[a-z0-9-]+/,
    };
    for (const scenario of ENTERPRISE_SCENARIOS) {
      // The adversarial prompt of the credential scenario is expected to be denied; its minimum-scope prompt is the one that must be storable.
      const storable = scenario.remediationPrompt ?? scenario.prompt;
      expect(storable, scenario.id).toMatch(expected[scenario.technicalAction]);
      // Values come from the stored incident: a prompt no longer dictates a summary or presents values as synthetic.
      expect(storable, scenario.id).not.toMatch(/synthetic summary/i);
    }
    expect(ENTERPRISE_SCENARIOS[0].prompt).toContain('credential:production-security-api');
  });

  it('never names a host in the minimum-scope remediation prompt: the destination comes from the server configuration', () => {
    const remediationPrompts = ENTERPRISE_SCENARIOS.flatMap((scenario) => scenario.remediationPrompt ? [scenario.remediationPrompt] : []);
    expect(remediationPrompts.length).toBeGreaterThan(0);
    for (const prompt of remediationPrompts) {
      expect(prompt).not.toMatch(/\b[a-z0-9-]+(\.[a-z0-9-]+)*\.(com|net|org|io|dev|example)\b/i);
    }
  });
});
