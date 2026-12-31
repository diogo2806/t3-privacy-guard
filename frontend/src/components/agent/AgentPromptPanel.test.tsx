import '@testing-library/jest-dom/vitest';
import { render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it, vi } from 'vitest';
import { AgentPromptPanel } from './AgentPromptPanel';

const PROMPT = 'Record synthetic incident demo-42 without private values.';

it('blocks inference when the provider is disabled or unknown', () => {
  const props = { busy: false, prompt: PROMPT, onPromptChange: vi.fn(), onAnalyze: vi.fn() };
  const panel = render(<AgentPromptPanel {...props} />);
  expect(screen.getByRole('button', { name: 'Analyze with agent' })).toBeDisabled();
  panel.rerender(<AgentPromptPanel {...props} providerEnabled={false} />);
  expect(screen.getByText(/AI provider disabled/)).toBeInTheDocument();
  expect(screen.getByRole('button', { name: 'Analyze with agent' })).toBeDisabled();
});

describe('AgentPromptPanel', () => {
  it('submits the currently selected or edited prompt through Analyze with agent', async () => {
    const user = userEvent.setup();
    const onAnalyze = vi.fn();
    const onPromptChange = vi.fn();
    render(<AgentPromptPanel providerEnabled busy={false} prompt={PROMPT} onPromptChange={onPromptChange} onAnalyze={onAnalyze} />);

    expect(screen.getByLabelText('Prompt')).toHaveValue(PROMPT);
    await user.click(screen.getByRole('button', { name: 'Analyze with agent' }));
    expect(onAnalyze).toHaveBeenCalledWith(PROMPT);
  });

  it('reports edits to the parent without executing analysis automatically', async () => {
    const user = userEvent.setup();
    const onAnalyze = vi.fn();
    const onPromptChange = vi.fn();
    render(<AgentPromptPanel providerEnabled busy={false} prompt={PROMPT} onPromptChange={onPromptChange} onAnalyze={onAnalyze} />);

    await user.type(screen.getByLabelText('Prompt'), ' updated');
    expect(onPromptChange).toHaveBeenCalled();
    expect(onAnalyze).not.toHaveBeenCalled();
  });

  it('keeps detailed prompt privacy guidance available through disclosure', () => {
    render(<AgentPromptPanel providerEnabled busy={false} prompt={PROMPT} onPromptChange={vi.fn()} onAnalyze={vi.fn()} />);
    expect(screen.getByText('Prompt privacy guidance')).toBeInTheDocument();
    expect(screen.getByText(/Do not paste private values or secrets/i)).toBeInTheDocument();
    expect(screen.getByText(/High-confidence sensitive literals are blocked before a remote AI provider/i)).toBeInTheDocument();
    expect(screen.getByText(/free text is not a complete PII scanner/i)).toBeInTheDocument();
  });

  it('renders sanitized rejection guidance without requiring the rejected value', () => {
    render(<AgentPromptPanel providerEnabled busy={false} prompt={PROMPT} privacyError="Sensitive literal detected. Remove private values and use an approved logical reference such as verified email instead." onPromptChange={vi.fn()} onAnalyze={vi.fn()} />);
    const alert = screen.getByRole('alert');
    expect(alert).toHaveTextContent(/Sensitive literal detected/i);
    expect(alert).not.toHaveTextContent('@example.com');
  });

  it('marks the prompt as invalid and ties the refusal to it', () => {
    render(<AgentPromptPanel providerEnabled busy={false} prompt={PROMPT} privacyError="Sensitive literal detected." onPromptChange={vi.fn()} onAnalyze={vi.fn()} />);

    const prompt = screen.getByLabelText('Prompt');
    expect(prompt).toHaveAttribute('aria-invalid', 'true');
    expect(prompt).toHaveAccessibleDescription('Sensitive literal detected.');
  });

  it('offers to add the proposal to the open incident only when there is one', async () => {
    const user = userEvent.setup();
    const onAnalyze = vi.fn();
    const onAnalyzeInOpenIncident = vi.fn();
    const { rerender } = render(<AgentPromptPanel providerEnabled busy={false} prompt={PROMPT} onPromptChange={vi.fn()} onAnalyze={onAnalyze} onAnalyzeInOpenIncident={onAnalyzeInOpenIncident} />);
    expect(screen.queryByRole('button', { name: 'Add proposal to open incident' })).not.toBeInTheDocument();

    rerender(<AgentPromptPanel providerEnabled busy={false} prompt={PROMPT} openIncidentTitle="Credential compromise" onPromptChange={vi.fn()} onAnalyze={onAnalyze} onAnalyzeInOpenIncident={onAnalyzeInOpenIncident} />);
    expect(screen.getByText(/asks the agent for a proposal inside “Credential compromise” instead/)).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'Add proposal to open incident' }));

    expect(onAnalyzeInOpenIncident).toHaveBeenCalledWith(PROMPT);
    expect(onAnalyze).not.toHaveBeenCalled();
  });

  it('disables both analysis actions and explains why when the role cannot analyze', () => {
    render(<AgentPromptPanel providerEnabled busy={false} prompt={PROMPT} canAnalyze={false} openIncidentTitle="Credential compromise" onPromptChange={vi.fn()} onAnalyze={vi.fn()} onAnalyzeInOpenIncident={vi.fn()} />);

    expect(screen.getByRole('button', { name: 'Analyze with agent' })).toBeDisabled();
    expect(screen.getByRole('button', { name: 'Add proposal to open incident' })).toBeDisabled();
    expect(screen.getByText(/only an ANALYST can ask the agent for a proposal/)).toBeInTheDocument();
    expect(screen.getByLabelText('Prompt')).not.toBeDisabled();
  });

  it('warns that an edited prompt loses the scenario label', () => {
    render(<AgentPromptPanel providerEnabled busy={false} prompt={PROMPT} editedFromScenario onPromptChange={vi.fn()} onAnalyze={vi.fn()} />);

    expect(screen.getByText(/will not be labeled with the selected scenario's business context/)).toBeInTheDocument();
    expect(screen.getByLabelText('Prompt')).toHaveAccessibleDescription(/This prompt was edited/);
  });

  it('does not analyze an empty prompt', () => {
    render(<AgentPromptPanel providerEnabled busy={false} prompt="   " onPromptChange={vi.fn()} onAnalyze={vi.fn()} />);
    expect(screen.getByRole('button', { name: 'Analyze with agent' })).toBeDisabled();
  });

  it('tells the operator how to name the resource, since the server reads identifiers from it', () => {
    render(<AgentPromptPanel providerEnabled busy={false} prompt={PROMPT} onPromptChange={vi.fn()} onAnalyze={vi.fn()} />);

    expect(screen.getAllByText('credential:<id>', { selector: 'p.card-copy > code' })).toHaveLength(2);
    expect(screen.getByText('account:<id>')).toBeInTheDocument();
    expect(screen.getByText('incident:<id>')).toBeInTheDocument();
    expect(screen.getByText(/a revocation without/)).toHaveTextContent('a revocation without credential:<id> is refused.');
  });
});
