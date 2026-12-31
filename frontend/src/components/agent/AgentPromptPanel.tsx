import { Bot, ListPlus, PlayCircle } from 'lucide-react';
import { Button } from '../ui/Button';
import { InlineNotice } from '../ui/InlineNotice';
import { SectionHeader } from '../ui/SectionHeader';
import { Surface } from '../ui/Surface';

interface Props {
  busy: boolean;
  prompt: string;
  /** Refusal from the prompt guard, shown next to the prompt it refers to. */
  privacyError?: string | null;
  /** False when the signed-in role cannot ask the agent for proposals (only ANALYST can). */
  providerEnabled?: boolean;
  canAnalyze?: boolean;
  /** True when the text no longer equals the selected scenario's prompt. */
  editedFromScenario?: boolean;
  /** Title of the incident open on screen, when there is one to receive a new proposal. */
  openIncidentTitle?: string | null;
  onPromptChange: (prompt: string) => void;
  /** Creates a new incident from the prompt. */
  onAnalyze: (prompt: string) => void;
  /** Adds a proposal to the open incident instead of creating another one. */
  onAnalyzeInOpenIncident?: (prompt: string) => void;
}

export function AgentPromptPanel({ busy, prompt, privacyError, providerEnabled, canAnalyze = true, editedFromScenario = false, openIncidentTitle = null, onPromptChange, onAnalyze, onAnalyzeInOpenIncident }: Props) {
  const disabled = busy || !canAnalyze || providerEnabled !== true || !prompt.trim();
  const describedBy = [privacyError ? 'agent-prompt-privacy-error' : '', editedFromScenario ? 'agent-prompt-edited-note' : ''].filter(Boolean).join(' ') || undefined;
  return (
    <Surface className="agent-prompt-card" aria-labelledby="agent-prompt-title">
      <SectionHeader eyebrow="Untrusted agent input" title="Analyze a proposed action" titleId="agent-prompt-title" icon={<Bot aria-hidden="true" />} />
      <p className="card-copy">The scenario prepares synthetic input only. The model can propose an action; Guard runtime independently decides whether that proposal may continue.</p>
      <p className="card-copy">Name the resource as <code>credential:&lt;id&gt;</code>, <code>account:&lt;id&gt;</code> or <code>incident:&lt;id&gt;</code>. The server reads the credential or account id from it and takes every other value from the stored incident; a revocation without <code>credential:&lt;id&gt;</code> is refused.</p>
      <details className="technical-disclosure">
        <summary>Prompt privacy guidance</summary>
        <p className="card-copy"><strong>Do not paste private values or secrets.</strong> High-confidence sensitive literals are blocked before a remote AI provider, but free text is not a complete PII scanner. Use approved logical references such as “verified email”.</p>
      </details>
      <label className="agent-prompt-label" htmlFor="agent-prompt">Prompt</label>
      <textarea id="agent-prompt" className="agent-prompt-input" rows={5} maxLength={4000} value={prompt} onChange={(event) => onPromptChange(event.target.value)} disabled={busy} aria-invalid={privacyError ? true : undefined} aria-describedby={describedBy} />
      {editedFromScenario && <p id="agent-prompt-edited-note" className="agent-prompt-note">This prompt was edited, so its result will not be labeled with the selected scenario's business context.</p>}
      {privacyError && <div id="agent-prompt-privacy-error" className="feedback feedback-error agent-prompt-error" role="alert">{privacyError}</div>}
      {canAnalyze && providerEnabled === false && <InlineNotice>AI provider disabled. Use New incident or New proposal to continue manually.</InlineNotice>}
      {canAnalyze && providerEnabled === undefined && <InlineNotice>AI provider status unknown. Refresh System readiness details or continue manually.</InlineNotice>}
      {!canAnalyze && <InlineNotice>Your role can review incidents, but only an ANALYST can ask the agent for a proposal.</InlineNotice>}
      <div className="agent-prompt-actions">
        <Button variant="primary" onClick={() => onAnalyze(prompt)} disabled={disabled}><PlayCircle aria-hidden="true" />Analyze with agent</Button>
        {openIncidentTitle && onAnalyzeInOpenIncident && (
          <Button onClick={() => onAnalyzeInOpenIncident(prompt)} disabled={disabled}><ListPlus aria-hidden="true" />Add proposal to open incident</Button>
        )}
      </div>
      <p className="agent-prompt-note">
        <strong>Analyze with agent</strong> creates a new incident from this prompt.
        {openIncidentTitle && onAnalyzeInOpenIncident && <> <strong>Add proposal to open incident</strong> asks the agent for a proposal inside “{openIncidentTitle}” instead.</>}
      </p>
    </Surface>
  );
}
