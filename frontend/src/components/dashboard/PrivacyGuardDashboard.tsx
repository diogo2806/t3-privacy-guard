import { useCallback, useEffect, useRef, useState } from 'react';
import {
  PrivacyGuardApiError,
  privacyGuardApi,
  type ActionProposal,
  type AgentAnalysis,
  type AuditEvent,
  type BusinessImpact,
  type BusinessImpactWindow,
  type ExecutionTraceEvent,
  type Incident,
  type IncidentInput,
  type ProposalInput,
  type IncidentWorkspace,
  type IncidentWorkspaceItem,
  type OperatorSession,
  type PolicyDecision,
  type RemediationExecution,
  type SystemStatus,
} from '../../services/privacyGuardApi';
import { NewIncident } from '../incidents/NewIncident';
import { Button } from '../ui/Button';
import { ManualProposal } from '../actions/ManualProposal';
import { ActionProposalPanel } from '../actions/ActionProposalPanel';
import { AgentPromptPanel } from '../agent/AgentPromptPanel';
import { AgentProposalPanel } from '../agent/AgentProposalPanel';
import { OperatorSessionGate } from '../auth/OperatorSessionGate';
import { AuditTrail } from '../audit/AuditTrail';
import { ExecutionTrace } from '../audit/ExecutionTrace';
import { BusinessOutcomeSummary } from '../business/BusinessOutcomeSummary';
import { ControlImpactSummary } from '../business/ControlImpactSummary';
import { ExecutiveDemoView } from '../demo/ExecutiveDemoView';
import { IncidentSummary } from '../incidents/IncidentSummary';
import { IncidentWorkspaceQueue } from '../incidents/IncidentWorkspaceQueue';
import { AppHeader } from '../layout/AppHeader';
import { DecisionPanel } from '../policy/DecisionPanel';
import { PolicyEditor } from '../policy/PolicyEditor';
import { refusalExplanation } from '../remediation/failureCodes';
import { RemediationPanel } from '../remediation/RemediationPanel';
import { executionBlock, hasProtectedExecutor, isExecutableDecision } from '../remediation/remediationRules';
import { EnterpriseScenarioCatalog } from '../scenarios/EnterpriseScenarioCatalog';
import { DEFAULT_ENTERPRISE_SCENARIO, ENTERPRISE_SCENARIOS, type EnterpriseScenarioDefinition } from '../scenarios/scenarioDefinitions';
import { EmptyState } from '../states/EmptyState';
import { SystemStatusBar } from '../status/SystemStatusBar';
import { NextRequiredAction } from '../trust/NextRequiredAction';
import { TrustFlowSummary } from '../trust/TrustFlowSummary';
import { DashboardFeedback } from './DashboardFeedback';
import { DashboardTabs, type DashboardView } from './DashboardTabs';

const SESSION_EXPIRED = 'Your operator session has expired. Sign in again to continue.';
/** How often the incident queue is re-read while the tab is visible and no operation is running. */
const WORKSPACE_REFRESH_MS = 30_000;
/** Problem title the backend uses when the prompt guard refuses a prompt before it reaches the model provider. */
const SENSITIVE_PROMPT_TITLE = 'Sensitive prompt rejected';

function describe(cause: unknown, fallback: string): string {
  return cause instanceof Error && cause.message ? cause.message : fallback;
}

function hasStatus(cause: unknown, status: number): boolean {
  return cause instanceof PrivacyGuardApiError && cause.status === status;
}

/** Which sign-in methods exist is a fact about the deployment; it outlives the session that reported it. */
function signedOut(previous: OperatorSession | null): OperatorSession {
  return { authenticated: false, ssoEnabled: previous?.ssoEnabled, localLoginEnabled: previous?.localLoginEnabled };
}

export function PrivacyGuardDashboard() {
  const [session, setSession] = useState<OperatorSession | null>(null);
  const [sessionLoading, setSessionLoading] = useState(true);
  const [sessionCheckError, setSessionCheckError] = useState<string | null>(null);
  const [authBusy, setAuthBusy] = useState(false);
  const [authError, setAuthError] = useState<string | null>(null);
  const [authRetryAfterSeconds, setAuthRetryAfterSeconds] = useState(0);

  const checkSession = useCallback(async () => {
    setSessionLoading(true); setSessionCheckError(null);
    try { setSession(await privacyGuardApi.session()); }
    catch (cause) { setSessionCheckError(describe(cause, 'The operator session could not be checked.')); }
    finally { setSessionLoading(false); }
  }, []);

  useEffect(() => { void checkSession(); }, [checkSession]);

  const login = async (credentials: { username: string; password: string }) => {
    setAuthBusy(true); setAuthError(null); setAuthRetryAfterSeconds(0);
    try { setSession(await privacyGuardApi.login(credentials)); }
    catch (cause) {
      // The signed-out session already on screen stays as it is: it carries the sign-in methods the server reported.
      if (hasStatus(cause, 429)) setAuthRetryAfterSeconds((cause as PrivacyGuardApiError).retryAfterSeconds ?? 5);
      else setAuthError(describe(cause, 'Unable to sign in.'));
    }
    finally { setAuthBusy(false); }
  };

  const logout = async () => {
    setAuthBusy(true); setAuthError(null); setAuthRetryAfterSeconds(0);
    try {
      await privacyGuardApi.logout();
      const current = await privacyGuardApi.session().catch(() => null);
      setSession((previous) => current ?? signedOut(previous));
    } catch (cause) {
      if (hasStatus(cause, 401) || hasStatus(cause, 403)) {
        // The session may already be gone, in which case there is nothing left to sign out of.
        const current = await privacyGuardApi.session().catch(() => null);
        if (current && !current.authenticated) { setSession(current); return; }
        if (!current && hasStatus(cause, 401)) { setSession((previous) => signedOut(previous)); return; }
      }
      setAuthError(`Sign out did not complete. ${describe(cause, 'Try again.')}`);
    }
    finally { setAuthBusy(false); }
  };

  const expireSession = useCallback(() => {
    setSession((previous) => signedOut(previous));
    setAuthRetryAfterSeconds(0);
    setAuthError(SESSION_EXPIRED);
  }, []);

  const gate = (
    <OperatorSessionGate
      session={session}
      loading={sessionLoading}
      busy={authBusy}
      error={authError}
      retryAfterSeconds={authRetryAfterSeconds}
      sessionCheckError={sessionCheckError}
      onRetrySessionCheck={() => void checkSession()}
      onLogin={login}
      onLogout={logout}
    />
  );

  return (
    <div className="app-shell">
      <AppHeader />
      {session?.authenticated
        ? <>{gate}<AuthenticatedDashboard session={session} onSessionExpired={expireSession} /></>
        : <main>{gate}</main>}
    </div>
  );
}

function analysisNotice(result: AgentAnalysis, addedToOpenIncident: boolean): string {
  const subject = addedToOpenIncident ? 'The agent added a new proposal to this incident' : 'The agent produced a proposal';
  const { action, decision } = result;
  if (decision.decision === 'DENY') return `${subject}, and Guard runtime policy blocked it before protected egress. No fallback action was created.`;
  const reason = executionBlock(action, decision);
  if (reason) return reason;
  if (isExecutableDecision(action, decision)) {
    return decision.decision === 'REDACT'
      ? `${subject}. Guard runtime minimized ${action.action} to an executable minimum; human authorization is still required before protected execution.`
      : `${subject}. Guard runtime allowed ${action.action}; human authorization is still required before protected execution. ALLOW is not authorization or execution.`;
  }
  if (decision.decision === 'REDACT') return `${subject}, and Guard runtime requires further data minimization before it can continue.`;
  if (!hasProtectedExecutor(action)) return `${subject}. Guard runtime allowed ${action.action}, but no protected executor exists for that action, so nothing can be authorized or executed.`;
  return `${subject}. Guard runtime allowed ${action.action}, but the result does not satisfy the minimum this protected action needs. Execution remains blocked.`;
}

function executionNotice(result: RemediationExecution): string {
  if (result.state === 'COMPLETED') return 'Independent read-back confirmed the state recorded by the endpoint. Remediation is COMPLETED.';
  if (result.state === 'PENDING_VERIFICATION') return 'The endpoint accepted the request. Completion is still pending independent verification.';
  if (result.state === 'UNVERIFIED') return 'The external outcome is unverified. No automatic re-execution will occur; use Verify external state when it is offered.';
  if (result.state === 'FAILED') return refusalExplanation(result.failureCode);
  return 'Execution has been claimed and is in progress. A retry will reconcile this claim instead of sending a second side effect.';
}

function AuthenticatedDashboard({ session, onSessionExpired }: { session: OperatorSession; onSessionExpired: () => void }) {
  const authorities = session.authorities ?? [];
  // Without reported authorities the browser cannot narrow anything; the server still enforces every role.
  const roleBoundaryKnown = authorities.length > 0;
  const canAnalyze = !roleBoundaryKnown || authorities.includes('ANALYST');
  const canReadPolicy = authorities.includes('POLICY_ADMIN') || authorities.includes('AUDITOR');

  const [preparedCase, setPreparedCase] = useState<EnterpriseScenarioDefinition | null>(null);
  const [preparedAction, setPreparedAction] = useState<{ scenario: EnterpriseScenarioDefinition; alternative: boolean } | null>(null);
  const [proposing, setProposing] = useState(false);
  const [creating, setCreating] = useState(false);
  const [policyOpened, setPolicyOpened] = useState(false);
  const [view, setView] = useState<DashboardView>('demo');
  const [systemStatus, setSystemStatus] = useState<SystemStatus | null>(null);
  const [selectedScenarioId, setSelectedScenarioId] = useState(DEFAULT_ENTERPRISE_SCENARIO.id);
  const [scenarioLinks, setScenarioLinks] = useState<Map<string, string>>(() => new Map());
  const linkKey = (item: ActionProposal) => JSON.stringify([item.incidentId, item.id]);
  const [prompt, setPrompt] = useState(DEFAULT_ENTERPRISE_SCENARIO.prompt);
  const [promptPrivacyError, setPromptPrivacyError] = useState<string | null>(null);
  const [incident, setIncident] = useState<Incident | null>(null);
  const [actions, setActions] = useState<ActionProposal[]>([]);
  const [selectedAction, setSelectedAction] = useState<ActionProposal | null>(null);
  const [decision, setDecision] = useState<PolicyDecision | null>(null);
  const [agentAnalysis, setAgentAnalysis] = useState<AgentAnalysis | null>(null);
  const [executionRead, setExecutionRead] = useState<'loading' | 'absent' | 'loaded' | 'error'>('loading');
  const lastExecution = useRef<RemediationExecution | null>(null);
  const [remediationExecution, setRemediationExecution] = useState<RemediationExecution | null>(null);
  const [executionTrace, setExecutionTrace] = useState<ExecutionTraceEvent[]>([]);
  const [history, setHistory] = useState<AuditEvent[]>([]);
  const [workspace, setWorkspace] = useState<IncidentWorkspace | null>(null);
  const [workspaceLoading, setWorkspaceLoading] = useState(false);
  const [workspaceError, setWorkspaceError] = useState<string | null>(null);
  const [selectedWorkspaceIncidentId, setSelectedWorkspaceIncidentId] = useState<string | null>(null);
  const [incidentDetailLoading, setIncidentDetailLoading] = useState(false);
  const [incidentDetailError, setIncidentDetailError] = useState<string | null>(null);
  const [businessImpact, setBusinessImpact] = useState<BusinessImpact | null>(null);
  const [businessImpactWindow, setBusinessImpactWindow] = useState<BusinessImpactWindow>('retained');
  const [businessImpactLoading, setBusinessImpactLoading] = useState(false);
  const [businessImpactError, setBusinessImpactError] = useState<string | null>(null);
  const providerEnabled = systemStatus?.aiProviderEnabled;
  const [statusLoading, setStatusLoading] = useState(false);
  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  /** Bumped whenever another incident or action becomes the one on screen; late responses for the old one are dropped. */
  const selectionGeneration = useRef(0);
  const workspaceRequest = useRef(0);
  const workspaceForegroundRequests = useRef(0);
  const impactRequest = useRef(0);
  const impactWindow = useRef<BusinessImpactWindow>('retained');
  const selectedIdRef = useRef(selectedWorkspaceIncidentId);
  selectedIdRef.current = selectedWorkspaceIncidentId;
  const busyRef = useRef(false);
  busyRef.current = busy;

  const selectedScenario = ENTERPRISE_SCENARIOS.find((scenario) => scenario.id === selectedScenarioId) ?? DEFAULT_ENTERPRISE_SCENARIO;
  const incidentScenarioId = selectedAction ? scenarioLinks.get(linkKey(selectedAction)) : undefined;
  const incidentScenario = incidentScenarioId ? (ENTERPRISE_SCENARIOS.find((scenario) => scenario.id === incidentScenarioId) ?? null) : null;
  // A scenario describes its own prompt only. Once the text is edited, the result is not labeled with that scenario.
  const promptMatchesScenario = prompt.trim() === selectedScenario.prompt.trim();
  const scenarioContext = incident ? incidentScenario : promptMatchesScenario ? selectedScenario : null;

  const isCurrentSelection = useCallback((generation?: number) => generation === undefined || selectionGeneration.current === generation, []);

  const handleError = useCallback((cause: unknown, fallback: string) => {
    if (hasStatus(cause, 401)) { onSessionExpired(); return; }
    setError(describe(cause, fallback));
  }, [onSessionExpired]);

  const clearIncidentRuntime = useCallback(() => {
    setProposing(false);
    setPreparedAction(null);
    setIncident(null);
    setActions([]);
    setSelectedAction(null);
    setDecision(null);
    setAgentAnalysis(null);
    setRemediationExecution(null); setExecutionRead('loading');
    setExecutionTrace([]);
    setHistory([]);
  }, []);

  const statusRequest = useRef(0);
  const refreshSystem = useCallback(async () => {
    const request = ++statusRequest.current;
    setSystemStatus(null);
    setStatusLoading(true);
    try {
      const current = await privacyGuardApi.systemStatus();
      if (request === statusRequest.current) setSystemStatus(current);
    } catch (cause) {
      if (request === statusRequest.current || hasStatus(cause, 401)) handleError(cause, 'Unable to load system status.');
    } finally {
      if (request === statusRequest.current) setStatusLoading(false);
    }
  }, [handleError]);

  const refreshWorkspace = useCallback(async ({ background = false }: { background?: boolean } = {}): Promise<IncidentWorkspace | null> => {
    const request = ++workspaceRequest.current;
    const generation = selectionGeneration.current;
    const selectedId = selectedIdRef.current;
    const duringMutation = busyRef.current;
    if (!background) {
      workspaceForegroundRequests.current += 1;
      setWorkspaceLoading(true); setWorkspaceError(null);
    }
    try {
      const result = await privacyGuardApi.incidentWorkspace();
      if (workspaceRequest.current !== request) return null;
      setWorkspace(result);
      setWorkspaceError(null);
      if (selectedId && selectedId === selectedIdRef.current && generation === selectionGeneration.current
          && !duringMutation && !busyRef.current && !result.incidents.some(item => item.id === selectedId)) {
        selectionGeneration.current++;
        clearIncidentRuntime();
        setSelectedWorkspaceIncidentId(null);
        setScenarioLinks(new Map());
        setIncidentDetailLoading(false);
        setIncidentDetailError(null);
        setError(null);
        setPromptPrivacyError(null);
        setNotice('This incident is no longer active. Select another incident.');
      }
      return result;
    } catch (cause) {
      if (hasStatus(cause, 401)) onSessionExpired();
      // A failed background refresh keeps the list on screen; its "Updated" time shows how old it is.
      else if (!background && workspaceRequest.current === request) setWorkspaceError(describe(cause, 'Incident workspace could not be loaded safely.'));
      return null;
    } finally {
      if (!background) {
        workspaceForegroundRequests.current -= 1;
        if (workspaceForegroundRequests.current === 0) setWorkspaceLoading(false);
      }
    }
  }, [clearIncidentRuntime, onSessionExpired]);

  const refreshBusinessImpact = useCallback(async () => {
    // The window comes from a ref so that a refresh started by an older render still asks for the window now selected.
    const request = ++impactRequest.current;
    setBusinessImpactLoading(true); setBusinessImpactError(null);
    try {
      const result = await privacyGuardApi.businessImpact(impactWindow.current);
      if (impactRequest.current === request) setBusinessImpact(result);
    } catch (cause) {
      if (impactRequest.current !== request) return;
      setBusinessImpact(null);
      if (hasStatus(cause, 401)) onSessionExpired();
      else setBusinessImpactError(describe(cause, 'Measured control impact could not be loaded safely.'));
    } finally {
      if (impactRequest.current === request) setBusinessImpactLoading(false);
    }
  }, [onSessionExpired]);

  const changeBusinessImpactWindow = (window: BusinessImpactWindow) => {
    impactWindow.current = window;
    setBusinessImpactWindow(window);
    void refreshBusinessImpact();
  };

  /**
   * Loads a part of the selected action that may legitimately not exist yet (404).
   * Any other failure is reported instead of being shown as "none".
   */
  const loadOptional = useCallback(async <T,>(label: string, load: () => Promise<T>, apply: (value: T | null) => void, generation?: number) => {
    try {
      const result = await load();
      if (isCurrentSelection(generation)) apply(result);
    } catch (cause) {
      if (hasStatus(cause, 401)) { onSessionExpired(); return; }
      if (!isCurrentSelection(generation)) return;
      apply(null);
      if (!hasStatus(cause, 404)) setError(`${label} could not be loaded. ${describe(cause, 'Try again.')}`);
    }
  }, [isCurrentSelection, onSessionExpired]);

  const readExecution = useCallback(async (current: Incident, action: ActionProposal, generation: number) => {
    setExecutionRead('loading');
    try {
      const result = await privacyGuardApi.getRemediation(current.id, action.id);
      if (!isCurrentSelection(generation)) return;
      if (result.incidentId !== current.id || result.actionId !== action.id ||
        !['EXECUTING', 'PENDING_VERIFICATION', 'COMPLETED', 'UNVERIFIED', 'FAILED'].includes(result.state)) {
        setExecutionRead('error');
        return;
      }
      lastExecution.current = result;
      setRemediationExecution(result);
      setExecutionRead('loaded');
    } catch (cause) {
      if (hasStatus(cause, 401)) { onSessionExpired(); return; }
      if (!isCurrentSelection(generation)) return;
      if (hasStatus(cause, 404)) {
        try {
          const active = await privacyGuardApi.listActions(current.id);
          if (!isCurrentSelection(generation)) return;
          if (active.some(item => item.id === action.id && item.incidentId === current.id) &&
              lastExecution.current?.actionId !== action.id && action.status !== 'REMEDIATED') {
            setRemediationExecution(null);
            setExecutionRead('absent');
            return;
          }
        } catch (check) {
          if (hasStatus(check, 401)) { onSessionExpired(); return; }
          if (!isCurrentSelection(generation)) return;
          if (hasStatus(check, 404)) {
            selectionGeneration.current++;
            clearIncidentRuntime();
            setIncidentDetailLoading(false);
            setSelectedWorkspaceIncidentId(null);
            setScenarioLinks(new Map());
            setNotice('This incident is no longer active.');
            await refreshWorkspace();
            return;
          }
        }
      }
      setExecutionRead('error');
    }
  }, [clearIncidentRuntime, isCurrentSelection, onSessionExpired, refreshWorkspace]);

  const loadActionState = useCallback(async (currentIncident: Incident, action: ActionProposal, generation?: number) => {
    const loadDecision = action.status === 'PENDING'
      // A pending proposal has not been evaluated, so there is no decision to ask for.
      ? Promise.resolve().then(() => { if (isCurrentSelection(generation)) setDecision(null); })
      : loadOptional('The policy decision', () => privacyGuardApi.getDecision(currentIncident.id, action.id), setDecision, generation);
    await Promise.all([
      loadDecision,
      readExecution(currentIncident, action, generation ?? selectionGeneration.current),
      loadOptional('The execution trace', () => privacyGuardApi.executionTrace(currentIncident.id, action.id), (events) => setExecutionTrace(events ?? []), generation),
    ]);
  }, [isCurrentSelection, loadOptional, readExecution]);

  const refreshIncident = useCallback(async (currentIncident: Incident, preferredActionId?: string, generation?: number) => {
    const [currentActions, currentHistory] = await Promise.all([privacyGuardApi.listActions(currentIncident.id), privacyGuardApi.history(currentIncident.id)]);
    if (!isCurrentSelection(generation)) return;
    setActions(currentActions); setHistory(currentHistory);
    const selected = currentActions.find((item) => item.id === preferredActionId) ?? currentActions.at(-1) ?? null;
    setSelectedAction(selected);
    if (selected) await loadActionState(currentIncident, selected, generation);
    else { setDecision(null); setRemediationExecution(null); setExecutionRead('loading'); setExecutionTrace([]); }
  }, [isCurrentSelection, loadActionState]);

  const removeWorkspaceIncident = useCallback((incidentId: string) => {
    setWorkspace((current) => {
      if (!current) return current;
      const incidents = current.incidents.filter((item) => item.id !== incidentId);
      return { ...current, incidents, attentionCount: incidents.filter((item) => item.requiresAttention).length };
    });
  }, []);

  const openWorkspaceIncident = useCallback(async (item: IncidentWorkspaceItem) => {
    const generation = selectionGeneration.current + 1;
    selectionGeneration.current = generation;
    setSelectedWorkspaceIncidentId(item.id);
    setScenarioLinks(new Map());
    setIncidentDetailLoading(true);
    setIncidentDetailError(null);
    setError(null);
    setNotice(null);
    clearIncidentRuntime();

    try {
      const currentIncident = await privacyGuardApi.getIncident(item.id);
      if (!isCurrentSelection(generation)) return;
      setIncident(currentIncident);
      await refreshIncident(currentIncident, item.latestActionId ?? undefined, generation);
    } catch (cause) {
      if (hasStatus(cause, 401)) { onSessionExpired(); return; }
      if (!isCurrentSelection(generation)) return;
      clearIncidentRuntime();
      if (hasStatus(cause, 401)) {
        onSessionExpired();
      } else if (hasStatus(cause, 404)) {
        removeWorkspaceIncident(item.id);
        setSelectedWorkspaceIncidentId(null);
        setNotice('This incident is no longer active and was removed from the workspace. Select another active incident or run a new scenario.');
      } else {
        setIncidentDetailError(describe(cause, 'Selected incident could not be opened safely.'));
      }
    } finally {
      if (isCurrentSelection(generation)) setIncidentDetailLoading(false);
    }
  }, [clearIncidentRuntime, isCurrentSelection, onSessionExpired, refreshIncident, removeWorkspaceIncident]);

  useEffect(() => {
    let active = true;
    void refreshSystem();
    void refreshBusinessImpact();
    void (async () => {
      const opening = selectionGeneration.current;
      const currentWorkspace = await refreshWorkspace();
      if (!active || !currentWorkspace || opening !== selectionGeneration.current || busyRef.current) return;
      const current = currentWorkspace.incidents[0] ?? null;
      if (current) await openWorkspaceIncident(current);
    })();
    return () => { active = false; selectionGeneration.current += 1; };
  }, [openWorkspaceIncident, refreshBusinessImpact, refreshSystem, refreshWorkspace]);

  useEffect(() => {
    // New incidents arrive from integrations at any time. Re-read the queue quietly, but never while the tab is
    // hidden or an operation is running: that operation refreshes the queue itself when it finishes.
    const refreshQuietly = () => {
      if (document.visibilityState !== 'visible' || busyRef.current) return;
      void refreshWorkspace({ background: true });
    };
    const timer = window.setInterval(refreshQuietly, WORKSPACE_REFRESH_MS);
    document.addEventListener('visibilitychange', refreshQuietly);
    return () => { window.clearInterval(timer); document.removeEventListener('visibilitychange', refreshQuietly); };
  }, [refreshWorkspace]);

  const run = async (operation: () => Promise<void>) => {
    const started = selectionGeneration.current;
    setBusy(true); setError(null); setNotice(null); setPromptPrivacyError(null);
    try { await operation(); } catch (cause) {
      if (hasStatus(cause, 401) || isCurrentSelection(started)) handleError(cause, 'The operation could not be completed safely.');
    } finally { setBusy(false); }
  };

  /** A prompt refused by the prompt guard is reported next to the prompt; every other failure goes to the banner. */
  const requestAnalysis = async (request: () => Promise<AgentAnalysis>): Promise<AgentAnalysis | null> => {
    const started = selectionGeneration.current;
    try { return await request(); }
    catch (cause) {
      if (cause instanceof PrivacyGuardApiError && cause.status === 422 && cause.title === SENSITIVE_PROMPT_TITLE) {
        if (isCurrentSelection(started)) setPromptPrivacyError(cause.message);
        return null;
      }
      throw cause;
    }
  };

  const showAnalysis = async (result: AgentAnalysis, generation: number, addedToOpenIncident: boolean) => {
    setAgentAnalysis(result); setRemediationExecution(null); setExecutionRead('loading'); setExecutionTrace([]);
    setIncident(result.incident); setSelectedAction(result.action); setDecision(result.decision);
    try {
      await Promise.all([refreshIncident(result.incident, result.action.id, generation), refreshBusinessImpact(), refreshWorkspace()]);
    } catch (cause) {
      if (hasStatus(cause, 401) || isCurrentSelection(generation)) {
        setExecutionRead('error');
        handleError(cause, 'Reopen this incident to refresh the saved proposal.');
      }
      return;
    }
    if (isCurrentSelection(generation)) setNotice(analysisNotice(result, addedToOpenIncident));
  };

  /** Creates a new incident from the prompt. */
  const analyzeAgentPrompt = (currentPrompt: string) => run(async () => {
    if (!canAnalyze || providerEnabled !== true) return;
    const previousGeneration = selectionGeneration.current;
    const scenarioOfPrompt = currentPrompt.trim() === selectedScenario.prompt.trim() ? selectedScenario.id : null;
    const result = await requestAnalysis(() => privacyGuardApi.analyzeAgent(currentPrompt));
    if (!result) return;
    if (!isCurrentSelection(previousGeneration)) {
      // The operator opened something else meanwhile: keep that on screen and only refresh the lists.
      await Promise.all([refreshWorkspace(), refreshBusinessImpact()]);
      return;
    }
    const generation = previousGeneration + 1;
    selectionGeneration.current = generation;
    setSelectedWorkspaceIncidentId(result.incident.id);
    setIncidentDetailError(null);
    setScenarioLinks(scenarioOfPrompt ? new Map([[linkKey(result.action), scenarioOfPrompt]]) : new Map());
    await showAnalysis(result, generation, false);
  });

  /** Adds an agent proposal to the incident that is open, whatever its origin. */
  const analyzeInOpenIncident = (currentPrompt: string) => run(async () => {
    if (!incident || !canAnalyze || providerEnabled !== true) return;
    const generation = selectionGeneration.current;
    let result: AgentAnalysis | null;
    try {
      result = await requestAnalysis(() => privacyGuardApi.analyzeAgentInIncident(incident.id, currentPrompt));
    } catch (cause) {
      if (hasStatus(cause, 401)) { onSessionExpired(); return; }
      if (!isCurrentSelection(generation)) return;
      setAgentAnalysis(null);
      setScenarioLinks(new Map());
      setDecision(null);
      setRemediationExecution(null);
      setExecutionTrace([]);
      setExecutionRead('loading');
      try {
        await Promise.all([refreshIncident(incident, undefined, generation), refreshWorkspace(), refreshBusinessImpact()]);
      } catch (readError) {
        if (hasStatus(readError, 401)) { onSessionExpired(); return; }
        if (isCurrentSelection(generation)) {
          setSelectedAction(null);
          setActions([]);
          setError('Analysis could not finish. Reopen the incident to check saved proposals before trying again.');
        }
        return;
      }
      if (isCurrentSelection(generation)) {
        const timeout = cause instanceof PrivacyGuardApiError && cause.kind === 'timeout';
        setError(describe(cause, 'Analysis could not finish.') + (timeout ? ' The result may still arrive.' : '')
          + ' Check saved proposals before trying again. A pending proposal can be evaluated without resending the prompt.');
      }
      return;
    }
    if (!result) return;
    if (!isCurrentSelection(generation)) {
      await Promise.all([refreshWorkspace(), refreshBusinessImpact()]);
      return;
    }
    if (incidentScenario && currentPrompt.trim() === incidentScenario.remediationPrompt?.trim()) {
      setScenarioLinks(previous => new Map(previous).set(linkKey(result.action), incidentScenario.id));
    }
    const next = ++selectionGeneration.current;
    await showAnalysis(result, next, true);
  });

  const askAgentForRemediation = () => {
    if (incidentScenario?.remediationPrompt) void analyzeInOpenIncident(incidentScenario.remediationPrompt);
  };

  const selectScenario = (scenario: EnterpriseScenarioDefinition) => {
    selectionGeneration.current += 1;
    setCreating(false);
    setPreparedCase(null);
    setSelectedScenarioId(scenario.id);
    setScenarioLinks(new Map());
    setSelectedWorkspaceIncidentId(null);
    setIncidentDetailError(null);
    setIncidentDetailLoading(false);
    setPrompt(scenario.prompt);
    setPromptPrivacyError(null);
    clearIncidentRuntime();
    setError(null);
    setNotice(`${scenario.title} loaded with synthetic demo data. No API call or authorization has occurred yet.`);
  };

  const saveIncident = (input: IncidentInput) => run(async () => {
    const started = selectionGeneration.current;
    const saved = await privacyGuardApi.createIncident(input);
    setCreating(false);
    if (!isCurrentSelection(started)) { await refreshWorkspace(); return; }
    const generation = ++selectionGeneration.current;
    clearIncidentRuntime();
    setScenarioLinks(new Map());
    setSelectedWorkspaceIncidentId(saved.id);
    setIncidentDetailLoading(false);
    setIncidentDetailError(null);
    setIncident(saved);
    if (preparedCase) {
      setPreparedAction({ scenario: preparedCase, alternative: false });
      setPreparedCase(null);
      setProposing(true);
    }
    try {
      await Promise.all([refreshIncident(saved, undefined, generation), refreshWorkspace()]);
      if (isCurrentSelection(generation)) setNotice('Incident saved. Review its details before proposing an action.');
    } catch (cause) {
      if (hasStatus(cause, 401) || isCurrentSelection(generation)) handleError(cause, 'Incident saved. Reopen the case to refresh its details.');
    }
  });

  const saveProposal = (input: ProposalInput) => run(async () => {
    if (!incident || !authorities.includes('ANALYST')) return;
    const generation = selectionGeneration.current;
    let saved: ActionProposal | undefined;
    try {
      saved = await privacyGuardApi.addAction(incident.id, input);
    } catch (cause) {
      if (hasStatus(cause, 401)) { onSessionExpired(); return; }
      if (!isCurrentSelection(generation)) return;
      if (hasStatus(cause, 404)) {
        selectionGeneration.current++;
        clearIncidentRuntime();
        setScenarioLinks(new Map());
        removeWorkspaceIncident(incident.id);
        setSelectedWorkspaceIncidentId(null);
        setNotice('This incident is no longer active. Select another incident.');
        return;
      }
      if (!hasStatus(cause, 409) && !hasStatus(cause, 0)) throw cause;
      const stored = await privacyGuardApi.listActions(incident.id);
      saved = stored.find(item => item.requestId === input.requestId);
      if (!saved) {
        if (isCurrentSelection(generation)) {
          setActions(stored);
          setError('Save not confirmed. Check the proposal list before retrying. Retrying this form uses the same request ID.');
        }
        return;
      }
    }
    if (!isCurrentSelection(generation)) { await refreshWorkspace(); return; }
    const next = ++selectionGeneration.current;
    if (preparedAction) {
      const { scenario, alternative } = preparedAction;
      const template = alternative ? scenario.alternative : scenario.manual;
      if (template && template.action === input.action && template.resource === input.resource && template.purpose === input.purpose
          && (template.host === '' || template.host === input.host)
          && JSON.stringify(template.fields) === JSON.stringify(input.fields)
          && JSON.stringify(template.privateRefs) === JSON.stringify(input.privateRefs)) {
        const key = linkKey(saved);
        setScenarioLinks(previous => new Map(previous).set(key, scenario.id));
      }
    }
    setPreparedAction(null);
    setProposing(false);
    setAgentAnalysis(null);
    setSelectedAction(saved);
    setDecision(null);
    setRemediationExecution(null);
    setExecutionRead('loading');
    setExecutionTrace([]);
    try {
      await Promise.all([refreshIncident(incident, saved.id, next), refreshWorkspace(), refreshBusinessImpact()]);
      if (isCurrentSelection(next)) setNotice('Proposal recorded. Review its status before continuing.');
    } catch (cause) {
      if (hasStatus(cause, 401)) { onSessionExpired(); return; }
      if (isCurrentSelection(next)) { setExecutionRead('error'); setError('Proposal saved. Reopen the incident to refresh the list.'); }
    }
  });

  const retryEvaluation = () => run(async () => {
    if (!incident || !selectedAction) return;
    const generation = selectionGeneration.current;
    const result = await privacyGuardApi.evaluate(incident.id, selectedAction.id);
    if (isCurrentSelection(generation)) setDecision(result);
    await Promise.all([refreshIncident(incident, selectedAction.id, generation), refreshBusinessImpact(), refreshWorkspace()]);
  });

  const authorize = () => run(async () => {
    if (!incident || !selectedAction) return;
    const generation = selectionGeneration.current;
    await privacyGuardApi.authorizeRemediation(incident.id, selectedAction.id);
    await Promise.all([refreshIncident(incident, selectedAction.id, generation), refreshBusinessImpact(), refreshWorkspace()]);
    if (isCurrentSelection(generation)) setNotice('Human authorization recorded. Protected execution still requires the bound executor and one-time proof.');
  });

  const execute = () => run(async () => {
    if (!incident || !selectedAction) return;
    const generation = selectionGeneration.current;
    const result = await privacyGuardApi.executeRemediation(incident.id, selectedAction.id);
    if (isCurrentSelection(generation)) { lastExecution.current = result; setRemediationExecution(result); setExecutionRead('loaded'); }
    await Promise.all([refreshIncident(incident, selectedAction.id, generation), refreshBusinessImpact(), refreshWorkspace()]);
    if (isCurrentSelection(generation)) reportExecution(result);
  });

  const verifyExternalState = () => run(async () => {
    if (!incident || !selectedAction) return;
    const generation = selectionGeneration.current;
    const result = await privacyGuardApi.verifyRemediation(incident.id, selectedAction.id);
    if (isCurrentSelection(generation)) { lastExecution.current = result; setRemediationExecution(result); setExecutionRead('loaded'); }
    await Promise.all([refreshIncident(incident, selectedAction.id, generation), refreshBusinessImpact(), refreshWorkspace()]);
    if (isCurrentSelection(generation)) reportExecution(result);
  });

  // A remediation that did not complete is reported as a problem, never in the success banner.
  const reportExecution = (result: RemediationExecution) => {
    if (result.state === 'FAILED' || result.state === 'UNVERIFIED') setError(executionNotice(result));
    else setNotice(executionNotice(result));
  };

  const selectAction = (action: ActionProposal) => {
    const generation = selectionGeneration.current + 1;
    selectionGeneration.current = generation;
    setNotice(null);
    setPromptPrivacyError(null);
    setSelectedAction(action);
    setAgentAnalysis(null);
    setDecision(null);
    setRemediationExecution(null); setExecutionRead('loading');
    setExecutionTrace([]);
    setError(null);
    if (incident) void loadActionState(incident, action, generation);
  };

  const retrySelectedIncident = () => {
    const selected = workspace?.incidents.find((item) => item.id === selectedWorkspaceIncidentId);
    if (selected) void openWorkspaceIncident(selected);
  };

  const uncertain = selectedAction && (executionRead === 'loading' || executionRead === 'error');
  const showSafePath = providerEnabled === true && canAnalyze && Boolean(incidentScenario?.remediationPrompt) && decision?.decision === 'DENY' && Boolean(incident);

  return (
    <>
      <DashboardTabs active={view} onChange={next => { if (next === 'policy') setPolicyOpened(true); setView(next); }} showPolicy={canReadPolicy} />
      <main>
        <DashboardFeedback error={error} notice={notice} onDismissError={() => setError(null)} onDismissNotice={() => setNotice(null)} />

        {uncertain && view !== 'policy' && (executionRead === 'loading'
          ? <p role="status">Checking execution status…</p>
          : <div role="alert" className="feedback feedback-error">
              Execution status unavailable. Execution is blocked until the status is confirmed.
              {remediationExecution && <span>Last known state: {remediationExecution.state}</span>}
              <Button disabled={busy} onClick={() => {
                if (incident && selectedAction) void readExecution(incident, selectedAction, selectionGeneration.current);
              }}>Reload action</Button>
            </div>)}
        {view === 'demo' && (
          <>
            {!uncertain && <TrustFlowSummary
              agentAnalysis={agentAnalysis}
              decision={decision}
              selectedAction={selectedAction}
              remediationExecution={remediationExecution}
              systemStatus={systemStatus}
              statusLoading={statusLoading}
              busy={busy}
              onRetryEvaluation={canAnalyze ? () => void retryEvaluation() : undefined}
            />}
            <details className="readiness-disclosure">
              <summary>System readiness details</summary>
              <SystemStatusBar status={systemStatus} loading={statusLoading} onRefresh={() => void refreshSystem()} />
            </details>
            {!uncertain && <BusinessOutcomeSummary
              scenario={scenarioContext}
              incident={incident}
              selectedAction={selectedAction}
              decision={decision}
              remediationExecution={remediationExecution}
              agentAnalysis={agentAnalysis}
            />}
            <ControlImpactSummary
              impact={businessImpact}
              loading={businessImpactLoading}
              error={businessImpactError}
              window={businessImpactWindow}
              onWindowChange={changeBusinessImpactWindow}
            />
            {authorities.includes('ANALYST') && (creating
              ? <NewIncident key={preparedCase?.id ?? 'blank'} initial={preparedCase ? {
                  title: preparedCase.title, severity: 'HIGH', summary: preparedCase.description, source: 'Synthetic scenario',
                } : undefined} busy={busy} onCancel={() => setCreating(false)} onSave={saveIncident} />
              : <Button disabled={busy} onClick={() => { setPreparedCase(null); setCreating(true); }}>New incident</Button>)}
            <IncidentWorkspaceQueue
              workspace={workspace}
              selectedIncidentId={selectedWorkspaceIncidentId}
              loading={workspaceLoading}
              error={workspaceError}
              detailLoading={incidentDetailLoading}
              detailError={incidentDetailError}
              onSelect={(item) => void openWorkspaceIncident(item)}
              onRefresh={() => { void refreshWorkspace(); }}
              onRetrySelected={retrySelectedIncident}
            />
            <div className="dashboard-grid">
              <div className="dashboard-main">
                <EnterpriseScenarioCatalog selectedId={selectedScenarioId} busy={busy} onSelect={selectScenario} />
                {authorities.includes('ANALYST') && <Button disabled={busy || creating} onClick={() => {
                  setPreparedCase(selectedScenario);
                  setCreating(true);
                  setNotice('Review New incident above. Saving the case will prepare a separate proposal for review.');
                }}>Prepare without AI</Button>}
                <AgentPromptPanel
                  busy={busy}
                  prompt={prompt}
                  privacyError={promptPrivacyError}
                  providerEnabled={providerEnabled}
                  canAnalyze={canAnalyze}
                  editedFromScenario={!promptMatchesScenario}
                  openIncidentTitle={incident?.title ?? null}
                  onPromptChange={(value) => { setPrompt(value); setPromptPrivacyError(null); }}
                  onAnalyze={(value) => void analyzeAgentPrompt(value)}
                  onAnalyzeInOpenIncident={(value) => void analyzeInOpenIncident(value)}
                />
                <AgentProposalPanel analysis={agentAnalysis} />
                {!incidentDetailLoading && (!incident ? <EmptyState analyst={authorities.includes('ANALYST')} /> : <>
                  <IncidentSummary incident={incident} />
                  {showSafePath && <NextRequiredAction busy={busy} onAskAgent={askAgentForRemediation} />}
                  <div className="two-column"><ActionProposalPanel actions={actions} selectedActionId={selectedAction?.id ?? null} onSelect={selectAction}>
                    {authorities.includes('ANALYST') && (proposing
                      ? <ManualProposal initial={preparedAction?.alternative ? preparedAction.scenario.alternative : preparedAction?.scenario.manual}
                        key={incident.id} busy={busy} onSave={saveProposal} onCancel={() => setProposing(false)} />
                      : <Button disabled={busy} onClick={() => { setPreparedAction(null); setProposing(true); }}>New proposal</Button>)}
                    {authorities.includes('ANALYST') && !proposing && decision?.decision === 'DENY' && incidentScenario?.alternative &&
                      selectedAction?.host === incidentScenario.manual.host && (
                      <Button disabled={busy} onClick={() => {
                        setPreparedAction({ scenario: incidentScenario, alternative: true });
                        setProposing(true);
                      }}>Prepare minimum proposal</Button>
                    )}
                  </ActionProposalPanel><DecisionPanel decision={decision} /></div>
                  {!uncertain && <RemediationPanel session={session} action={selectedAction} decision={decision} execution={remediationExecution} busy={busy} onAuthorize={() => void authorize()} onExecute={() => void execute()} onVerify={() => void verifyExternalState()} />}
                </>)}
              </div>
              <aside className="dashboard-side" aria-label="Live activity">
                <ExecutionTrace events={executionTrace} action={selectedAction} />
                <AuditTrail incidentId={incident?.id ?? null} events={history} onSessionExpired={onSessionExpired} />
              </aside>
            </div>
          </>
        )}

        {policyOpened && canReadPolicy && <div hidden={view !== 'policy'}>
          <PolicyEditor onPolicyChanged={() => void refreshSystem()} visible={view === 'policy'} canEdit={authorities.includes('POLICY_ADMIN')} onSessionExpired={onSessionExpired} />
        </div>}

        {view === 'presentation' && !uncertain && (
          <ExecutiveDemoView
            scenario={scenarioContext}
            systemStatus={systemStatus}
            statusLoading={statusLoading}
            agentAnalysis={agentAnalysis}
            selectedAction={selectedAction}
            decision={decision}
            remediationExecution={remediationExecution}
            businessImpact={businessImpact}
            businessImpactLoading={businessImpactLoading}
            businessImpactError={businessImpactError}
          />
        )}
      </main>
    </>
  );
}
