import '@testing-library/jest-dom/vitest';
import { act, render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, describe, expect, it, vi } from 'vitest';
import {
  PrivacyGuardApiError,
  privacyGuardApi,
  type ActionProposal,
  type AgentAnalysis,
  type AuditEvidence,
  type BusinessImpact,
  type Incident,
  type IncidentWorkspace,
  type IncidentWorkspaceItem,
  type OperatorSession,
  type PolicyDecision,
  type SystemStatus,
} from '../../services/privacyGuardApi';
import { DEFAULT_ENTERPRISE_SCENARIO } from '../scenarios/scenarioDefinitions';
import { PrivacyGuardDashboard } from './PrivacyGuardDashboard';

const ANALYST: OperatorSession = { authenticated: true, username: 'ana', authorities: ['ANALYST'], enterpriseSeparationOfDuties: true, ssoEnabled: true, localLoginEnabled: false };
const SIGNED_OUT_SSO: OperatorSession = { authenticated: false, ssoEnabled: true, localLoginEnabled: false };

function incident(id: string, title: string): Incident {
  return { id, title, severity: 'HIGH', summary: `Summary of ${title}`, source: 'test', status: 'OPEN', createdAt: '2026-10-01T10:00:00Z', expiresAt: '2026-10-08T10:00:00Z' };
}

function workspaceItem(id: string, title: string, latestActionId: string | null = null): IncidentWorkspaceItem {
  return {
    id, title, severity: 'HIGH', source: 'test', originType: 'EXTERNAL', incidentStatus: 'OPEN', createdAt: '2026-10-01T10:00:00Z',
    latestActionId, stage: 'NEEDS_ANALYSIS', nextRequiredAction: 'Analyze', requiresAttention: true,
  };
}

function workspace(...items: IncidentWorkspaceItem[]): IncidentWorkspace {
  return { generatedAt: '2026-10-01T10:05:00Z', attentionCount: items.length, incidents: items };
}

function action(id: string, incidentId: string, overrides: Partial<ActionProposal> = {}): ActionProposal {
  return {
    id, incidentId, requestId: `request-${id}`, action: 'revoke-credential', resource: 'credential:test', purpose: 'incident-remediation',
    host: 'security.example', fields: ['incident_id', 'credential_id', 'reason'],
    normalPayload: { incident_id: 'inc', credential_id: 'cred', reason: 'compromise' }, privateRefs: [], status: 'EVALUATED', createdAt: '2026-10-01T10:01:00Z',
    ...overrides,
  };
}

function decision(actionId: string, type: PolicyDecision['decision']): PolicyDecision {
  return {
    id: `decision-${actionId}`, actionProposalId: actionId, decision: type, reasonCode: `POLICY_${type}`, reason: 'Observed',
    allowedFields: type === 'DENY' ? [] : ['incident_id', 'credential_id', 'reason'], redactedFields: [], allowedPrivateRefs: [], redactedPrivateRefs: [],
    policyVersion: 'v1', policyHash: 'a'.repeat(64), requiresHumanAuthorization: true, evaluatedAt: '2026-10-01T10:01:01Z',
  };
}

const STATUS = {
  aiProviderEnabled: true,
  runtimeReachable: true, evaluationReady: true, protectedRemediationReady: true, enterpriseIntegrationState: 'READY', enterpriseIntegrationReady: true,
  delegationEffectiveState: 'ACTIVE', executorDelegationEffectiveState: 'ACTIVE', agentDid: 'agent:proposal', executorDid: 'agent:executor',
  enterpriseSupportedExecutableActions: [], enterpriseSupportedVerifiedActions: [], enterpriseVerificationContracts: [], enterpriseEvaluationOnlyActions: [],
  delegatedFunctions: [], allowedHosts: [], delegationCheckedFunctions: [], executorDelegatedFunctions: [], executorAllowedHosts: [], executorDelegationCheckedFunctions: [],
  message: 'Observed status.',
} as Partial<SystemStatus> as SystemStatus;

const IMPACT: BusinessImpact = {
  window: 'RETAINED', from: '2026-09-01T00:00:00Z', to: '2026-10-01T00:00:00Z', retentionLimited: false, evaluatedActions: 0, deniedBeforeEgress: 0,
  minimizedDecisions: 0, redactedNormalFieldNames: 0, redactedPrivateRefs: 0, humanAuthorizedRemediations: 0, verifiedCompleted: 0, unverified: 0, failed: 0, finalizedExecutions: 0,
};

const EVIDENCE: AuditEvidence = {
  localEvents: [], runtimeEvents: [],
  provenance: { localAvailable: true, runtimeAvailable: true, runtimeComplete: true, matched: 0, unmatched: 0, localOnly: 0, runtimeOnly: 0, message: 'Runtime activity is available.' },
  integrity: { state: 'VERIFIED', eventsChecked: 0, detail: 'HMAC chain verified.' }, limit: 100,
};

const notFound = () => new PrivacyGuardApiError('Not found', 404);

/** A signed-in dashboard whose server answers everything and holds no incident, unless a test says otherwise. */
function mockServer(session: OperatorSession = ANALYST) {
  return {
    session: vi.spyOn(privacyGuardApi, 'session').mockResolvedValue(session),
    login: vi.spyOn(privacyGuardApi, 'login'),
    logout: vi.spyOn(privacyGuardApi, 'logout').mockResolvedValue(undefined),
    systemStatus: vi.spyOn(privacyGuardApi, 'systemStatus').mockResolvedValue(STATUS),
    businessImpact: vi.spyOn(privacyGuardApi, 'businessImpact').mockResolvedValue(IMPACT),
    incidentWorkspace: vi.spyOn(privacyGuardApi, 'incidentWorkspace').mockResolvedValue(workspace()),
    getIncident: vi.spyOn(privacyGuardApi, 'getIncident').mockImplementation(async (id) => incident(id, `Incident ${id}`)),
    listActions: vi.spyOn(privacyGuardApi, 'listActions').mockResolvedValue([]),
    history: vi.spyOn(privacyGuardApi, 'history').mockResolvedValue([]),
    getDecision: vi.spyOn(privacyGuardApi, 'getDecision').mockRejectedValue(notFound()),
    getRemediation: vi.spyOn(privacyGuardApi, 'getRemediation').mockRejectedValue(notFound()),
    executionTrace: vi.spyOn(privacyGuardApi, 'executionTrace').mockResolvedValue([]),
    auditEvidence: vi.spyOn(privacyGuardApi, 'auditEvidence').mockResolvedValue(EVIDENCE),
    analyzeAgent: vi.spyOn(privacyGuardApi, 'analyzeAgent'),
    analyzeAgentInIncident: vi.spyOn(privacyGuardApi, 'analyzeAgentInIncident'),
  };
}

function analysis(incidentId: string, actionId: string, type: PolicyDecision['decision']): AgentAnalysis {
  return { provider: 'test-provider', model: 'test-model', incident: incident(incidentId, `Incident ${incidentId}`), action: action(actionId, incidentId), decision: decision(actionId, type) };
}

afterEach(() => {
  vi.restoreAllMocks();
  Object.defineProperty(document, 'visibilityState', { configurable: true, get: () => 'visible' });
});

it('blocks execution on a failed read and retries using GET only', async () => {
  const server = mockServer();
  server.incidentWorkspace.mockResolvedValue(workspace(workspaceItem('i', 'Example', 'a')));
  server.listActions.mockResolvedValue([action('a', 'i')]);
  server.getRemediation.mockRejectedValueOnce(new PrivacyGuardApiError('Unavailable', 503));
  const send = vi.spyOn(privacyGuardApi, 'executeRemediation');
  render(<PrivacyGuardDashboard />);
  await userEvent.click(await screen.findByRole('button', { name: 'Reload action' }));
  await waitFor(() => expect(screen.queryByText(/Execution status unavailable/)).not.toBeInTheDocument());
  expect(server.getRemediation).toHaveBeenCalledTimes(2);
  expect(send).not.toHaveBeenCalled();
});

it('saves a case without asking the model for a proposal', async () => {
  const server = mockServer();
  const save = vi.spyOn(privacyGuardApi, 'createIncident').mockResolvedValue(incident('manual', 'New case'));
  render(<PrivacyGuardDashboard />);
  await userEvent.click(await screen.findByRole('button', { name: 'New incident' }));
  await userEvent.type(screen.getByLabelText('Title'), 'New case');
  await userEvent.selectOptions(screen.getByLabelText('Severity'), 'HIGH');
  await userEvent.type(screen.getByLabelText('Summary'), 'Review access');
  await userEvent.type(screen.getByLabelText('Source'), 'Help desk');
  await userEvent.click(screen.getByRole('button', { name: 'Save incident' }));
  await screen.findByText('Summary of New case');
  expect(save).toHaveBeenCalledOnce();
  expect(server.analyzeAgent).not.toHaveBeenCalled();
});

describe('PrivacyGuardDashboard session', () => {
  it('reports a failed session check instead of offering sign-in, and recovers on retry', async () => {
    const server = mockServer();
    server.session.mockRejectedValueOnce(new PrivacyGuardApiError('The server could not be reached.', 0, undefined, 'network')).mockResolvedValue(SIGNED_OUT_SSO);
    const user = userEvent.setup();
    render(<PrivacyGuardDashboard />);

    expect(await screen.findByRole('alert')).toHaveTextContent('The server could not be reached.');
    expect(screen.queryByRole('link', { name: /single sign-on/i })).not.toBeInTheDocument();
    expect(screen.queryByLabelText('Password')).not.toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: 'Try again' }));
    expect(await screen.findByRole('link', { name: 'Sign in with single sign-on' })).toBeInTheDocument();
  });

  it('keeps the sign-in methods on screen after a refused sign-in', async () => {
    const server = mockServer({ authenticated: false, ssoEnabled: true, localLoginEnabled: true });
    server.login.mockRejectedValue(new PrivacyGuardApiError('Invalid username or password.', 401));
    const user = userEvent.setup();
    render(<PrivacyGuardDashboard />);

    await user.type(await screen.findByLabelText('Username'), 'ana');
    await user.type(screen.getByLabelText('Password'), 'wrong-test-value');
    await user.click(screen.getByRole('button', { name: 'Sign in' }));

    expect(await screen.findByRole('alert')).toHaveTextContent('Invalid username or password.');
    expect(screen.getByRole('link', { name: 'Sign in with single sign-on' })).toBeInTheDocument();
    expect(screen.getByLabelText('Password')).toBeInTheDocument();
  });

  it('returns to the sign-in methods the server reported when the session expires', async () => {
    const server = mockServer();
    server.systemStatus.mockRejectedValue(new PrivacyGuardApiError('Unauthorized', 401));
    render(<PrivacyGuardDashboard />);

    expect(await screen.findByRole('alert')).toHaveTextContent('Your operator session has expired. Sign in again to continue.');
    // Single sign-on only: the password form must not appear just because the session object was replaced.
    expect(screen.getByRole('link', { name: 'Sign in with single sign-on' })).toBeInTheDocument();
    expect(screen.queryByLabelText('Password')).not.toBeInTheDocument();
    expect(screen.queryByRole('navigation', { name: 'Product areas' })).not.toBeInTheDocument();
  });

  it('reads the session again after signing out', async () => {
    const server = mockServer();
    const user = userEvent.setup();
    render(<PrivacyGuardDashboard />);

    const signOut = await screen.findByRole('button', { name: 'Sign out' });
    server.session.mockResolvedValue(SIGNED_OUT_SSO);
    await user.click(signOut);

    expect(await screen.findByRole('link', { name: 'Sign in with single sign-on' })).toBeInTheDocument();
    expect(server.logout).toHaveBeenCalledTimes(1);
    expect(screen.queryByLabelText('Password')).not.toBeInTheDocument();
  });

  it('shows a failed sign-out and keeps the operator signed in', async () => {
    const server = mockServer();
    server.logout.mockRejectedValue(new PrivacyGuardApiError('The server could not be reached.', 0, undefined, 'network'));
    const user = userEvent.setup();
    render(<PrivacyGuardDashboard />);

    await user.click(await screen.findByRole('button', { name: 'Sign out' }));

    const sessionBar = screen.getByRole('region', { name: 'Operator session' });
    expect(await within(sessionBar).findByRole('alert')).toHaveTextContent('Sign out did not complete. The server could not be reached.');
    expect(screen.getByRole('button', { name: 'Sign out' })).toBeEnabled();
  });

  it('leads to sign-in when signing out of a session that has already expired', async () => {
    const server = mockServer();
    server.logout.mockRejectedValue(new PrivacyGuardApiError('Unauthorized', 401));
    const user = userEvent.setup();
    render(<PrivacyGuardDashboard />);

    const signOut = await screen.findByRole('button', { name: 'Sign out' });
    server.session.mockResolvedValue(SIGNED_OUT_SSO);
    await user.click(signOut);

    expect(await screen.findByRole('link', { name: 'Sign in with single sign-on' })).toBeInTheDocument();
    expect(screen.queryByText(/Sign out did not complete/)).not.toBeInTheDocument();
  });
});

describe('PrivacyGuardDashboard structure and roles', () => {
  it('keeps one main landmark and one page heading on every tab', async () => {
    mockServer({ ...ANALYST, authorities: ['AUDITOR'] });
    vi.spyOn(privacyGuardApi, 'policy').mockResolvedValue({ managed: false, state: 'UNAVAILABLE' });
    const user = userEvent.setup();
    render(<PrivacyGuardDashboard />);
    await screen.findByRole('navigation', { name: 'Product areas' });

    for (const tab of ['Protection flow', 'Executive demo', 'Policy']) {
      await user.click(screen.getByRole('button', { name: tab }));
      expect(screen.getAllByRole('main'), `${tab} main landmark`).toHaveLength(1);
      expect(screen.getAllByRole('heading', { level: 1 }), `${tab} h1`).toHaveLength(1);
      expect(screen.getByRole('button', { name: tab })).toHaveAttribute('aria-current', 'page');
    }
  });

  it('wraps the sign-in screen in the main landmark too', async () => {
    mockServer(SIGNED_OUT_SSO);
    render(<PrivacyGuardDashboard />);

    const link = await screen.findByRole('link', { name: 'Sign in with single sign-on' });
    expect(screen.getByRole('main')).toContainElement(link);
  });

  it('disables agent analysis for a role that cannot request it, and says why', async () => {
    mockServer({ ...ANALYST, authorities: ['AUDITOR'] });
    render(<PrivacyGuardDashboard />);

    expect(await screen.findByRole('button', { name: 'Analyze with agent' })).toBeDisabled();
    expect(screen.getByText(/only an ANALYST can ask the agent for a proposal/i)).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Policy' })).toBeInTheDocument();
  });

  it('lets an analyst analyze and hides the policy area from that role', async () => {
    mockServer();
    render(<PrivacyGuardDashboard />);

    expect(await screen.findByRole('button', { name: 'Analyze with agent' })).toBeEnabled();
    expect(screen.queryByText(/only an ANALYST can ask/i)).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Policy' })).not.toBeInTheDocument();
  });
});

describe('PrivacyGuardDashboard incident selection', () => {
  it('ignores the late answer of an incident the operator already left', async () => {
    const server = mockServer();
    server.incidentWorkspace.mockResolvedValue(workspace(workspaceItem('inc-a', 'Alpha'), workspaceItem('inc-b', 'Bravo')));
    let answerAlpha: (value: Incident) => void = () => undefined;
    server.getIncident.mockImplementation((id) => id === 'inc-a'
      ? new Promise<Incident>((resolve) => { answerAlpha = resolve; })
      : Promise.resolve(incident(id, 'Bravo')));
    const user = userEvent.setup();
    render(<PrivacyGuardDashboard />);

    // The first incident of the queue is opened automatically and its answer is still pending.
    await user.click(await screen.findByRole('button', { name: /Open Bravo/i }));
    expect(await screen.findByText('Summary of Bravo')).toBeInTheDocument();

    await act(async () => { answerAlpha(incident('inc-a', 'Alpha')); });
    await waitFor(() => expect(server.listActions).toHaveBeenCalledWith('inc-b'));

    expect(screen.getByText('Summary of Bravo')).toBeInTheDocument();
    expect(screen.queryByText('Summary of Alpha')).not.toBeInTheDocument();
    expect(server.listActions).not.toHaveBeenCalledWith('inc-a');
    expect(screen.getByRole('button', { name: /Open Bravo/i })).toHaveAttribute('aria-current', 'true');
  });

  it('reports a part of the incident that failed to load instead of showing it as absent', async () => {
    const server = mockServer();
    server.incidentWorkspace.mockResolvedValue(workspace(workspaceItem('inc-a', 'Alpha', 'action-1')));
    server.listActions.mockResolvedValue([action('action-1', 'inc-a')]);
    server.getDecision.mockRejectedValue(new PrivacyGuardApiError('Decision store unavailable.', 503));
    render(<PrivacyGuardDashboard />);

    const alert = await screen.findByText(/The policy decision could not be loaded/);
    expect(alert).toHaveTextContent('The policy decision could not be loaded. Decision store unavailable.');
    // Remediation answered 404, which only means nothing was executed yet: that is not an error.
    expect(screen.queryByText(/The remediation state could not be loaded/)).not.toBeInTheDocument();
    expect(screen.getByText('Summary of Incident inc-a')).toBeInTheDocument();
  });

  it('does not ask for the decision of a proposal that was never evaluated', async () => {
    const server = mockServer();
    server.incidentWorkspace.mockResolvedValue(workspace(workspaceItem('inc-a', 'Alpha', 'action-1')));
    server.listActions.mockResolvedValue([action('action-1', 'inc-a', { status: 'PENDING' })]);
    render(<PrivacyGuardDashboard />);

    await screen.findByText('Summary of Incident inc-a');
    await waitFor(() => expect(server.getRemediation).toHaveBeenCalledWith('inc-a', 'action-1'));
    expect(server.getDecision).not.toHaveBeenCalled();
  });

  it('clears expired details when the full queue no longer contains the selection', async () => {
    mockServer().incidentWorkspace.mockResolvedValueOnce(workspace(workspaceItem('inc-a', 'Alpha')));
    render(<PrivacyGuardDashboard />);
    await screen.findByText('Summary of Incident inc-a');
    await userEvent.click(screen.getByRole('button', { name: 'Refresh' }));
    await screen.findByText('This incident is no longer active. Select another incident.');
    expect(screen.queryByText('Summary of Incident inc-a')).not.toBeInTheDocument();
  });

  it('refreshes the queue on demand and on a timer, but not while the tab is hidden', async () => {
    const server = mockServer();
    const setIntervalSpy = vi.spyOn(window, 'setInterval');
    const user = userEvent.setup();
    render(<PrivacyGuardDashboard />);
    await screen.findByText('No active incidents.');
    expect(server.incidentWorkspace).toHaveBeenCalledTimes(1);
    expect(screen.getByText(/^Updated/)).toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: 'Refresh' }));
    await waitFor(() => expect(server.incidentWorkspace).toHaveBeenCalledTimes(2));

    const polling = setIntervalSpy.mock.calls.find((call) => call[1] === 30_000)?.[0] as (() => void) | undefined;
    expect(polling, 'a 30 second refresh is scheduled').toBeTypeOf('function');
    await act(async () => { polling?.(); });
    expect(server.incidentWorkspace).toHaveBeenCalledTimes(3);

    Object.defineProperty(document, 'visibilityState', { configurable: true, get: () => 'hidden' });
    await act(async () => { polling?.(); });
    expect(server.incidentWorkspace).toHaveBeenCalledTimes(3);

    // A new incident that arrived meanwhile shows up when the operator comes back to the tab.
    server.incidentWorkspace.mockResolvedValue(workspace(workspaceItem('inc-new', 'Arrived later')));
    Object.defineProperty(document, 'visibilityState', { configurable: true, get: () => 'visible' });
    await act(async () => { document.dispatchEvent(new Event('visibilitychange')); });
    expect(await screen.findByRole('button', { name: /Open Arrived later/i })).toBeInTheDocument();
  });
});

describe('PrivacyGuardDashboard agent analysis', () => {
  it('shows a prompt refused by the prompt guard next to the prompt', async () => {
    const server = mockServer();
    server.analyzeAgent.mockRejectedValue(new PrivacyGuardApiError('Sensitive literal detected. Use an approved logical reference instead.', 422, undefined, 'http', 'Sensitive prompt rejected'));
    const user = userEvent.setup();
    render(<PrivacyGuardDashboard />);

    await user.click(await screen.findByRole('button', { name: 'Analyze with agent' }));

    const prompt = screen.getByLabelText('Prompt');
    await waitFor(() => expect(prompt).toHaveAttribute('aria-invalid', 'true'));
    const alerts = screen.getAllByRole('alert');
    expect(alerts).toHaveLength(1);
    expect(alerts[0]).toHaveTextContent('Sensitive literal detected.');
    expect(prompt).toHaveAccessibleDescription(/Sensitive literal detected/);

    // Editing the prompt answers the refusal, so the message goes away.
    await user.type(prompt, ' edited');
    expect(screen.queryByRole('alert')).not.toBeInTheDocument();
  });

  it('reports any other analysis failure as the result of the operation', async () => {
    const server = mockServer();
    server.analyzeAgent.mockRejectedValue(new PrivacyGuardApiError('The agent returned an invalid proposal.', 422, undefined, 'http', 'Invalid agent proposal'));
    const user = userEvent.setup();
    render(<PrivacyGuardDashboard />);

    await user.click(await screen.findByRole('button', { name: 'Analyze with agent' }));

    expect(await screen.findByRole('alert')).toHaveTextContent('The agent returned an invalid proposal.');
    expect(screen.getByLabelText('Prompt')).not.toHaveAttribute('aria-invalid');
    await user.click(screen.getByRole('button', { name: 'Dismiss error' }));
    expect(screen.queryByRole('alert')).not.toBeInTheDocument();
  });

  it('shows the reason the server gave when the proposal of the agent cannot be accepted', async () => {
    const reason = 'The AI agent returned a proposal that cannot be accepted: Action revoke-credential needs the resource written as credential:<id>; the credential id is taken from it. Nothing was stored or evaluated.';
    const server = mockServer();
    server.analyzeAgent.mockRejectedValue(new PrivacyGuardApiError(reason, 422, undefined, 'http', 'Invalid agent proposal'));
    const user = userEvent.setup();
    render(<PrivacyGuardDashboard />);

    await user.click(await screen.findByRole('button', { name: 'Analyze with agent' }));

    expect(await screen.findByRole('alert')).toHaveTextContent(reason);
    // The prompt itself was not refused by the prompt guard, so it is not marked invalid and stays editable.
    expect(screen.getByLabelText('Prompt')).not.toHaveAttribute('aria-invalid');
    expect(screen.getByLabelText('Prompt')).toBeEnabled();
  });

  it('shows the reason of a refused proposal inside the open incident too', async () => {
    const reason = 'Action revoke-credential needs the resource written as credential:<id>; the credential id is taken from it';
    const server = mockServer();
    server.incidentWorkspace.mockResolvedValue(workspace(workspaceItem('inc-a', 'Alpha')));
    server.getIncident.mockResolvedValue(incident('inc-a', 'Alpha'));
    server.analyzeAgentInIncident.mockRejectedValue(new PrivacyGuardApiError(reason, 400, undefined, 'http', 'Invalid request'));
    const user = userEvent.setup();
    render(<PrivacyGuardDashboard />);
    await screen.findByText('Summary of Alpha');

    await user.click(screen.getByRole('button', { name: 'Add proposal to open incident' }));

    expect(await screen.findByRole('alert')).toHaveTextContent(reason);
    expect(screen.getByText('Summary of Alpha')).toBeInTheDocument();
  });

  it('treats an authorization answered with 401 as an expired session', async () => {
    const server = mockServer({ ...ANALYST, username: 'rita', authorities: ['APPROVER'] });
    server.incidentWorkspace.mockResolvedValue(workspace(workspaceItem('inc-a', 'Alpha', 'action-1')));
    server.getIncident.mockResolvedValue(incident('inc-a', 'Alpha'));
    server.listActions.mockResolvedValue([action('action-1', 'inc-a')]);
    server.getDecision.mockResolvedValue(decision('action-1', 'ALLOW'));
    const authorize = vi.spyOn(privacyGuardApi, 'authorizeRemediation').mockRejectedValue(new PrivacyGuardApiError('Unauthorized', 401));
    const user = userEvent.setup();
    render(<PrivacyGuardDashboard />);

    await user.click(await screen.findByRole('button', { name: 'Authorize credential revocation' }));

    expect(authorize).toHaveBeenCalledWith('inc-a', 'action-1');
    expect(await screen.findByRole('alert')).toHaveTextContent('Your operator session has expired. Sign in again to continue.');
    expect(screen.getByRole('link', { name: 'Sign in with single sign-on' })).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Authorize credential revocation' })).not.toBeInTheDocument();
  });

  it('recovers saved proposals after an interrupted evaluation without another model call', async () => {
    const server = mockServer();
    server.incidentWorkspace.mockResolvedValue(workspace(workspaceItem('inc-a', 'Alpha')));
    server.listActions.mockResolvedValueOnce([]).mockResolvedValue([action('saved', 'inc-a', { status: 'PENDING' })]);
    server.analyzeAgentInIncident.mockRejectedValue(new PrivacyGuardApiError('Interrupted', 503));
    render(<PrivacyGuardDashboard />);
    await screen.findByText('Summary of Incident inc-a');
    await userEvent.click(screen.getByRole('button', { name: 'Add proposal to open incident' }));
    await screen.findByRole('button', { name: 'Evaluate policy' });
    expect(server.analyzeAgentInIncident).toHaveBeenCalledOnce();
  });

  it('adds a proposal to the incident that is open instead of creating another incident', async () => {
    const server = mockServer();
    server.incidentWorkspace.mockResolvedValue(workspace(workspaceItem('inc-a', 'Alpha')));
    server.getIncident.mockResolvedValue(incident('inc-a', 'Alpha'));
    server.analyzeAgentInIncident.mockResolvedValue(analysis('inc-a', 'action-9', 'ALLOW'));
    const user = userEvent.setup();
    render(<PrivacyGuardDashboard />);
    await screen.findByText('Summary of Alpha');
    server.listActions.mockResolvedValue([action('action-9', 'inc-a')]);
    server.getDecision.mockResolvedValue(decision('action-9', 'ALLOW'));

    await user.click(screen.getByRole('button', { name: 'Add proposal to open incident' }));

    await waitFor(() => expect(server.analyzeAgentInIncident).toHaveBeenCalledWith('inc-a', DEFAULT_ENTERPRISE_SCENARIO.prompt));
    expect(server.analyzeAgent).not.toHaveBeenCalled();
    const notice = await screen.findByText(/The agent added a new proposal to this incident\. Guard runtime allowed revoke-credential; human authorization is still required/);
    expect(notice.closest('[role="status"]')).toHaveClass('feedback-success');
  });

  it('offers no way to add a proposal while no incident is open', async () => {
    mockServer();
    render(<PrivacyGuardDashboard />);

    await screen.findByRole('button', { name: 'Analyze with agent' });
    expect(screen.queryByRole('button', { name: 'Add proposal to open incident' })).not.toBeInTheDocument();
  });

  it('ties the result to the scenario only when its prompt was sent unchanged', async () => {
    const server = mockServer();
    server.analyzeAgent.mockResolvedValue(analysis('inc-new', 'action-1', 'DENY'));
    server.listActions.mockResolvedValue([action('action-1', 'inc-new')]);
    server.getDecision.mockResolvedValue(decision('action-1', 'DENY'));
    const user = userEvent.setup();
    const { unmount } = render(<PrivacyGuardDashboard />);

    await user.click(await screen.findByRole('button', { name: 'Analyze with agent' }));
    // The scenario's own minimum-scope follow-up is offered for the scenario's own prompt.
    expect(await screen.findByRole('button', { name: 'Ask agent for minimum proposal' })).toBeInTheDocument();
    expect(screen.getAllByText(DEFAULT_ENTERPRISE_SCENARIO.title).length).toBeGreaterThan(1);
    unmount();

    render(<PrivacyGuardDashboard />);
    await user.type(await screen.findByLabelText('Prompt'), ' and also something else');
    expect(screen.getByText(/This prompt was edited/)).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'Analyze with agent' }));

    expect(await screen.findByText('Summary of Incident inc-new')).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Ask agent for minimum proposal' })).not.toBeInTheDocument();
    expect(screen.getByText(/No demo scenario is tied to this incident/)).toBeInTheDocument();
  });
});
