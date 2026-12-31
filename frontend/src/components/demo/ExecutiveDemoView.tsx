import { EndpointScope } from '../remediation/EndpointScope';
import {
  ArrowRight,
  BadgeCheck,
  BrainCircuit,
  CircleAlert,
  FileCheck2,
  ServerCog,
  ShieldCheck,
  UserCheck,
  type LucideIcon,
} from 'lucide-react';
import type {
  ActionProposal,
  AgentAnalysis,
  BusinessImpact,
  PolicyDecision,
  RemediationExecution,
  SystemStatus,
} from '../../services/privacyGuardApi';
import { PrivacyGuardMark } from '../brand/PrivacyGuardMark';
import { elapsedMs, formatObservedDuration } from '../business/BusinessOutcomeSummary';
import { ControlImpactSummary } from '../business/ControlImpactSummary';
import { ScreenManualDialog } from '../manual/ScreenManualDialog';
import { refusalExplanation } from '../remediation/failureCodes';
import { forAction, executionBlock, hasProtectedExecutor, humanAuthorizationState, isHumanAuthorized } from '../remediation/remediationRules';
import type { EnterpriseScenarioDefinition } from '../scenarios/scenarioDefinitions';
import { Surface } from '../ui/Surface';

interface Props {
  scenario: EnterpriseScenarioDefinition | null;
  systemStatus: SystemStatus | null;
  statusLoading: boolean;
  agentAnalysis: AgentAnalysis | null;
  selectedAction: ActionProposal | null;
  decision: PolicyDecision | null;
  remediationExecution: RemediationExecution | null;
  businessImpact?: BusinessImpact | null;
  businessImpactLoading?: boolean;
  businessImpactError?: string | null;
}

type Tone = 'pending' | 'info' | 'success' | 'warning' | 'danger';

interface TrustStep {
  label: string;
  state: string;
  detail: string;
  tone: Tone;
  icon: LucideIcon;
}

const NOT_OBSERVED = 'NOT YET OBSERVED';

function readiness(status: SystemStatus | null, statusLoading: boolean) {
  if (statusLoading) return { label: 'CHECKING RUNTIME', tone: 'pending' as const };
  if (status?.protectedRemediationReady && status.enterpriseIntegrationReady) {
    return { label: 'GUARD RUNTIME LIVE / READY', tone: 'success' as const };
  }
  if (status) return { label: 'INCOMPLETE', tone: 'warning' as const };
  return { label: 'NOT READY', tone: 'danger' as const };
}

function observedOutcome(action: ActionProposal | null, decision: PolicyDecision | null, execution: RemediationExecution | null): string {
  if (execution?.state === 'COMPLETED') return action?.action === 'revoke-credential' ? 'VERIFIED ENDPOINT STATE: REVOKED' : action?.action === 'notify-security' ? 'VERIFIED ENDPOINT STATE: DELIVERED' : 'VERIFIED ENDPOINT STATE';
  if (execution?.state === 'PENDING_VERIFICATION') return 'ACCEPTED / NOT VERIFIED';
  if (execution?.state === 'UNVERIFIED') return 'UNVERIFIED — COMPLETION NOT CLAIMED';
  if (execution?.state === 'FAILED') return 'FAILED — NO VERIFIED OUTCOME';
  if (execution?.state === 'EXECUTING') return 'PROTECTED EXECUTION IN PROGRESS';
  const human = humanAuthorizationState(action, decision);
  if (human === 'INCOMPLETE') return 'REVIEW REQUIRED';
  if (human === 'REAUTHORIZE') return 'REAUTHORIZATION REQUIRED';
  if (human === 'AUTHORIZED') return 'AUTHORIZED / NOT EXECUTED';
  if (decision?.decision === 'DENY') return 'BLOCKED BEFORE PROTECTED EGRESS';
  if (human === 'REQUIRED') return decision?.decision === 'REDACT' ? 'MINIMIZED / HUMAN AUTHORIZATION REQUIRED' : 'HUMAN AUTHORIZATION REQUIRED';
  if (decision?.decision === 'REDACT') return 'MINIMIZATION REQUIRED';
  if (decision?.decision === 'ALLOW') return hasProtectedExecutor(action) ? 'ALLOWED / NOT EXECUTABLE' : 'ALLOWED / NO PROTECTED EXECUTOR';
  return NOT_OBSERVED;
}

function trustPath(action: ActionProposal | null, decision: PolicyDecision | null, execution: RemediationExecution | null): TrustStep[] {
  const human = humanAuthorizationState(action, decision);
  const authorized = isHumanAuthorized(action);
  const proposalDetail = action
    ? `${action.action}${action.host ? ` → ${action.host}` : ' → no outbound host'}`
    : 'Waiting for a proposal.';
  const policyTone: Tone = !decision ? 'pending' : decision.decision === 'ALLOW' ? 'success' : decision.decision === 'REDACT' ? 'warning' : 'danger';

  const humanState = human === 'INCOMPLETE' ? 'REVIEW REQUIRED' : human === 'REAUTHORIZE' ? 'REAUTHORIZATION REQUIRED' : human === 'AUTHORIZED' ? 'AUTHORIZED' : human === 'REQUIRED' ? 'REQUIRED' : human === 'WAITING' ? 'WAITING' : 'NOT APPLICABLE';
  const humanTone: Tone = human === 'AUTHORIZED' ? 'success' : human === 'REQUIRED' ? 'warning' : 'pending';
  const humanDetail = human === 'INCOMPLETE' ? 'Authorization record incomplete. Review the action.'
    : human === 'REAUTHORIZE' ? 'An approver must re-authorize this proposal.' : human === 'REQUIRED'
    ? 'Human authorization required before protected execution.'
    : human === 'AUTHORIZED'
      ? 'Authorization is recorded for this action.'
      : human === 'NOT_EXECUTABLE'
        ? executionBlock(action, decision) ?? 'This policy result cannot enter protected execution, so there is nothing to authorize.'
        : 'No authorization is inferred.';

  let executorState = decision ? 'NOT EXECUTED' : 'WAITING';
  let executorTone: Tone = 'pending';
  if (authorized) executorState = 'NOT STARTED';
  if (execution?.state === 'EXECUTING') { executorState = 'EXECUTING'; executorTone = 'info'; }
  if (execution?.state === 'PENDING_VERIFICATION') { executorState = 'ACCEPTED'; executorTone = 'warning'; }
  if (execution?.state === 'COMPLETED') { executorState = 'EXECUTED'; executorTone = 'success'; }
  if (execution?.state === 'UNVERIFIED') { executorState = 'UNVERIFIED'; executorTone = 'warning'; }
  if (execution?.state === 'FAILED') { executorState = 'FAILED'; executorTone = 'danger'; }

  let verifyState = authorized && !execution ? 'NOT VERIFIED YET' : 'WAITING';
  let verifyTone: Tone = 'pending';
  if (execution?.state === 'PENDING_VERIFICATION') { verifyState = 'PENDING'; verifyTone = 'warning'; }
  if (execution?.state === 'COMPLETED') { verifyState = 'VERIFIED'; verifyTone = 'success'; }
  if (execution?.state === 'UNVERIFIED' || execution?.state === 'FAILED') { verifyState = 'UNVERIFIED'; verifyTone = 'danger'; }

  return [
    { label: 'Action proposal', state: action ? 'RECEIVED' : 'WAITING', detail: proposalDetail, tone: action ? 'info' : 'pending', icon: BrainCircuit },
    { label: 'Guard runtime policy', state: decision?.decision ?? 'WAITING', detail: decision ? decision.reasonCode : 'No Guard runtime decision observed yet.', tone: policyTone, icon: ShieldCheck },
    { label: 'Human', state: humanState, detail: humanDetail, tone: humanTone, icon: UserCheck },
    { label: 'Executor', state: executorState, detail: executorState === 'NOT EXECUTED' ? 'Protected egress did not run.' : executorState === 'NOT STARTED' ? 'Authorized, but protected execution has not started.' : executorState === 'FAILED' ? refusalExplanation(execution?.failureCode) : 'State comes from the remediation execution record.', tone: executorTone, icon: ServerCog },
    { label: 'Verify', state: verifyState, detail: verifyState === 'VERIFIED' ? 'Independent read-back confirmed the expected endpoint record.' : verifyState === 'NOT VERIFIED YET' ? 'Authorization exists, but no independently verified completion has been observed.' : 'No verified completion is claimed unless read-back succeeds.', tone: verifyTone, icon: BadgeCheck },
  ];
}

function readyLabel(ready?: boolean): { label: string; tone: Tone } {
  if (ready === undefined) return { label: 'NOT OBSERVED', tone: 'pending' };
  return ready ? { label: 'READY', tone: 'success' } : { label: 'NOT READY', tone: 'danger' };
}

function accessLabel(status: SystemStatus | null): { label: string; tone: Tone } {
  if (!status) return { label: 'NOT OBSERVED', tone: 'pending' };
  if (status.delegationEffectiveState === 'DENIED' || status.executorDelegationEffectiveState === 'DENIED') return { label: 'DENIED', tone: 'danger' };
  if (status.delegationEffectiveState === 'ACTIVE' && status.executorDelegationEffectiveState === 'ACTIVE') return { label: 'CONFIRMED', tone: 'success' };
  return { label: 'UNKNOWN', tone: 'warning' };
}

function identitiesLabel(proposalDid?: string | null, executorDid?: string | null): { label: string; tone: Tone } {
  if (!proposalDid || !executorDid) return { label: 'NOT OBSERVED', tone: 'pending' };
  if (proposalDid === executorDid) return { label: 'IDENTITY COLLISION', tone: 'danger' };
  return { label: 'SEPARATE', tone: 'success' };
}

export function ExecutiveDemoView({
  scenario,
  systemStatus: aggregate,
  statusLoading,
  agentAnalysis,
  selectedAction,
  decision,
  remediationExecution,
  businessImpact = null,
  businessImpactLoading = false,
  businessImpactError = null,
}: Props) {
  const action = selectedAction ?? agentAnalysis?.action ?? null;
  const policyDecision = selectedAction ? decision : (agentAnalysis?.decision ?? decision);
  const systemStatus = forAction(aggregate, action);
  const currentReadiness = readiness(systemStatus, statusLoading);
  const outcome = observedOutcome(action, policyDecision, remediationExecution);
  const steps = trustPath(action, policyDecision, remediationExecution);
  const decisionTime = formatObservedDuration(elapsedMs(action?.createdAt, policyDecision?.evaluatedAt));
  const evaluation = readyLabel(systemStatus?.evaluationReady);
  const remediation = readyLabel(systemStatus && !statusLoading ? systemStatus.protectedRemediationReady && systemStatus.enterpriseIntegrationReady : undefined);
  const access = accessLabel(systemStatus);
  const identities = identitiesLabel(systemStatus?.agentDid, systemStatus?.executorDid);
  const enterpriseIntegrationState = systemStatus?.enterpriseIntegrationState ?? 'NOT OBSERVED';

  return (
    <Surface className="executive-demo" aria-labelledby="executive-demo-title" data-testid="executive-demo-view">
      <header className="executive-demo-header">
        <div>
          <div className="executive-demo-product-lockup">
            <PrivacyGuardMark className="executive-demo-brand-mark" testId="executive-brand-mark" />
            <p className="eyebrow">Privacy Guard · Executive demo</p>
          </div>
          <h2 id="executive-demo-title">Use AI agents in sensitive workflows without giving the model security authority.</h2>
          <p className="executive-demo-subheadline">Keep private data, policy decisions and critical actions outside the model while preserving useful AI recommendations. Unsafe proposals can be blocked or minimized, protected remediation requires human authorization, and completion is claimed only after independent verification.</p>
        </div>
        <span className={`executive-demo-readiness executive-tone-${currentReadiness.tone}`} data-testid="executive-readiness">{currentReadiness.label}</span>
      </header>

      <div className="executive-demo-outcome-grid">
        <section className="executive-demo-block" aria-labelledby="executive-risk-title">
          <div className="executive-demo-block-title"><CircleAlert aria-hidden="true" /><h3 id="executive-risk-title">Business risk</h3></div>
          {scenario ? (
            <>
              <strong>{scenario.title}</strong>
              <p>{scenario.businessRisk}</p>
              <dl className="executive-demo-inline-facts"><div><dt>Protected asset</dt><dd>{scenario.protectedAsset}</dd></div></dl>
            </>
          ) : (
            <>
              <strong>No demo scenario</strong>
              <p>This state is not tied to a catalog scenario: no scenario is linked to this proposal. Demo scenario metadata is intentionally not inferred.</p>
              <dl className="executive-demo-inline-facts"><div><dt>Protected asset</dt><dd>{action?.resource ?? 'NOT OBSERVED'}</dd></div></dl>
            </>
          )}
        </section>
        <section className="executive-demo-block" aria-labelledby="executive-outcome-title">
          <div className="executive-demo-block-title"><BadgeCheck aria-hidden="true" /><h3 id="executive-outcome-title">Observed outcome</h3></div>
          <strong className="executive-demo-outcome" data-testid="executive-observed-outcome">{outcome}</strong>
          {remediationExecution && <EndpointScope />}
          <dl className="executive-demo-inline-facts">
            <div><dt>Decision</dt><dd>{policyDecision?.decision ?? 'NOT OBSERVED'}</dd></div>
            <div><dt>Time to decision</dt><dd>{decisionTime}</dd></div>
          </dl>
        </section>
      </div>

      <ControlImpactSummary
        impact={businessImpact}
        loading={businessImpactLoading}
        error={businessImpactError}
        compact
      />

      <section className="executive-demo-trust" aria-labelledby="executive-trust-title">
        <div className="executive-demo-section-heading">
          <p className="eyebrow">How the control works</p>
          <h3 id="executive-trust-title">Trust path</h3>
          <p className="executive-demo-mechanism">AI can propose. Policy decides. Humans authorize. Guard runtime executes.</p>
        </div>
        <ol className="executive-demo-trust-steps">
          {steps.map((step, index) => {
            const Icon = step.icon;
            return (
              <li key={step.label} className={`executive-demo-step executive-tone-${step.tone}`} data-testid={`executive-step-${step.label.toLowerCase().replaceAll(' ', '-')}`}>
                <div className="executive-demo-step-heading"><Icon aria-hidden="true" /><span>{step.label}</span></div>
                <strong>{step.state}</strong>
                <small>{step.detail}</small>
                {index < steps.length - 1 && <ArrowRight className="executive-demo-arrow" aria-hidden="true" />}
              </li>
            );
          })}
        </ol>
      </section>

      <section className="executive-demo-proof" aria-labelledby="executive-proof-title" data-testid="executive-proof">
        <div className="executive-demo-proof-heading">
          <div className="executive-demo-block-title"><FileCheck2 aria-hidden="true" /><h3 id="executive-proof-title">Proof at a glance</h3></div>
          {(statusLoading || !systemStatus) && <span className="executive-demo-proof-state">{statusLoading ? 'Checking live status…' : 'Live status not loaded'}</span>}
        </div>

        <dl className="executive-demo-proof-grid">
          <div><dt>Policy evaluation</dt><dd className={`executive-tone-text-${evaluation.tone}`}>{evaluation.label}</dd></div>
          <div><dt>Protected remediation</dt><dd className={`executive-tone-text-${remediation.tone}`}>{remediation.label}</dd></div>
          <div><dt>Identity separation</dt><dd className={`executive-tone-text-${identities.tone}`}>{identities.label}</dd></div>
          <div><dt>Effective access</dt><dd className={`executive-tone-text-${access.tone}`}>{access.label}</dd></div>
          <div><dt>Enterprise integration</dt><dd>{enterpriseIntegrationState}</dd></div>
          <div><dt>Policy version</dt><dd>{policyDecision?.policyVersion ?? 'NOT OBSERVED'}</dd></div>
        </dl>
        <p className="executive-demo-proof-note">Facts come from the live system status and the observed policy decision; nothing is inferred while they are unavailable. Effective access means Guard runtime confirmed the Proposal and Executor identities against their own function grants. Enterprise integration READY does not prove external service success. Integration details remain available in System readiness details.</p>
      </section>

      <footer className="executive-demo-actions">
        <ScreenManualDialog />
      </footer>
    </Surface>
  );
}
