import { ArrowRight, BadgeCheck, BrainCircuit, ServerCog, ShieldCheck, UserCheck, type LucideIcon } from 'lucide-react';
import type {
  ActionProposal,
  AgentAnalysis,
  PolicyDecision,
  RemediationExecution,
  SystemStatus,
} from '../../services/privacyGuardApi';
import { refusalExplanation } from '../remediation/failureCodes';
import { forAction, executionBlock, hasProtectedExecutor, humanAuthorizationReason, humanAuthorizationState, isExecutableDecision, isHumanAuthorized, type HumanAuthorizationState } from '../remediation/remediationRules';
import { Button } from '../ui/Button';

interface Props {
  agentAnalysis: AgentAnalysis | null;
  decision: PolicyDecision | null;
  selectedAction: ActionProposal | null;
  remediationExecution: RemediationExecution | null;
  systemStatus: SystemStatus | null;
  statusLoading: boolean;
  busy?: boolean;
  onRetryEvaluation?: () => void;
}

type StepTone = 'pending' | 'info' | 'success' | 'warning' | 'danger';
interface TrustStep { label: string; state: string; detail: string; tone: StepTone; icon: LucideIcon; }

function readinessState(status: SystemStatus | null, loading: boolean): { className: string; label: string } {
  if (loading) return { className: 'trust-readiness-pending', label: 'Checking Guard runtime' };
  if (status?.protectedRemediationReady && status.enterpriseIntegrationReady) {
    return { className: 'trust-readiness-ready', label: 'Guard runtime + external execution ready' };
  }
  if (status?.protectedRemediationReady) {
    if (status.enterpriseIntegrationState === 'INCOMPLETE') {
      return { className: 'trust-readiness-pending', label: 'Guard runtime authorization ready · external execution not configured' };
    }
    if (status.enterpriseIntegrationState === 'MISMATCH') {
      return { className: 'trust-readiness-pending', label: 'Guard runtime authorization ready · external integration mismatch' };
    }
    return { className: 'trust-readiness-pending', label: 'Guard runtime authorization ready · external execution unconfirmed' };
  }
  if (status?.evaluationReady) return { className: 'trust-readiness-pending', label: 'Evaluation ready · execution blocked' };
  if (status?.delegationEffectiveState === 'DENIED' || status?.executorDelegationEffectiveState === 'DENIED') return { className: 'trust-readiness-unavailable', label: 'Effective access denied' };
  if (status?.delegationEffectiveState === 'UNKNOWN' || status?.executorDelegationEffectiveState === 'UNKNOWN') return { className: 'trust-readiness-unavailable', label: 'Effective access unknown' };
  return { className: 'trust-readiness-unavailable', label: 'Guard runtime controls unavailable' };
}

const HUMAN_STATE_LABEL: Record<HumanAuthorizationState, string> = {
  WAITING: 'NOT NEEDED YET',
  AUTHORIZED: 'AUTHORIZED',
  REAUTHORIZE: 'REAUTHORIZATION REQUIRED',
  INCOMPLETE: 'REVIEW REQUIRED',
  REQUIRED: 'REQUIRED',
  NOT_APPLICABLE: 'NOT APPLICABLE',
  NOT_EXECUTABLE: 'NOT AVAILABLE',
};

function notExecutableDetail(action: ActionProposal | null, decision: PolicyDecision | null): string {
  const reason = executionBlock(action, decision);
  if (reason) return reason;
  if (!hasProtectedExecutor(action)) {
    return 'Policy did not deny this proposal, but no protected executor exists for this action. There is nothing to authorize or execute.';
  }
  return decision?.decision === 'REDACT'
    ? 'The minimized result no longer satisfies the minimum this protected action needs, so it cannot be authorized.'
    : 'The policy result does not satisfy the minimum this protected action needs, so it cannot be authorized.';
}

function humanDetail(state: HumanAuthorizationState, action: ActionProposal | null, decision: PolicyDecision | null): string {
  if (state === 'REAUTHORIZE') return 'An approver must re-authorize this legacy proposal.';
  if (state === 'INCOMPLETE') return 'Authorization record incomplete. Review the action.';
  if (state === 'AUTHORIZED') return 'Authorization is recorded and bound to the current Protected Executor identity.';
  if (state === 'REQUIRED') return humanAuthorizationReason(decision);
  if (state === 'NOT_APPLICABLE') return 'A denied proposal cannot be authorized.';
  if (state === 'NOT_EXECUTABLE') return notExecutableDetail(action, decision);
  return 'Human authorization applies only after policy returns an executable result.';
}

function blockedExecutionDetail(
  action: ActionProposal | null,
  decision: PolicyDecision | null,
  human: HumanAuthorizationState,
  executable: boolean,
  status: SystemStatus | null,
): string {
  if (human === 'AUTHORIZED' && executable) {
    if (status?.protectedRemediationReady && !status.enterpriseIntegrationReady) {
      return 'Guard runtime authorization is ready, but the external execution integration is not configured or not ready.';
    }
    if (!status?.protectedRemediationReady) {
      return 'Human authorization is recorded, but Protected Executor Guard runtime access is not ready.';
    }
  }
  if (human === 'NOT_EXECUTABLE') return notExecutableDetail(action, decision);
  return 'No protected side effect is available yet.';
}

function trustSteps(
  agentAnalysis: AgentAnalysis | null,
  decision: PolicyDecision | null,
  selectedAction: ActionProposal | null,
  execution: RemediationExecution | null,
  status: SystemStatus | null,
): TrustStep[] {
  const proposalReceived = Boolean(agentAnalysis || selectedAction);
  const human = humanAuthorizationState(selectedAction, decision);
  const executable = isExecutableDecision(selectedAction, decision);
  const policyTone: StepTone = !decision ? 'pending' : decision.decision === 'ALLOW' ? 'success' : decision.decision === 'REDACT' ? 'warning' : 'danger';
  const humanState = HUMAN_STATE_LABEL[human];
  const humanTone: StepTone = human === 'AUTHORIZED' ? 'success' : human === 'REQUIRED' ? 'warning' : 'pending';
  const externalExecutionReady = Boolean(status?.protectedRemediationReady && status.enterpriseIntegrationReady);
  const policyDetail = !decision
    ? 'Guard runtime policy has not produced a decision yet.'
    : decision.decision === 'ALLOW'
      ? 'Policy allows the proposal to continue; it does not execute automatically.'
      : decision.decision === 'REDACT'
        ? executable
          ? 'Policy removed unnecessary data. The remaining minimum can continue to human authorization.'
          : 'The proposal must be minimized before it may continue.'
        : 'Policy blocked the proposal before protected egress.';

  let executionState = 'BLOCKED';
  let executionTone: StepTone = 'pending';
  if (executable && human === 'AUTHORIZED' && externalExecutionReady) executionState = 'READY';
  if (execution?.state === 'EXECUTING') { executionState = 'EXECUTING'; executionTone = 'info'; }
  if (execution?.state === 'PENDING_VERIFICATION') { executionState = 'ACCEPTED'; executionTone = 'warning'; }
  if (execution?.state === 'COMPLETED') { executionState = 'ACCEPTED'; executionTone = 'success'; }
  if (execution?.state === 'UNVERIFIED') { executionState = 'UNVERIFIED'; executionTone = 'warning'; }
  if (execution?.state === 'FAILED') { executionState = 'FAILED'; executionTone = 'danger'; }

  let verificationState = 'WAITING';
  let verificationTone: StepTone = 'pending';
  if (execution?.state === 'PENDING_VERIFICATION') { verificationState = 'PENDING'; verificationTone = 'warning'; }
  if (execution?.state === 'COMPLETED') { verificationState = 'VERIFIED'; verificationTone = 'success'; }
  if (execution?.state === 'UNVERIFIED' || execution?.state === 'FAILED') { verificationState = 'UNVERIFIED'; verificationTone = 'danger'; }

  return [
    { label: 'AI', state: proposalReceived ? 'RECEIVED' : 'WAITING', detail: proposalReceived ? 'A structured action proposal exists. The Proposal Agent can request policy evaluation but cannot execute protected actions.' : 'Waiting for an agent proposal.', tone: proposalReceived ? 'info' : 'pending', icon: BrainCircuit },
    { label: 'Policy', state: decision?.decision ?? (selectedAction?.status === 'PENDING' ? 'PENDING' : 'WAITING'), detail: policyDetail, tone: policyTone, icon: ShieldCheck },
    { label: 'Human', state: humanState, detail: humanDetail(human, selectedAction, decision), tone: humanTone, icon: UserCheck },
    { label: 'Execute', state: executionState, detail: executionState === 'BLOCKED' ? blockedExecutionDetail(selectedAction, decision, human, executable, status) : executionState === 'READY' ? 'The authorized request may invoke the Protected Executor and the configured external integration.' : executionState === 'EXECUTING' ? 'The Protected Executor durably claimed execution and it is in progress.' : executionState === 'ACCEPTED' ? 'The external action was accepted; acceptance is not completion.' : executionState === 'UNVERIFIED' ? 'The external outcome is ambiguous and is not reported as completed.' : refusalExplanation(execution?.failureCode), tone: executionTone, icon: ServerCog },
    { label: 'Verify', state: verificationState, detail: verificationState === 'VERIFIED' ? 'Independent read-back confirmed the expected external state.' : verificationState === 'PENDING' ? 'Completion is waiting for independent read-back.' : verificationState === 'UNVERIFIED' ? 'Independent verification did not prove completion.' : 'No verified completion is claimed yet.', tone: verificationTone, icon: BadgeCheck },
  ];
}

function externalIntegrationMessage(status: SystemStatus): string | null {
  if (!status.protectedRemediationReady || status.enterpriseIntegrationReady) return null;
  if (status.enterpriseIntegrationState === 'INCOMPLETE') {
    return 'Guard runtime Proposal and Protected Executor authorization are ready. External execution remains blocked until an enterprise execution and verification integration is configured.';
  }
  if (status.enterpriseIntegrationState === 'MISMATCH') {
    return 'Guard runtime authorization is ready, but the configured external integration does not match policy or executor grants. Execution remains blocked.';
  }
  return 'Guard runtime authorization is ready, but external execution readiness could not be confirmed. Execution remains blocked.';
}

function resultMessage(decision: PolicyDecision | null, selectedAction: ActionProposal | null, execution: RemediationExecution | null, statusLoading: boolean, proposalReceived: boolean, status: SystemStatus | null): string {
  if (!statusLoading && status?.delegationEffectiveState === 'DENIED') return 'Guard runtime denied the effective access required for evaluation. The system fails closed.';
  if (!statusLoading && status?.delegationEffectiveState === 'UNKNOWN') return 'Proposal effective Guard runtime access could not be confirmed. The system fails closed.';
  if (!statusLoading && status?.evaluationReady && !status.protectedRemediationReady) {
    if (status.executorDelegationEffectiveState === 'DENIED') return 'Policy evaluation is ready, but Guard runtime denied Protected Executor access. Execution remains blocked.';
    return 'Policy evaluation is ready, but Protected Executor access is not confirmed. Execution remains blocked.';
  }
  if (!statusLoading && !status?.evaluationReady) return 'Guard runtime controls are unavailable or incomplete. A function grant alone is never treated as authorization.';

  const integrationMessage = !statusLoading && status ? externalIntegrationMessage(status) : null;
  if (!proposalReceived) return integrationMessage ?? 'Analyze a synthetic scenario. The AI can propose, but it cannot authorize or execute.';
  if (!decision) return selectedAction?.status === 'PENDING' ? 'The proposal is waiting for Guard runtime policy evaluation.' : 'A proposal exists, but Guard runtime policy has not produced a decision yet.';
  if (decision.decision === 'DENY') return 'Proposal blocked before protected egress. No execution is claimed.';
  const human = humanAuthorizationState(selectedAction, decision);
  if (!execution && (human === 'REAUTHORIZE' || human === 'INCOMPLETE')) return humanDetail(human, selectedAction, decision);
  if (human === 'NOT_EXECUTABLE') {
    const reason = executionBlock(selectedAction, decision);
    if (reason) return reason;
    if (!hasProtectedExecutor(selectedAction)) return 'Policy did not deny the proposal, but this action has no protected executor. Nothing can be authorized or executed for it.';
    return decision.decision === 'REDACT'
      ? 'Data minimization is required before the action may continue.'
      : 'The policy result does not satisfy the minimum this protected action needs. Execution remains blocked.';
  }
  if (human === 'REQUIRED') {
    return decision.decision === 'REDACT'
      ? 'Guard runtime minimized the request to an executable minimum. Human authorization is the next required action before protected execution.'
      : 'Human authorization is the next required action before protected execution.';
  }
  if (!isHumanAuthorized(selectedAction)) return 'Human authorization is the next required action before protected execution.';
  if (integrationMessage) return integrationMessage;
  if (!execution) return 'Authorization is recorded. Protected execution has not started.';
  if (execution.state === 'EXECUTING') return 'Protected execution is in progress. Completion is not claimed.';
  if (execution.state === 'PENDING_VERIFICATION') return 'External execution was accepted. Independent verification is the next required action.';
  if (execution.state === 'UNVERIFIED') return 'The external outcome is unverified. The system does not claim completion.';
  if (execution.state === 'FAILED') return refusalExplanation(execution.failureCode);
  return 'Independent read-back verified the external state. Remediation is COMPLETED.';
}

export function TrustFlowSummary({ agentAnalysis, decision, selectedAction, remediationExecution, systemStatus: aggregate, statusLoading, busy = false, onRetryEvaluation }: Props) {
  const systemStatus = forAction(aggregate, selectedAction);
  const steps = trustSteps(agentAnalysis, decision, selectedAction, remediationExecution, systemStatus);
  const proposalReceived = Boolean(agentAnalysis || selectedAction);
  const readiness = readinessState(systemStatus, statusLoading);

  return (
    <section className="trust-flow card" aria-labelledby="trust-flow-title">
      <div className="trust-flow-heading">
        <div><p className="eyebrow">Trust flow</p><h2 id="trust-flow-title">Authority stays outside the model</h2></div>
        <span className={`trust-readiness ${readiness.className}`}>{readiness.label}</span>
      </div>
      <ol className="trust-flow-steps">
        {steps.map((step, index) => {
          const Icon = step.icon;
          const retryHere = step.label === 'Policy' && selectedAction?.status === 'PENDING' && onRetryEvaluation;
          return <li key={step.label} className={`trust-step trust-step-${step.tone}`}>
            <div className="trust-step-icon"><Icon aria-hidden="true" /></div>
            <div className="trust-step-copy">
              <span>{index + 1}. {step.label}</span>
              <strong>{step.state}</strong>
              <details className="trust-step-details"><summary>Why</summary><small>{step.detail}</small></details>
              {retryHere && <Button variant="secondary" onClick={onRetryEvaluation} disabled={busy}>Retry Guard runtime evaluation</Button>}
            </div>
            {index < steps.length - 1 && <ArrowRight className="trust-step-arrow" aria-hidden="true" />}
          </li>;
        })}
      </ol>
      <div className="trust-result" aria-live="polite"><span>Current result</span><strong>{resultMessage(decision, selectedAction, remediationExecution, statusLoading, proposalReceived, systemStatus)}</strong></div>
    </section>
  );
}
