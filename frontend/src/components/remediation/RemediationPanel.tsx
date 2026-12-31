import { EndpointScope } from './EndpointScope';
import { CheckCircle2, CircleAlert, Clock3, LockKeyhole, PlayCircle, RefreshCw, ShieldCheck } from 'lucide-react';
import type { ActionProposal, OperatorSession, PolicyDecision, RemediationExecution } from '../../services/privacyGuardApi';
import { readableReference } from '../../shared/identifiers';
import { ExpandableValue } from '../ui/ExpandableValue';
import { Button } from '../ui/Button';
import { InlineNotice } from '../ui/InlineNotice';
import { SectionHeader } from '../ui/SectionHeader';
import { Surface } from '../ui/Surface';
import { refusalExplanation, unprovenExplanation } from './failureCodes';
import { humanAuthorizationState, hasProtectedExecutor, isExecutableDecision, isHumanAuthorized, keepsPrivateReferenceContract, executionBlock } from './remediationRules';

interface Props {
  /** Signed-in operator. Without it the panel cannot narrow by role and leaves enforcement to the server. */
  session?: OperatorSession | null;
  action: ActionProposal | null;
  decision: PolicyDecision | null;
  execution: RemediationExecution | null;
  busy: boolean;
  onAuthorize: () => void;
  onExecute: () => void;
  onVerify: () => void;
}

function stateCopy(execution: RemediationExecution | null): { execution: string; verification: string; final: string } {
  if (!execution) return { execution: 'NOT SENT', verification: 'NOT STARTED', final: 'NOT STARTED' };
  if (execution.state === 'EXECUTING') return { execution: 'CLAIMED / SENDING', verification: 'NOT STARTED', final: 'IN PROGRESS' };
  if (execution.state === 'PENDING_VERIFICATION') return { execution: 'ACCEPTED', verification: 'PENDING', final: 'IN PROGRESS' };
  if (execution.state === 'COMPLETED') return { execution: 'ACCEPTED', verification: 'VERIFIED', final: 'COMPLETED' };
  if (execution.state === 'UNVERIFIED') return { execution: execution.httpCode ? 'ACCEPTED OR AMBIGUOUS' : 'AMBIGUOUS', verification: 'UNVERIFIED', final: 'UNVERIFIED' };
  return { execution: 'BLOCKED / FAILED', verification: 'NOT VERIFIED', final: 'FAILED' };
}

const PAYLOAD_VALUE_DISPLAY_LIMIT = 120;

/**
 * One trusted value. The values are real: the server takes them from the stored incident and from the resource of
 * the proposal. The incident reference is generated for machines and is named, not printed; a long text (the
 * incident summary) is shortened on screen and available through the disclosure.
 */
function PayloadEntry({ field, value }: { field: string; value: string }) {
  const readable = readableReference(value);
  if (readable === null) return <code>{field}=internal reference</code>;
  if (readable.length <= PAYLOAD_VALUE_DISPLAY_LIMIT) return <code>{field}={readable}</code>;
  return <ExpandableValue key={readable} label={field} value={readable}
    preview={`${field}=${readable.slice(0, PAYLOAD_VALUE_DISPLAY_LIMIT)}…`} />;
}

/** The stable code of a failure, in small type beside the sentence that explains it. */
function FailureCode({ code }: { code?: string | null }) {
  return code ? <small className="technical-code">Code <code>{code}</code></small> : null;
}

function authorizationTimestamp(value: string): string {
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? 'INVALID — BLOCKED' : date.toLocaleString();
}

export function RemediationPanel({ session = null, action, decision, execution, busy, onAuthorize, onExecute, onVerify }: Props) {
  const authorities = session?.authorities ?? [];
  const roleBoundaryKnown = Boolean(session?.authenticated && authorities.length > 0);
  const hasApproverAuthority = !roleBoundaryKnown || authorities.includes('APPROVER');
  const hasExecutorAuthority = !roleBoundaryKnown || authorities.includes('EXECUTOR');
  const samePrincipalAsApprover = Boolean(
    session?.enterpriseSeparationOfDuties
      && session.username
      && action?.remediationAuthorizedBy
      && session.username === action.remediationAuthorizedBy,
  );

  const isPrivateNotification = action?.action === 'notify-security';
  const hasVerifiedExecutor = hasProtectedExecutor(action);
  const hasApprovedDestination = Boolean(action?.host);
  const normalPayload = action?.normalPayload ?? {};
  const payloadEntries = Object.entries(normalPayload);
  const allowedPayloadEntries = payloadEntries.filter(([field]) => decision?.allowedFields.includes(field));
  const removedPayloadEntries = payloadEntries.filter(([field]) => decision?.redactedFields.includes(field));
  const hasRequiredPrivateReference = keepsPrivateReferenceContract(action, decision);
  const decisionCanExecute = isExecutableDecision(action, decision);
  const statusAuthorized = isHumanAuthorized(action);
  const human = humanAuthorizationState(action, decision);
  const hasBoundAuthorization = statusAuthorized;
  const legacyAuthorizationNeedsRebind = human === 'REAUTHORIZE' && !execution;
  const authorizationState = statusAuthorized ? 'AUTHORIZED' : legacyAuthorizationNeedsRebind
    ? 'REAUTHORIZATION REQUIRED' : human === 'INCOMPLETE' ? 'REVIEW REQUIRED' : 'NOT AUTHORIZED';
  const baseCanAuthorize = Boolean(hasVerifiedExecutor && hasApprovedDestination && action && decisionCanExecute
    && !execution && ((action.status === 'EVALUATED' && human === 'REQUIRED') || legacyAuthorizationNeedsRebind));
  const baseCanExecute = Boolean(hasVerifiedExecutor && hasApprovedDestination && action && decisionCanExecute
    && action.status === 'REMEDIATION_AUTHORIZED' && hasBoundAuthorization && !execution);
  const baseCanVerify = Boolean(hasVerifiedExecutor && execution && (execution.state === 'EXECUTING' ||
    ((execution.state === 'PENDING_VERIFICATION' || execution.state === 'UNVERIFIED') && execution.operationId)));
  const canAuthorize = baseCanAuthorize && hasApproverAuthority;
  const canExecute = baseCanExecute && hasExecutorAuthority && !samePrincipalAsApprover;
  const canVerify = baseCanVerify && (execution?.state === 'EXECUTING' ? authorities.includes('EXECUTOR') : hasExecutorAuthority) && !samePrincipalAsApprover;
  const state = stateCopy(execution);
  const proofState = execution ? (execution.httpCode ? 'ISSUED FOR EXECUTION' : 'NOT CONFIRMED') : hasBoundAuthorization ? 'REQUIRED ON EXECUTE' : 'NOT ISSUED';
  const runtimeProofState = execution?.httpCode ? 'VERIFIED' : execution ? 'NOT CONFIRMED' : 'NOT RUN';
  const executorBindingState = execution?.httpCode ? 'BOUND TO VERIFIED PROOF' : execution ? 'NOT CONFIRMED' : 'CHECKED AT EXECUTION';
  const actionLabel = isPrivateNotification ? 'security notification' : 'credential revocation';
  const expectedState = isPrivateNotification ? 'DELIVERED' : 'REVOKED';
  const requestedPrivateReference = isPrivateNotification ? action?.privateRefs.join(', ') || 'MISSING — BLOCKED' : 'NONE';
  const separationState = execution?.executionPrincipal && action?.remediationAuthorizedBy
    ? execution.executionPrincipal === action.remediationAuthorizedBy ? 'SAME OPERATOR' : 'DIFFERENT OPERATORS'
    : 'NOT YET PROVEN';

  return (
    <Surface aria-labelledby="remediation-title">
      <SectionHeader eyebrow="Secretless remediation" title="Protected execution" titleId="remediation-title" icon={<LockKeyhole aria-hidden="true" />} tone="success" />
      <p className="card-copy">Proposals specify field names only. The server fills each value from the stored incident and from the resource of the proposal, and leaves out a field that has no such source; the Guard runtime policy then removes unnecessary fields before protected egress. Approved private profile data remains a logical reference until Guard runtime resolves it for egress.</p>
      {isPrivateNotification && <InlineNotice>The application carries only the logical reference <strong>verified_email</strong>. Guard runtime resolves the private recipient inside protected execution and returns only sanitized delivery metadata; the plaintext recipient is not returned to the browser or stored by the application.</InlineNotice>}
      {action && !hasVerifiedExecutor && <InlineNotice>This action can be evaluated by the Guard runtime policy, but it has no protected executor or independent completion verifier. Protected execution is implemented only for credential revocation and private security notification.</InlineNotice>}
      {hasVerifiedExecutor && decision?.decision === 'DENY' && <InlineNotice>A DENY decision cannot enter protected remediation.</InlineNotice>}
      {hasVerifiedExecutor && decision && decision.decision !== 'DENY' && !decisionCanExecute && !executionBlock(action, decision) && <InlineNotice>Execution is blocked because the policy-minimized result no longer satisfies all required fields or the action-specific private-reference contract.</InlineNotice>}
      {roleBoundaryKnown && baseCanAuthorize && !hasApproverAuthority && <InlineNotice>You can review this decision, but your human authority cannot approve remediation. An APPROVER must authorize it.</InlineNotice>}
      {roleBoundaryKnown && (baseCanExecute || baseCanVerify) && !hasExecutorAuthority && <InlineNotice>You can review this remediation, but your human authority cannot execute or verify it. An EXECUTOR must perform this step.</InlineNotice>}
      {samePrincipalAsApprover && (baseCanExecute || baseCanVerify) && <div className="feedback feedback-error remediation-status-message" role="alert"><CircleAlert aria-hidden="true" /><span>Enterprise separation of duties blocks this account because the same principal authorized the remediation. Sign in with a different EXECUTOR principal.</span></div>}

      {action && decision && (
        <div role="region" aria-label="Guard runtime payload minimization">
          <div className="field-list"><span>Requested fields</span>{action.fields.map((field) => <code key={field}>{field}</code>)}</div>
          {decision.allowedFields.length > 0 && <div className="field-list"><span>Allowed for egress</span>{decision.allowedFields.map((field) => <code key={field}>{field}</code>)}</div>}
          {decision.redactedFields.length > 0 && <div className="field-list"><span>Removed before egress</span>{decision.redactedFields.map((field) => <code key={field}>{field}</code>)}</div>}
          {payloadEntries.length > 0 && <div className="field-list"><span>Trusted values from the incident</span>{payloadEntries.map(([field, value]) => <PayloadEntry key={field} field={field} value={value} />)}</div>}
          {allowedPayloadEntries.length > 0 && <div className="field-list"><span>Protected egress payload</span>{allowedPayloadEntries.map(([field, value]) => <PayloadEntry key={field} field={field} value={value} />)}</div>}
          {removedPayloadEntries.length > 0 && <InlineNotice>{removedPayloadEntries.length} trusted value{removedPayloadEntries.length === 1 ? ' was' : 's were'} removed by policy and will not be serialized into the external request.</InlineNotice>}
        </div>
      )}

      {hasVerifiedExecutor && action && decisionCanExecute && (
        <div className="remediation-state-panel" role="region" aria-label="Approved remediation destination and authorization proof status">
          <div><span>Policy decision</span><strong>{decision?.decision}</strong></div>
          <div><span>Approved destination</span><strong>{action.host || 'MISSING — BLOCKED'}</strong></div>
          <div><span>Human authorization</span><strong>{authorizationState}</strong></div>
          {hasBoundAuthorization && <div><span>Authorized by</span><strong>{action.remediationAuthorizedBy}</strong></div>}
          {hasBoundAuthorization && action.remediationAuthorizedAt && <div><span>Authorized at</span><strong>{authorizationTimestamp(action.remediationAuthorizedAt)}</strong></div>}
          {execution?.executionPrincipal && <div><span>Execution principal</span><strong>{execution.executionPrincipal}</strong></div>}
          <div><span>Current separation rule</span><strong>{session?.enterpriseSeparationOfDuties == null ? 'UNKNOWN' : session.enterpriseSeparationOfDuties ? 'ENFORCED' : 'NOT ENFORCED'}</strong></div>
          <div><span>Recorded operators</span><strong>{separationState}</strong></div>
          <div><span>One-time authorization proof</span><strong>{proofState}</strong></div>
          <div><span>Guard runtime execution proof check</span><strong>{runtimeProofState}</strong></div>
          <div><span>Protected Executor identity</span><strong>{executorBindingState}</strong></div>
          {isPrivateNotification && <>
            <div><span>Logical private reference</span><strong>{requestedPrivateReference}</strong></div>
            <div><span>Resolution boundary</span><strong>GUARD RUNTIME PROTECTED EXECUTION</strong></div>
            <div><span>Plaintext visible to app</span><strong>NO</strong></div>
            <div><span>Delivery verification</span><strong>{execution?.state === 'COMPLETED' ? 'DELIVERED + RESOLUTION VERIFIED' : state.verification}</strong></div>
          </>}
        </div>
      )}
      {human === 'INCOMPLETE' && <InlineNotice>Authorization record incomplete. Review the action.</InlineNotice>}
      {legacyAuthorizationNeedsRebind && <div className="feedback feedback-error remediation-status-message" role="alert"><CircleAlert aria-hidden="true" /><span>This authorization predates operator provenance binding. Re-authorize it with the current authenticated operator before protected execution.</span></div>}
      {executionBlock(action, decision) && <div className="feedback feedback-error remediation-status-message" role="alert"><CircleAlert aria-hidden="true" /><span>{executionBlock(action, decision)}</span></div>}
      {isPrivateNotification && action && decision && decision.decision !== 'DENY' && !hasRequiredPrivateReference && <div className="feedback feedback-error remediation-status-message" role="alert"><CircleAlert aria-hidden="true" /><span>Execution is blocked because security notification requires exactly the logical private reference verified_email to remain policy-allowed. Plaintext recipients and placeholder literals are not accepted.</span></div>}
      {canAuthorize && <Button variant="primary" onClick={onAuthorize} disabled={busy}><ShieldCheck aria-hidden="true" />{legacyAuthorizationNeedsRebind ? `Re-authorize ${actionLabel}` : `Authorize ${actionLabel}`}</Button>}
      {canExecute && <>
        <div className="success-state"><ShieldCheck aria-hidden="true" /><span>Human authorization is bound to the authenticated approver, exact destination, trusted payload, private-reference set, policy and Protected Executor. Enforced separation of duties additionally requires a different EXECUTOR principal before protected egress.</span></div>
        <Button variant="primary" onClick={onExecute} disabled={busy}><PlayCircle aria-hidden="true" />Execute protected {actionLabel}</Button>
      </>}

      {hasVerifiedExecutor && (execution || statusAuthorized) && (
        <div className="remediation-state-panel" role="region" aria-label="Remediation execution and verification status">
          <div><span>Authorization</span><strong>{authorizationState}</strong></div>
          <div><span>Execution</span><strong>{state.execution}</strong></div>
          <div><span>Expected endpoint state</span><strong>{expectedState}</strong></div>
          <div><span>Verification</span><strong>{state.verification}</strong></div>
          <div><span>Final state</span><strong>{state.final}</strong></div>
        </div>
      )}

      {hasVerifiedExecutor && execution?.state === 'PENDING_VERIFICATION' && <div className="inline-notice remediation-status-message"><Clock3 aria-hidden="true" /><span>The one-time proof passed the protected Guard runtime execution boundary and the endpoint accepted the request, but completion still depends on independent verification of {expectedState}.</span></div>}
      {hasVerifiedExecutor && execution?.state === 'UNVERIFIED' && <div className="inline-notice remediation-status-message"><CircleAlert aria-hidden="true" /><span>{unprovenExplanation(execution.failureCode)} <FailureCode code={execution.failureCode} /></span></div>}
      {hasVerifiedExecutor && execution?.state === 'FAILED' && <div className="feedback feedback-error remediation-status-message" role="alert"><CircleAlert aria-hidden="true" /><span>{refusalExplanation(execution.failureCode)} <FailureCode code={execution.failureCode} /></span></div>}
      {hasVerifiedExecutor && execution && <EndpointScope />}
      {hasVerifiedExecutor && execution?.state === 'COMPLETED' && <div className="success-state"><CheckCircle2 aria-hidden="true" /><span>{isPrivateNotification ? 'Independent endpoint read-back verified DELIVERED and confirmed private-recipient resolution inside Guard runtime. The plaintext recipient was not returned to the application.' : 'Independent endpoint read-back verified REVOKED. This remediation is now COMPLETED.'}</span></div>}

      {execution?.state === 'EXECUTING' && <InlineNotice>Checking status does not resend this action. If the outcome remains unknown, review the activity with an operator.</InlineNotice>}
      {canVerify && <Button onClick={onVerify} disabled={busy}><RefreshCw aria-hidden="true" />{execution?.state === 'EXECUTING' ? 'Check execution status' : 'Verify external state'}</Button>}
      {hasVerifiedExecutor && execution && <p className="remediation-meta">Verification attempts: {execution.verificationAttempts}</p>}
    </Surface>
  );
}
