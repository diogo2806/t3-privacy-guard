import { KeyRound, RefreshCw, Server, Shield, UserRoundCog } from 'lucide-react';
import type { DelegationState, EffectiveDelegationState, SystemStatus } from '../../services/privacyGuardApi';
import { EnterpriseIntegrationStatus } from '../integration/EnterpriseIntegrationStatus';
import { Button } from '../ui/Button';
import { StatusBadge, type StateTone } from '../ui/StatusBadge';

interface Props { status: SystemStatus | null; loading: boolean; onRefresh: () => void; }

function grantLabel(state?: DelegationState): string {
  if (state === 'ACTIVE') return 'Granted';
  if (state === 'NOT_GRANTED') return 'Not granted';
  return 'Unknown';
}

function effectiveTone(state?: EffectiveDelegationState): StateTone {
  return state === 'ACTIVE' ? 'ok' : 'off';
}

function effectiveLabel(state?: EffectiveDelegationState): string {
  if (state === 'ACTIVE') return 'Confirmed';
  if (state === 'DENIED') return 'Denied';
  return 'Unknown';
}

function list(values: string[] | undefined, empty: string): string {
  return values?.length ? values.join(', ') : empty;
}

export function SystemStatusBar({ status, loading, onRefresh }: Props) {
  const runtimeReady = Boolean(status?.protectedRemediationReady);
  const evaluationOnly = Boolean(status?.evaluationReady && !status.protectedRemediationReady);
  const overallTone: StateTone = loading ? 'pending' : runtimeReady ? 'ok' : evaluationOnly ? 'pending' : 'off';
  const overallLabel = loading
    ? 'Checking Guard runtime controls'
    : runtimeReady
      ? 'Runtime access granted'
      : evaluationOnly
        ? 'Evaluation ready · execution blocked'
        : 'Guard runtime controls incomplete';

  return (
    <>
      <section className="status-panel status-panel-secondary" aria-label="Live Guard runtime operational status">
        <div className="status-overview">
          <div>
            <p className="eyebrow">Technical Guard runtime authorization</p>
            <h2>Live runtime controls</h2>
            <p>{loading
              ? 'Checking the controls used to evaluate and execute protected actions.'
              : runtimeReady
                ? 'Guard runtime confirmed the exact function grants required for Proposal evaluation and Protected Executor remediation.'
                : evaluationOnly
                  ? 'Proposal evaluation is effectively authorized, but protected remediation is not ready.'
                  : 'One or more Guard runtime controls are unavailable or denied. A function grant alone never makes an operation ready.'}</p>
          </div>
          <StatusBadge tone={overallTone}>{overallLabel}</StatusBadge>
        </div>

        <div className="status-footer">
          <p>{status?.message ?? 'Live operational details have not been loaded yet.'}</p>
          <Button variant="ghost" onClick={onRefresh} disabled={loading}><RefreshCw aria-hidden="true" />{loading ? 'Refreshing…' : 'Refresh status'}</Button>
        </div>

        <details className="status-details">
          <summary>Show technical details</summary>
          <div className="status-grid">
            <div className="status-item"><Server aria-hidden="true" /><div><span>Guard runtime</span><StatusBadge tone={status?.runtimeReachable ? 'ok' : 'off'}>{status?.runtimeReachable ? 'Available' : 'Unavailable'}</StatusBadge></div></div>
            <div className="status-item"><Shield aria-hidden="true" /><div><span>Tenant</span><StatusBadge tone={status?.tenantAuthenticated ? 'ok' : 'off'}>{status?.tenantAuthenticated ? 'Resolved' : 'Unavailable'}</StatusBadge></div></div>
            <div className="status-item"><Shield aria-hidden="true" /><div><span>Policy contract</span><StatusBadge tone={status?.contractResolved ? 'ok' : 'off'}>{status?.contractResolved ? 'Resolved' : 'Unavailable'}</StatusBadge></div></div>
            <div className="status-item"><UserRoundCog aria-hidden="true" /><div><span>Proposal agent</span><StatusBadge tone={status?.agentAuthenticated ? 'ok' : 'off'}>{status?.agentAuthenticated ? 'Access granted · evaluate only' : status?.agentConfigured ? 'Not ready' : 'Not configured'}</StatusBadge></div></div>
            <div className="status-item"><KeyRound aria-hidden="true" /><div><span>Proposal function grant</span><StatusBadge tone={status?.delegationMemberState === 'ACTIVE' ? 'ok' : 'off'}>{grantLabel(status?.delegationMemberState)}</StatusBadge></div></div>
            <div className="status-item"><KeyRound aria-hidden="true" /><div><span>Proposal effective Guard runtime access</span><StatusBadge tone={effectiveTone(status?.delegationEffectiveState)}>{effectiveLabel(status?.delegationEffectiveState)}</StatusBadge></div></div>
            <div className="status-item"><UserRoundCog aria-hidden="true" /><div><span>Protected executor</span><StatusBadge tone={status?.executorAuthenticated ? 'ok' : 'off'}>{status?.executorAuthenticated ? 'Access granted · execute + verify' : status?.executorConfigured ? 'Not ready' : 'Not configured'}</StatusBadge></div></div>
            <div className="status-item"><KeyRound aria-hidden="true" /><div><span>Executor function grant</span><StatusBadge tone={status?.executorDelegationMemberState === 'ACTIVE' ? 'ok' : 'off'}>{grantLabel(status?.executorDelegationMemberState)}</StatusBadge></div></div>
            <div className="status-item"><KeyRound aria-hidden="true" /><div><span>Executor effective Guard runtime access</span><StatusBadge tone={effectiveTone(status?.executorDelegationEffectiveState)}>{effectiveLabel(status?.executorDelegationEffectiveState)}</StatusBadge></div></div>
            <div className="status-item"><Shield aria-hidden="true" /><div><span>Proposal evaluation</span><StatusBadge tone={status?.evaluationReady ? 'ok' : 'off'}>{status?.evaluationReady ? 'Ready' : 'Not ready'}</StatusBadge></div></div>
            <div className="status-item"><Shield aria-hidden="true" /><div><span>Protected remediation</span><StatusBadge tone={status?.protectedRemediationReady ? 'ok' : 'off'}>{status?.protectedRemediationReady ? 'Access granted' : 'Not ready'}</StatusBadge></div></div>
          </div>
          <div className="status-meta">
            <div><span>Proposal grant functions</span><code>{list(status?.delegatedFunctions, 'None observed')}</code></div>
            <div><span>Proposal checked functions</span><code>{list(status?.delegationCheckedFunctions, 'Not checked')}</code></div>
            <div><span>Proposal allowed hosts</span><code>{list(status?.allowedHosts, 'None')}</code></div>
            <div><span>Executor grant functions</span><code>{list(status?.executorDelegatedFunctions, 'None observed')}</code></div>
            <div><span>Executor checked functions</span><code>{list(status?.executorDelegationCheckedFunctions, 'Not checked')}</code></div>
            <div><span>Executor allowed hosts</span><code>{list(status?.executorAllowedHosts, 'None observed')}</code></div>
          </div>
        </details>
      </section>
      <EnterpriseIntegrationStatus status={status} loading={loading} />
    </>
  );
}
