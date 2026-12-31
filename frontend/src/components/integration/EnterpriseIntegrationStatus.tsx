import { BadgeCheck, KeyRound, Link2, ServerCog, ShieldCheck } from 'lucide-react';
import type {
  EnterpriseIntegrationDiagnosticCode,
  EnterpriseIntegrationState,
  SystemStatus,
} from '../../services/privacyGuardApi';
import { StatusBadge, type StateTone } from '../ui/StatusBadge';

interface Props {
  status: SystemStatus | null;
  loading: boolean;
}

const DIAGNOSTIC_COPY: Record<Exclude<EnterpriseIntegrationDiagnosticCode, 'NONE'>, string> = {
  POLICY_UNAVAILABLE: 'The active protected policy could not be read from Guard runtime.',
  POLICY_INVALID: 'The active protected policy could not be validated.',
  PRIVATE_CONFIGURATION_UNAVAILABLE: 'The protected execution configuration could not be read from Guard runtime.',
  ENDPOINT_CONFIGURATION_INVALID: 'A protected execution endpoint is invalid or is not an HTTPS endpoint.',
  DELEGATION_UNAVAILABLE: 'Protected Executor function grants could not be confirmed.',
  TRUST_RUNTIME_UNAVAILABLE: 'Guard runtime is unavailable, so readiness could not be confirmed.',
};

function integrationStateTone(state?: EnterpriseIntegrationState): StateTone {
  if (state === 'READY') return 'ok';
  if (state === 'INCOMPLETE') return 'pending';
  return 'off';
}

function booleanPill(value: boolean | null | undefined, loading: boolean) {
  if (loading) return <StatusBadge tone="pending">Checking</StatusBadge>;
  if (value == null) return <StatusBadge tone="off">Unknown</StatusBadge>;
  return <StatusBadge tone={value ? 'ok' : 'off'}>{value ? 'Yes' : 'No'}</StatusBadge>;
}

function adapterPill(value: boolean | undefined, loading: boolean) {
  if (loading) return <StatusBadge tone="pending">Checking</StatusBadge>;
  if (value === undefined) return <StatusBadge tone="off">Unknown</StatusBadge>;
  return <StatusBadge tone={value ? 'ok' : 'off'}>{value ? 'Configured' : 'Not configured'}</StatusBadge>;
}

function observedHost(host: string | null | undefined, state: EnterpriseIntegrationState) {
  if (host) return host;
  return state === 'UNKNOWN' ? 'Unknown' : 'Not configured';
}

export function EnterpriseIntegrationStatus({ status, loading }: Props) {
  const integrationState = status?.enterpriseIntegrationState ?? 'UNKNOWN';
  const diagnosticCode: EnterpriseIntegrationDiagnosticCode = status?.enterpriseIntegrationDiagnosticCode
    ?? (integrationState === 'UNKNOWN' ? 'TRUST_RUNTIME_UNAVAILABLE' : 'NONE');
  const operational = Boolean(
    status?.protectedRemediationReady
    && status.enterpriseIntegrationReady
    && status.firstPartyRemediationAdapterConfigured
  );
  const verifiedContracts = status?.enterpriseVerificationContracts ?? [];
  const evaluationOnlyActions = status?.enterpriseEvaluationOnlyActions ?? [];

  return (
    <section className="status-panel status-panel-secondary" aria-label="Protected execution integration readiness">
      <div className="status-overview">
        <div>
          <p className="eyebrow">Enterprise integration</p>
          <h2>Protected execution integration</h2>
          <p>
            {loading
              ? 'Checking whether protected execution, independent verification, active policy and Executor grants are coherently configured.'
              : 'This is a read-only configuration and authorization check. It does not execute a remediation and does not claim endpoint health.'}
          </p>
        </div>
        <StatusBadge tone={loading ? 'pending' : integrationStateTone(integrationState)}>{loading ? 'CHECKING' : integrationState}</StatusBadge>
      </div>

      <div className="status-grid">
        <div className="status-item"><Link2 aria-hidden="true" /><div><span>Execution endpoint configured</span>{booleanPill(status?.enterpriseExecutionConfigured, loading)}</div></div>
        <div className="status-item"><Link2 aria-hidden="true" /><div><span>Independent verification configured</span>{booleanPill(status?.enterpriseVerificationConfigured, loading)}</div></div>
        <div className="status-item"><KeyRound aria-hidden="true" /><div><span>Execution credential configured</span>{booleanPill(status?.enterpriseCredentialConfigured, loading)}</div></div>
        <div className="status-item"><ServerCog aria-hidden="true" /><div><span>First-party remediation adapter</span>{adapterPill(status?.firstPartyRemediationAdapterConfigured, loading)}</div></div>
        <div className="status-item"><ShieldCheck aria-hidden="true" /><div><span>Policy allows execution host</span>{booleanPill(status?.enterprisePolicyAllowsExecutionHost, loading)}</div></div>
        <div className="status-item"><ShieldCheck aria-hidden="true" /><div><span>Policy allows verification host</span>{booleanPill(status?.enterprisePolicyAllowsVerificationHost, loading)}</div></div>
        <div className="status-item"><ShieldCheck aria-hidden="true" /><div><span>Executor grant allows execution host</span>{booleanPill(status?.enterpriseExecutorDelegationAllowsExecutionHost, loading)}</div></div>
        <div className="status-item"><ShieldCheck aria-hidden="true" /><div><span>Executor grant allows verification host</span>{booleanPill(status?.enterpriseExecutorDelegationAllowsVerificationHost, loading)}</div></div>
        <div className="status-item"><BadgeCheck aria-hidden="true" /><div><span>Operational protected workflow</span><StatusBadge tone={loading ? 'pending' : operational ? 'ok' : 'off'}>{loading ? 'CHECKING' : operational ? 'READY' : 'NOT READY'}</StatusBadge></div></div>
      </div>

      <div className="status-meta">
        <div><span>Ready actions</span><code>{loading ? 'Checking…' : status?.enterpriseReadyActions == null ? 'Unknown' : status.enterpriseReadyActions.join(', ') || 'None'}</code></div>
        <div><span>Execution host</span><code>{observedHost(status?.enterpriseExecutionHost, integrationState)}</code></div>
        <div><span>Verification host</span><code>{observedHost(status?.enterpriseVerificationHost, integrationState)}</code></div>
        <div><span>Readiness check</span><code>{status?.enterpriseIntegrationCheckedAt ? new Date(status.enterpriseIntegrationCheckedAt).toLocaleString() : 'Not available'}</code></div>
      </div>

      <div className="status-meta">
        <div>
          <span>Executable + verified</span>
          <code>{verifiedContracts.length ? verifiedContracts.map(({ action, expectedState }) => `${action} → ${expectedState}`).join(', ') : 'None confirmed'}</code>
        </div>
        <div>
          <span>Evaluation only</span>
          <code>{evaluationOnlyActions.length ? evaluationOnlyActions.join(', ') : 'None'}</code>
        </div>
      </div>

      <div className="status-footer">
        {!loading && diagnosticCode !== 'NONE' && (
          <p role="status"><strong>Readiness diagnostic:</strong> <code>{diagnosticCode}</code>. {DIAGNOSTIC_COPY[diagnosticCode]}</p>
        )}
        <p>The first-party adapter is controlled by Privacy Guard and is reported separately from Guard runtime authorization. Only canonical hostnames are shown; secrets, private paths, query strings and fragments remain inside the protected configuration boundary.</p>
      </div>
    </section>
  );
}
