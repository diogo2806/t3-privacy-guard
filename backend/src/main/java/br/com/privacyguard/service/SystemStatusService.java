package br.com.privacyguard.service;

import br.com.privacyguard.integration.AiAgentClient;
import br.com.privacyguard.integration.RuntimeStatusClient;
import br.com.privacyguard.integration.RuntimeStatusClient.AgentStatus;
import br.com.privacyguard.integration.RuntimeStatusClient.ContractIdentity;
import br.com.privacyguard.integration.RuntimeStatusClient.DelegationStatus;
import br.com.privacyguard.integration.RuntimeStatusClient.EnterpriseIntegrationReadiness;
import br.com.privacyguard.integration.RuntimeStatusClient.EnterpriseVerificationContract;
import br.com.privacyguard.integration.RuntimeStatusClient.ExecutorStatus;
import br.com.privacyguard.integration.RuntimeStatusClient.RuntimeReadiness;
import br.com.privacyguard.integration.RuntimeStatusClient.TenantStatus;
import br.com.privacyguard.security.SecurityRemediationCredential;
import java.util.List;
import java.util.Optional;
import org.springframework.stereotype.Service;

@Service
public class SystemStatusService {
    private final AiAgentClient provider;
    private final RuntimeStatusClient runtime;
    private final SecurityRemediationCredential remediationCredential;

    public SystemStatusService(RuntimeStatusClient runtime, SecurityRemediationCredential remediationCredential, AiAgentClient provider) {
        this.provider = provider;
        this.runtime = runtime;
        this.remediationCredential = remediationCredential;
    }

    public SystemStatusResponse status() {
        boolean runtimeReachable = runtime.health();
        Optional<TenantStatus> tenant = runtime.tenantStatus();
        Optional<AgentStatus> agent = runtime.agentStatus();
        Optional<ExecutorStatus> executor = runtime.executorStatus();
        Optional<EnterpriseIntegrationReadiness> enterpriseIntegration = runtimeReachable ? runtime.enterpriseIntegrationReadiness() : Optional.empty();
        Optional<ContractIdentity> contract = runtime.contractIdentity();
        Optional<DelegationStatus> proposalDelegation = contract.flatMap(value -> runtime.delegationStatus(value.contractId()));
        Optional<DelegationStatus> executorDelegation = contract.flatMap(value -> runtime.executorDelegationStatus(value.contractId()));

        boolean tenantAuthenticated = tenant.map(TenantStatus::ready).orElse(false);
        boolean agentAuthenticated = agent.map(AgentStatus::ready).orElse(false);
        boolean executorAuthenticated = executor.map(ExecutorStatus::ready).orElse(false);
        String authenticatedAgentDid = agent.map(AgentStatus::agentDid).orElse(null);
        String authenticatedExecutorDid = executor.map(ExecutorStatus::executorDid).orElse(null);
        boolean contractResolved = contract.isPresent();
        String delegationMemberState = proposalDelegation.map(DelegationStatus::memberState).orElse("UNKNOWN");
        String delegationEffectiveState = proposalDelegation.map(DelegationStatus::effectiveState).orElse("UNKNOWN");
        String executorDelegationMemberState = executorDelegation.map(DelegationStatus::memberState).orElse("UNKNOWN");
        String executorDelegationEffectiveState = executorDelegation.map(DelegationStatus::effectiveState).orElse("UNKNOWN");
        String enterpriseIntegrationState = enterpriseIntegration.map(EnterpriseIntegrationReadiness::state).orElse("UNKNOWN");
        String enterpriseIntegrationDiagnosticCode = enterpriseIntegration
            .map(EnterpriseIntegrationReadiness::diagnosticCode)
            .orElse("TRUST_RUNTIME_UNAVAILABLE");
        boolean enterpriseIntegrationReady = "READY".equals(enterpriseIntegrationState);

        boolean evaluationReady = tenantAuthenticated
            && agentAuthenticated
            && contractResolved
            && "ACTIVE".equals(delegationMemberState)
            && "ACTIVE".equals(delegationEffectiveState);
        boolean protectedRemediationReady = evaluationReady
            && executorAuthenticated
            && "ACTIVE".equals(executorDelegationMemberState)
            && "ACTIVE".equals(executorDelegationEffectiveState);

        String message = statusMessage(
            runtimeReachable,
            delegationMemberState,
            delegationEffectiveState,
            executorDelegationMemberState,
            executorDelegationEffectiveState,
            evaluationReady,
            protectedRemediationReady,
            runtimeReachable ? runtime.runtimeReadiness() : Optional.empty(),
            enterpriseIntegrationState
        );

        return new SystemStatusResponse(
            provider.isEnabled(),
            runtimeReachable,
            tenantAuthenticated,
            tenant.map(TenantStatus::network).orElse(null),
            tenant.map(TenantStatus::tenantDid).orElse(null),
            agent.map(AgentStatus::configured).orElse(false),
            agentAuthenticated,
            authenticatedAgentDid,
            executor.map(ExecutorStatus::configured).orElse(false),
            executorAuthenticated,
            authenticatedExecutorDid,
            contractResolved,
            contract.map(ContractIdentity::contractId).orElse(null),
            contract.map(ContractIdentity::contractVersion).orElse(null),
            evaluationReady,
            protectedRemediationReady,
            enterpriseIntegrationState,
            enterpriseIntegrationDiagnosticCode,
            enterpriseIntegrationReady,
            enterpriseIntegration.map(EnterpriseIntegrationReadiness::readyActions).orElse(null),
            remediationCredential.isConfigured(),
            enterpriseIntegration.map(EnterpriseIntegrationReadiness::executionConfigured).orElse(null),
            enterpriseIntegration.map(EnterpriseIntegrationReadiness::verificationConfigured).orElse(null),
            enterpriseIntegration.map(EnterpriseIntegrationReadiness::credentialConfigured).orElse(null),
            enterpriseIntegration.map(EnterpriseIntegrationReadiness::executionHost).orElse(null),
            enterpriseIntegration.map(EnterpriseIntegrationReadiness::verificationHost).orElse(null),
            enterpriseIntegration.map(EnterpriseIntegrationReadiness::policyAllowsExecutionHost).orElse(null),
            enterpriseIntegration.map(EnterpriseIntegrationReadiness::policyAllowsVerificationHost).orElse(null),
            enterpriseIntegration.map(EnterpriseIntegrationReadiness::executorDelegationAllowsExecutionHost).orElse(null),
            enterpriseIntegration.map(EnterpriseIntegrationReadiness::executorDelegationAllowsVerificationHost).orElse(null),
            enterpriseIntegration.map(EnterpriseIntegrationReadiness::supportedExecutableActions).map(SystemStatusService::safeList).orElse(List.of()),
            enterpriseIntegration.map(EnterpriseIntegrationReadiness::supportedVerifiedActions).map(SystemStatusService::safeList).orElse(List.of()),
            enterpriseIntegration.map(EnterpriseIntegrationReadiness::verificationContracts).map(SystemStatusService::safeVerificationContracts).orElse(List.of()),
            enterpriseIntegration.map(EnterpriseIntegrationReadiness::evaluationOnlyActions).map(SystemStatusService::safeList).orElse(List.of()),
            enterpriseIntegration.map(EnterpriseIntegrationReadiness::checkedAt).orElse(null),
            delegationMemberState,
            delegationEffectiveState,
            proposalDelegation.map(DelegationStatus::functions).map(SystemStatusService::safeList).orElse(List.of()),
            proposalDelegation.map(DelegationStatus::scopes).map(SystemStatusService::safeList).orElse(List.of()),
            proposalDelegation.map(DelegationStatus::allowedHosts).map(SystemStatusService::safeList).orElse(List.of()),
            proposalDelegation.map(DelegationStatus::checkedFunctions).map(SystemStatusService::safeList).orElse(List.of()),
            proposalDelegation.map(DelegationStatus::checkedScopes).map(SystemStatusService::safeList).orElse(List.of()),
            executorDelegationMemberState,
            executorDelegationEffectiveState,
            executorDelegation.map(DelegationStatus::functions).map(SystemStatusService::safeList).orElse(List.of()),
            executorDelegation.map(DelegationStatus::scopes).map(SystemStatusService::safeList).orElse(List.of()),
            executorDelegation.map(DelegationStatus::allowedHosts).map(SystemStatusService::safeList).orElse(List.of()),
            executorDelegation.map(DelegationStatus::checkedFunctions).map(SystemStatusService::safeList).orElse(List.of()),
            executorDelegation.map(DelegationStatus::checkedScopes).map(SystemStatusService::safeList).orElse(List.of()),
            message
        );
    }

    /**
     * One sentence for the status bar, shown as it is. The runtime runs inside this application, so the text is about
     * what the runtime can do and what is still missing in the configuration, never about credentials between services.
     */
    private static String statusMessage(
        boolean runtimeReachable,
        String proposalMemberState,
        String proposalEffectiveState,
        String executorMemberState,
        String executorEffectiveState,
        boolean evaluationReady,
        boolean protectedRemediationReady,
        Optional<RuntimeReadiness> readiness,
        String integrationState
    ) {
        if (!runtimeReachable) return "Guard runtime is not available; policy evaluation and remediation fail closed.";
        if ("UNKNOWN".equals(proposalMemberState)) return "The proposal role could not be confirmed; policy evaluation remains unavailable.";
        if (!"ACTIVE".equals(proposalMemberState)) return "Guard runtime has no proposal role available; policy evaluation is not ready.";
        if ("DENIED".equals(proposalEffectiveState)) return "The proposal role is not granted evaluate-action; policy evaluation is not ready.";
        if (!"ACTIVE".equals(proposalEffectiveState)) return "The proposal role's access could not be confirmed; policy evaluation remains unavailable.";
        if (evaluationReady && "UNKNOWN".equals(executorMemberState)) {
            return "Policy evaluation is ready, but the protected executor role could not be confirmed; protected remediation remains unavailable.";
        }
        if (evaluationReady && !"ACTIVE".equals(executorMemberState)) {
            return "Policy evaluation is ready, but Guard runtime has no protected executor role available; protected remediation remains unavailable.";
        }
        if (evaluationReady && "DENIED".equals(executorEffectiveState)) {
            return "Policy evaluation is ready, but the protected executor is not granted execute-remediation and verify-remediation.";
        }
        if (evaluationReady && !"ACTIVE".equals(executorEffectiveState)) {
            return "Policy evaluation is ready, but the protected executor's access could not be confirmed.";
        }
        if (protectedRemediationReady) {
            String missing = readiness.map(SystemStatusService::missingConfiguration).orElse(null);
            if (missing != null) return missing;
            if ("UNKNOWN".equals(integrationState)) return "External readiness could not be confirmed.";
            if ("MISMATCH".equals(integrationState)) {
                return "Guard runtime is ready, but the active policy does not allow the configured security endpoint; check readiness by action.";
            }
            if ("INCOMPLETE".equals(integrationState)) {
                return "Guard runtime is ready, but the external integration is incomplete; check readiness by action.";
            }
            return "Guard runtime controls are ready: policy evaluation, protected execution and independent verification are available.";
        }
        return "Guard runtime did not report its readiness; policy evaluation and remediation remain unavailable.";
    }

    /** The first missing piece of configuration, in the order an administrator would fix them; null when nothing is missing. */
    private static String missingConfiguration(RuntimeReadiness readiness) {
        if ("UNAVAILABLE".equals(readiness.policyState())) {
            return "No policy could be read; every evaluation is denied until a valid policy is in place.";
        }
        if (!"AVAILABLE".equals(readiness.policyState())) {
            return "The policy is not valid; every evaluation is denied until a valid policy is published.";
        }
        if (!readiness.storageWritable()) {
            return "Guard runtime cannot write to its data directory (activity log, replay protection and policy versions); nothing can be executed.";
        }
        if (!readiness.endpointConfigurationValid()) {
            return "Policy evaluation is ready, but the security endpoint addresses are missing or invalid; check readiness by action.";
        }
        if (!readiness.securityApiKeyConfigured()) {
            return "Policy evaluation is ready, but the security endpoint key is not configured; check readiness by action.";
        }
        if (!readiness.verifiedEmailConfigured()) {
            return "The verified e-mail is not configured. Notifications cannot be sent. Check readiness by action.";
        }
        return null;
    }

    private static List<String> safeList(List<String> values) {
        return values == null ? List.of() : List.copyOf(values);
    }

    private static List<EnterpriseVerificationContract> safeVerificationContracts(List<EnterpriseVerificationContract> values) {
        return values == null ? List.of() : List.copyOf(values);
    }

    public record SystemStatusResponse(
        boolean aiProviderEnabled,
        boolean runtimeReachable,
        boolean tenantAuthenticated,
        String network,
        String tenantDid,
        boolean agentConfigured,
        boolean agentAuthenticated,
        String agentDid,
        boolean executorConfigured,
        boolean executorAuthenticated,
        String executorDid,
        boolean contractResolved,
        String contractId,
        String contractVersion,
        boolean evaluationReady,
        boolean protectedRemediationReady,
        String enterpriseIntegrationState,
        String enterpriseIntegrationDiagnosticCode,
        boolean enterpriseIntegrationReady,
        List<String> enterpriseReadyActions,
        boolean firstPartyRemediationAdapterConfigured,
        Boolean enterpriseExecutionConfigured,
        Boolean enterpriseVerificationConfigured,
        Boolean enterpriseCredentialConfigured,
        String enterpriseExecutionHost,
        String enterpriseVerificationHost,
        Boolean enterprisePolicyAllowsExecutionHost,
        Boolean enterprisePolicyAllowsVerificationHost,
        Boolean enterpriseExecutorDelegationAllowsExecutionHost,
        Boolean enterpriseExecutorDelegationAllowsVerificationHost,
        List<String> enterpriseSupportedExecutableActions,
        List<String> enterpriseSupportedVerifiedActions,
        List<EnterpriseVerificationContract> enterpriseVerificationContracts,
        List<String> enterpriseEvaluationOnlyActions,
        String enterpriseIntegrationCheckedAt,
        String delegationMemberState,
        String delegationEffectiveState,
        List<String> delegatedFunctions,
        List<String> delegatedScopes,
        List<String> allowedHosts,
        List<String> delegationCheckedFunctions,
        List<String> delegationCheckedScopes,
        String executorDelegationMemberState,
        String executorDelegationEffectiveState,
        List<String> executorDelegatedFunctions,
        List<String> executorDelegatedScopes,
        List<String> executorAllowedHosts,
        List<String> executorDelegationCheckedFunctions,
        List<String> executorDelegationCheckedScopes,
        String message
    ) {}
}
