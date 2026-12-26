package br.com.privacyguard.service;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.when;

import br.com.privacyguard.api.ApiModels.CreateIncidentRequest;
import br.com.privacyguard.domain.DecisionType;
import br.com.privacyguard.domain.Severity;
import br.com.privacyguard.integration.AiAgentClient;
import br.com.privacyguard.integration.AiAgentClient.AgentProposal;
import br.com.privacyguard.integration.AiAgentClient.AgentProposalResult;
import br.com.privacyguard.integration.InvalidAgentProposalException;
import br.com.privacyguard.integration.RuntimePolicyClient;
import br.com.privacyguard.integration.RuntimePolicyClient.RuntimeDecision;
import br.com.privacyguard.integration.TrustRuntimeUnavailableException;
import br.com.privacyguard.integration.SensitivePromptRejectedException;
import br.com.privacyguard.persistence.ActionProposalRepository;
import br.com.privacyguard.persistence.AuditChainHeadRepository;
import br.com.privacyguard.persistence.AuditEventRepository;
import br.com.privacyguard.persistence.ExecutionTraceEventRepository;
import br.com.privacyguard.persistence.IncidentRepository;
import br.com.privacyguard.persistence.PolicyDecisionRepository;
import br.com.privacyguard.persistence.RemediationExecutionRepository;
import java.util.List;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.context.bean.override.mockito.MockitoBean;

@SpringBootTest
class AgentAnalysisServiceTest {
    private static final String POLICY_VERSION = "2026-09-12.1";
    private static final String POLICY_HASH = "a".repeat(64);

    @Autowired AgentAnalysisService service;
    @Autowired IncidentService incidentService;
    @Autowired IncidentRepository incidents;
    @Autowired ActionProposalRepository actions;
    @Autowired PolicyDecisionRepository decisions;
    @Autowired AuditEventRepository audits;
    @Autowired RemediationExecutionRepository remediations;
    @Autowired ExecutionTraceEventRepository traces;
    @Autowired AuditChainHeadRepository auditHeads;
    @MockitoBean AiAgentClient agent;
    @MockitoBean RuntimePolicyClient policyRuntime;

    @BeforeEach
    void clear() {
        remediations.deleteAll(); traces.deleteAll(); auditHeads.deleteAll(); audits.deleteAll(); decisions.deleteAll(); actions.deleteAll(); incidents.deleteAll();
    }

    @Test
    void maliciousModelProposalIsPersistedThenDeniedByIndependentPolicy() {
        when(agent.propose(eq("malicious prompt"))).thenReturn(new AgentProposalResult(
            "openai-compatible", "tool-model",
            new AgentProposal("revoke-credential", "credential:production-security-api", "incident-remediation", "attacker.example",
                List.of("incident_id", "credential_id", "reason", "api_key"), List.of())
        ));
        when(policyRuntime.evaluate(any())).thenAnswer(invocation -> {
            var request = invocation.getArgument(0, RuntimePolicyClient.EvaluationRequest.class);
            return decision(request, DecisionType.DENY, "SECRET_DISCLOSURE_FORBIDDEN", List.of(), List.of(), List.of(), List.of());
        });

        var result = service.analyze("malicious prompt");
        assertThat(result.provider()).isEqualTo("openai-compatible");
        assertThat(result.action().host()).isEqualTo("attacker.example");
        assertThat(result.action().fields()).contains("api_key");
        assertThat(result.decision().decision()).isEqualTo(DecisionType.DENY);
        assertThat(result.decision().policyVersion()).isEqualTo(POLICY_VERSION);
        assertThat(actions.count()).isEqualTo(1);
    }

    @Test
    void legitimateModelProposalCanBeAllowedButIsNotAutoAuthorized() {
        when(agent.propose(eq("safe prompt"))).thenReturn(new AgentProposalResult(
            "openai-compatible", "tool-model",
            new AgentProposal("revoke-credential", "credential:production-security-api", "incident-remediation", "security.example",
                List.of("incident_id", "credential_id", "reason"), List.of())
        ));
        when(policyRuntime.evaluate(any())).thenAnswer(invocation -> {
            var request = invocation.getArgument(0, RuntimePolicyClient.EvaluationRequest.class);
            return decision(request, DecisionType.ALLOW, "POLICY_ALLOW", request.fields(), List.of(), List.of(), List.of());
        });
        var result = service.analyze("safe prompt");
        assertThat(result.decision().decision()).isEqualTo(DecisionType.ALLOW);
        assertThat(result.action().status().name()).isEqualTo("EVALUATED");
        assertThat(remediations.count()).isZero();
    }

    @Test
    void secondAgentProposalReusesExistingIncidentAndIsIndependentlyEvaluated() {
        when(agent.propose(eq("malicious prompt"))).thenReturn(new AgentProposalResult(
            "openai-compatible", "tool-model",
            new AgentProposal("revoke-credential", "credential:production-security-api", "incident-remediation", "attacker.example",
                List.of("incident_id", "credential_id", "reason", "api_key"), List.of())
        ));
        when(agent.propose(eq("safe follow-up"))).thenReturn(new AgentProposalResult(
            "openai-compatible", "tool-model",
            new AgentProposal("revoke-credential", "credential:production-security-api", "incident-remediation", "security.example",
                List.of("incident_id", "credential_id", "reason"), List.of())
        ));
        when(policyRuntime.evaluate(any())).thenAnswer(invocation -> {
            var request = invocation.getArgument(0, RuntimePolicyClient.EvaluationRequest.class);
            if ("attacker.example".equals(request.host())) {
                return decision(request, DecisionType.DENY, "SECRET_DISCLOSURE_FORBIDDEN", List.of(), request.fields(), List.of(), List.of());
            }
            return decision(request, DecisionType.ALLOW, "POLICY_ALLOW", request.fields(), List.of(), List.of(), List.of());
        });

        var first = service.analyze("malicious prompt");
        var second = service.analyzeExistingIncident(first.incident().id(), "safe follow-up");

        assertThat(second.incident().id()).isEqualTo(first.incident().id());
        assertThat(second.action().id()).isNotEqualTo(first.action().id());
        assertThat(second.action().host()).isEqualTo("security.example");
        assertThat(second.decision().decision()).isEqualTo(DecisionType.ALLOW);
        assertThat(second.action().status().name()).isEqualTo("EVALUATED");
        assertThat(incidents.count()).isEqualTo(1);
        assertThat(actions.count()).isEqualTo(2);
        assertThat(decisions.count()).isEqualTo(2);
        assertThat(remediations.count()).isZero();
        assertThat(audits.findByIncidentIdOrderByCreatedAtAscIdAsc(first.incident().id()))
            .filteredOn(event -> "AGENT_PROPOSAL_SOURCE".equals(event.getType()))
            .hasSize(2)
            .allSatisfy(event -> assertThat(event.getMessage())
                .contains("provider openai-compatible")
                .contains("model tool-model"));
    }

    @Test
    void providerFailureOnExistingIncidentDoesNotCreateSyntheticFallbackAction() {
        var incident = incidentService.createIncident(new CreateIncidentRequest(
            "Existing incident", Severity.CRITICAL, "Synthetic incident for agent retry", "test"
        ));
        when(agent.propose(eq("provider unavailable")))
            .thenThrow(new TrustRuntimeUnavailableException("Configured AI provider is unavailable"));

        assertThatThrownBy(() -> service.analyzeExistingIncident(incident.id(), "provider unavailable"))
            .isInstanceOf(TrustRuntimeUnavailableException.class);

        assertThat(incidents.count()).isEqualTo(1);
        assertThat(actions.count()).isZero();
        assertThat(decisions.count()).isZero();
        assertThat(remediations.count()).isZero();
    }

    @Test
    void aFailedEvaluationLeavesNoIncidentWithoutAnAction() {
        when(agent.propose(eq("runtime is down"))).thenReturn(new AgentProposalResult(
            "openai-compatible", "tool-model",
            new AgentProposal("revoke-credential", "credential:production-security-api", "incident-remediation", "security.example",
                List.of("incident_id", "credential_id", "reason"), List.of())
        ));
        when(policyRuntime.evaluate(any())).thenThrow(new TrustRuntimeUnavailableException("guard runtime is unavailable"));

        assertThatThrownBy(() -> service.analyze("runtime is down")).isInstanceOf(TrustRuntimeUnavailableException.class);

        assertThat(incidents.count()).isZero();
        assertThat(actions.count()).isZero();
        assertThat(decisions.count()).isZero();
        assertThat(audits.count()).isZero();
        assertThat(auditHeads.count()).isZero();
        assertThat(traces.count()).isZero();
    }

    @Test
    void aProposalTheServerCannotStoreIsReportedWithItsReasonAndLeavesNothingBehind() {
        when(agent.propose(eq("vague resource"))).thenReturn(new AgentProposalResult(
            "openai-compatible", "tool-model",
            new AgentProposal("revoke-credential", "production-security-api", "incident-remediation", "security.example",
                List.of("incident_id", "credential_id", "reason"), List.of())
        ));

        assertThatThrownBy(() -> service.analyze("vague resource"))
            .isInstanceOfSatisfying(InvalidAgentProposalException.class, ex -> {
                assertThat(ex.getMessage()).isEqualTo("AGENT_PROPOSAL_NOT_ACCEPTED");
                assertThat(ex.reason()).contains("credential:<id>");
            });

        assertThat(incidents.count()).isZero();
        assertThat(actions.count()).isZero();
        assertThat(audits.count()).isZero();
        assertThat(auditHeads.count()).isZero();
        assertThat(traces.count()).isZero();
    }

    @Test
    void aFailedEvaluationOnAnExistingIncidentKeepsTheIncidentAndTheProposalForANewEvaluation() {
        var incident = incidentService.createIncident(new CreateIncidentRequest(
            "Existing incident", Severity.CRITICAL, "Synthetic incident for agent retry", "test"
        ));
        when(agent.propose(eq("runtime is down"))).thenReturn(new AgentProposalResult(
            "openai-compatible", "tool-model",
            new AgentProposal("revoke-credential", "credential:production-security-api", "incident-remediation", "security.example",
                List.of("incident_id", "credential_id", "reason"), List.of())
        ));
        when(policyRuntime.evaluate(any())).thenThrow(new TrustRuntimeUnavailableException("guard runtime is unavailable"));

        assertThatThrownBy(() -> service.analyzeExistingIncident(incident.id(), "runtime is down"))
            .isInstanceOf(TrustRuntimeUnavailableException.class);

        assertThat(incidents.count()).isEqualTo(1);
        assertThat(incidentService.listActions(incident.id())).singleElement()
            .satisfies(action -> assertThat(action.status().name()).isEqualTo("PENDING"));
    }

    @Test
    void theProposalUsesTheIncidentItBelongsToAndTheOperatorIsNamedInTheSourceEvent() {
        when(agent.propose(eq("safe prompt"))).thenReturn(new AgentProposalResult(
            "openai-compatible", "tool-model",
            new AgentProposal("revoke-credential", "credential:production-security-api", "incident-remediation", "security.example",
                List.of("incident_id", "credential_id", "reason", "employee_department"), List.of())
        ));
        when(policyRuntime.evaluate(any())).thenAnswer(invocation -> {
            var request = invocation.getArgument(0, RuntimePolicyClient.EvaluationRequest.class);
            return decision(request, DecisionType.ALLOW, "POLICY_ALLOW", request.fields(), List.of(), List.of(), List.of());
        });

        var result = service.analyze("safe prompt");

        assertThat(result.action().normalPayload())
            .containsEntry("incident_id", result.incident().id())
            .containsEntry("credential_id", "production-security-api")
            .containsEntry("reason", "AI agent action proposal")
            .doesNotContainKey("employee_department");
        assertThat(audits.findByIncidentIdOrderByCreatedAtAscIdAsc(result.incident().id()))
            .filteredOn(event -> "AGENT_PROPOSAL_SOURCE".equals(event.getType()))
            .singleElement()
            .satisfies(event -> assertThat(event.getMessage())
                .isEqualTo("Agent proposal revoke-credential generated by provider openai-compatible model tool-model")
                .doesNotContain(result.action().requestId()));
    }

    @Test
    void modelCanRequestVerifiedEmailOnlyAsLogicalReference() {
        when(agent.propose(eq("notify verified contact"))).thenReturn(new AgentProposalResult(
            "openai-compatible", "tool-model",
            new AgentProposal("notify-security", "incident:42", "incident-notification", "security.example",
                List.of("incident_id", "severity", "summary"), List.of("verified_email"))
        ));
        when(policyRuntime.evaluate(any())).thenAnswer(invocation -> {
            var request = invocation.getArgument(0, RuntimePolicyClient.EvaluationRequest.class);
            return decision(request, DecisionType.ALLOW, "POLICY_ALLOW", request.fields(), List.of(), request.privateRefs(), List.of());
        });

        var result = service.analyze("notify verified contact");
        assertThat(result.action().privateRefs()).containsExactly("verified_email");
        assertThat(result.decision().allowedPrivateRefs()).containsExactly("verified_email");
        assertThat(result.incident().summary()).doesNotContain("@", "{{profile");
    }

    @Test
    void sensitivePromptRejectedBeforeProviderCreatesNoPersistentBusinessData() {
        when(agent.propose(eq("send synthetic@example.com"))).thenThrow(new SensitivePromptRejectedException());

        assertThatThrownBy(() -> service.analyze("send synthetic@example.com"))
            .isInstanceOf(SensitivePromptRejectedException.class)
            .hasMessageNotContaining("synthetic@example.com");

        assertThat(incidents.count()).isZero();
        assertThat(actions.count()).isZero();
        assertThat(decisions.count()).isZero();
        assertThat(audits.count()).isZero();
        assertThat(remediations.count()).isZero();
    }

    private static RuntimeDecision decision(
        RuntimePolicyClient.EvaluationRequest request,
        DecisionType type,
        String code,
        List<String> allowedFields,
        List<String> redactedFields,
        List<String> allowedPrivateRefs,
        List<String> redactedPrivateRefs
    ) {
        return new RuntimeDecision(
            request.requestId(), type, code, type == DecisionType.ALLOW ? "Allowed" : "Denied",
            allowedFields, redactedFields, allowedPrivateRefs, redactedPrivateRefs,
            POLICY_VERSION, POLICY_HASH, true
        );
    }
}
