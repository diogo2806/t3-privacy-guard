package br.com.privacyguard.api;

import br.com.privacyguard.privacy.IncidentDataMinimizer;
import br.com.privacyguard.audit.AuditIntegrityState;
import br.com.privacyguard.domain.AuditReconciliationStatus;
import br.com.privacyguard.domain.DecisionType;
import br.com.privacyguard.domain.ProposalStatus;
import br.com.privacyguard.domain.Severity;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;
import java.time.Instant;
import java.util.List;
import java.util.Map;

public final class ApiModels {
    private ApiModels() {}

    public record CreateIncidentRequest(
        @NotBlank @Size(max = IncidentDataMinimizer.MAX_TITLE_LENGTH) String title,
        @NotNull Severity severity,
        @NotBlank @Size(max = IncidentDataMinimizer.MAX_SUMMARY_LENGTH) String summary,
        @NotBlank @Size(max = IncidentDataMinimizer.MAX_SOURCE_LENGTH) String source
    ) {}

    public record IncidentIntakeRequest(
        @NotBlank
        @Size(max = 128)
        @Pattern(regexp = "[A-Za-z0-9][A-Za-z0-9._:-]{0,127}")
        String externalEventId,
        @NotBlank @Size(max = IncidentDataMinimizer.MAX_TITLE_LENGTH) String title,
        @NotNull Severity severity,
        @NotBlank @Size(max = IncidentDataMinimizer.MAX_SUMMARY_LENGTH) String summary
    ) {}

    public record IncidentIntakeResponse(
        IncidentResponse incident,
        boolean replayed
    ) {}

    public record IncidentResponse(
        String id,
        String title,
        Severity severity,
        String summary,
        String source,
        String status,
        Instant createdAt,
        Instant expiresAt,
        String retentionState
    ) {}

    public record CreateActionRequest(
        @NotBlank @Size(max = 128) String requestId,
        @NotBlank @Size(max = 80) String action,
        @NotBlank @Size(max = 240) String resource,
        @NotBlank @Size(max = 80) String purpose,
        @Size(max = 253) String host,
        @NotNull @Size(max = 64) List<@NotBlank @Size(max = 80) String> fields,
        @Size(max = 4) List<@NotBlank @Size(max = 64) String> privateRefs
    ) {}

    public record ActionResponse(
        String id,
        String incidentId,
        String requestId,
        String action,
        String resource,
        String purpose,
        String host,
        List<String> fields,
        Map<String, String> normalPayload,
        List<String> privateRefs,
        ProposalStatus status,
        Instant createdAt,
        String remediationAuthorizedBy,
        Instant remediationAuthorizedAt
    ) {}

    public record DecisionResponse(
        String id,
        String actionProposalId,
        DecisionType decision,
        String reasonCode,
        String reason,
        List<String> allowedFields,
        List<String> redactedFields,
        List<String> allowedPrivateRefs,
        List<String> redactedPrivateRefs,
        String policyVersion,
        String policyHash,
        Boolean requiresHumanAuthorization,
        Instant evaluatedAt
    ) {}

    public record AuditResponse(String id, String incidentId, String type, String message, Instant createdAt) {}
    public record AuditIntegrityResponse(
        AuditIntegrityState state,
        int eventsChecked,
        String head,
        String version,
        String detail
    ) {}
    public record LocalAuditEvidence(
        String id,
        String incidentId,
        String type,
        String message,
        Instant createdAt,
        AuditReconciliationStatus status,
        Long runtimeSequence,
        String runtimeFunction,
        Long matchedSequence
    ) {}
    public record RuntimeActivityEvidence(
        long sequence,
        String hash,
        Instant timestamp,
        String callerType,
        String actorDid,
        String onBehalfOfDid,
        String contractId,
        String function,
        String outcome,
        AuditReconciliationStatus status
    ) {}
    public record AuditProvenance(
        boolean localAvailable,
        boolean runtimeAvailable,
        boolean runtimeComplete,
        int matched,
        int unmatched,
        int localOnly,
        int runtimeOnly,
        String message
    ) {}
    public record AuditEvidenceResponse(
        List<LocalAuditEvidence> localEvents,
        List<RuntimeActivityEvidence> runtimeEvents,
        AuditProvenance provenance,
        AuditIntegrityResponse integrity,
        Long nextSequence,
        int limit
    ) {}
    public record ExecutionTraceResponse(
        String id,
        String incidentId,
        String actionId,
        String traceId,
        String requestId,
        String stage,
        String state,
        String reasonCode,
        Long durationMs,
        Instant createdAt
    ) {}
    public record RemediationAuthorizationResponse(
        String incidentId,
        String actionId,
        String requestId,
        String state,
        String authorizedBy,
        Instant authorizedAt
    ) {}
    public record RemediationExecutionResponse(
        String incidentId,
        String actionId,
        String requestId,
        String state,
        Integer httpCode,
        String operationId,
        int verificationAttempts,
        String failureCode,
        Instant startedAt,
        Instant completedAt,
        String executionPrincipal
    ) {
        public RemediationExecutionResponse(
            String incidentId,
            String actionId,
            String requestId,
            String state,
            Integer httpCode,
            String operationId,
            int verificationAttempts,
            String failureCode,
            Instant startedAt,
            Instant completedAt
        ) {
            this(incidentId, actionId, requestId, state, httpCode, operationId, verificationAttempts, failureCode, startedAt, completedAt, null);
        }
    }
    public record AnalyzeAgentRequest(@NotBlank @Size(max = 4000) String prompt) {}
    public record AgentAnalysisResponse(String provider, String model, IncidentResponse incident, ActionResponse action, DecisionResponse decision) {}
}
