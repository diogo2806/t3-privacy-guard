package br.com.privacyguard.integration;

import br.com.privacyguard.integration.GuardRuntimeClient.Caller;
import br.com.privacyguard.runtime.GuardRuntime;
import br.com.privacyguard.security.ProtectedExecutorIdentity;
import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import com.fasterxml.jackson.annotation.JsonProperty;
import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Pattern;
import org.springframework.stereotype.Component;

/**
 * Protected execution and independent read-back on the guard runtime, always as the protected executor. The runtime
 * verifies and burns the one-time capability itself before any outbound call.
 *
 * <p>A failed execution is one of two things, and the runtime says which: a refusal before anything was sent (a
 * definite failure, reported with the runtime's reason code) or a failure after the call may have left (an unknown
 * outcome, reported as TrustRuntimeUnavailableException so that it is never retried automatically).
 */
@Component
public class RuntimeRemediationClient {
    private static final List<String> EXECUTOR_FUNCTIONS = List.of("execute-remediation", "verify-remediation");
    private static final Pattern REASON_CODE = Pattern.compile("[A-Z][A-Z0-9_]{0,79}");
    private static final String DESTINATION_CHANGED = "EXECUTION_DESTINATION_CHANGED";
    private static final String POLICY_CHANGED = "POLICY_CHANGED";

    private final GuardRuntimeClient runtime;
    private final ObjectMapper mapper;

    public RuntimeRemediationClient(GuardRuntimeClient runtime, ObjectMapper mapper) {
        this.runtime = runtime;
        this.mapper = mapper;
    }

    /** The executor identity the runtime grants execution to, which the capability must be bound to. */
    public String requireExecutorDid() {
        GuardRuntimeClient.Response response = runtime.caller(Caller.EXECUTOR);
        JsonNode body = response.body();
        if (!response.ok() || body == null) throw new TrustRuntimeUnavailableException("Protected executor identity is unavailable");
        String id = body.path("id").asText(null);
        boolean granted = EXECUTOR_FUNCTIONS.stream().allMatch(function -> containsText(body.path("functions"), function));
        if (!runtime.executorId().equals(id) || !ProtectedExecutorIdentity.isValid(id) || !granted) {
            throw new TrustRuntimeUnavailableException("Protected executor is not authenticated and granted");
        }
        return id;
    }

    public RemediationResult execute(RemediationRequest request, String capability) {
        // Checked before the runtime is called, so each of these is a refusal with nothing sent.
        if (capability == null || capability.isBlank()) throw new RemediationRefusedException("REQUEST_INVALID", "Remediation capability is required");
        if (request.approvedHost() == null || request.approvedHost().isBlank()) {
            throw new RemediationRefusedException("REQUEST_INVALID", "Approved remediation destination is required");
        }
        if (request.normalPayload() == null || request.normalPayload().isEmpty()) {
            throw new RemediationRefusedException("REQUEST_INVALID", "Trusted normal remediation payload is required");
        }

        String executorDid;
        try {
            executorDid = requireExecutorDid();
        } catch (TrustRuntimeUnavailableException ex) {
            // Checked before the runtime is called: nothing can have been sent.
            throw new RemediationRefusedException("EXECUTOR_NOT_GRANTED", "The protected executor is not granted execute-remediation");
        }
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("incident_id", request.incidentId());
        body.put("action_id", request.actionId());
        body.put("decision_id", request.decisionId());
        body.put("request_id", request.requestId());
        body.put("agent_did", runtime.proposalAgentId());
        body.put("executor_did", executorDid);
        body.put("action", request.action());
        body.put("resource", request.resource());
        body.put("purpose", request.purpose());
        body.put("approved_host", request.approvedHost());
        body.put("fields", request.fields());
        body.put("normal_payload", request.normalPayload());
        body.put("private_refs", request.privateRefs() == null ? List.of() : request.privateRefs());
        body.put("policy_version", request.policyVersion());
        body.put("policy_hash", request.policyHash());
        body.put("authorization_proof", capability);

        GuardRuntimeClient.Response response = runtime.executeRemediation(Caller.EXECUTOR, body);
        if (!response.ok()) throw failure(response);
        RemediationResult result = read(response, RemediationResult.class)
            .withActivity(response.activitySequence(), response.activityHash());
        if (!"PENDING_VERIFICATION".equals(result.status())) {
            throw new TrustRuntimeUnavailableException("Guard runtime returned an invalid remediation acceptance result");
        }
        if (!request.policyVersion().equals(result.policyVersion()) || !request.policyHash().equals(result.policyHash())) {
            throw new TrustRuntimeUnavailableException("Guard runtime remediation policy metadata does not match the approved decision");
        }
        return result;
    }

    public VerificationResult verify(String requestId, String operationId) {
        return verifyClosedState(requestId, operationId, "revoke-credential", "REVOKED");
    }

    public VerificationResult verifyDelivery(String requestId, String operationId) {
        return verifyClosedState(requestId, operationId, "notify-security", "DELIVERED");
    }

    private VerificationResult verifyClosedState(String requestId, String operationId, String action, String expectedState) {
        if (operationId == null || operationId.isBlank()) throw new IllegalArgumentException("operationId is required for verification");
        GuardRuntimeClient.Response response = runtime.verifyRemediation(
            Caller.EXECUTOR,
            new VerificationRequest(requestId, operationId, action, expectedState)
        );
        if (!response.ok()) throw new TrustRuntimeUnavailableException("External remediation verification is unavailable (Guard runtime status " + response.status() + ")");
        VerificationResult result = read(response, VerificationResult.class)
            .withActivity(response.activitySequence(), response.activityHash());
        if (!("VERIFIED".equals(result.status()) || "UNVERIFIED".equals(result.status()))) {
            throw new TrustRuntimeUnavailableException("Guard runtime returned an invalid verification result");
        }
        return result;
    }

    private <T> T read(GuardRuntimeClient.Response response, Class<T> type) {
        if (response.body() == null) throw new TrustRuntimeUnavailableException("Guard runtime returned an empty result");
        try {
            T value = mapper.treeToValue(response.body(), type);
            if (value == null) throw new TrustRuntimeUnavailableException("Guard runtime returned an empty result");
            return value;
        } catch (JsonProcessingException | IllegalArgumentException ex) {
            throw new TrustRuntimeUnavailableException("Guard runtime returned an invalid result", ex);
        }
    }

    /**
     * Definite refusals: the statuses the runtime decides before the function runs (malformed or oversized input, a
     * missing grant) and a rejection that states egress_started=false. Everything else is an unknown outcome.
     */
    private static RuntimeException failure(GuardRuntimeClient.Response response) {
        RuntimeException failure = classify(response);
        if (failure instanceof RemediationBlockedException blocked) blocked.withActivity(response.activitySequence(), response.activityHash());
        return failure;
    }

    private static RuntimeException classify(GuardRuntimeClient.Response response) {
        int status = response.status();
        if (status == GuardRuntime.STATUS_INVALID_INPUT) return new RemediationRefusedException("REQUEST_INVALID", "The guard runtime rejected the execution request as malformed");
        if (status == GuardRuntime.STATUS_INPUT_TOO_LARGE) return new RemediationRefusedException("REQUEST_TOO_LARGE", "The execution request exceeds the guard runtime input limit");
        if (status == GuardRuntime.STATUS_UNKNOWN_CALLER || status == GuardRuntime.STATUS_NOT_GRANTED) {
            return new RemediationRefusedException("EXECUTOR_NOT_GRANTED", "The protected executor is not granted execute-remediation");
        }
        JsonNode body = response.body();
        if (status == GuardRuntime.STATUS_REJECTED && body != null) {
            String code = body.path("reason_code").asText(null);
            JsonNode egressStarted = body.get("egress_started");
            boolean nothingSent = egressStarted != null && egressStarted.isBoolean() && !egressStarted.booleanValue();
            if (nothingSent && DESTINATION_CHANGED.equals(code)) {
                return new RemediationDestinationChangedException("Protected destination changed after human authorization");
            }
            if (nothingSent && POLICY_CHANGED.equals(code)) {
                return new RemediationPolicyChangedException("Active policy changed after human authorization");
            }
            if (nothingSent && code != null && REASON_CODE.matcher(code).matches()) {
                return new RemediationRefusedException(code, "The guard runtime refused the execution before anything was sent");
            }
        }
        return new TrustRuntimeUnavailableException("Protected remediation acceptance is unavailable (Guard runtime status " + status + ")");
    }

    private static boolean containsText(JsonNode array, String value) {
        if (array == null || !array.isArray()) return false;
        for (JsonNode item : array) if (value.equals(item.asText(null))) return true;
        return false;
    }

    public record RemediationRequest(
        @JsonProperty("incident_id") String incidentId,
        @JsonProperty("action_id") String actionId,
        @JsonProperty("decision_id") String decisionId,
        @JsonProperty("request_id") String requestId,
        String action,
        String resource,
        String purpose,
        @JsonProperty("approved_host") String approvedHost,
        List<String> fields,
        @JsonProperty("normal_payload") Map<String, String> normalPayload,
        @JsonProperty("private_refs") List<String> privateRefs,
        @JsonProperty("policy_version") String policyVersion,
        @JsonProperty("policy_hash") String policyHash
    ) {}

    @JsonIgnoreProperties(ignoreUnknown = true)
    public record RemediationResult(
        @JsonProperty("request_id") String requestId,
        String status,
        @JsonProperty("http_code") int httpCode,
        @JsonProperty("operation_id") String operationId,
        @JsonProperty("policy_version") String policyVersion,
        @JsonProperty("policy_hash") String policyHash,
        @JsonProperty("activity_sequence") Long activitySequence,
        @JsonProperty("activity_hash") String activityHash
    ) {
        public RemediationResult(String requestId, String status, int httpCode, String operationId, String policyVersion, String policyHash) {
            this(requestId, status, httpCode, operationId, policyVersion, policyHash, null, null);
        }

        RemediationResult withActivity(Long sequence, String hash) {
            return new RemediationResult(requestId, status, httpCode, operationId, policyVersion, policyHash, sequence, hash);
        }
    }

    public record VerificationRequest(
        @JsonProperty("request_id") String requestId,
        @JsonProperty("operation_id") String operationId,
        String action,
        @JsonProperty("expected_state") String expectedState
    ) {}

    @JsonIgnoreProperties(ignoreUnknown = true)
    public record VerificationResult(
        @JsonProperty("request_id") String requestId,
        String status,
        @JsonProperty("observed_state") String observedState,
        @JsonProperty("recipient_resolved") Boolean recipientResolved,
        @JsonProperty("activity_sequence") Long activitySequence,
        @JsonProperty("activity_hash") String activityHash
    ) {
        public VerificationResult(String requestId, String status, String observedState) {
            this(requestId, status, observedState, null, null, null);
        }

        public VerificationResult(String requestId, String status, String observedState, Boolean recipientResolved) {
            this(requestId, status, observedState, recipientResolved, null, null);
        }

        VerificationResult withActivity(Long sequence, String hash) {
            return new VerificationResult(requestId, status, observedState, recipientResolved, sequence, hash);
        }
    }
}
