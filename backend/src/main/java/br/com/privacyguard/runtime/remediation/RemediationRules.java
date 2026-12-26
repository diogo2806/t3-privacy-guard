package br.com.privacyguard.runtime.remediation;

import br.com.privacyguard.runtime.authorization.CapabilityHashes;
import br.com.privacyguard.runtime.authorization.CapabilityVerifier;
import br.com.privacyguard.runtime.contract.ContractRejectedException;
import br.com.privacyguard.runtime.contract.ContractText;
import br.com.privacyguard.runtime.contract.Hostnames;
import br.com.privacyguard.runtime.contract.RejectionCodes;
import br.com.privacyguard.runtime.contract.StrictJson;
import br.com.privacyguard.runtime.policy.AppliedPolicy;
import br.com.privacyguard.runtime.policy.PolicyDecision;
import br.com.privacyguard.runtime.policy.PolicyDecision.Decision;
import br.com.privacyguard.runtime.policy.PolicyDocumentParser;
import br.com.privacyguard.runtime.policy.PolicyEvaluationRequest;
import br.com.privacyguard.runtime.policy.PolicyEvaluator;
import br.com.privacyguard.runtime.store.PrivateProfileStore;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import java.nio.charset.StandardCharsets;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.SortedMap;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.function.Predicate;
import java.util.regex.Pattern;

/**
 * The rules of protected execution and read-back that do not depend on I/O: request validation, destination binding,
 * minimization and what may be read from an upstream answer. Rule texts are fixed and carry no private value.
 */
public final class RemediationRules {
    /** The body field the runtime itself adds for the verified_email reference; never taken from the caller. */
    public static final String RECIPIENT_FIELD = "recipient";
    /** Returned instead of an upstream state that is not a plain state name, so upstream text never reaches the app. */
    public static final String UNRECOGNIZED_STATE = "UNRECOGNIZED";
    public static final String REVOKE_CREDENTIAL_ACTION = "revoke-credential";
    public static final String NOTIFY_SECURITY_ACTION = "notify-security";
    private static final String VERIFIED_EMAIL_REF = "verified_email";
    private static final String MARKER_OPEN = "{{";
    private static final String MARKER_CLOSE = "}}";
    private static final String MARKER_ERROR = "request contains a reserved placeholder marker";
    public static final int MAX_NORMAL_PAYLOAD_ENTRIES = 16;
    /**
     * UTF-8 bytes of one normal value. An incident summary (2000 characters, at most three bytes each) is a normal
     * value, so the limit has to hold the largest text the application stores for an incident.
     */
    public static final int MAX_NORMAL_VALUE_BYTES = 8192;
    private static final Pattern NORMAL_KEY = Pattern.compile("[a-z][a-z0-9_]{0,79}");
    private static final Pattern OPERATION_ID = Pattern.compile("[A-Za-z0-9][A-Za-z0-9_-]{0,127}");
    private static final Pattern OBSERVED_STATE = Pattern.compile("[A-Z][A-Z0-9_]{0,63}");
    private static final Pattern DEV_PORT_SUFFIX = Pattern.compile(":[0-9]{1,5}$");
    private static final Pattern HEADER_SAFE = Pattern.compile("[\\x21-\\x7E]([\\x20-\\x7E]*[\\x21-\\x7E])?");
    private static final List<String> REVOKE_REQUIRED_NORMAL_FIELDS = List.of("incident_id", "credential_id", "reason");
    private static final List<String> NOTIFY_REQUIRED_NORMAL_FIELDS = List.of("incident_id", "severity", "summary");
    private static final String NOT_IMPLEMENTED = "protected remediation executor is not implemented for this action";
    private static final String DESTINATION_ERROR = "approved remediation destination is not a valid hostname";

    private RemediationRules() {}

    /**
     * What will be sent: {@code body} holds only literal, policy-allowed values; {@code privateFields} names the fields
     * the egress layer fills from the private profile (field name to profile path).
     */
    public record MinimizedEgress(SortedMap<String, String> body, SortedMap<String, String> privateFields, PolicyEvaluationRequest effectiveRequest) {}

    /** Whether this runtime can execute the action; any other action can only be evaluated. */
    public static boolean isExecutableAction(String action) {
        return REVOKE_CREDENTIAL_ACTION.equals(action) || NOTIFY_SECURITY_ACTION.equals(action);
    }

    /** The normal fields an executable action cannot run without. */
    public static List<String> requiredNormalFields(String action) {
        return switch (action) {
            case REVOKE_CREDENTIAL_ACTION -> REVOKE_REQUIRED_NORMAL_FIELDS;
            case NOTIFY_SECURITY_ACTION -> NOTIFY_REQUIRED_NORMAL_FIELDS;
            default -> throw new ContractRejectedException(NOT_IMPLEMENTED);
        };
    }

    static void validateNormalPayload(RemediationExecutionRequest request) {
        if (request.normalPayload().isEmpty() || request.normalPayload().size() > MAX_NORMAL_PAYLOAD_ENTRIES) {
            throw new ContractRejectedException("trusted normal payload is missing or exceeds the item limit");
        }
        Set<String> requestedFields = new TreeSet<>(ContractText.CODE_POINT_ORDER);
        for (String field : request.fields()) requestedFields.add(ContractText.normalized(field));
        for (Map.Entry<String, String> entry : request.normalPayload().entrySet()) {
            validateNormalEntry(entry.getKey(), entry.getValue());
            if (!requestedFields.contains(entry.getKey())) {
                throw new ContractRejectedException("trusted normal payload contains a field that was not requested");
            }
        }
    }

    /**
     * The entry rules of a normal payload, without the request it belongs to. The application checks a payload with
     * this same method when the action is created and before it is signed, so nothing is stored or authorized that
     * the runtime would refuse at execution. An empty payload is accepted here; execution refuses it.
     */
    public static void validateNormalPayloadEntries(Map<String, String> payload) {
        if (payload.size() > MAX_NORMAL_PAYLOAD_ENTRIES) {
            throw new ContractRejectedException("trusted normal payload is missing or exceeds the item limit");
        }
        for (Map.Entry<String, String> entry : payload.entrySet()) validateNormalEntry(entry.getKey(), entry.getValue());
    }

    private static void validateNormalEntry(String key, String value) {
        if (key == null || !NORMAL_KEY.matcher(key).matches() || !key.equals(ContractText.normalized(key))) {
            throw new ContractRejectedException("trusted normal payload contains an invalid key");
        }
        if (PolicyDocumentParser.FORBIDDEN_SECRET_FIELDS.contains(key)) {
            throw new ContractRejectedException("trusted normal payload contains a forbidden secret field");
        }
        if (value == null || ContractText.hasUnpairedSurrogate(value) || ContractText.trim(value).isEmpty()
            || ContractText.utf8Length(value) > MAX_NORMAL_VALUE_BYTES) {
            throw new ContractRejectedException("trusted normal payload contains an invalid value");
        }
        rejectReservedMarker(value);
    }

    /**
     * A value supplied by the caller is always sent literally. The "{{" / "}}" pair is still refused in everything that
     * reaches the upstream, so a caller can never make a request look like it asks for a private value.
     */
    public static void rejectReservedMarker(String value) {
        if (value.contains(MARKER_OPEN) || value.contains(MARKER_CLOSE)) throw new ContractRejectedException(MARKER_ERROR);
    }

    /** The executor named in the request must be the caller that is making the call. */
    public static void validateExecutionRequest(RemediationExecutionRequest request, Predicate<String> isAuthenticatedExecutor) {
        switch (request.action()) {
            case REVOKE_CREDENTIAL_ACTION -> {
                if (!request.purpose().equals("incident-remediation") || !request.privateRefs().isEmpty()) {
                    throw new ContractRejectedException("revoke-credential executor received an invalid closed execution contract");
                }
            }
            case NOTIFY_SECURITY_ACTION -> {
                if (!request.purpose().equals("incident-notification")
                    || request.privateRefs().size() != 1
                    || !request.privateRefs().get(0).equals(VERIFIED_EMAIL_REF)) {
                    throw new ContractRejectedException("notify-security requires exactly the logical private reference verified_email for incident-notification");
                }
            }
            default -> throw new ContractRejectedException(NOT_IMPLEMENTED);
        }
        Map<String, String> required = new LinkedHashMap<>();
        required.put("incident_id", request.incidentId());
        required.put("action_id", request.actionId());
        required.put("decision_id", request.decisionId());
        required.put("request_id", request.requestId());
        required.put("agent_did", request.agentId());
        required.put("executor_did", request.executorId());
        required.put("resource", request.resource());
        required.put("purpose", request.purpose());
        for (Map.Entry<String, String> entry : required.entrySet()) {
            if (ContractText.trim(entry.getValue()).isEmpty()) {
                throw new ContractRejectedException(entry.getKey() + " is required for protected remediation");
            }
        }
        if (!isAuthenticatedExecutor.test(request.executorId())) {
            throw new ContractRejectedException("protected executor DID is invalid");
        }
        if (request.authorizationProof().isEmpty() || ContractText.utf8Length(request.authorizationProof()) > CapabilityVerifier.MAX_TOKEN_BYTES) {
            throw new ContractRejectedException("one-time authorization proof is required for protected remediation");
        }
        rejectReservedMarker(request.requestId());
        rejectReservedMarker(request.resource());
        Hostnames.canonicalize(request.approvedHost(), DESTINATION_ERROR);
        validateNormalPayload(request);
    }

    /**
     * The Idempotency-Key header for a request id: the id itself when it is printable ASCII (what a header can carry
     * unchanged), otherwise "sha256-" and the hex SHA-256 of its UTF-8 bytes. Deterministic, so a retry of the same
     * request always carries the same key.
     */
    public static String idempotencyKey(String requestId) {
        if (requestId.length() <= 128 && HEADER_SAFE.matcher(requestId).matches()) return requestId;
        return "sha256-" + CapabilityHashes.sha256Hex(requestId.getBytes(StandardCharsets.UTF_8));
    }

    static String expectedStateForAction(String action) {
        return switch (action) {
            case REVOKE_CREDENTIAL_ACTION -> "REVOKED";
            case NOTIFY_SECURITY_ACTION -> "DELIVERED";
            default -> throw new ContractRejectedException("verification action is not supported");
        };
    }

    static boolean validOperationId(String value) {
        return value != null && OPERATION_ID.matcher(value).matches();
    }

    public static void validateVerificationRequest(RemediationVerificationRequest request) {
        if (ContractText.trim(request.requestId()).isEmpty() || ContractText.trim(request.operationId()).isEmpty()) {
            throw new ContractRejectedException("verification identifiers are required");
        }
        if (!validOperationId(request.operationId())) {
            throw new ContractRejectedException("verification operation id is not a safe opaque identifier");
        }
        rejectReservedMarker(request.requestId());
        if (!request.expectedState().equals(expectedStateForAction(request.action()))) {
            throw new ContractRejectedException("verification expected_state does not match the remediation action");
        }
    }

    public static void validatePolicyBinding(RemediationExecutionRequest request, AppliedPolicy applied) {
        if (ContractText.trim(request.policyVersion()).isEmpty() || ContractText.utf8Length(request.policyHash()) != 64) {
            throw new ContractRejectedException("approved policy metadata is required for remediation");
        }
        if (!request.policyVersion().equals(applied.version()) || !request.policyHash().equals(applied.hash())) {
            throw new ContractRejectedException(RejectionCodes.POLICY_CHANGED,
                "active policy changed after authorization; this authorization can no longer be used");
        }
    }

    public static String canonicalizeApprovedHost(String value) {
        return Hostnames.canonicalize(value, DESTINATION_ERROR);
    }

    /**
     * The hostname of a configured endpoint, which must be https. With allowInsecureHttp (local development, or a
     * security API inside the same container) http:// and an explicit port are also accepted, so a service on
     * localhost:8080 can be the destination; the approved-destination binding still compares hostnames.
     */
    public static String extractEgressHost(String url, boolean allowInsecureHttp) {
        String rest;
        if (url.startsWith("https://")) rest = url.substring("https://".length());
        else if (allowInsecureHttp && url.startsWith("http://")) rest = url.substring("http://".length());
        else throw new ContractRejectedException("security endpoint must use https");
        int slash = rest.indexOf('/');
        String host = slash < 0 ? rest : rest.substring(0, slash);
        if (allowInsecureHttp) host = DEV_PORT_SUFFIX.matcher(host).replaceFirst("");
        try {
            return Hostnames.canonicalize(host, "security endpoint contains an invalid host");
        } catch (ContractRejectedException ex) {
            throw new ContractRejectedException("security endpoint contains an invalid host");
        }
    }

    public static String ensureExecutionDestination(String approvedHost, String actualHost) {
        String approved = Hostnames.canonicalize(approvedHost, DESTINATION_ERROR);
        String actual = Hostnames.canonicalize(actualHost, "security endpoint contains an invalid host");
        if (!approved.equals(actual)) {
            throw new ContractRejectedException(RejectionCodes.EXECUTION_DESTINATION_CHANGED, "EXECUTION_DESTINATION_CHANGED");
        }
        return actual;
    }

    /** Where a logical private reference comes from in the private profile. Only verified_email is mapped. */
    static String profilePath(String logicalRef) {
        if (logicalRef.equals(VERIFIED_EMAIL_REF)) return PrivateProfileStore.VERIFIED_EMAIL_PATH;
        throw new ContractRejectedException("private-data reference is not mapped by this runtime");
    }

    public static String extractOperationId(byte[] payload) {
        ObjectNode parsed = StrictJson.parseObjectOrNull(payload);
        if (parsed == null) return null;
        JsonNode value = parsed.get("operation_id");
        return value != null && value.isTextual() && validOperationId(value.textValue()) ? value.textValue() : null;
    }

    /**
     * Only the operation id match, a state name and the recipient flag are read back; nothing else escapes. The state
     * is returned only when it is a plain upper-case state name; any other text becomes {@link #UNRECOGNIZED_STATE}.
     */
    public static RemediationVerificationResult verificationFromPayload(RemediationVerificationRequest request, byte[] payload) {
        ObjectNode parsed = StrictJson.parseObjectOrNull(payload);
        String observedOperation = textOrNull(parsed, "operation_id");
        String upstreamState = textOrNull(parsed, "state");
        String observedState = upstreamState == null ? null
            : OBSERVED_STATE.matcher(upstreamState).matches() ? upstreamState : UNRECOGNIZED_STATE;
        JsonNode recipientNode = parsed == null ? null : parsed.get("recipient_resolved");
        Boolean recipientResolved = recipientNode != null && recipientNode.isBoolean() ? recipientNode.booleanValue() : null;
        boolean privateResolutionVerified = !request.action().equals(NOTIFY_SECURITY_ACTION) || Boolean.TRUE.equals(recipientResolved);
        boolean verified = request.operationId().equals(observedOperation)
            && request.expectedState().equals(observedState)
            && privateResolutionVerified;
        return new RemediationVerificationResult(request.requestId(), verified ? "VERIFIED" : "UNVERIFIED", observedState, recipientResolved);
    }

    static PolicyEvaluationRequest originalPolicyRequest(RemediationExecutionRequest request, String host) {
        return new PolicyEvaluationRequest(
            request.requestId(), request.agentId(), request.action(), request.resource(), request.purpose(), host,
            request.fields(), request.privateRefs()
        );
    }

    private static SortedMap<String, String> minimizedPayload(RemediationExecutionRequest request, PolicyDecision decision) {
        if (decision.decision() == Decision.DENY) throw new ContractRejectedException("remediation denied: " + decision.reasonCode());
        Set<String> allowed = Set.copyOf(decision.allowedFields());
        for (String required : requiredNormalFields(request.action())) {
            if (!allowed.contains(required)) {
                throw new ContractRejectedException("remediation denied: required field " + required + " was not allowed");
            }
            if (!request.normalPayload().containsKey(required)) {
                throw new ContractRejectedException("remediation denied: trusted payload is missing required field " + required);
            }
        }
        SortedMap<String, String> result = new TreeMap<>(ContractText.CODE_POINT_ORDER);
        request.normalPayload().forEach((key, value) -> {
            if (allowed.contains(key)) result.put(key, value);
        });
        return result;
    }

    /**
     * Re-evaluates the policy on an already validated execution request (see {@link #validateExecutionRequest} and
     * {@link #validatePolicyBinding}), keeps only allowed normal values, re-checks the minimized request and builds the
     * outbound body. A private reference never becomes a value here: it is listed in {@code privateFields} for the
     * egress layer to fill.
     */
    public static MinimizedEgress buildMinimizedEgress(
        RemediationExecutionRequest request,
        AppliedPolicy appliedPolicy,
        String host,
        Predicate<String> isProposalAgent
    ) {
        PolicyEvaluationRequest requested = originalPolicyRequest(request, host);
        PolicyDecision initialDecision = PolicyEvaluator.evaluate(requested, appliedPolicy, isProposalAgent);
        SortedMap<String, String> normalPayload = minimizedPayload(request, initialDecision);
        if (request.action().equals(NOTIFY_SECURITY_ACTION) && !initialDecision.allowedPrivateRefs().equals(List.of(VERIFIED_EMAIL_REF))) {
            throw new ContractRejectedException("remediation denied: verified_email was not allowed for private notification");
        }

        PolicyEvaluationRequest effectiveRequest = new PolicyEvaluationRequest(
            requested.requestId(), requested.agentId(), requested.action(), requested.resource(), requested.purpose(), requested.host(),
            initialDecision.allowedFields(), initialDecision.allowedPrivateRefs()
        );
        PolicyDecision effectiveDecision = PolicyEvaluator.evaluate(effectiveRequest, appliedPolicy, isProposalAgent);
        if (effectiveDecision.decision() != Decision.ALLOW) {
            throw new ContractRejectedException("remediation denied after minimization: " + effectiveDecision.reasonCode());
        }

        SortedMap<String, String> body = new TreeMap<>(ContractText.CODE_POINT_ORDER);
        body.put("request_id", request.requestId());
        body.put("action", request.action());
        body.put("resource", request.resource());
        body.put("purpose", request.purpose());
        body.putAll(normalPayload);
        SortedMap<String, String> privateFields = new TreeMap<>(ContractText.CODE_POINT_ORDER);
        for (String logicalRef : effectiveRequest.privateRefs()) {
            String path = profilePath(logicalRef);
            // The field belongs to the runtime: a normal value under the same name must not survive beside it.
            if (body.containsKey(RECIPIENT_FIELD)) {
                throw new ContractRejectedException("remediation denied: normal payload uses a field reserved for a private value");
            }
            privateFields.put(RECIPIENT_FIELD, path);
        }
        return new MinimizedEgress(Collections.unmodifiableSortedMap(body), Collections.unmodifiableSortedMap(privateFields), effectiveRequest);
    }

    private static String textOrNull(ObjectNode parsed, String field) {
        if (parsed == null) return null;
        JsonNode value = parsed.get(field);
        return value != null && value.isTextual() ? value.textValue() : null;
    }
}
