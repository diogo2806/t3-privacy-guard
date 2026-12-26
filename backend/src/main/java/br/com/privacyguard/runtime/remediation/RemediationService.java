package br.com.privacyguard.runtime.remediation;

import br.com.privacyguard.runtime.authorization.AuthorizationClaims;
import br.com.privacyguard.runtime.authorization.RemediationAuthorizer;
import br.com.privacyguard.runtime.caller.Caller;
import br.com.privacyguard.runtime.caller.InternalCallers;
import br.com.privacyguard.runtime.contract.ContractRejectedException;
import br.com.privacyguard.runtime.contract.RejectionCodes;
import br.com.privacyguard.runtime.egress.EgressException;
import br.com.privacyguard.runtime.egress.ProtectedEgress;
import br.com.privacyguard.runtime.policy.AppliedPolicy;
import br.com.privacyguard.runtime.policy.PolicyDocumentException;
import br.com.privacyguard.runtime.policy.PolicyDocumentParser;
import br.com.privacyguard.runtime.store.PolicyStore;
import br.com.privacyguard.runtime.store.PrivateConfigStore;
import br.com.privacyguard.runtime.store.PrivateProfileStore;
import java.time.Clock;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.SortedMap;
import java.util.TreeMap;
import java.util.function.Supplier;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

/**
 * Protected execution and independent read-back.
 *
 * <p>Execution runs in a fixed order. Everything cheap and deterministic comes first and leaves no trace: the request
 * rules, the capability's signature and bindings, the current policy, the configured destination, minimization, and the
 * presence of the API key and of the private value the action needs. Only then is the capability's nonce burned, and
 * the outbound call follows immediately. A configuration mistake therefore never consumes a human approval, and every
 * refusal says whether the call may already have left ({@link ContractRejectedException#egressStarted()}).
 */
@Service
public class RemediationService {
    private static final Logger LOG = LoggerFactory.getLogger(RemediationService.class);

    private final RemediationAuthorizer authorizer;
    private final PolicyStore policies;
    private final PrivateConfigStore secrets;
    private final PrivateProfileStore profiles;
    private final ProtectedEgress egress;
    private final Clock clock;
    private final boolean allowInsecureHttp;

    public RemediationService(
        RemediationAuthorizer authorizer,
        PolicyStore policies,
        PrivateConfigStore secrets,
        PrivateProfileStore profiles,
        ProtectedEgress egress,
        Clock clock,
        @Value("${privacy-guard.guard-runtime.egress.allow-insecure-http:false}") boolean allowInsecureHttp
    ) {
        this.authorizer = authorizer;
        this.policies = policies;
        this.secrets = secrets;
        this.profiles = profiles;
        this.egress = egress;
        this.clock = clock;
        this.allowInsecureHttp = allowInsecureHttp;
    }

    public RemediationResult execute(RemediationExecutionRequest request, Caller executor) {
        Prepared prepared = guarded(false, () -> prepare(request, executor));
        // Point of no return: from here on the approval is spent, and the very next step is the outbound call.
        guarded(false, () -> {
            in(RejectionCodes.AUTHORIZATION_STATE_UNAVAILABLE, () -> authorizer.consume(prepared.claims(), prepared.verifiedAtMs()));
            return null;
        });
        ProtectedEgress.Response response = send(prepared.url(), prepared.headers(), prepared.minimized().body(), prepared.minimized().privateFields());
        if (response.code() < 200 || response.code() >= 300) {
            throw new ContractRejectedException(RejectionCodes.UPSTREAM_REJECTED, "remediation upstream returned HTTP " + response.code(), true);
        }
        return guarded(true, () -> new RemediationResult(
            prepared.minimized().effectiveRequest().requestId(),
            "PENDING_VERIFICATION",
            response.code(),
            RemediationRules.extractOperationId(response.payload()),
            prepared.policy().version(),
            prepared.policy().hash()
        ));
    }

    /** Every check that can refuse without having changed or sent anything. */
    private Prepared prepare(RemediationExecutionRequest request, Caller executor) {
        in(RejectionCodes.REQUEST_INVALID, () -> RemediationRules.validateExecutionRequest(request, executor::hasId));
        String approvedHost = in(RejectionCodes.REQUEST_INVALID, () -> RemediationRules.canonicalizeApprovedHost(request.approvedHost()));

        long nowMs = clock.millis();
        AuthorizationClaims claims = in(RejectionCodes.AUTHORIZATION_INVALID, () -> authorizer.verify(request, nowMs));

        AppliedPolicy policy = in(RejectionCodes.POLICY_UNAVAILABLE, this::currentPolicy);
        in(RejectionCodes.REQUEST_INVALID, () -> RemediationRules.validatePolicyBinding(request, policy));

        String apiUrl = requireSecret(PrivateConfigStore.SECURITY_API_URL);
        String resolvedHost = in(RejectionCodes.ENDPOINT_INVALID, () -> RemediationRules.extractEgressHost(apiUrl, allowInsecureHttp));
        String host = in(RejectionCodes.EXECUTION_DESTINATION_CHANGED, () -> RemediationRules.ensureExecutionDestination(approvedHost, resolvedHost));
        RemediationRules.MinimizedEgress minimized = in(RejectionCodes.POLICY_DENIED,
            () -> RemediationRules.buildMinimizedEgress(request, policy, host, InternalCallers::isProposalAgent));

        String apiKey = requireSecret(PrivateConfigStore.SECURITY_API_KEY);
        for (String path : minimized.privateFields().values()) {
            if (!profiles.has(path)) {
                throw new ContractRejectedException(RejectionCodes.PRIVATE_VALUE_UNAVAILABLE, "required verified profile value is unavailable");
            }
        }
        Map<String, String> headers = headers(apiKey);
        headers.put("Idempotency-Key", RemediationRules.idempotencyKey(minimized.effectiveRequest().requestId()));
        return new Prepared(claims, nowMs, policy, apiUrl, headers, minimized);
    }

    public RemediationVerificationResult verify(RemediationVerificationRequest request) {
        Map<String, String> headers = new LinkedHashMap<>();
        String verificationUrl = guarded(false, () -> {
            in(RejectionCodes.REQUEST_INVALID, () -> RemediationRules.validateVerificationRequest(request));
            String url = requireSecret(PrivateConfigStore.SECURITY_VERIFICATION_URL);
            headers.putAll(headers(requireSecret(PrivateConfigStore.SECURITY_API_KEY)));
            in(RejectionCodes.ENDPOINT_INVALID, () -> RemediationRules.extractEgressHost(url, allowInsecureHttp));
            return url;
        });
        SortedMap<String, String> body = new TreeMap<>();
        body.put("request_id", request.requestId());
        body.put("operation_id", request.operationId());
        body.put("action", request.action());
        body.put("expected_state", request.expectedState());
        ProtectedEgress.Response response = send(verificationUrl, headers, body, Map.of());
        if (response.code() < 200 || response.code() >= 300) {
            throw new ContractRejectedException(RejectionCodes.UPSTREAM_REJECTED, "verification upstream returned HTTP " + response.code(), true);
        }
        return guarded(true, () -> RemediationRules.verificationFromPayload(request, response.payload()));
    }

    private AppliedPolicy currentPolicy() {
        byte[] bytes = policies.current()
            .orElseThrow(() -> new ContractRejectedException("versioned operational policy entry is missing"));
        try {
            return PolicyDocumentParser.parse(bytes);
        } catch (PolicyDocumentException ex) {
            throw new ContractRejectedException("versioned operational policy is invalid");
        }
    }

    private String requireSecret(String key) {
        return secrets.get(key).orElseThrow(() -> new ContractRejectedException(
            RejectionCodes.CONFIGURATION_MISSING, "required private configuration " + key + " is missing"));
    }

    private static Map<String, String> headers(String apiKey) {
        Map<String, String> headers = new LinkedHashMap<>();
        headers.put("Authorization", "Bearer " + apiKey);
        headers.put("Accept", "application/json");
        headers.put("Content-Type", "application/json");
        return headers;
    }

    private ProtectedEgress.Response send(String url, Map<String, String> headers, SortedMap<String, String> body, Map<String, String> privateFields) {
        try {
            return egress.post(url, headers, body, privateFields);
        } catch (EgressException ex) {
            boolean started = ex.kind().requestMayHaveLeft();
            throw switch (ex.kind()) {
                case PRIVATE_VALUE_UNAVAILABLE -> new ContractRejectedException(
                    RejectionCodes.PRIVATE_VALUE_UNAVAILABLE, "required verified profile value is unavailable", started);
                case REQUEST_NOT_BUILT -> new ContractRejectedException(RejectionCodes.ENDPOINT_INVALID, "upstream request could not be built", started);
                case UPSTREAM_ERROR -> new ContractRejectedException(RejectionCodes.UPSTREAM_FAILED, "upstream transport failed", started);
                case UPSTREAM_TIMEOUT -> new ContractRejectedException(
                    RejectionCodes.UPSTREAM_TIMEOUT, "upstream did not answer within the deadline", started);
                case RESPONSE_TOO_LARGE -> new ContractRejectedException(
                    RejectionCodes.UPSTREAM_RESPONSE_TOO_LARGE, "upstream response exceeds the size limit", started);
            };
        } catch (RuntimeException ex) {
            // Unknown failure inside the outbound call: assume the request may have left.
            LOG.error("Protected egress failed unexpectedly", ex);
            throw new ContractRejectedException(RejectionCodes.INTERNAL_ERROR, "protected egress failed unexpectedly", true);
        }
    }

    /** Runs one rule and gives its refusal the phase's code when the rule did not name one. */
    private static <T> T in(String code, Supplier<T> rule) {
        try {
            return rule.get();
        } catch (ContractRejectedException ex) {
            throw ex.orCode(code);
        }
    }

    private static void in(String code, Runnable rule) {
        in(code, () -> {
            rule.run();
            return null;
        });
    }

    /**
     * No failure leaves this service as anything but a coded refusal: an unexpected exception is logged here and
     * reported as INTERNAL_ERROR, carrying whether the outbound call had already been made.
     */
    private static <T> T guarded(boolean egressStarted, Supplier<T> step) {
        try {
            return step.get();
        } catch (ContractRejectedException ex) {
            throw ex.orCode(RejectionCodes.REJECTED);
        } catch (RuntimeException ex) {
            LOG.error("Protected remediation failed unexpectedly ({} the outbound call)", egressStarted ? "after" : "before", ex);
            throw new ContractRejectedException(RejectionCodes.INTERNAL_ERROR, "protected remediation failed unexpectedly", egressStarted);
        }
    }

    private record Prepared(
        AuthorizationClaims claims,
        long verifiedAtMs,
        AppliedPolicy policy,
        String url,
        Map<String, String> headers,
        RemediationRules.MinimizedEgress minimized
    ) {}
}
