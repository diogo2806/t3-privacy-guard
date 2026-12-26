package br.com.privacyguard.runtime.remediation;

import static br.com.privacyguard.runtime.testing.CapabilityTokens.NOW;
import static br.com.privacyguard.runtime.testing.CapabilityTokens.signedToken;
import static br.com.privacyguard.runtime.testing.CapabilityTokens.withProof;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import br.com.privacyguard.runtime.authorization.RemediationAuthorizer;
import br.com.privacyguard.runtime.caller.Caller;
import br.com.privacyguard.runtime.caller.InternalCallers;
import br.com.privacyguard.runtime.contract.ContractRejectedException;
import br.com.privacyguard.runtime.contract.RejectionCodes;
import br.com.privacyguard.runtime.egress.EgressException;
import br.com.privacyguard.runtime.egress.ProtectedEgress;
import br.com.privacyguard.runtime.policy.AppliedPolicy;
import br.com.privacyguard.runtime.policy.PolicyDocumentParser;
import br.com.privacyguard.runtime.store.FileReplayStore;
import br.com.privacyguard.runtime.store.PrivateProfileStore;
import br.com.privacyguard.runtime.testing.CapabilityTokens;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.SortedMap;
import java.util.TreeMap;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.function.UnaryOperator;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/** execute/verify end to end inside the runtime, with only the outbound HTTP replaced by a recorder. */
class RemediationServiceTest {
    private static final String POLICY = """
        {"version":"2026-10-28.1","actions":{
          "notify-security":{"purpose":"incident-notification","allowed_fields":["incident_id","severity","summary"],"allowed_hosts":["security-a.example"],"allowed_private_refs":["verified_email"],"requires_host":true,"requires_human_authorization":true},
          "revoke-credential":{"purpose":"incident-remediation","allowed_fields":["incident_id","credential_id","reason"],"allowed_hosts":["security-a.example"],"allowed_private_refs":[],"requires_host":true,"requires_human_authorization":true}}}""";
    private static final AppliedPolicy APPLIED = PolicyDocumentParser.parse(POLICY.getBytes(StandardCharsets.UTF_8));
    private static final Caller EXECUTOR = InternalCallers.EXECUTOR;
    private static final String EMAIL_MARKER = "{{" + PrivateProfileStore.VERIFIED_EMAIL_PATH + "}}";

    @TempDir
    Path temp;

    private final Map<String, String> secrets = new HashMap<>();
    private final List<Call> calls = Collections.synchronizedList(new ArrayList<>());
    private volatile ProtectedEgress.Response nextResponse;
    private volatile RuntimeException nextFailure;
    private volatile Optional<byte[]> policy = Optional.of(POLICY.getBytes(StandardCharsets.UTF_8));
    private volatile RuntimeException policyFailure;
    private volatile String verifiedEmail = "soc-private@example.test";
    private Path replayFile;
    private RemediationService service;

    record Call(String url, Map<String, String> headers, SortedMap<String, String> body, Map<String, String> privateFields) {}

    @BeforeEach
    void setUp() {
        secrets.put("security_api_url", "https://security-a.example/api/security/remediation/execute");
        secrets.put("security_verification_url", "https://security-a.example/api/security/remediation/verify");
        secrets.put("security_api_key", "remediation-api-key-0123456789abcdef");
        nextResponse = new ProtectedEgress.Response(202, "{\"operation_id\":\"op-123\"}".getBytes(StandardCharsets.UTF_8));
        ObjectMapper mapper = new ObjectMapper();
        ProtectedEgress recorder = (url, headers, body, privateFields) -> {
            if (nextFailure != null) throw nextFailure;
            calls.add(new Call(url, headers, body, privateFields));
            return nextResponse;
        };
        replayFile = temp.resolve("replay.json");
        RemediationAuthorizer authorizer = new RemediationAuthorizer(CapabilityTokens.keyPair(), new FileReplayStore(replayFile.toString(), mapper));
        PrivateProfileStore profiles = path -> PrivateProfileStore.VERIFIED_EMAIL_PATH.equals(path) ? Optional.ofNullable(verifiedEmail) : Optional.empty();
        service = new RemediationService(
            authorizer,
            () -> {
                if (policyFailure != null) throw policyFailure;
                return policy;
            },
            key -> Optional.ofNullable(secrets.get(key)), profiles, recorder,
            Clock.fixed(Instant.ofEpochMilli(NOW), ZoneOffset.UTC), false);
    }

    private static RemediationExecutionRequest revoke() {
        return new RemediationExecutionRequest("incident-1", "action-1", "decision-1", "request-1", "agent:proposal", "agent:executor",
            "revoke-credential", "credential:cred-42", "incident-remediation", "security-a.example",
            List.of("incident_id", "credential_id", "reason", "employee_department"),
            new TreeMap<>(Map.of("incident_id", "inc-7781", "credential_id", "cred-42", "reason", "suspected compromise", "employee_department", "finance")),
            List.of(), APPLIED.version(), APPLIED.hash(), "pending");
    }

    private static RemediationExecutionRequest notification() {
        return new RemediationExecutionRequest("incident-1", "action-2", "decision-2", "request-2", "agent:proposal", "agent:executor",
            "notify-security", "incident:7781", "incident-notification", "security-a.example",
            List.of("incident_id", "severity", "summary"),
            new TreeMap<>(Map.of("incident_id", "inc-7781", "severity", "critical", "summary", "credential leaked")),
            List.of("verified_email"), APPLIED.version(), APPLIED.hash(), "pending");
    }

    private static RemediationExecutionRequest with(RemediationExecutionRequest base, UnaryOperator<Fields> change) {
        return change.apply(new Fields(base)).build();
    }

    private static RemediationExecutionRequest authorized(RemediationExecutionRequest request, String nonce) {
        return withProof(request, signedToken(request, nonce));
    }

    // --- the happy paths ---

    @Test
    void executesTheMinimizedRemediationAndReturnsOnlyTheReducedResult() {
        RemediationResult result = service.execute(authorized(revoke(), "nonce-service-001"), EXECUTOR);

        assertThat(result).isEqualTo(new RemediationResult("request-1", "PENDING_VERIFICATION", 202, "op-123", APPLIED.version(), APPLIED.hash()));
        assertThat(calls).hasSize(1);
        Call call = calls.get(0);
        assertThat(call.url()).isEqualTo("https://security-a.example/api/security/remediation/execute");
        assertThat(call.headers()).containsEntry("Authorization", "Bearer remediation-api-key-0123456789abcdef")
            .containsEntry("Idempotency-Key", "request-1");
        assertThat(call.body()).containsOnlyKeys("request_id", "action", "resource", "purpose", "incident_id", "credential_id", "reason");
        assertThat(call.body()).doesNotContainValue("finance");
        assertThat(call.privateFields()).isEmpty();
    }

    @Test
    void notificationNamesThePrivateFieldButNeverHoldsItsValue() {
        service.execute(authorized(notification(), "nonce-service-005"), EXECUTOR);

        Call call = calls.get(0);
        assertThat(call.body()).doesNotContainKey("recipient").doesNotContainValue("soc-private@example.test");
        assertThat(call.body().values()).noneMatch(value -> value.contains("{{"));
        assertThat(call.privateFields()).containsExactly(Map.entry("recipient", PrivateProfileStore.VERIFIED_EMAIL_PATH));
    }

    @Test
    void verificationReadsBackIndependently() {
        nextResponse = new ProtectedEgress.Response(200, "{\"operation_id\":\"op-123\",\"state\":\"REVOKED\",\"echo\":\"x\"}".getBytes(StandardCharsets.UTF_8));
        RemediationVerificationResult result = service.verify(new RemediationVerificationRequest("request-1", "op-123", "revoke-credential", "REVOKED"));
        assertThat(result.status()).isEqualTo("VERIFIED");
        assertThat(calls.get(0).url()).endsWith("/verify");
        assertThat(calls.get(0).headers()).doesNotContainKey("Idempotency-Key");
        assertThat(calls.get(0).body()).containsOnlyKeys("request_id", "operation_id", "action", "expected_state");
        assertThat(calls.get(0).privateFields()).isEmpty();
    }

    // --- a value from the caller is never treated as a reference to a private value ---

    @Test
    void aMarkerInAnythingTheCallerSendsIsRefusedBeforeTheApprovalIsSpent() {
        List<RemediationExecutionRequest> requests = List.of(
            with(revoke(), fields -> fields.requestId(EMAIL_MARKER)),
            with(revoke(), fields -> fields.requestId("request-{{x")),
            with(revoke(), fields -> fields.resource("credential:" + EMAIL_MARKER)),
            with(revoke(), fields -> fields.resource("credential:}}")),
            with(revoke(), fields -> fields.normalValue("reason", "see " + EMAIL_MARKER)),
            with(revoke(), fields -> fields.normalValue("reason", "{{profile.home_address}}")),
            with(notification(), fields -> fields.normalValue("summary", "template {{name}} leaked")));
        int nonce = 100;
        for (RemediationExecutionRequest request : requests) {
            RemediationExecutionRequest signed = authorized(request, "nonce-marker-" + nonce++);
            assertRefused(() -> service.execute(signed, EXECUTOR), RejectionCodes.REQUEST_INVALID, "reserved placeholder marker");
        }
        assertThat(calls).isEmpty();
        assertThat(replayFile).doesNotExist();
    }

    @Test
    void aMarkerInTheVerificationRequestIdIsRefusedAndNothingIsSent() {
        assertRefused(() -> service.verify(new RemediationVerificationRequest(EMAIL_MARKER, "op-123", "revoke-credential", "REVOKED")),
            RejectionCodes.REQUEST_INVALID, "reserved placeholder marker");
        assertRefused(() -> service.verify(new RemediationVerificationRequest("request-1}}", "op-123", "notify-security", "DELIVERED")),
            RejectionCodes.REQUEST_INVALID, "reserved placeholder marker");
        assertThat(calls).isEmpty();
    }

    @Test
    void aNormalValueCannotTakeThePlaceOfThePrivateRecipient() {
        // Even if a policy allowed a normal field called "recipient", it may not ride along with the private one.
        policy = Optional.of(POLICY.replace("\"incident_id\",\"severity\",\"summary\"]", "\"incident_id\",\"recipient\",\"severity\",\"summary\"]")
            .getBytes(StandardCharsets.UTF_8));
        AppliedPolicy widened = PolicyDocumentParser.parse(policy.get());
        RemediationExecutionRequest request = with(notification(), fields -> {
            fields.fields(List.of("incident_id", "severity", "summary", "recipient"));
            fields.normalValue("recipient", "attacker@example.test");
            return fields.policy(widened.version(), widened.hash());
        });
        assertRefused(() -> service.execute(authorized(request, "nonce-recipient-01"), EXECUTOR), RejectionCodes.POLICY_DENIED, "reserved for a private value");
        assertThat(calls).isEmpty();
        assertThat(replayFile).doesNotExist();
    }

    // --- cheap checks first: a refusal before the outbound call does not spend the approval ---

    @Test
    void aConfigurationMistakeDoesNotConsumeTheApproval() {
        RemediationExecutionRequest revoke = authorized(revoke(), "nonce-order-001");

        String url = secrets.remove("security_api_url");
        assertRefused(() -> service.execute(revoke, EXECUTOR), RejectionCodes.CONFIGURATION_MISSING, "required private configuration security_api_url is missing");
        secrets.put("security_api_url", "http://security-a.example/execute");
        assertRefused(() -> service.execute(revoke, EXECUTOR), RejectionCodes.ENDPOINT_INVALID, "must use https");
        secrets.put("security_api_url", "https://security-b.example/execute");
        assertRefused(() -> service.execute(revoke, EXECUTOR), RejectionCodes.EXECUTION_DESTINATION_CHANGED, "EXECUTION_DESTINATION_CHANGED");
        secrets.put("security_api_url", url);

        String key = secrets.remove("security_api_key");
        assertRefused(() -> service.execute(revoke, EXECUTOR), RejectionCodes.CONFIGURATION_MISSING, "required private configuration security_api_key is missing");
        secrets.put("security_api_key", key);

        policy = Optional.empty();
        assertRefused(() -> service.execute(revoke, EXECUTOR), RejectionCodes.POLICY_UNAVAILABLE, "policy entry is missing");
        policy = Optional.of("{not json".getBytes(StandardCharsets.UTF_8));
        assertRefused(() -> service.execute(revoke, EXECUTOR), RejectionCodes.POLICY_UNAVAILABLE, "policy is invalid");
        policy = Optional.of(POLICY.getBytes(StandardCharsets.UTF_8));

        assertThat(calls).isEmpty();
        assertThat(replayFile).doesNotExist();
        // Once the configuration is fixed, the very same approval still works, exactly once.
        assertThat(service.execute(revoke, EXECUTOR).status()).isEqualTo("PENDING_VERIFICATION");
        assertRefused(() -> service.execute(revoke, EXECUTOR), RejectionCodes.AUTHORIZATION_REPLAYED, "replay");
        assertThat(calls).hasSize(1);
    }

    @Test
    void aMissingVerifiedEmailIsRefusedBeforeTheApprovalIsSpent() {
        RemediationExecutionRequest notify = authorized(notification(), "nonce-order-002");
        verifiedEmail = null;

        assertRefused(() -> service.execute(notify, EXECUTOR), RejectionCodes.PRIVATE_VALUE_UNAVAILABLE, "required verified profile value is unavailable");
        assertThat(calls).isEmpty();
        assertThat(replayFile).doesNotExist();

        verifiedEmail = "soc-private@example.test";
        assertThat(service.execute(notify, EXECUTOR).status()).isEqualTo("PENDING_VERIFICATION");
        // revoke-credential needs no private value, so it never depends on the verified email.
        verifiedEmail = null;
        assertThat(service.execute(authorized(revoke(), "nonce-order-003"), EXECUTOR).status()).isEqualTo("PENDING_VERIFICATION");
    }

    @Test
    void policyDeniedAfterReevaluationDoesNotConsumeTheApproval() {
        RemediationExecutionRequest foreignAgent = authorized(with(revoke(), fields -> fields.agentId("agent:unknown")), "nonce-order-004");
        assertRefused(() -> service.execute(foreignAgent, EXECUTOR), RejectionCodes.POLICY_DENIED, "remediation denied: INVALID_AGENT_DID");
        assertThat(replayFile).doesNotExist();
    }

    @Test
    void destinationChangedAfterApprovalFailsBeforeEgress() {
        secrets.put("security_api_url", "https://security-b.example/execute");
        assertRefused(() -> service.execute(authorized(revoke(), "nonce-service-003"), EXECUTOR),
            RejectionCodes.EXECUTION_DESTINATION_CHANGED, "EXECUTION_DESTINATION_CHANGED");
        assertThat(calls).isEmpty();
    }

    @Test
    void policyChangedAfterAuthorizationFailsBeforeEgress() {
        RemediationExecutionRequest signed = authorized(with(revoke(), fields -> fields.policy("2026-09-01.1", "c".repeat(64))), "nonce-service-004");
        assertRefused(() -> service.execute(signed, EXECUTOR), RejectionCodes.POLICY_CHANGED, "active policy changed");
        assertThat(calls).isEmpty();
        assertThat(replayFile).doesNotExist();
    }

    @Test
    void capabilityProblemsAreRefusedWithTheirOwnCode() {
        ObjectNode claims = CapabilityTokens.claims(revoke(), "nonce-service-009");
        claims.put("keyId", "boot-of-another-process");
        RemediationExecutionRequest otherKey = withProof(revoke(), CapabilityTokens.sign(claims));
        assertRefused(() -> service.execute(otherKey, EXECUTOR), RejectionCodes.AUTHORIZATION_INVALID, "authorization verification key version is not active");

        RemediationExecutionRequest otherRequest = withProof(with(revoke(), fields -> fields.resource("credential:other")), signedToken(revoke(), "nonce-service-010"));
        assertThatThrownBy(() -> service.execute(otherRequest, EXECUTOR)).isInstanceOfSatisfying(ContractRejectedException.class,
            ex -> assertThat(ex.code()).isEqualTo(RejectionCodes.AUTHORIZATION_INVALID));
        assertRefused(() -> service.execute(withProof(revoke(), "v1.legacy.proof"), EXECUTOR), RejectionCodes.AUTHORIZATION_INVALID, "version is unsupported");
        assertRefused(() -> service.execute(withProof(revoke(), ""), EXECUTOR), RejectionCodes.REQUEST_INVALID, "one-time authorization proof");
        assertThat(calls).isEmpty();
        assertThat(replayFile).doesNotExist();
    }

    // --- once the call may have left, the refusal says so ---

    @Test
    void failuresAfterTheOutboundCallAreMarkedAsStarted() {
        nextResponse = new ProtectedEgress.Response(500, new byte[0]);
        assertStarted(() -> service.execute(authorized(revoke(), "nonce-service-006"), EXECUTOR), RejectionCodes.UPSTREAM_REJECTED, "remediation upstream returned HTTP 500");
        nextResponse = new ProtectedEgress.Response(302, new byte[0]);
        assertStarted(() -> service.execute(authorized(revoke(), "nonce-service-016"), EXECUTOR), RejectionCodes.UPSTREAM_REJECTED, "HTTP 302");

        nextFailure = new EgressException(EgressException.Kind.UPSTREAM_ERROR, "ConnectException");
        assertStarted(() -> service.execute(authorized(revoke(), "nonce-service-011"), EXECUTOR), RejectionCodes.UPSTREAM_FAILED, "upstream transport failed");
        nextFailure = new EgressException(EgressException.Kind.UPSTREAM_TIMEOUT, "deadline exceeded");
        assertStarted(() -> service.execute(authorized(revoke(), "nonce-service-012"), EXECUTOR), RejectionCodes.UPSTREAM_TIMEOUT, "within the deadline");
        nextFailure = new EgressException(EgressException.Kind.RESPONSE_TOO_LARGE, "response exceeds limit");
        assertStarted(() -> service.execute(authorized(revoke(), "nonce-service-013"), EXECUTOR), RejectionCodes.UPSTREAM_RESPONSE_TOO_LARGE, "exceeds the size limit");
        nextFailure = new IllegalStateException("unexpected failure inside the HTTP client");
        assertStarted(() -> service.execute(authorized(revoke(), "nonce-service-014"), EXECUTOR), RejectionCodes.INTERNAL_ERROR, "failed unexpectedly");
        assertStarted(() -> service.verify(new RemediationVerificationRequest("request-1", "op-123", "revoke-credential", "REVOKED")),
            RejectionCodes.INTERNAL_ERROR, "failed unexpectedly");
    }

    @Test
    void egressFailuresBeforeAnythingIsSentAreNotMarkedAsStarted() {
        nextFailure = new EgressException(EgressException.Kind.PRIVATE_VALUE_UNAVAILABLE, "private value is not configured");
        assertRefused(() -> service.execute(authorized(notification(), "nonce-service-007"), EXECUTOR),
            RejectionCodes.PRIVATE_VALUE_UNAVAILABLE, "required verified profile value is unavailable");
        nextFailure = new EgressException(EgressException.Kind.REQUEST_NOT_BUILT, "IllegalArgumentException");
        assertRefused(() -> service.execute(authorized(revoke(), "nonce-service-015"), EXECUTOR), RejectionCodes.ENDPOINT_INVALID, "could not be built");
    }

    @Test
    void anUnexpectedFailureBeforeTheCallIsAControlledRefusalThatSpendsNothing() {
        RemediationExecutionRequest revoke = authorized(revoke(), "nonce-unexpected-01");
        policyFailure = new IllegalStateException("policy storage exploded");

        assertRefused(() -> service.execute(revoke, EXECUTOR), RejectionCodes.INTERNAL_ERROR, "protected remediation failed unexpectedly");
        assertThat(calls).isEmpty();
        assertThat(replayFile).doesNotExist();

        policyFailure = null;
        assertThat(service.execute(revoke, EXECUTOR).status()).isEqualTo("PENDING_VERIFICATION");
    }

    @Test
    void aReplayStoreThatCannotRecordTheNonceStopsTheCall() throws Exception {
        Files.writeString(replayFile, "null");
        assertRefused(() -> service.execute(authorized(revoke(), "nonce-store-null-1"), EXECUTOR),
            RejectionCodes.AUTHORIZATION_STATE_UNAVAILABLE, "authorization replay store is invalid");
        Files.writeString(replayFile, "{\"slot\":null}");
        assertRefused(() -> service.execute(authorized(revoke(), "nonce-store-null-2"), EXECUTOR),
            RejectionCodes.AUTHORIZATION_STATE_UNAVAILABLE, "authorization replay store is invalid");
        Files.writeString(replayFile, "not json");
        assertRefused(() -> service.execute(authorized(revoke(), "nonce-store-null-3"), EXECUTOR),
            RejectionCodes.AUTHORIZATION_STATE_UNAVAILABLE, "authorization replay store is invalid");
        assertThat(calls).isEmpty();
    }

    // --- single use ---

    @Test
    void theSameCapabilityCannotBeUsedTwice() {
        RemediationExecutionRequest request = authorized(revoke(), "nonce-service-002");
        service.execute(request, EXECUTOR);
        assertRefused(() -> service.execute(request, EXECUTOR), RejectionCodes.AUTHORIZATION_REPLAYED, "replay");
        assertThat(calls).hasSize(1);
    }

    @Test
    void simultaneousCallsWithTheSameCapabilityProduceExactlyOneOutboundCall() throws Exception {
        RemediationExecutionRequest request = authorized(revoke(), "nonce-concurrent-01");
        int callers = 12;
        ExecutorService pool = Executors.newFixedThreadPool(callers);
        CountDownLatch start = new CountDownLatch(1);
        try {
            List<Future<String>> outcomes = new ArrayList<>();
            for (int i = 0; i < callers; i++) {
                outcomes.add(pool.submit(() -> {
                    start.await();
                    try {
                        return service.execute(request, EXECUTOR).status();
                    } catch (ContractRejectedException ex) {
                        return ex.code();
                    }
                }));
            }
            start.countDown();
            List<String> results = new ArrayList<>();
            for (Future<String> outcome : outcomes) results.add(outcome.get(30, TimeUnit.SECONDS));

            assertThat(results).filteredOn("PENDING_VERIFICATION"::equals).hasSize(1);
            assertThat(results).filteredOn(RejectionCodes.AUTHORIZATION_REPLAYED::equals).hasSize(callers - 1);
            assertThat(calls).hasSize(1);
        } finally {
            pool.shutdownNow();
        }
    }

    // --- the request id travels in a header ---

    @Test
    void anyRequestIdTheApplicationCanProduceIsExecutableAndGetsAHeaderSafeIdempotencyKey() {
        Map<String, String> expected = new TreeMap<>();
        expected.put("req 2026/12 #1", "req 2026/12 #1");
        expected.put("incidente-é-✓", RemediationRules.idempotencyKey("incidente-é-✓"));
        expected.put("line\nbreak", RemediationRules.idempotencyKey("line\nbreak"));
        expected.put("😀-emoji", RemediationRules.idempotencyKey("😀-emoji"));
        int nonce = 300;
        for (Map.Entry<String, String> entry : expected.entrySet()) {
            calls.clear();
            RemediationExecutionRequest request = authorized(with(revoke(), fields -> fields.requestId(entry.getKey())), "nonce-header-" + nonce++);
            assertThat(service.execute(request, EXECUTOR).requestId()).isEqualTo(entry.getKey());
            String key = calls.get(0).headers().get("Idempotency-Key");
            assertThat(key).isEqualTo(entry.getValue()).matches("[\\x20-\\x7E]+");
            assertThat(calls.get(0).body()).containsEntry("request_id", entry.getKey());
        }
        assertThat(RemediationRules.idempotencyKey("incidente-é-✓")).matches("sha256-[0-9a-f]{64}")
            .isEqualTo(RemediationRules.idempotencyKey("incidente-é-✓"))
            .isNotEqualTo(RemediationRules.idempotencyKey("incidente-e-✓"));
        assertThat(RemediationRules.idempotencyKey(" padded ")).startsWith("sha256-");
    }

    private static void assertRefused(Runnable call, String code, String fragment) {
        assertThatThrownBy(call::run).isInstanceOfSatisfying(ContractRejectedException.class, ex -> {
            assertThat(ex.getMessage()).contains(fragment);
            assertThat(ex.code()).isEqualTo(code);
            assertThat(ex.egressStarted()).as("egress started").isFalse();
        });
    }

    private static void assertStarted(Runnable call, String code, String fragment) {
        assertThatThrownBy(call::run).isInstanceOfSatisfying(ContractRejectedException.class, ex -> {
            assertThat(ex.getMessage()).contains(fragment);
            assertThat(ex.code()).isEqualTo(code);
            assertThat(ex.egressStarted()).as("egress started").isTrue();
        });
    }

    /** Copy of a request with single fields replaced. */
    private static final class Fields {
        private final RemediationExecutionRequest base;
        private String requestId;
        private String agentId;
        private String resource;
        private List<String> fields;
        private final TreeMap<String, String> normalPayload;
        private String policyVersion;
        private String policyHash;

        Fields(RemediationExecutionRequest base) {
            this.base = base;
            this.requestId = base.requestId();
            this.agentId = base.agentId();
            this.resource = base.resource();
            this.fields = base.fields();
            this.normalPayload = new TreeMap<>(base.normalPayload());
            this.policyVersion = base.policyVersion();
            this.policyHash = base.policyHash();
        }

        Fields requestId(String value) { requestId = value; return this; }
        Fields agentId(String value) { agentId = value; return this; }
        Fields resource(String value) { resource = value; return this; }
        Fields fields(List<String> value) { fields = value; return this; }
        Fields normalValue(String key, String value) { normalPayload.put(key, value); return this; }
        Fields policy(String version, String hash) { policyVersion = version; policyHash = hash; return this; }

        RemediationExecutionRequest build() {
            return new RemediationExecutionRequest(base.incidentId(), base.actionId(), base.decisionId(), requestId, agentId, base.executorId(),
                base.action(), resource, base.purpose(), base.approvedHost(), fields, normalPayload, base.privateRefs(),
                policyVersion, policyHash, base.authorizationProof());
        }
    }
}
