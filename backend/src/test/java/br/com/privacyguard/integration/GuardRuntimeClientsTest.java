package br.com.privacyguard.integration;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import br.com.privacyguard.domain.DecisionType;
import br.com.privacyguard.integration.GuardRuntimeClient.Caller;
import br.com.privacyguard.integration.RuntimePolicyClient.EvaluationRequest;
import br.com.privacyguard.integration.RuntimeRemediationClient.RemediationRequest;
import br.com.privacyguard.runtime.GuardRuntime;
import br.com.privacyguard.runtime.egress.EgressException;
import br.com.privacyguard.runtime.egress.ProtectedEgress;
import br.com.privacyguard.runtime.testing.RuntimeFixture;
import br.com.privacyguard.security.RemediationAuthorizationSignerTestSupport;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/** The application's runtime clients against the real guard runtime, in process; only the outbound HTTP is recorded. */
class GuardRuntimeClientsTest {
    private static final ObjectMapper MAPPER = new ObjectMapper();
    private static final String POLICY_VERSION = "2026-10-28.1";

    @TempDir
    Path temp;

    private RuntimeFixture fixture;
    private GuardRuntimeClient runtime;
    private RuntimeRemediationClient remediation;

    @BeforeEach
    void start() {
        fixture = RuntimeFixture.managed(temp);
        runtime = new GuardRuntimeClient(fixture.runtime, MAPPER);
        remediation = new RuntimeRemediationClient(runtime, MAPPER);
    }

    private String policyHash() {
        return runtime.policy(Caller.POLICY_ADMIN).body().path("hash").asText();
    }

    private RemediationRequest revoke(String requestId, String approvedHost) {
        return new RemediationRequest("inc-1", "act-1", "dec-1", requestId, "revoke-credential", "credential:cred-42", "incident-remediation",
            approvedHost, List.of("incident_id", "credential_id", "reason"),
            Map.of("incident_id", "inc-1", "credential_id", "cred-42", "reason", "suspected compromise"), List.of(),
            POLICY_VERSION, policyHash());
    }

    private String capability(RemediationRequest request) {
        return RemediationAuthorizationSignerTestSupport.signer(MAPPER, fixture.keys, remediation).issue(
            request.incidentId(), request.actionId(), request.requestId(), request.decisionId(), request.action(), request.resource(),
            request.purpose(), request.approvedHost(), request.fields(), request.normalPayload(), request.privateRefs(),
            request.policyVersion(), request.policyHash(), "ops-reviewer", Instant.now().minusSeconds(1));
    }

    @Test
    void evaluationRunsAsTheProposalAgentAndCarriesTheActivityReference() {
        var decision = new RuntimePolicyClient(runtime, MAPPER).evaluate(new EvaluationRequest(
            "req-1", "revoke-credential", "credential:cred-42", "incident-remediation", "security.example",
            List.of("incident_id", "employee_department"), List.of()));

        assertThat(decision.requestId()).isEqualTo("req-1");
        assertThat(decision.decision()).isEqualTo(DecisionType.REDACT);
        assertThat(decision.redactedFields()).containsExactly("employee_department");
        assertThat(decision.policyVersion()).isEqualTo(POLICY_VERSION);
        assertThat(decision.policyHash()).isEqualTo(policyHash());
        assertThat(decision.requiresHumanAuthorization()).isTrue();
        assertThat(decision.activitySequence()).isPositive();
        assertThat(decision.activityHash()).matches("[0-9a-f]{64}");

        var logged = new RuntimeStatusClient(runtime, MAPPER).activity(0, Long.MAX_VALUE, 50).orElseThrow().events().stream()
            .filter(event -> event.sequence() == decision.activitySequence()).findFirst().orElseThrow();
        assertThat(logged.sequence()).isEqualTo(decision.activitySequence());
        assertThat(logged.hash()).isEqualTo(decision.activityHash());
        assertThat(logged.actorDid()).isEqualTo("agent:proposal");
        assertThat(logged.function()).isEqualTo("evaluate-action");
    }

    @Test
    void remediationRunsAsTheExecutorWithARealCapabilityAndSendsOnlyTheMinimizedPayload() {
        RemediationRequest request = revoke("req-1", "security.example");

        var result = remediation.execute(request, capability(request));

        assertThat(result.requestId()).isEqualTo("req-1");
        assertThat(result.status()).isEqualTo("PENDING_VERIFICATION");
        assertThat(result.httpCode()).isEqualTo(202);
        assertThat(result.operationId()).isEqualTo("op-1");
        assertThat(result.activitySequence()).isPositive();
        assertThat(fixture.calls).hasSize(1);
        var call = fixture.calls.get(0);
        assertThat(call.url()).isEqualTo("https://security.example/api/security/remediation/execute");
        assertThat(call.headers()).containsEntry("Idempotency-Key", "req-1");
        assertThat(call.body()).containsOnlyKeys("request_id", "action", "resource", "purpose", "incident_id", "credential_id", "reason");

    }

    @Test
    void aCapabilityIsSingleUse() {
        RemediationRequest request = revoke("req-once", "security.example");
        String capability = capability(request);
        remediation.execute(request, capability);

        // Nothing is sent the second time, so it is a definite failure with the runtime's code.
        assertRefused(() -> remediation.execute(request, capability), "AUTHORIZATION_REPLAYED");
        assertThat(fixture.calls).hasSize(1);
    }

    @Test
    void aRefusalBeforeAnythingIsSentIsADefiniteFailureWithTheRuntimeCode() {
        RemediationRequest request = revoke("req-refused", "security.example");
        String capability = capability(request);

        String key = fixture.secrets.remove("security_api_key");
        assertRefused(() -> remediation.execute(request, capability), "CONFIGURATION_MISSING");
        fixture.secrets.put("security_api_key", key);
        fixture.secrets.put("security_api_url", "http://security.example/execute");
        assertRefused(() -> remediation.execute(request, capability), "ENDPOINT_INVALID");
        fixture.secrets.put("security_api_url", "https://security.example/api/security/remediation/execute");

        assertRefused(() -> remediation.execute(request, capability.substring(0, capability.length() - 4) + "AAAA"), "AUTHORIZATION_INVALID");
        RemediationRequest marker = withResource(request, "credential:{{profile.verified_contacts.email.value}}");
        assertRefused(() -> remediation.execute(marker, capability(marker)), "REQUEST_INVALID");

        assertThat(fixture.calls).isEmpty();
        // None of those refusals spent the approval: the very same capability still executes.
        assertThat(remediation.execute(request, capability).status()).isEqualTo("PENDING_VERIFICATION");
        assertThat(fixture.calls).hasSize(1);
    }

    @Test
    void aNotificationWithoutAVerifiedEmailIsRefusedBeforeAnythingIsSent(@TempDir Path other) {
        RuntimeFixture noEmail = RuntimeFixture.withoutVerifiedEmail(other);
        GuardRuntimeClient client = new GuardRuntimeClient(noEmail.runtime, MAPPER);
        RuntimeRemediationClient executor = new RuntimeRemediationClient(client, MAPPER);
        String hash = client.policy(Caller.POLICY_ADMIN).body().path("hash").asText();
        RemediationRequest notify = new RemediationRequest("inc-1", "act-2", "dec-2", "req-notify", "notify-security", "incident:1", "incident-notification",
            "security.example", List.of("incident_id", "severity", "summary"),
            Map.of("incident_id", "inc-1", "severity", "critical", "summary", "credential leaked"), List.of("verified_email"),
            POLICY_VERSION, hash);
        String capability = RemediationAuthorizationSignerTestSupport.signer(MAPPER, noEmail.keys, executor).issue(
            notify.incidentId(), notify.actionId(), notify.requestId(), notify.decisionId(), notify.action(), notify.resource(), notify.purpose(),
            notify.approvedHost(), notify.fields(), notify.normalPayload(), notify.privateRefs(), notify.policyVersion(), notify.policyHash(),
            "ops-reviewer", Instant.now().minusSeconds(1));

        assertThatThrownBy(() -> executor.execute(notify, capability))
            .isInstanceOfSatisfying(RemediationRefusedException.class, ex -> assertThat(ex.code()).isEqualTo("PRIVATE_VALUE_UNAVAILABLE"));
        assertThat(noEmail.calls).isEmpty();
    }

    @Test
    void theApplicationAndTheRuntimeBindTheSameBytesForNonAsciiValues() {
        // Values on which Java's trim/length/order differ from the runtime's text rules: a mismatch would make the
        // runtime reject the capability the application has just signed.
        RemediationRequest base = revoke("req-unicode", "security.example");
        Map<String, String> payload = Map.of("incident_id", "inc-😀", "credential_id", "\u00A0cred-42\u00A0", "reason", "violação \u001C ｆｕｌｌ " + "é".repeat(200));
        RemediationRequest request = new RemediationRequest(base.incidentId(), base.actionId(), base.decisionId(), base.requestId(), base.action(),
            base.resource(), base.purpose(), "Security.EXAMPLE", List.of(" reason", "incident_id\u00A0", "credential_id"), payload, base.privateRefs(),
            base.policyVersion(), base.policyHash());

        assertThat(remediation.execute(request, capability(request)).status()).isEqualTo("PENDING_VERIFICATION");
        assertThat(fixture.calls.get(0).body()).containsEntry("incident_id", "inc-😀").containsEntry("credential_id", "\u00A0cred-42\u00A0")
            .containsEntry("reason", payload.get("reason"));
    }

    @Test
    void onlyAFailureAfterTheCallMayHaveLeftIsAnUnknownOutcome() {
        List<RuntimeException> failures = List.of(
            new EgressException(EgressException.Kind.UPSTREAM_ERROR, "ConnectException"),
            new EgressException(EgressException.Kind.UPSTREAM_TIMEOUT, "deadline exceeded"),
            new EgressException(EgressException.Kind.RESPONSE_TOO_LARGE, "response exceeds limit"),
            new IllegalStateException("unexpected failure inside the HTTP client"));
        int index = 0;
        for (RuntimeException failure : failures) {
            fixture.nextFailure = failure;
            RemediationRequest request = revoke("req-ambiguous-" + index++, "security.example");
            assertThatThrownBy(() -> remediation.execute(request, capability(request))).as(failure.getMessage())
                .isInstanceOf(TrustRuntimeUnavailableException.class);
        }
        // Failures of the egress layer before any byte is sent are definite again.
        fixture.nextFailure = new EgressException(EgressException.Kind.REQUEST_NOT_BUILT, "IllegalArgumentException");
        RemediationRequest notBuilt = revoke("req-not-built", "security.example");
        assertRefused(() -> remediation.execute(notBuilt, capability(notBuilt)), "ENDPOINT_INVALID");
    }

    @Test
    void onlyAnExplicitNothingWasSentAnswerCountsAsARefusal() {
        RemediationRequest request = revoke("req-mapped", "security.example");
        // Decided before the function runs: never an outbound call.
        assertMapped(response(GuardRuntime.STATUS_INVALID_INPUT, "{\"error\":\"INVALID_INPUT\"}"), request, "REQUEST_INVALID");
        assertMapped(response(GuardRuntime.STATUS_INPUT_TOO_LARGE, "{\"error\":\"INPUT_TOO_LARGE\"}"), request, "REQUEST_TOO_LARGE");
        assertMapped(response(GuardRuntime.STATUS_UNKNOWN_CALLER, "{\"error\":\"UNAUTHENTICATED\"}"), request, "EXECUTOR_NOT_GRANTED");
        assertMapped(response(GuardRuntime.STATUS_NOT_GRANTED, "{\"error\":\"FUNCTION_NOT_GRANTED\"}"), request, "EXECUTOR_NOT_GRANTED");
        assertMapped(response(422, "{\"error\":\"CONTRACT_REJECTED\",\"reason\":\"x\",\"reason_code\":\"POLICY_DENIED\",\"egress_started\":false}"), request, "POLICY_DENIED");

        // Anything that does not say so explicitly stays unknown, including the two special codes.
        for (GuardRuntimeClient.Response ambiguous : List.of(
            response(422, "{\"error\":\"CONTRACT_REJECTED\",\"reason\":\"x\",\"reason_code\":\"UPSTREAM_REJECTED\",\"egress_started\":true}"),
            response(422, "{\"error\":\"CONTRACT_REJECTED\",\"reason\":\"x\",\"reason_code\":\"POLICY_CHANGED\",\"egress_started\":true}"),
            response(422, "{\"error\":\"CONTRACT_REJECTED\",\"reason\":\"x\",\"reason_code\":\"EXECUTION_DESTINATION_CHANGED\"}"),
            response(422, "{\"error\":\"CONTRACT_REJECTED\",\"reason\":\"x\",\"reason_code\":\"POLICY_DENIED\",\"egress_started\":\"false\"}"),
            response(422, "{\"error\":\"CONTRACT_REJECTED\",\"reason\":\"x\",\"reason_code\":\"not a code\",\"egress_started\":false}"),
            response(422, "{\"error\":\"CONTRACT_REJECTED\",\"reason\":\"active policy changed after authorization; this authorization can no longer be used\"}"),
            response(GuardRuntime.STATUS_INTERNAL_ERROR, "{\"error\":\"INTERNAL_ERROR\"}"),
            new GuardRuntimeClient.Response(422, null, 7L, "d".repeat(64)))) {
            assertThatThrownBy(() -> new RuntimeRemediationClient(answering(ambiguous), MAPPER).execute(request, "v2.x.y")).as(String.valueOf(ambiguous.body()))
                .isInstanceOf(TrustRuntimeUnavailableException.class);
        }
    }

    @Test
    void anExecutorWithoutItsGrantIsRefusedBeforeTheRuntimeIsAskedToExecute() {
        RemediationRequest request = revoke("req-no-grant", "security.example");
        GuardRuntimeClient client = answering(response(GuardRuntime.STATUS_OK, "{}"));
        when(client.caller(any())).thenReturn(response(GuardRuntime.STATUS_OK, "{\"id\":\"agent:executor\",\"functions\":[\"verify-remediation\"]}"));

        assertRefused(() -> new RuntimeRemediationClient(client, MAPPER).execute(request, "v2.x.y"), "EXECUTOR_NOT_GRANTED");
        org.mockito.Mockito.verify(client, org.mockito.Mockito.never()).executeRemediation(any(), any());
    }

    private static GuardRuntimeClient.Response response(int status, String body) {
        try {
            return new GuardRuntimeClient.Response(status, MAPPER.readTree(body), 7L, "d".repeat(64));
        } catch (Exception ex) {
            throw new IllegalStateException(ex);
        }
    }

    private static void assertMapped(GuardRuntimeClient.Response response, RemediationRequest request, String code) {
        assertRefused(() -> new RuntimeRemediationClient(answering(response), MAPPER).execute(request, "v2.x.y"), code);
    }

    /** A runtime client whose executor is granted and whose execute-remediation answers with the given response. */
    private static GuardRuntimeClient answering(GuardRuntimeClient.Response execution) {
        GuardRuntimeClient client = mock(GuardRuntimeClient.class);
        when(client.executorId()).thenReturn("agent:executor");
        when(client.proposalAgentId()).thenReturn("agent:proposal");
        when(client.caller(any())).thenReturn(response(GuardRuntime.STATUS_OK,
            "{\"id\":\"agent:executor\",\"functions\":[\"execute-remediation\",\"verify-remediation\"]}"));
        when(client.executeRemediation(any(), any())).thenReturn(execution);
        return client;
    }

    private static void assertRefused(Runnable call, String code) {
        assertThatThrownBy(call::run).isInstanceOfSatisfying(RemediationRefusedException.class, ex -> assertThat(ex.code()).isEqualTo(code));
    }

    private static RemediationRequest withResource(RemediationRequest base, String resource) {
        return new RemediationRequest(base.incidentId(), base.actionId(), base.decisionId(), base.requestId(), base.action(), resource, base.purpose(),
            base.approvedHost(), base.fields(), base.normalPayload(), base.privateRefs(), base.policyVersion(), base.policyHash());
    }

    @Test
    void destinationAndPolicyChangesAreDefiniteRefusals() {
        RemediationRequest moved = revoke("req-moved", "other.example");
        assertThatThrownBy(() -> remediation.execute(moved, capability(moved))).isInstanceOf(RemediationDestinationChangedException.class);

        RemediationRequest current = revoke("req-stale", "security.example");
        RemediationRequest stale = new RemediationRequest(current.incidentId(), current.actionId(), current.decisionId(), current.requestId(),
            current.action(), current.resource(), current.purpose(), current.approvedHost(), current.fields(), current.normalPayload(),
            current.privateRefs(), "2026-01-01.1", "c".repeat(64));
        assertThatThrownBy(() -> remediation.execute(stale, capability(stale)))
            .isInstanceOfSatisfying(RemediationPolicyChangedException.class, refusal -> {
                // The refusal carries the runtime activity entry that recorded it, so the audit trail can be reconciled.
                assertThat(refusal.activitySequence()).isNotNull();
                assertThat(refusal.activityHash()).isNotBlank();
            });
        assertThat(fixture.calls).isEmpty();
    }

    @Test
    void upstreamErrorAfterTheCallStaysAnUnknownOutcome() {
        fixture.nextResponse = new ProtectedEgress.Response(500, new byte[0]);
        RemediationRequest request = revoke("req-500", "security.example");
        // The upstream was called, so the side effect may have happened.
        assertThatThrownBy(() -> remediation.execute(request, capability(request))).isInstanceOf(TrustRuntimeUnavailableException.class);
        assertThat(fixture.calls).hasSize(1);
    }

    @Test
    void verificationReadsBackThroughTheExecutor() {
        fixture.nextResponse = new ProtectedEgress.Response(200,
            "{\"operation_id\":\"op-1\",\"state\":\"REVOKED\"}".getBytes(StandardCharsets.UTF_8));
        var verified = remediation.verify("req-1", "op-1");
        assertThat(verified.status()).isEqualTo("VERIFIED");
        assertThat(verified.observedState()).isEqualTo("REVOKED");
        assertThat(verified.activitySequence()).isPositive();
        assertThat(fixture.calls.get(0).url()).endsWith("/verify");

        fixture.nextResponse = new ProtectedEgress.Response(200,
            "{\"operation_id\":\"op-2\",\"state\":\"DELIVERED\",\"recipient_resolved\":true}".getBytes(StandardCharsets.UTF_8));
        var delivered = remediation.verifyDelivery("req-2", "op-2");
        assertThat(delivered.status()).isEqualTo("VERIFIED");
        assertThat(delivered.recipientResolved()).isTrue();
    }

    @Test
    void executorIdentityIsTheGrantedInternalCaller() {
        assertThat(remediation.requireExecutorDid()).isEqualTo("agent:executor");
        assertThat(runtime.proposalAgentId()).isEqualTo("agent:proposal");
        // The grant is enforced by the runtime, not by the client: the wrong workload is refused and logged.
        assertThat(runtime.evaluateAction(Caller.EXECUTOR, Map.of()).status()).isEqualTo(GuardRuntime.STATUS_NOT_GRANTED);
        assertThat(runtime.executeRemediation(Caller.PROPOSAL, Map.of()).status()).isEqualTo(GuardRuntime.STATUS_NOT_GRANTED);
        assertThat(runtime.publishPolicy(Caller.EXECUTOR, Map.of()).status()).isEqualTo(GuardRuntime.STATUS_NOT_GRANTED);
    }

    @Test
    void statusReflectsIdentitiesGrantsReadinessAndActivity() {
        RuntimeStatusClient status = new RuntimeStatusClient(runtime, MAPPER);

        assertThat(status.health()).isTrue();
        assertThat(status.tenantStatus()).hasValueSatisfying(tenant -> {
            assertThat(tenant.tenantDid()).isEqualTo("acme");
            assertThat(tenant.network()).isEqualTo("selfhosted");
        });
        assertThat(status.agentStatus().orElseThrow().agentDid()).isEqualTo("agent:proposal");
        assertThat(status.executorStatus().orElseThrow().executorDid()).isEqualTo("agent:executor");
        assertThat(status.contractIdentity().orElseThrow().contractId()).isEqualTo("guard-runtime");
        assertThat(status.contractIdentity().orElseThrow().contractVersion()).isEqualTo("1.0.0");
        var proposal = status.delegationStatus("guard-runtime").orElseThrow();
        assertThat(proposal.memberState()).isEqualTo("ACTIVE");
        assertThat(proposal.effectiveState()).isEqualTo("ACTIVE");
        assertThat(proposal.functions()).containsExactly("evaluate-action");
        var executor = status.executorDelegationStatus("guard-runtime").orElseThrow();
        assertThat(executor.effectiveState()).isEqualTo("ACTIVE");
        assertThat(executor.functions()).containsExactly("execute-remediation", "verify-remediation");
        assertThat(executor.allowedHosts()).containsExactly("security.example");
        var readiness = status.enterpriseIntegrationReadiness().orElseThrow();
        assertThat(readiness.state()).isEqualTo("READY");
        assertThat(readiness.executionHost()).isEqualTo("security.example");
        assertThat(readiness.evaluationOnlyActions()).containsExactly("create-incident");
        assertThat(readiness.credentialConfigured()).isTrue();

        new RuntimePolicyClient(runtime, MAPPER).evaluate(new EvaluationRequest(
            "req-status", "revoke-credential", "credential:cred-42", "incident-remediation", "security.example", List.of("incident_id"), List.of()));
        assertThat(status.activity(0, Long.MAX_VALUE, 50).orElseThrow().events())
            .extracting(RuntimeStatusClient.ActivityEvent::function).containsExactly("evaluate-action");
    }

    @Test
    void aMissingVerifiedEmailMakesTheIntegrationIncomplete(@TempDir Path other) {
        RuntimeFixture noEmail = RuntimeFixture.withoutVerifiedEmail(other);
        GuardRuntimeClient client = new GuardRuntimeClient(noEmail.runtime, MAPPER);
        assertThat(client.readiness(Caller.EXECUTOR).body().path("private_profile_configured").asBoolean(true)).isFalse();

        var readiness = new RuntimeStatusClient(client, MAPPER).enterpriseIntegrationReadiness().orElseThrow();

        // notify-security is one of the two executable actions and cannot run without the verified email.
        assertThat(readiness.state()).isEqualTo("INCOMPLETE");
        assertThat(readiness.credentialConfigured()).isTrue();
        assertThat(readiness.readyActions()).containsExactly("revoke-credential");
        assertThat(readiness.executionConfigured()).isTrue();
    }

    @Test
    void storageTheRuntimeCannotWriteToIsReportedAsUnavailable() throws Exception {
        RuntimeStatusClient status = new RuntimeStatusClient(runtime, MAPPER);
        assertThat(runtime.readiness(Caller.EXECUTOR).body().path("storage_writable").asBoolean(false)).isTrue();
        assertThat(status.enterpriseIntegrationReadiness().orElseThrow().state()).isEqualTo("READY");

        // A directory where the activity file should be: no call could be recorded.
        java.nio.file.Files.createDirectory(fixture.directory.resolve("activity.jsonl"));

        assertThat(runtime.readiness(Caller.EXECUTOR).body().path("storage_writable").asBoolean(true)).isFalse();
        var readiness = status.enterpriseIntegrationReadiness().orElseThrow();
        assertThat(readiness.state()).isEqualTo("UNKNOWN");
        assertThat(readiness.diagnosticCode()).isEqualTo("TRUST_RUNTIME_UNAVAILABLE");
    }

    @Test
    void aPlaceholderHostIsNeverReady() {
        fixture.secrets.put("security_api_url", "https://security-api.invalid/execute");
        fixture.secrets.put("security_verification_url", "https://security-api.invalid/verify");
        var readiness = new RuntimeStatusClient(runtime, MAPPER).enterpriseIntegrationReadiness().orElseThrow();
        assertThat(readiness.state()).isEqualTo("INCOMPLETE");
        assertThat(readiness.executionHost()).isEqualTo("security-api.invalid");
    }

    @Test
    void aCallerTheRuntimeDoesNotKnowIsReportedAsNotGranted() {
        GuardRuntimeClient unknown = mock(GuardRuntimeClient.class);
        when(unknown.proposalAgentId()).thenReturn("agent:proposal");
        when(unknown.caller(any())).thenReturn(new GuardRuntimeClient.Response(
            GuardRuntime.STATUS_UNKNOWN_CALLER, MAPPER.createObjectNode().put("error", "UNAUTHENTICATED"), null, null));

        var proposal = new RuntimeStatusClient(unknown, MAPPER).delegationStatus("guard-runtime").orElseThrow();
        assertThat(proposal.memberState()).isEqualTo("NOT_GRANTED");
        assertThat(proposal.effectiveState()).isEqualTo("DENIED");
    }

    @Test
    void aRuntimeThatCannotAnswerFailsClosed() {
        GuardRuntimeClient broken = mock(GuardRuntimeClient.class);
        when(broken.proposalAgentId()).thenReturn("agent:proposal");
        when(broken.executorId()).thenReturn("agent:executor");
        when(broken.caller(any())).thenThrow(new TrustRuntimeUnavailableException("Guard runtime result could not be read"));
        when(broken.readiness(any())).thenThrow(new TrustRuntimeUnavailableException("Guard runtime result could not be read"));
        when(broken.activity(any(), anyLong(), anyLong(), anyInt())).thenThrow(new TrustRuntimeUnavailableException("Guard runtime result could not be read"));
        when(broken.evaluateAction(any(), any())).thenReturn(new GuardRuntimeClient.Response(
            GuardRuntime.STATUS_INTERNAL_ERROR, MAPPER.createObjectNode().put("error", "INTERNAL_ERROR"), 9L, "d".repeat(64)));
        RuntimeStatusClient status = new RuntimeStatusClient(broken, MAPPER);

        assertThat(status.tenantStatus()).isEmpty();
        assertThat(status.agentStatus()).isEmpty();
        assertThat(status.activity(0, 10, 50)).isEmpty();
        assertThat(status.delegationStatus("guard-runtime").orElseThrow().memberState()).isEqualTo("UNKNOWN");
        var readiness = status.enterpriseIntegrationReadiness().orElseThrow();
        assertThat(readiness.state()).isEqualTo("UNKNOWN");
        assertThat(readiness.diagnosticCode()).isEqualTo("TRUST_RUNTIME_UNAVAILABLE");
        assertThatThrownBy(() -> new RuntimePolicyClient(broken, MAPPER).evaluate(new EvaluationRequest(
            "req-1", "revoke-credential", "credential:cred-42", "incident-remediation", null, List.of(), List.of())))
            .isInstanceOf(TrustRuntimeUnavailableException.class);
    }
}
