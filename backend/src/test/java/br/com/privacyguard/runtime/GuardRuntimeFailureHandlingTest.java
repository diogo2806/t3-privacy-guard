package br.com.privacyguard.runtime;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import br.com.privacyguard.runtime.GuardRuntime.Result;
import br.com.privacyguard.runtime.activity.ActivityLog;
import br.com.privacyguard.runtime.activity.FileActivityLog;
import br.com.privacyguard.runtime.contract.ContractRejectedException;
import br.com.privacyguard.runtime.contract.RejectionCodes;
import br.com.privacyguard.runtime.remediation.RemediationService;
import br.com.privacyguard.runtime.status.RuntimeReadinessService;
import br.com.privacyguard.runtime.store.PolicyStore;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Clock;
import java.util.Optional;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/** Nothing unexpected leaves the facade: every function call gets a controlled result and its activity entry. */
class GuardRuntimeFailureHandlingTest {
    private static final ObjectMapper MAPPER = new ObjectMapper();
    private static final String PROPOSAL = "agent:proposal";
    private static final String EXECUTOR = "agent:executor";
    private static final String ADMIN = "agent:policy-admin";
    private static final byte[] EVALUATION = """
        {"request_id":"req-1","agent_did":"agent:proposal","action":"create-incident","resource":"incident:1",
         "purpose":"incident-recording","host":null,"fields":["incident_id"],"private_refs":[]}""".getBytes(StandardCharsets.UTF_8);
    private static final byte[] EXECUTION = """
        {"incident_id":"inc-1","action_id":"act-1","decision_id":"dec-1","request_id":"req-1","agent_did":"agent:proposal",
         "executor_did":"agent:executor","action":"revoke-credential","resource":"credential:cred-42","purpose":"incident-remediation",
         "approved_host":"security.example","fields":["incident_id","credential_id","reason"],
         "normal_payload":{"incident_id":"inc-1","credential_id":"cred-42","reason":"leak"},"private_refs":[],
         "policy_version":"v1","policy_hash":"%s","authorization_proof":"v2.a.b"}""".formatted("a".repeat(64)).getBytes(StandardCharsets.UTF_8);
    private static final byte[] VERIFICATION =
        "{\"request_id\":\"req-1\",\"operation_id\":\"op-1\",\"action\":\"revoke-credential\",\"expected_state\":\"REVOKED\"}".getBytes(StandardCharsets.UTF_8);

    @TempDir
    Path temp;

    private RemediationService remediation;
    private RuntimeReadinessService readiness;
    private FileActivityLog activity;
    private RuntimeException policyFailure;
    private GuardRuntime runtime;

    @BeforeEach
    void wire() {
        remediation = mock(RemediationService.class);
        readiness = mock(RuntimeReadinessService.class);
        activity = new FileActivityLog(temp.resolve("activity.jsonl").toString(), "acme", MAPPER, Clock.systemUTC());
        PolicyStore policies = () -> {
            if (policyFailure != null) throw policyFailure;
            return Optional.empty();
        };
        runtime = new GuardRuntime(policies, remediation, readiness, activity, MAPPER);
    }

    private static JsonNode body(Result result) {
        return MAPPER.valueToTree(result.body());
    }

    private long loggedLines() throws IOException {
        Path file = temp.resolve("activity.jsonl");
        return Files.exists(file) ? Files.readAllLines(file).size() : 0;
    }

    @Test
    void anUnexpectedFailureInsideAFunctionIsRecordedAndAnsweredAsAnInternalError() throws Exception {
        policyFailure = new IllegalStateException("policy storage exploded");
        when(remediation.execute(any(), any())).thenThrow(new NullPointerException("bug"));
        when(remediation.verify(any())).thenThrow(new UncheckedIOException(new IOException("disk")));

        Result evaluated = runtime.evaluateAction(PROPOSAL, EVALUATION);
        Result executed = runtime.executeRemediation(EXECUTOR, EXECUTION);
        Result verified = runtime.verifyRemediation(EXECUTOR, VERIFICATION);

        for (Result result : new Result[] {evaluated, executed, verified}) {
            assertThat(result.status()).isEqualTo(GuardRuntime.STATUS_INTERNAL_ERROR);
            assertThat(body(result).path("error").asText()).isEqualTo("INTERNAL_ERROR");
            // The message of the failure is for the log, never for the caller.
            assertThat(body(result).toString()).doesNotContain("exploded").doesNotContain("bug").doesNotContain("disk");
            assertThat(result.activity()).isNotNull();
            assertThat(result.activity().outcome()).isEqualTo("error");
        }
        assertThat(evaluated.activity().function()).isEqualTo("evaluate-action");
        assertThat(executed.activity().function()).isEqualTo("execute-remediation");
        assertThat(verified.activity().function()).isEqualTo("verify-remediation");
        assertThat(executed.activity().sequence()).isEqualTo(evaluated.activity().sequence() + 1);
        assertThat(loggedLines()).isEqualTo(3);
    }

    @Test
    void aRefusalStatesItsCodeAndWhetherAnythingWasSent() {
        when(remediation.execute(any(), any()))
            .thenThrow(new ContractRejectedException(RejectionCodes.CONFIGURATION_MISSING, "required private configuration security_api_key is missing"))
            .thenThrow(new ContractRejectedException(RejectionCodes.UPSTREAM_REJECTED, "remediation upstream returned HTTP 500", true))
            .thenThrow(new ContractRejectedException("a rule without its own code"));

        JsonNode before = body(runtime.executeRemediation(EXECUTOR, EXECUTION));
        assertThat(before.path("error").asText()).isEqualTo("CONTRACT_REJECTED");
        assertThat(before.path("reason").asText()).isEqualTo("required private configuration security_api_key is missing");
        assertThat(before.path("reason_code").asText()).isEqualTo("CONFIGURATION_MISSING");
        assertThat(before.path("egress_started").isBoolean()).isTrue();
        assertThat(before.path("egress_started").asBoolean()).isFalse();

        JsonNode after = body(runtime.executeRemediation(EXECUTOR, EXECUTION));
        assertThat(after.path("reason_code").asText()).isEqualTo("UPSTREAM_REJECTED");
        assertThat(after.path("egress_started").asBoolean()).isTrue();

        Result uncoded = runtime.executeRemediation(EXECUTOR, EXECUTION);
        assertThat(uncoded.status()).isEqualTo(GuardRuntime.STATUS_REJECTED);
        assertThat(body(uncoded).path("reason_code").asText()).isEqualTo(RejectionCodes.REJECTED);
        assertThat(body(uncoded).path("egress_started").asBoolean()).isFalse();
        assertThat(uncoded.activity().outcome()).isEqualTo("error");
    }

    @Test
    void aFailedActivityAppendDoesNotHideTheResultOfTheCall() {
        ActivityLog failing = mock(ActivityLog.class);
        when(failing.append(any(), any(), any())).thenThrow(new UncheckedIOException("activity log could not be persisted", new IOException("disk full")));
        GuardRuntime withFailingLog = new GuardRuntime(Optional::empty, remediation, readiness, failing, MAPPER);

        Result evaluated = withFailingLog.evaluateAction(PROPOSAL, EVALUATION);

        // The decision still reaches the application; it simply has no activity reference.
        assertThat(evaluated.status()).isEqualTo(GuardRuntime.STATUS_OK);
        assertThat(body(evaluated).path("decision").asText()).isEqualTo("DENY");
        assertThat(body(evaluated).path("reason_code").asText()).isEqualTo("POLICY_UNAVAILABLE");
        assertThat(evaluated.activity()).isNull();
        assertThat(withFailingLog.executeRemediation(PROPOSAL, EXECUTION).status()).isEqualTo(GuardRuntime.STATUS_NOT_GRANTED);
    }

    @Test
    void controlPlaneAndPolicyReadsNeverThrow() throws Exception {
        when(readiness.readiness()).thenThrow(new IllegalStateException("canonical policy could not be re-read"))
            .thenThrow(new UncheckedIOException(new IOException("disk")));
        assertThat(runtime.readiness(EXECUTOR).status()).isEqualTo(GuardRuntime.STATUS_INTERNAL_ERROR);
        Result unavailable = runtime.readiness(EXECUTOR);
        assertThat(unavailable.status()).isEqualTo(GuardRuntime.STATUS_STORE_UNAVAILABLE);
        assertThat(body(unavailable).path("error").asText()).isEqualTo("POLICY_STORE_UNAVAILABLE");

        policyFailure = new UncheckedIOException(new IOException("policy file is unreadable"));
        assertThat(runtime.policy(ADMIN).status()).isEqualTo(GuardRuntime.STATUS_STORE_UNAVAILABLE);
        policyFailure = new IllegalStateException("unexpected");
        assertThat(runtime.policy(ADMIN).status()).isEqualTo(GuardRuntime.STATUS_INTERNAL_ERROR);
        // Reads are not function calls: nothing is appended for them.
        assertThat(loggedLines()).isZero();
    }
}
