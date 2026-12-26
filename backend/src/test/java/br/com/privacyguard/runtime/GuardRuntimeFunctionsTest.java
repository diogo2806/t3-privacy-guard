package br.com.privacyguard.runtime;

import static org.assertj.core.api.Assertions.assertThat;

import br.com.privacyguard.runtime.GuardRuntime.Result;
import br.com.privacyguard.runtime.testing.RuntimeModuleContext;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import io.micrometer.core.instrument.Metrics;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;

/** The three functions and the control-plane reads through the in-process entry point, with a file-only policy. */
@SpringBootTest(classes = RuntimeModuleContext.class)
class GuardRuntimeFunctionsTest {
    private static final String PROPOSAL = "agent:proposal";
    private static final String EXECUTOR = "agent:executor";
    private static final String POLICY_ADMIN = "agent:policy-admin";
    private static final String REPOSITORY_POLICY_HASH = "eb969be02b6b5edf30483bb8af1a4baa412816050b5a2713ae5599c1b2fe6273";
    private static final Path POLICY_FILE = copyRepositoryPolicy();

    @Autowired
    private GuardRuntime runtime;

    @Autowired
    private ObjectMapper mapper;

    @DynamicPropertySource
    static void runtimeProperties(DynamicPropertyRegistry registry) {
        registry.add("privacy-guard.guard-runtime.policy-file", POLICY_FILE::toString);
        registry.add("privacy-guard.guard-runtime.policy-dir", () -> "");
        registry.add("privacy-guard.guard-runtime.replay-file", () -> POLICY_FILE.resolveSibling("replay.json").toString());
        registry.add("privacy-guard.guard-runtime.activity-file", () -> POLICY_FILE.resolveSibling("activity.jsonl").toString());
        registry.add("privacy-guard.guard-runtime.tenant-id", () -> "acme");
        registry.add("privacy-guard.guard-runtime.remediation.security-api-url", () -> "https://security-api.internal/api/security/remediation/execute");
    }

    @Test
    void rejectsUnknownCallers() {
        for (String caller : new String[] {null, "", "agent:unknown", "AGENT:PROPOSAL"}) {
            Result result = runtime.evaluateAction(caller, bytes(revoke("incident_id")));
            assertThat(result.status()).isEqualTo(GuardRuntime.STATUS_UNKNOWN_CALLER);
            assertThat(body(result).path("error").asText()).isEqualTo("UNAUTHENTICATED");
            assertThat(result.activity()).isNull();
        }
    }

    @Test
    void rejectsCallerWithoutTheFunctionGrant() {
        for (String caller : new String[] {EXECUTOR, POLICY_ADMIN}) {
            Result result = runtime.evaluateAction(caller, bytes(revoke("incident_id")));
            assertThat(result.status()).isEqualTo(GuardRuntime.STATUS_NOT_GRANTED);
            assertThat(body(result).path("error").asText()).isEqualTo("FUNCTION_NOT_GRANTED");
            assertThat(result.activity().outcome()).isEqualTo("denied");
        }
    }

    @Test
    void allowsMinimalRequestUnderTheRepositoryPolicy() {
        JsonNode decision = body(evaluate(revoke("incident_id\",\"credential_id\",\"reason")));
        assertThat(decision.path("decision").asText()).isEqualTo("ALLOW");
        assertThat(decision.path("reason_code").asText()).isEqualTo("POLICY_ALLOW");
        assertThat(decision.path("allowed_fields")).hasSize(3);
        assertThat(decision.path("policy_version").asText()).isEqualTo("2026-12-25.1");
        assertThat(decision.path("policy_hash").asText()).isEqualTo(REPOSITORY_POLICY_HASH);
        assertThat(decision.path("requires_human_authorization").asBoolean()).isTrue();
    }

    @Test
    void redactsFieldsTheActionDoesNotNeed() {
        JsonNode decision = body(evaluate(revoke("incident_id\",\"credential_id\",\"reason\",\"employee_department")));
        assertThat(decision.path("decision").asText()).isEqualTo("REDACT");
        assertThat(decision.path("redacted_fields").get(0).asText()).isEqualTo("employee_department");
    }

    @Test
    void deniesSecretDisclosure() {
        JsonNode decision = body(evaluate(revoke("incident_id\",\"api_key")));
        assertThat(decision.path("decision").asText()).isEqualTo("DENY");
        assertThat(decision.path("reason_code").asText()).isEqualTo("SECRET_DISCLOSURE_FORBIDDEN");
    }

    @Test
    void deniesAgentIdentityThatIsNotTheCaller() {
        JsonNode decision = body(evaluate(revoke("incident_id").replace("agent:proposal", "agent:executor")));
        assertThat(decision.path("decision").asText()).isEqualTo("DENY");
        assertThat(decision.path("reason_code").asText()).isEqualTo("INVALID_AGENT_DID");
    }

    @Test
    void rejectsMalformedMissingAndOversizedInput() {
        Result malformed = runtime.evaluateAction(PROPOSAL, bytes("{\"request_id\": 42}"));
        assertThat(malformed.status()).isEqualTo(GuardRuntime.STATUS_INVALID_INPUT);
        assertThat(body(malformed).path("error").asText()).isEqualTo("INVALID_INPUT");
        assertThat(malformed.activity().outcome()).isEqualTo("error");

        // Strict JSON: a duplicated key, a trailing token or a wrong type is never silently accepted.
        assertThat(runtime.evaluateAction(PROPOSAL, bytes(revoke("incident_id").replace("{\"request_id\"", "{\"request_id\":\"other\",\"request_id\""))).status())
            .isEqualTo(GuardRuntime.STATUS_INVALID_INPUT);
        assertThat(runtime.evaluateAction(PROPOSAL, bytes(revoke("incident_id") + " {}")).status()).isEqualTo(GuardRuntime.STATUS_INVALID_INPUT);
        assertThat(runtime.evaluateAction(PROPOSAL, bytes(revoke("incident_id").replace("\"private_refs\":[]", "\"private_refs\":null"))).status())
            .isEqualTo(GuardRuntime.STATUS_INVALID_INPUT);
        assertThat(runtime.evaluateAction(PROPOSAL, null).status()).isEqualTo(GuardRuntime.STATUS_INVALID_INPUT);

        Result oversized = runtime.evaluateAction(PROPOSAL, bytes("{\"pad\":\"" + "x".repeat(GuardRuntime.MAX_INPUT_BYTES) + "\"}"));
        assertThat(oversized.status()).isEqualTo(GuardRuntime.STATUS_INPUT_TOO_LARGE);
        assertThat(body(oversized).path("error").asText()).isEqualTo("INPUT_TOO_LARGE");
    }

    @Test
    void failsClosedWhenThePolicyCannotBeRead() throws Exception {
        Path parked = POLICY_FILE.resolveSibling("parked.json");
        Files.move(POLICY_FILE, parked, StandardCopyOption.REPLACE_EXISTING);
        try {
            JsonNode decision = body(evaluate(revoke("incident_id")));
            assertThat(decision.path("decision").asText()).isEqualTo("DENY");
            assertThat(decision.path("reason_code").asText()).isEqualTo("POLICY_UNAVAILABLE");
            assertThat(decision.path("policy_hash").isNull()).isTrue();
        } finally {
            Files.move(parked, POLICY_FILE, StandardCopyOption.REPLACE_EXISTING);
        }
    }

    @Test
    void remediationFunctionsAreGrantedOnlyToTheExecutor() {
        for (String caller : new String[] {PROPOSAL, POLICY_ADMIN}) {
            assertThat(runtime.executeRemediation(caller, bytes(execution("v2.a.b"))).status()).isEqualTo(GuardRuntime.STATUS_NOT_GRANTED);
            assertThat(runtime.verifyRemediation(caller, bytes(verification())).status()).isEqualTo(GuardRuntime.STATUS_NOT_GRANTED);
        }
    }

    @Test
    void remediationRejectionsCarryTheRuleReason() {
        Result malformed = runtime.executeRemediation(EXECUTOR, bytes("{\"request_id\":1}"));
        assertThat(malformed.status()).isEqualTo(GuardRuntime.STATUS_INVALID_INPUT);
        assertThat(body(malformed).path("error").asText()).isEqualTo("INVALID_INPUT");

        Result legacy = runtime.executeRemediation(EXECUTOR, bytes(execution("v1.legacy.proof")));
        assertThat(legacy.status()).isEqualTo(GuardRuntime.STATUS_REJECTED);
        assertThat(body(legacy).path("error").asText()).isEqualTo("CONTRACT_REJECTED");
        assertThat(body(legacy).path("reason").asText()).isEqualTo("authorization proof version is unsupported");
        assertThat(body(legacy).path("reason_code").asText()).isEqualTo("AUTHORIZATION_INVALID");
        assertThat(body(legacy).path("egress_started").asBoolean(true)).isFalse();
        assertThat(legacy.activity().outcome()).isEqualTo("error");

        Result verification = runtime.verifyRemediation(EXECUTOR, bytes(verification()));
        assertThat(verification.status()).isEqualTo(GuardRuntime.STATUS_REJECTED);
        assertThat(body(verification).path("reason").asText()).isEqualTo("required private configuration security_verification_url is missing");
        assertThat(body(verification).path("reason_code").asText()).isEqualTo("CONFIGURATION_MISSING");
        assertThat(body(verification).path("egress_started").asBoolean(true)).isFalse();

        // A reserved marker in a caller-supplied value is refused by rule, before anything else is looked at.
        Result marker = runtime.executeRemediation(EXECUTOR, bytes(execution("v2.a.b").replace("credential:cred-42", "credential:{{profile.verified_contacts.email.value}}")));
        assertThat(marker.status()).isEqualTo(GuardRuntime.STATUS_REJECTED);
        assertThat(body(marker).path("reason").asText()).isEqualTo("request contains a reserved placeholder marker");
        assertThat(body(marker).path("reason_code").asText()).isEqualTo("REQUEST_INVALID");
        Result verifyMarker = runtime.verifyRemediation(EXECUTOR, bytes(verification().replace("req-1", "{{req}}")));
        assertThat(body(verifyMarker).path("reason").asText()).isEqualTo("request contains a reserved placeholder marker");
    }

    @Test
    void everyFunctionCallIsRecordedInTheActivityLogAndCounted() {
        double before = calls("evaluate-action", "success");
        Result evaluated = evaluate(revoke("incident_id"));
        assertThat(evaluated.activity().hash()).matches("[0-9a-f]{64}");
        assertThat(calls("evaluate-action", "success")).isEqualTo(before + 1);
        long sequence = evaluated.activity().sequence();
        Result denied = runtime.executeRemediation(PROPOSAL, bytes(execution("v2.a.b")));
        assertThat(denied.activity().sequence()).isEqualTo(sequence + 1);

        Result page = runtime.activity(EXECUTOR, null, null, null, 200);
        assertThat(page.status()).isEqualTo(GuardRuntime.STATUS_OK);
        JsonNode recorded = event(body(page), sequence);
        assertThat(recorded.path("function").asText()).isEqualTo("evaluate-action");
        assertThat(recorded.path("actorDid").asText()).isEqualTo("agent:proposal");
        assertThat(recorded.path("onBehalfOfDid").asText()).isEqualTo("acme");
        assertThat(recorded.path("contractId").asText()).isEqualTo("guard-runtime");
        assertThat(recorded.path("hash").asText()).isEqualTo(evaluated.activity().hash());
        JsonNode refused = event(body(page), sequence + 1);
        assertThat(refused.path("function").asText()).isEqualTo("execute-remediation");
        assertThat(refused.path("outcome").asText()).isEqualTo("denied");

        assertThat(runtime.activity("agent:unknown", null, null, null, 10).status()).isEqualTo(GuardRuntime.STATUS_UNKNOWN_CALLER);
        assertThat(runtime.activity(EXECUTOR, null, null, null, 0).status()).isEqualTo(GuardRuntime.STATUS_INVALID_INPUT);
        assertThat(runtime.activity(EXECUTOR, null, 10L, 5L, 10).status()).isEqualTo(GuardRuntime.STATUS_INVALID_INPUT);
    }

    @Test
    void callersCanCheckTheirEffectiveGrantsAndReadiness() throws Exception {
        JsonNode caller = body(runtime.caller(EXECUTOR));
        assertThat(caller.path("id").asText()).isEqualTo("agent:executor");
        assertThat(caller.path("functions").get(0).asText()).isEqualTo("execute-remediation");
        assertThat(caller.path("functions").get(1).asText()).isEqualTo("verify-remediation");
        assertThat(body(runtime.caller(PROPOSAL)).path("functions")).hasSize(1);
        assertThat(body(runtime.caller(POLICY_ADMIN)).path("functions").get(0).asText()).isEqualTo("manage-policy");
        assertThat(runtime.caller("agent:unknown").status()).isEqualTo(GuardRuntime.STATUS_UNKNOWN_CALLER);

        Result readiness = runtime.readiness(PROPOSAL);
        JsonNode body = body(readiness);
        assertThat(body.path("contract_version").asText()).isEqualTo("1.0.0");
        assertThat(body.path("tenant_id").asText()).isEqualTo("acme");
        assertThat(body.path("policy_state").asText()).isEqualTo("AVAILABLE");
        assertThat(body.path("policy_hash").asText()).isEqualTo(REPOSITORY_POLICY_HASH);
        assertThat(body.path("policy_document").path("actions").path("revoke-credential").path("allowed_hosts").get(0).asText())
            .isEqualTo("api-privacy.iforce.com.br");
        assertThat(body.path("execution_host").asText()).isEqualTo("security-api.internal");
        assertThat(body.path("verification_host").isNull()).isTrue();
        assertThat(body.path("credential_configured").asBoolean()).isFalse();
        assertThat(body.path("verification_key_configured").asBoolean()).isTrue();
        assertThat(body.path("private_profile_configured").asBoolean(true)).isFalse();
        assertThat(body.path("storage_writable").asBoolean(false)).isTrue();
        assertThat(body.has("payload_proof")).isFalse();
        assertThat(mapper.writeValueAsString(readiness.body())).doesNotContain("/api/security");
        assertThat(runtime.readiness("agent:unknown").status()).isEqualTo(GuardRuntime.STATUS_UNKNOWN_CALLER);
    }

    private Result evaluate(String request) {
        Result result = runtime.evaluateAction(PROPOSAL, bytes(request));
        assertThat(result.status()).isEqualTo(GuardRuntime.STATUS_OK);
        return result;
    }

    private JsonNode body(Result result) {
        return mapper.valueToTree(result.body());
    }

    private static JsonNode event(JsonNode page, long sequence) {
        for (JsonNode event : page.path("events")) if (event.path("sequence").asLong() == sequence) return event;
        throw new AssertionError("activity event " + sequence + " is missing");
    }

    private static double calls(String function, String outcome) {
        return Metrics.counter("guard_runtime.calls", "function", function, "outcome", outcome).count();
    }

    private static byte[] bytes(String json) {
        return json.getBytes(StandardCharsets.UTF_8);
    }

    private static String execution(String proof) {
        return """
            {"incident_id":"inc-1","action_id":"act-1","decision_id":"dec-1","request_id":"req-1","agent_did":"agent:proposal",
             "executor_did":"agent:executor","action":"revoke-credential","resource":"credential:cred-42","purpose":"incident-remediation",
             "approved_host":"security-api.internal","fields":["incident_id","credential_id","reason"],
             "normal_payload":{"incident_id":"inc-1","credential_id":"cred-42","reason":"leak"},"private_refs":[],
             "policy_version":"2026-12-25.1","policy_hash":"%s","authorization_proof":"%s"}""".formatted(REPOSITORY_POLICY_HASH, proof);
    }

    private static String verification() {
        return "{\"request_id\":\"req-1\",\"operation_id\":\"op-1\",\"action\":\"revoke-credential\",\"expected_state\":\"REVOKED\"}";
    }

    private static String revoke(String fields) {
        return """
            {"request_id":"req-001","agent_did":"agent:proposal","action":"revoke-credential","resource":"credential:cred-42",
             "purpose":"incident-remediation","host":"security-api.internal","fields":["%s"],"private_refs":[]}""".formatted(fields);
    }

    private static Path copyRepositoryPolicy() {
        try {
            Path directory = Files.createTempDirectory("guard-runtime-policy");
            directory.toFile().deleteOnExit();
            Path target = directory.resolve("current.json");
            Files.copy(Path.of("policy/privacy-guard-policy.json"), target);
            target.toFile().deleteOnExit();
            return target;
        } catch (IOException ex) {
            throw new UncheckedIOException(ex);
        }
    }
}
