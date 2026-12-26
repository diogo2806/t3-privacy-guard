package br.com.privacyguard.runtime;

import static org.assertj.core.api.Assertions.assertThat;

import br.com.privacyguard.runtime.GuardRuntime.Result;
import br.com.privacyguard.runtime.testing.RuntimeModuleContext;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import org.junit.jupiter.api.MethodOrderer;
import org.junit.jupiter.api.Order;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestMethodOrder;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;

/** Policy administration through the in-process entry point, with a versioned policy directory. */
@SpringBootTest(classes = RuntimeModuleContext.class)
@TestMethodOrder(MethodOrderer.OrderAnnotation.class)
class GuardRuntimePolicyManagementTest {
    private static final String PROPOSAL = "agent:proposal";
    private static final String EXECUTOR = "agent:executor";
    private static final String ADMIN = "agent:policy-admin";
    private static final String SEED_VERSION = "2026-12-25.1";
    private static final Path WORK = workDirectory();

    @Autowired
    private GuardRuntime runtime;

    @Autowired
    private ObjectMapper mapper;

    @DynamicPropertySource
    static void runtimeProperties(DynamicPropertyRegistry registry) {
        registry.add("privacy-guard.guard-runtime.policy-file", () -> WORK.resolve("seed.json").toString());
        registry.add("privacy-guard.guard-runtime.policy-dir", () -> WORK.resolve("policy").toString());
        registry.add("privacy-guard.guard-runtime.replay-file", () -> WORK.resolve("replay.json").toString());
        registry.add("privacy-guard.guard-runtime.activity-file", () -> WORK.resolve("activity.jsonl").toString());
    }

    @Test
    @Order(1)
    void onlyThePolicyAdminMayReadOrChangePolicy() {
        assertThat(runtime.policy("agent:unknown").status()).isEqualTo(GuardRuntime.STATUS_UNKNOWN_CALLER);
        for (String caller : new String[] {PROPOSAL, EXECUTOR}) {
            Result read = runtime.policy(caller);
            assertThat(read.status()).isEqualTo(GuardRuntime.STATUS_NOT_GRANTED);
            assertThat(body(read).path("error").asText()).isEqualTo("FUNCTION_NOT_GRANTED");
            assertThat(runtime.policyHistory(caller, 10).status()).isEqualTo(GuardRuntime.STATUS_NOT_GRANTED);
            assertThat(runtime.policyVersion(caller, SEED_VERSION).status()).isEqualTo(GuardRuntime.STATUS_NOT_GRANTED);
            assertThat(runtime.validatePolicy(caller, bytes("{}")).status()).isEqualTo(GuardRuntime.STATUS_NOT_GRANTED);
            assertThat(runtime.rollbackPolicy(caller, bytes("{}")).status()).isEqualTo(GuardRuntime.STATUS_NOT_GRANTED);
        }
        Result refused = runtime.publishPolicy(EXECUTOR, bytes("{}"));
        assertThat(refused.status()).isEqualTo(GuardRuntime.STATUS_NOT_GRANTED);
        assertThat(refused.activity().function()).isEqualTo("manage-policy");
        assertThat(refused.activity().outcome()).isEqualTo("denied");
        assertThat(runtime.publishPolicy("agent:unknown", bytes("{}")).activity()).isNull();
    }

    @Test
    @Order(2)
    void returnsTheSeededPolicyAsTheCurrentVersion() {
        JsonNode current = body(ok(runtime.policy(ADMIN)));
        assertThat(current.path("managed").asBoolean()).isTrue();
        assertThat(current.path("state").asText()).isEqualTo("AVAILABLE");
        assertThat(current.path("version").asText()).isEqualTo(SEED_VERSION);
        assertThat(current.path("hash").asText()).matches("[a-f0-9]{64}");
        assertThat(current.path("document").path("actions").path("revoke-credential").path("allowed_fields")).hasSize(3);

        JsonNode history = body(ok(runtime.policyHistory(ADMIN, 50)));
        assertThat(history.path("total").asInt()).isEqualTo(1);
        assertThat(history.path("entries").get(0).path("operation").asText()).isEqualTo("seed");
        assertThat(runtime.policyHistory(ADMIN, 0).status()).isEqualTo(GuardRuntime.STATUS_INVALID_INPUT);
        assertThat(runtime.policyHistory(ADMIN, 201).status()).isEqualTo(GuardRuntime.STATUS_INVALID_INPUT);
    }

    @Test
    @Order(3)
    void validateReportsTheRuleReasonWithoutSaving() throws Exception {
        String candidate = documentWithVersion("v-invalid").replace("\"credential_id\"", "\"api_key\"");
        JsonNode invalid = body(ok(runtime.validatePolicy(ADMIN, bytes("{\"document\":" + candidate + "}"))));
        assertThat(invalid.path("valid").asBoolean()).isFalse();
        assertThat(invalid.path("reason").asText()).isEqualTo("policy attempts to allow a contract-forbidden secret field");

        JsonNode valid = body(ok(runtime.validatePolicy(ADMIN, bytes("{\"document\":" + documentWithVersion("v-ok") + "}"))));
        assertThat(valid.path("valid").asBoolean()).isTrue();
        assertThat(valid.path("version").asText()).isEqualTo("v-ok");
        assertThat(body(runtime.policyHistory(ADMIN, 50)).path("total").asInt()).isEqualTo(1);
    }

    @Test
    @Order(4)
    void publishThenEvaluationUsesTheNewVersionAndRollbackRestoresTheOldOne() throws Exception {
        String seedHash = currentHash();
        byte[] publish = bytes("{\"document\":" + documentWithVersion("2026-10-28.2") + ",\"expected_current_hash\":\"" + seedHash
            + "\",\"requested_by\":\"alice\"}");

        Result published = ok(runtime.publishPolicy(ADMIN, publish));
        assertThat(body(published).path("changed").asBoolean()).isTrue();
        assertThat(body(published).path("version").asText()).isEqualTo("2026-10-28.2");
        assertThat(body(published).path("previous_version").asText()).isEqualTo(SEED_VERSION);
        assertThat(published.activity().function()).isEqualTo("manage-policy");
        assertThat(published.activity().outcome()).isEqualTo("success");
        assertThat(body(ok(runtime.evaluateAction(PROPOSAL, bytes(revoke())))).path("policy_version").asText()).isEqualTo("2026-10-28.2");

        Result stale = runtime.publishPolicy(ADMIN, publish);
        assertThat(stale.status()).isEqualTo(GuardRuntime.STATUS_CONFLICT);
        assertThat(body(stale).path("error").asText()).isEqualTo("POLICY_CHANGED");
        assertThat(stale.activity().outcome()).isEqualTo("error");

        Result rolledBack = ok(runtime.rollbackPolicy(ADMIN, bytes("{\"version\":\"" + SEED_VERSION + "\",\"expected_current_hash\":\""
            + currentHash() + "\",\"requested_by\":\"bob\"}")));
        assertThat(body(rolledBack).path("hash").asText()).isEqualTo(seedHash);

        JsonNode entries = body(runtime.policyHistory(ADMIN, 50)).path("entries");
        assertThat(entries.get(0).path("operation").asText()).isEqualTo("rollback");
        assertThat(entries.get(0).path("requested_by").asText()).isEqualTo("bob");
        assertThat(entries.get(1).path("requested_by").asText()).isEqualTo("alice");
        assertThat(entries.get(1).path("caller").asText()).isEqualTo("agent:policy-admin");
        assertThat(entries.get(1).path("timestamp").asText()).matches("\\d{4}-\\d{2}-\\d{2}T.*Z");
        assertThat(entries.get(1).path("entry_hash").asText()).matches("[a-f0-9]{64}");

        assertThat(body(ok(runtime.policyVersion(ADMIN, "2026-10-28.2"))).path("version").asText()).isEqualTo("2026-10-28.2");
        Result missing = runtime.policyVersion(ADMIN, "never");
        assertThat(missing.status()).isEqualTo(GuardRuntime.STATUS_NOT_FOUND);
        assertThat(body(missing).path("error").asText()).isEqualTo("VERSION_NOT_FOUND");
        assertThat(runtime.rollbackPolicy(ADMIN, bytes("{\"version\":\"never\",\"expected_current_hash\":\"" + currentHash() + "\"}")).status())
            .isEqualTo(GuardRuntime.STATUS_NOT_FOUND);
    }

    @Test
    @Order(5)
    void rejectsMalformedRequests() throws Exception {
        assertThat(runtime.publishPolicy(ADMIN, bytes("{\"document\":{},\"unexpected\":true}")).status()).isEqualTo(GuardRuntime.STATUS_INVALID_INPUT);
        assertThat(runtime.publishPolicy(ADMIN, null).status()).isEqualTo(GuardRuntime.STATUS_INVALID_INPUT);
        assertThat(runtime.publishPolicy(ADMIN, bytes("{\"document\":{},\"pad\":\"" + "x".repeat(GuardRuntime.MAX_INPUT_BYTES) + "\"}")).status())
            .isEqualTo(GuardRuntime.STATUS_INVALID_INPUT);
        assertThat(runtime.publishPolicy(ADMIN, bytes("{\"document\":" + documentWithVersion("v9") + ",\"expected_current_hash\":\"" + currentHash()
            + "\",\"requested_by\":\"has space\"}")).status()).isEqualTo(GuardRuntime.STATUS_INVALID_INPUT);
        assertThat(runtime.publishPolicy(ADMIN, bytes("{\"document\":" + documentWithVersion("v9") + ",\"expected_current_hash\":\"not-a-hash\"}")).status())
            .isEqualTo(GuardRuntime.STATUS_INVALID_INPUT);

        Result invalidDocument = runtime.publishPolicy(ADMIN, bytes("{\"document\":"
            + documentWithVersion("v10").replace("\"credential_id\"", "\"api_key\"") + ",\"expected_current_hash\":\"" + currentHash() + "\"}"));
        assertThat(invalidDocument.status()).isEqualTo(GuardRuntime.STATUS_REJECTED);
        assertThat(body(invalidDocument).path("error").asText()).isEqualTo("POLICY_INVALID");
        assertThat(body(invalidDocument).path("reason").asText()).startsWith("policy ");

        Result exists = runtime.publishPolicy(ADMIN, bytes("{\"document\":" + documentWithVersion("2026-10-28.2").replace("incident-remediation", "other")
            + ",\"expected_current_hash\":\"" + currentHash() + "\"}"));
        assertThat(exists.status()).isEqualTo(GuardRuntime.STATUS_CONFLICT);
        assertThat(body(exists).path("error").asText()).isEqualTo("VERSION_EXISTS");
    }

    private Result ok(Result result) {
        assertThat(result.status()).isEqualTo(GuardRuntime.STATUS_OK);
        return result;
    }

    private JsonNode body(Result result) {
        return mapper.valueToTree(result.body());
    }

    private String currentHash() {
        return body(runtime.policy(ADMIN)).path("hash").asText();
    }

    private String documentWithVersion(String version) throws IOException {
        ObjectNode document = (ObjectNode) mapper.readTree(Files.readString(Path.of("policy/privacy-guard-policy.json")));
        document.put("version", version);
        return mapper.writeValueAsString(document);
    }

    private static byte[] bytes(String json) {
        return json.getBytes(StandardCharsets.UTF_8);
    }

    private static String revoke() {
        return """
            {"request_id":"req-policy-1","agent_did":"agent:proposal","action":"revoke-credential","resource":"credential:demo",
            "purpose":"incident-remediation","host":"security-api.internal","fields":["incident_id"],"private_refs":[]}""";
    }

    private static Path workDirectory() {
        try {
            Path directory = Files.createTempDirectory("guard-runtime-policy-admin");
            directory.toFile().deleteOnExit();
            Files.copy(Path.of("policy/privacy-guard-policy.json"), directory.resolve("seed.json"));
            return directory;
        } catch (IOException ex) {
            throw new UncheckedIOException(ex);
        }
    }
}
