package br.com.privacyguard.integration;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import br.com.privacyguard.integration.PolicyAdministrationException.Kind;
import br.com.privacyguard.runtime.GuardRuntime;
import br.com.privacyguard.runtime.testing.RuntimeFixture;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.HexFormat;
import java.nio.file.Path;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/** The policy administration client against the real guard runtime, in process. */
class RuntimePolicyAdminClientTest {
    private static final ObjectMapper MAPPER = new ObjectMapper();
    private static final String SEED_VERSION = "2026-10-28.1";

    @TempDir
    Path temp;

    private RuntimePolicyAdminClient managed() {
        return new RuntimePolicyAdminClient(new GuardRuntimeClient(RuntimeFixture.managed(temp).runtime, MAPPER));
    }

    private static ObjectNode document(String version) throws Exception {
        ObjectNode document = (ObjectNode) MAPPER.readTree(RuntimeFixture.POLICY);
        document.put("version", version);
        return document;
    }

    @Test
    void readsTheCurrentPolicyAsThePolicyAdministrator() {
        var view = managed().current();

        assertThat(view.managed()).isTrue();
        assertThat(view.state()).isEqualTo("AVAILABLE");
        assertThat(view.version()).isEqualTo(SEED_VERSION);
        assertThat(view.hash()).matches("[a-f0-9]{64}");
        assertThat(view.document().path("version").asText()).isEqualTo(SEED_VERSION);
    }

    @Test
    void publishSendsTheExpectedHashAndTheRequesterAndRollbackRestores() throws Exception {
        RuntimePolicyAdminClient admin = managed();
        String seedHash = admin.current().hash();

        var change = admin.publish(document("v2"), seedHash, "alice smith");

        assertThat(change.changed()).isTrue();
        assertThat(change.version()).isEqualTo("v2");
        assertThat(change.previousVersion()).isEqualTo(SEED_VERSION);
        assertThat(change.previousHash()).isEqualTo(seedHash);
        var published = admin.history(10).get(0);
        assertThat(published.operation()).isEqualTo("publish");
        assertThat(published.requestedBy()).isEqualTo("alice_smith");
        assertThat(published.caller()).isEqualTo("agent:policy-admin");
        assertThat(admin.version("v2").hash()).isEqualTo(change.hash());

        var rollback = admin.rollback(SEED_VERSION, change.hash(), "bob");
        assertThat(rollback.hash()).isEqualTo(seedHash);
        assertThat(admin.current().version()).isEqualTo(SEED_VERSION);
        assertThat(admin.history(10)).hasSize(3);
    }

    @Test
    void validationReportsTheRuleReasonWithoutPublishing() throws Exception {
        RuntimePolicyAdminClient admin = managed();
        ObjectNode invalid = (ObjectNode) MAPPER.readTree(RuntimeFixture.POLICY.replace("\"credential_id\"", "\"api_key\""));

        var rejected = admin.validate(invalid);
        assertThat(rejected.valid()).isFalse();
        assertThat(rejected.reason()).isEqualTo("policy attempts to allow a contract-forbidden secret field");
        var accepted = admin.validate(document("v-ok"));
        assertThat(accepted.valid()).isTrue();
        assertThat(accepted.version()).isEqualTo("v-ok");
        assertThat(admin.history(10)).hasSize(1);
    }

    @Test
    void mapsRuntimeRefusalsToTypedErrors() throws Exception {
        RuntimePolicyAdminClient admin = managed();
        String seedHash = admin.current().hash();
        admin.publish(document("v2"), seedHash, "alice");

        // Stale expected hash: someone else published in between.
        assertThatThrownBy(() -> admin.publish(document("v3"), seedHash, "alice"))
            .isInstanceOfSatisfying(PolicyAdministrationException.class, ex -> {
                assertThat(ex.kind()).isEqualTo(Kind.CONFLICT);
                assertThat(ex.code()).isEqualTo("POLICY_CHANGED");
            });
        String currentHash = admin.current().hash();
        ObjectNode sameVersionOtherContent = (ObjectNode) MAPPER.readTree(RuntimeFixture.POLICY.replace("incident-remediation", "other-purpose"));
        sameVersionOtherContent.put("version", "v2");
        assertThatThrownBy(() -> admin.publish(sameVersionOtherContent, currentHash, "alice"))
            .isInstanceOfSatisfying(PolicyAdministrationException.class, ex -> assertThat(ex.code()).isEqualTo("VERSION_EXISTS"));

        ObjectNode invalid = (ObjectNode) MAPPER.readTree(RuntimeFixture.POLICY.replace("\"credential_id\"", "\"api_key\""));
        invalid.put("version", "v4");
        assertThatThrownBy(() -> admin.publish(invalid, currentHash, "alice"))
            .isInstanceOfSatisfying(PolicyAdministrationException.class, ex -> {
                assertThat(ex.kind()).isEqualTo(Kind.INVALID);
                assertThat(ex.getMessage()).isEqualTo("policy attempts to allow a contract-forbidden secret field");
            });

        assertThatThrownBy(() -> admin.version("never"))
            .isInstanceOfSatisfying(PolicyAdministrationException.class, ex -> assertThat(ex.kind()).isEqualTo(Kind.NOT_FOUND));
        assertThatThrownBy(() -> admin.version("../etc")).isInstanceOfSatisfying(PolicyAdministrationException.class,
            ex -> assertThat(ex.kind()).isEqualTo(Kind.NOT_FOUND));
        assertThatThrownBy(() -> admin.rollback("never", currentHash, "alice"))
            .isInstanceOfSatisfying(PolicyAdministrationException.class, ex -> assertThat(ex.kind()).isEqualTo(Kind.NOT_FOUND));
        assertThatThrownBy(() -> admin.publish(document("v5"), "not-a-hash", "alice"))
            .isInstanceOfSatisfying(PolicyAdministrationException.class, ex -> assertThat(ex.code()).isEqualTo("POLICY_CHANGED"));
    }

    @Test
    void aStoredVersionThatNoLongerMatchesItsRecordedHashIsNeverRestored() throws Exception {
        RuntimeFixture fixture = RuntimeFixture.managed(temp);
        RuntimePolicyAdminClient admin = new RuntimePolicyAdminClient(new GuardRuntimeClient(fixture.runtime, MAPPER));
        String seedHash = admin.current().hash();
        String v2Hash = admin.publish(document("v2"), seedHash, "alice").hash();
        // Someone edits the stored seed version on disk: still a well-formed policy, but not what was published.
        Path stored = temp.resolve("policy/versions").resolve(HexFormat.of().formatHex(SEED_VERSION.getBytes(StandardCharsets.UTF_8)) + ".json");
        Files.writeString(stored, Files.readString(stored).replace("\"other.example\",", "\"attacker.example\",\"other.example\","));

        assertThatThrownBy(() -> admin.rollback(SEED_VERSION, v2Hash, "mallory"))
            .isInstanceOfSatisfying(PolicyAdministrationException.class, ex -> {
                assertThat(ex.kind()).isEqualTo(Kind.CONFLICT);
                assertThat(ex.code()).isEqualTo("VERSION_INTEGRITY_FAILED");
                assertThat(ex.getMessage()).doesNotContain("attacker.example");
            });
        assertThatThrownBy(() -> admin.version(SEED_VERSION))
            .isInstanceOfSatisfying(PolicyAdministrationException.class, ex -> assertThat(ex.code()).isEqualTo("VERSION_INTEGRITY_FAILED"));
        assertThat(admin.current().version()).isEqualTo("v2");
        assertThat(admin.history(10)).hasSize(2);

        // The refused rollback is still a recorded manage-policy call.
        var refused = fixture.runtime.rollbackPolicy("agent:policy-admin",
            MAPPER.writeValueAsBytes(MAPPER.createObjectNode().put("version", SEED_VERSION).put("expected_current_hash", v2Hash)));
        assertThat(refused.status()).isEqualTo(GuardRuntime.STATUS_CONFLICT);
        assertThat(MAPPER.valueToTree(refused.body()).path("error").asText()).isEqualTo("VERSION_INTEGRITY_FAILED");
        assertThat(refused.activity().function()).isEqualTo("manage-policy");
        assertThat(refused.activity().outcome()).isEqualTo("error");
    }

    @Test
    void aPolicyNamingAHostThatCouldNeverBeCalledIsRefusedOnValidationAndOnPublish() throws Exception {
        RuntimePolicyAdminClient admin = managed();
        ObjectNode document = (ObjectNode) MAPPER.readTree(RuntimeFixture.POLICY.replace("other.example", "security_api"));
        document.put("version", "v2");

        var validation = admin.validate(document);
        assertThat(validation.valid()).isFalse();
        assertThat(validation.reason()).isEqualTo("policy contains a destination host that cannot be executed");
        assertThatThrownBy(() -> admin.publish(document, admin.current().hash(), "alice"))
            .isInstanceOfSatisfying(PolicyAdministrationException.class, ex -> assertThat(ex.kind()).isEqualTo(Kind.INVALID));
        assertThat(admin.current().version()).isEqualTo(SEED_VERSION);
    }

    @Test
    void withAFileOnlyPolicyTheViewIsReadOnlyAndChangesAreRefused() throws Exception {
        RuntimePolicyAdminClient admin = new RuntimePolicyAdminClient(new GuardRuntimeClient(RuntimeFixture.fileOnly(temp).runtime, MAPPER));

        var view = admin.current();
        assertThat(view.managed()).isFalse();
        assertThat(view.version()).isEqualTo(SEED_VERSION);
        assertThatThrownBy(() -> admin.publish(document("v2"), view.hash(), "alice"))
            .isInstanceOfSatisfying(PolicyAdministrationException.class, ex -> {
                assertThat(ex.kind()).isEqualTo(Kind.UNAVAILABLE);
                assertThat(ex.code()).isEqualTo("POLICY_MANAGEMENT_DISABLED");
                assertThat(ex.getMessage()).contains("GUARD_RUNTIME_POLICY_DIR");
            });
        assertThatThrownBy(() -> admin.history(10))
            .isInstanceOfSatisfying(PolicyAdministrationException.class, ex -> assertThat(ex.code()).isEqualTo("POLICY_MANAGEMENT_DISABLED"));
        assertThat(admin.current().version()).isEqualTo(SEED_VERSION);
    }

    @Test
    void aMissingGrantOrARuntimeFailureIsNotMistakenForAnAnswer() {
        GuardRuntimeClient runtime = mock(GuardRuntimeClient.class);
        RuntimePolicyAdminClient admin = new RuntimePolicyAdminClient(runtime);

        when(runtime.policy(any())).thenReturn(new GuardRuntimeClient.Response(
            GuardRuntime.STATUS_NOT_GRANTED, MAPPER.createObjectNode().put("error", "FUNCTION_NOT_GRANTED"), null, null));
        assertThatThrownBy(admin::current)
            .isInstanceOfSatisfying(PolicyAdministrationException.class, ex -> assertThat(ex.code()).isEqualTo("POLICY_ADMIN_NOT_GRANTED"));

        when(runtime.policyHistory(any(), anyInt())).thenReturn(new GuardRuntimeClient.Response(
            GuardRuntime.STATUS_STORE_UNAVAILABLE, MAPPER.createObjectNode().put("error", "POLICY_STORE_UNAVAILABLE"), null, null));
        assertThatThrownBy(() -> admin.history(10)).isInstanceOf(TrustRuntimeUnavailableException.class);

        when(runtime.publishPolicy(any(), any())).thenReturn(new GuardRuntimeClient.Response(
            GuardRuntime.STATUS_INVALID_INPUT, MAPPER.createObjectNode().put("error", "INVALID_INPUT"), 3L, "e".repeat(64)));
        assertThatThrownBy(() -> admin.publish(MAPPER.createObjectNode(), null, "alice"))
            .isInstanceOfSatisfying(PolicyAdministrationException.class, ex -> assertThat(ex.kind()).isEqualTo(Kind.INVALID));
    }

    @Test
    void requesterNamesAreReducedToTheRuntimeAlphabet() {
        assertThat(RuntimePolicyAdminClient.requestedBy("ana.souza@example.com")).isEqualTo("ana.souza@example.com");
        assertThat(RuntimePolicyAdminClient.requestedBy("-admin")).isEqualTo("u-admin");
        assertThat(RuntimePolicyAdminClient.requestedBy("x".repeat(200))).hasSize(128);
        assertThat(RuntimePolicyAdminClient.requestedBy(" ")).isNull();
    }
}
