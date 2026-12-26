package br.com.privacyguard.runtime.policy;

import static br.com.privacyguard.runtime.policy.PolicyFixtures.BASELINE_POLICY;
import static br.com.privacyguard.runtime.policy.PolicyFixtures.policy;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

class PolicyDocumentParserTest {
    private static final String REVOKE_RULE = """
        {"purpose":"incident-remediation","allowed_fields":["incident_id","credential_id","reason"],"allowed_hosts":["security-api.internal"],"allowed_private_refs":[],"requires_host":true,"requires_human_authorization":true}""";

    /*
     * Pinned hashes. The canonical form is a persisted format: stored decisions, capabilities and the policy history
     * carry these hashes, so a change in canonicalization must fail here before it reaches stored data.
     */
    @Test
    void repositoryPolicyHashIsPinned() throws Exception {
        byte[] bytes = Files.readAllBytes(Path.of("policy/privacy-guard-policy.json"));
        AppliedPolicy applied = PolicyDocumentParser.parse(bytes);
        assertThat(applied.version()).isEqualTo("2026-12-25.1");
        assertThat(applied.hash()).isEqualTo("eb969be02b6b5edf30483bb8af1a4baa412816050b5a2713ae5599c1b2fe6273");
    }

    @Test
    void baselineFixtureHashIsPinned() {
        assertThat(policy(BASELINE_POLICY).hash()).isEqualTo("d8854d74b2ad52efec01f6f24016d9459e440940b7eb882f4338cc14ea1ad5b4");
    }

    @Test
    void canonicalizationNormalizesAndSorts() {
        AppliedPolicy applied = policy("""
            {"version":"  v1  ","actions":{"revoke-credential":{"purpose":" Incident-Remediation ","allowed_fields":["Reason"," incident_id","CREDENTIAL_ID"],"allowed_hosts":["Security-API.internal"],"requires_host":true,"requires_human_authorization":true}}}""");
        assertThat(new String(PolicyDocumentParser.canonicalBytes(applied.document()), StandardCharsets.UTF_8)).isEqualTo(
            "{\"version\":\"v1\",\"actions\":{\"revoke-credential\":{\"purpose\":\"incident-remediation\","
                + "\"allowed_fields\":[\"credential_id\",\"incident_id\",\"reason\"],\"allowed_hosts\":[\"security-api.internal\"],"
                + "\"allowed_private_refs\":[],\"requires_host\":true,\"requires_human_authorization\":true}}}");
        assertThat(applied.hash()).isEqualTo("9bda512b2764a9c92712aab37734e7c2e1ec72c2e7ae66bf44bca396983ab700");
    }

    @Test
    void aDocumentToBePublishedMayOnlyNameHostsThatCanBeCalled() {
        // The reading rule stays tolerant, so versions stored before the stricter rule keep opening...
        for (String host : new String[] {"security_api", "security.example.", "-security.example", "sécurité.example", "a..b"}) {
            AppliedPolicy stored = policy("{\"version\":\"v1\",\"actions\":{\"revoke-credential\":" + REVOKE_RULE.replace("security-api.internal", host) + "}}");
            // ...but none of them can become a new version.
            assertThatThrownBy(() -> PolicyDocumentParser.requireExecutableHosts(stored)).as(host)
                .isInstanceOf(PolicyDocumentException.class).hasMessage("policy contains a destination host that cannot be executed");
        }
        PolicyDocumentParser.requireExecutableHosts(policy(BASELINE_POLICY));
        PolicyDocumentParser.requireExecutableHosts(policy("{\"version\":\"v1\",\"actions\":{\"revoke-credential\":"
            + REVOKE_RULE.replace("security-api.internal", "Security-API.Internal") + "}}"));
    }

    @Test
    void forbiddenSecretCannotBeEnabledByExternalPolicy() {
        assertInvalid("""
            {"version":"v1","actions":{"revoke-credential":{"purpose":"incident-remediation","allowed_fields":["incident_id","api_key"],"allowed_hosts":["security-api.internal"],"allowed_private_refs":[],"requires_host":true,"requires_human_authorization":true}}}""");
    }

    @Test
    void canonicalHashIsStableAndChangesWithPolicyContent() throws Exception {
        AppliedPolicy first = policy(BASELINE_POLICY);
        assertThat(policy(BASELINE_POLICY).hash()).isEqualTo(first.hash());

        ObjectMapper mapper = new ObjectMapper();
        ObjectNode value = (ObjectNode) mapper.readTree(BASELINE_POLICY);
        ((ObjectNode) value.at("/actions/revoke-credential")).putArray("allowed_hosts").add("security-api.internal");
        assertThat(PolicyDocumentParser.parse(mapper.writeValueAsBytes(value)).hash()).isNotEqualTo(first.hash());
    }

    @Test
    void duplicateNormalizedValuesAreRejected() {
        assertInvalid("""
            {"version":"v1","actions":{"revoke-credential":{"purpose":"incident-remediation","allowed_fields":["reason"," REASON "],"allowed_hosts":["security-api.internal"],"allowed_private_refs":[],"requires_host":true,"requires_human_authorization":true}}}""");
    }

    @Test
    void actionNamesMustBeCanonicalAndUniqueAfterNormalization() {
        assertInvalid("{\"version\":\"v1\",\"actions\":{\"Revoke-Credential\":" + REVOKE_RULE + "}}");
        assertInvalid("{\"version\":\"v1\",\"actions\":{\" revoke-credential\":" + REVOKE_RULE + ",\"revoke-credential\":" + REVOKE_RULE + "}}");
        // Surrounding whitespace alone is tolerated by the contract and trimmed away.
        assertThat(policy("{\"version\":\"v1\",\"actions\":{\" revoke-credential \":" + REVOKE_RULE + "}}").document().actions())
            .containsOnlyKeys("revoke-credential");
    }

    @ParameterizedTest
    @ValueSource(strings = {
        "{\"version\":\"v1\",\"actions\":{\"revoke-credential\":" + REVOKE_RULE + "},\"extra\":1}",
        "{\"version\":\"v1\",\"actions\":{\"revoke-credential\":{\"purpose\":\"incident-remediation\",\"allowed_hosts\":[\"security-api.internal\"],\"requires_host\":true,\"extra\":1}}}",
        "{\"version\":\"v1\",\"actions\":{\"revoke-credential\":{\"purpose\":\"incident-remediation\",\"allowed_hosts\":[\"security-api.internal\"]}}}",
        "{\"version\":\"v1\",\"actions\":{\"revoke-credential\":{\"purpose\":\"incident-remediation\",\"allowed_hosts\":[\"security-api.internal\"],\"requires_host\":\"true\"}}}",
        "{\"version\":\"v1\",\"actions\":{\"revoke-credential\":{\"purpose\":\"incident-remediation\",\"allowed_hosts\":[\"security-api.internal\"],\"requires_host\":true,\"requires_human_authorization\":null}}}",
        "{\"version\":\"v1\",\"actions\":{\"revoke-credential\":{\"purpose\":\"incident-remediation\",\"allowed_fields\":null,\"allowed_hosts\":[\"security-api.internal\"],\"requires_host\":true}}}",
        "{\"version\":\"v1\",\"actions\":{\"revoke-credential\":{\"purpose\":\"incident-remediation\",\"allowed_fields\":[1],\"allowed_hosts\":[\"security-api.internal\"],\"requires_host\":true}}}",
        "{\"version\":1,\"actions\":{\"revoke-credential\":" + REVOKE_RULE + "}}",
        "{\"version\":\"v1\",\"actions\":[]}",
        "{\"version\":\"v1\",\"version\":\"v2\",\"actions\":{\"revoke-credential\":" + REVOKE_RULE + "}}",
        "{\"version\":\"v1\",\"actions\":{\"revoke-credential\":" + REVOKE_RULE + "}} trailing",
        "[\"v1\",{}]",
        "{\"version\":\"v1\\ud800\",\"actions\":{\"revoke-credential\":" + REVOKE_RULE + "}}",
    })
    void malformedOrMistypedDocumentsAreRejected(String json) {
        assertInvalid(json);
    }

    @ParameterizedTest
    @ValueSource(strings = {
        "{\"version\":\"v 1\",\"actions\":{\"revoke-credential\":" + REVOKE_RULE + "}}",
        "{\"version\":\"v1\",\"actions\":{}}",
        "{\"version\":\"v1\",\"actions\":{\"create-incident\":{\"purpose\":\"incident-recording\",\"allowed_hosts\":[\"security-api.internal\"],\"requires_host\":false}}}",
        "{\"version\":\"v1\",\"actions\":{\"revoke-credential\":{\"purpose\":\"incident-remediation\",\"requires_host\":true}}}",
        "{\"version\":\"v1\",\"actions\":{\"revoke-credential\":{\"purpose\":\"incident-remediation\",\"allowed_hosts\":[\"security-api.internal:443\"],\"requires_host\":true}}}",
        "{\"version\":\"v1\",\"actions\":{\"notify-security\":{\"purpose\":\"incident-notification\",\"allowed_hosts\":[\"security-api.internal\"],\"allowed_private_refs\":[\"home_address\"],\"requires_host\":true}}}",
        "{\"version\":\"v1\",\"actions\":{\"revoke-credential\":{\"purpose\":\"   \",\"allowed_hosts\":[\"security-api.internal\"],\"requires_host\":true}}}",
    })
    void semanticallyInvalidDocumentsAreRejected(String json) {
        assertInvalid(json);
    }

    @Test
    void actionCountIsLimited() {
        StringBuilder actions = new StringBuilder();
        for (int i = 0; i < 17; i++) {
            if (i > 0) actions.append(',');
            actions.append("\"action-").append(i).append("\":{\"purpose\":\"p\",\"requires_host\":false}");
        }
        assertInvalid("{\"version\":\"v1\",\"actions\":{" + actions + "}}");
    }

    @Test
    void emptyOrOversizedDocumentsAreRejected() {
        assertThatThrownBy(() -> PolicyDocumentParser.parse(new byte[0])).isInstanceOf(PolicyDocumentException.class);
        String padded = BASELINE_POLICY + " ".repeat(PolicyDocumentParser.MAX_POLICY_BYTES);
        assertInvalid(padded);
    }

    @Test
    void invalidUtf8IsRejected() {
        byte[] bytes = "{\"version\":\"v1\",\"actions\":{}}".getBytes(StandardCharsets.UTF_8);
        bytes[13] = (byte) 0xFF;
        assertThatThrownBy(() -> PolicyDocumentParser.parse(bytes)).isInstanceOf(PolicyDocumentException.class);
    }

    @Test
    void lengthLimitsCountUtf8Bytes() {
        String accepted = "é".repeat(40);
        String rejected = "é".repeat(41);
        String template = "{\"version\":\"v1\",\"actions\":{\"create-incident\":{\"purpose\":\"incident-recording\",\"allowed_fields\":[\"%s\"],\"requires_host\":false}}}";
        assertThat(policy(template.formatted(accepted)).document().actions().get("create-incident").allowedFields()).containsExactly(accepted);
        assertInvalid(template.formatted(rejected));
    }

    @Test
    void canonicalJsonEscapesControlCharacters() {
        AppliedPolicy applied = policy("""
            {"version":"v1","actions":{"create-incident":{"purpose":"incident\\u0001\\u001frecording\\t","allowed_fields":["a\\"b\\\\c/é"],"requires_host":false}}}""");
        String canonical = new String(PolicyDocumentParser.canonicalBytes(applied.document()), StandardCharsets.UTF_8);
        // The trailing tab is trimmed; interior control characters use lowercase \\u00xx; '/' and non-ASCII stay raw.
        assertThat(canonical).contains("\"purpose\":\"incident\\u0001\\u001frecording\"");
        assertThat(canonical).contains("\"allowed_fields\":[\"a\\\"b\\\\c/é\"]");
    }

    @Test
    void listsAreSortedByCodePoint() {
        AppliedPolicy applied = policy("""
            {"version":"v1","actions":{"create-incident":{"purpose":"incident-recording","allowed_fields":["😀x","\\ue000x","zeta"],"requires_host":false}}}""");
        assertThat(applied.document().actions().get("create-incident").allowedFields()).containsExactly("zeta", "x", "😀x");
    }

    private static void assertInvalid(String json) {
        assertThatThrownBy(() -> PolicyDocumentParser.parse(json.getBytes(StandardCharsets.UTF_8))).isInstanceOf(PolicyDocumentException.class);
    }
}
