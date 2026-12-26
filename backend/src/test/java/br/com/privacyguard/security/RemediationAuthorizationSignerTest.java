package br.com.privacyguard.security;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import br.com.privacyguard.runtime.authorization.CapabilityKeyPair;
import br.com.privacyguard.runtime.contract.ContractRejectedException;
import br.com.privacyguard.runtime.contract.Hostnames;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.nio.charset.StandardCharsets;
import java.security.KeyFactory;
import java.security.MessageDigest;
import java.security.Signature;
import java.security.spec.X509EncodedKeySpec;
import java.time.Instant;
import java.util.Base64;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;

class RemediationAuthorizationSignerTest {
    private static final String POLICY_VERSION = "2026-09-12.1";
    private static final String POLICY_HASH = "a".repeat(64);
    private static final String EXECUTOR_DID = "agent:protected-executor-test";
    private static final String OPERATOR = "ops-reviewer";
    private final ObjectMapper mapper = new ObjectMapper();
    private final CapabilityKeyPair keys = new CapabilityKeyPair();

    private RemediationAuthorizationSigner signer() {
        return new RemediationAuthorizationSigner(mapper, keys, 60, () -> EXECUTOR_DID);
    }

    @Test
    void v2CapabilityIsEd25519SignedAndBoundToKeyActionPolicyExecutorAndHumanApproval() throws Exception {
        Map<String, String> normalPayload = Map.of(
            "incident_id", "inc-7f3a",
            "reason", "suspected compromise",
            "credential_id", "cred-42"
        );
        Instant authorizedAt = Instant.now().minusSeconds(2);
        String token = signer().issue(
            "incident-1", "action-1", "request-1", "decision-1",
            "notify-security", "incident:test", "incident-notification", "Security-A.Example",
            List.of("summary", "incident_id", "severity"), normalPayload, List.of("verified_email"),
            POLICY_VERSION, POLICY_HASH, OPERATOR, authorizedAt
        );

        String[] parts = token.split("\\.");
        assertThat(parts).hasSize(3);
        assertThat(parts[0]).isEqualTo("v2");
        var claims = mapper.readTree(Base64.getUrlDecoder().decode(parts[1]));
        assertThat(claims.get("keyId").asText()).isEqualTo(keys.keyId());
        assertThat(claims.get("incidentId").asText()).isEqualTo("incident-1");
        assertThat(claims.get("decisionId").asText()).isEqualTo("decision-1");
        assertThat(claims.get("approvedHost").asText()).isEqualTo("security-a.example");
        assertThat(claims.get("fieldsHash").asText()).hasSize(64);
        assertThat(claims.get("normalPayloadHash").asText()).isEqualTo(NormalPayloadCanonicalizer.sha256(normalPayload));
        assertThat(claims.get("privateRefsHash").asText()).hasSize(64);
        assertThat(claims.get("policyVersion").asText()).isEqualTo(POLICY_VERSION);
        assertThat(claims.get("policyHash").asText()).isEqualTo(POLICY_HASH);
        assertThat(claims.get("executorDid").asText()).isEqualTo(EXECUTOR_DID);
        assertThat(claims.get("operatorPrincipalHash").asText()).isEqualTo(RemediationAuthorizationSigner.operatorPrincipalHash(OPERATOR));
        assertThat(claims.get("authorizedAt").asLong()).isEqualTo(authorizedAt.toEpochMilli());
        assertThat(claims.get("issuedAt").asLong()).isGreaterThanOrEqualTo(claims.get("authorizedAt").asLong());
        assertThat(claims.get("expiresAt").asLong()).isGreaterThan(claims.get("issuedAt").asLong());
        assertThat(claims.get("nonce").asText()).isNotBlank();

        var publicKey = KeyFactory.getInstance("Ed25519")
            .generatePublic(new X509EncodedKeySpec(Base64.getDecoder().decode(keys.publicKeySpki())));
        Signature verifier = Signature.getInstance("Ed25519");
        verifier.initVerify(publicKey);
        verifier.update((parts[0] + "." + parts[1]).getBytes(StandardCharsets.US_ASCII));
        assertThat(verifier.verify(Base64.getUrlDecoder().decode(parts[2]))).isTrue();
    }

    @Test
    void everyProcessStartGetsItsOwnKeyPairAndKeyId() throws Exception {
        CapabilityKeyPair other = new CapabilityKeyPair();
        assertThat(other.keyId()).matches("boot-[0-9a-f]{16}").isNotEqualTo(keys.keyId());
        assertThat(other.publicKeySpki()).isNotEqualTo(keys.publicKeySpki());

        // A capability signed before a restart does not verify under the new process key.
        String token = signer().issue(
            "incident-1", "action-1", "request-1", "decision-1", "revoke-credential", "credential:test", "incident-remediation",
            "security.example", List.of("incident_id"), Map.of("incident_id", "inc"), List.of(), POLICY_VERSION, POLICY_HASH, OPERATOR, Instant.now());
        String[] parts = token.split("\\.");
        Signature verifier = Signature.getInstance("Ed25519");
        verifier.initVerify(KeyFactory.getInstance("Ed25519")
            .generatePublic(new X509EncodedKeySpec(Base64.getDecoder().decode(other.publicKeySpki()))));
        verifier.update((parts[0] + "." + parts[1]).getBytes(StandardCharsets.US_ASCII));
        assertThat(verifier.verify(Base64.getUrlDecoder().decode(parts[2]))).isFalse();
    }

    @Test
    void rejectsMissingOrFutureHumanAuthorizationProvenance() {
        var signer = signer();
        Map<String, String> normalPayload = Map.of("incident_id", "inc", "credential_id", "cred", "reason", "test");

        assertThatThrownBy(() -> signer.issue(
            "incident-1", "action-1", "request-1", "decision-1", "revoke-credential", "credential:test", "incident-remediation",
            "security.example", List.of("incident_id", "credential_id", "reason"), normalPayload, List.of(), POLICY_VERSION, POLICY_HASH, " ", Instant.now()
        )).isInstanceOf(IllegalArgumentException.class);

        assertThatThrownBy(() -> signer.issue(
            "incident-1", "action-1", "request-1", "decision-1", "revoke-credential", "credential:test", "incident-remediation",
            "security.example", List.of("incident_id", "credential_id", "reason"), normalPayload, List.of(), POLICY_VERSION, POLICY_HASH, OPERATOR, Instant.now().plusSeconds(30)
        )).isInstanceOf(IllegalArgumentException.class).hasMessageContaining("cannot be after capability issuance");
    }

    @Test
    void destinationCanonicalizationRejectsUrlsPortsCredentialsAndInvalidDns() {
        assertThat(RemediationAuthorizationSigner.canonicalizeHost("Security-A.Example")).isEqualTo("security-a.example");
        assertThatThrownBy(() -> RemediationAuthorizationSigner.canonicalizeHost("https://security-a.example/remediate"))
            .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> RemediationAuthorizationSigner.canonicalizeHost("security-a.example:443"))
            .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> RemediationAuthorizationSigner.canonicalizeHost("user@security-a.example"))
            .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> RemediationAuthorizationSigner.canonicalizeHost("-invalid.example"))
            .isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    void anAuthorizationRoundedUpWithinTheSameMillisecondIsNotTreatedAsFuture() throws Exception {
        Map<String, String> normalPayload = Map.of("incident_id", "inc-7f3a", "reason", "suspected compromise", "credential_id", "cred-42");
        // What a database that rounds to microseconds can hand back for an authorization recorded in this very tick.
        Instant roundedUp = Instant.now().truncatedTo(java.time.temporal.ChronoUnit.MILLIS).plusNanos(999_999);

        String token = signer().issue(
            "incident-1", "action-1", "request-1", "decision-1", "revoke-credential", "credential:test", "incident-remediation", "security.example",
            List.of("incident_id", "credential_id", "reason"), normalPayload, List.of(), POLICY_VERSION, POLICY_HASH, OPERATOR, roundedUp);

        var claims = mapper.readTree(Base64.getUrlDecoder().decode(token.split("\\.")[1]));
        assertThat(claims.get("authorizedAt").asLong()).isLessThanOrEqualTo(claims.get("issuedAt").asLong());
    }

    @Test
    void theSignedDestinationFollowsTheRuntimeHostnameRule() {
        for (String host : List.of("Security-A.Example", " security-a.example ", "\u00A0security-a.example\u00A0", "localhost", "api-privacy.iforce.com.br", "a".repeat(63) + ".example")) {
            assertThat(RemediationAuthorizationSigner.canonicalizeHost(host)).isEqualTo(Hostnames.canonicalize(host, "invalid"));
        }
        // Whatever the runtime would refuse as a destination is refused before it is signed, and the other way round.
        for (String host : List.of("security_api", "bücher.example", "security-a.example.", "a..b", "a".repeat(64) + ".example",
            "security-a.example?x", "security-a.example#x", "security-a.example/path", "security a.example", "x".repeat(254))) {
            assertThatThrownBy(() -> RemediationAuthorizationSigner.canonicalizeHost(host)).as(host).isInstanceOf(IllegalArgumentException.class);
            assertThatThrownBy(() -> Hostnames.canonicalize(host, "invalid")).as(host).isInstanceOf(ContractRejectedException.class);
        }
        assertThatThrownBy(() -> RemediationAuthorizationSigner.canonicalizeHost(null)).isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> RemediationAuthorizationSigner.canonicalizeHost("  ")).isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    void listHashesTrimUnicodeWhiteSpaceAndOrderByCodePoint() throws Exception {
        Map<String, String> normalPayload = Map.of("incident_id", "inc-7f3a", "reason", "suspected compromise", "credential_id", "cred-42");
        // A no-break space is trimmed (String.trim would keep it) and a supplementary character sorts after U+FF21
        // (UTF-16 order would put its surrogate first).
        String token = signer().issue(
            "incident-1", "action-1", "request-1", "decision-1", "revoke-credential", "credential:test", "incident-remediation", "security.example",
            List.of("\u00A0reason\u00A0", "😀", "\uFF21", " credential_id"), normalPayload, List.of(),
            POLICY_VERSION, POLICY_HASH, OPERATOR, Instant.now().minusSeconds(1));
        var claims = mapper.readTree(Base64.getUrlDecoder().decode(token.split("\\.")[1]));

        assertThat(claims.get("fieldsHash").asText()).isEqualTo(sha256("[\"credential_id\",\"reason\",\"\uFF21\",\"😀\"]"));
        assertThat(claims.get("privateRefsHash").asText()).isEqualTo(sha256("[]"));
    }

    private static String sha256(String text) throws Exception {
        return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(text.getBytes(StandardCharsets.UTF_8)));
    }
}
