package br.com.privacyguard.security;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import br.com.privacyguard.runtime.authorization.CapabilityHashes;
import br.com.privacyguard.runtime.policy.PolicyDocumentParser;
import br.com.privacyguard.runtime.remediation.RemediationRules;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.TreeMap;
import org.junit.jupiter.api.Test;

class NormalPayloadCanonicalizerTest {
    @Test
    void canonicalHashMatchesThePinnedVector() {
        Map<String, String> payload = Map.of(
            "incident_id", "inc-7f3a",
            "credential_id", "cred-42",
            "reason", "Leaked deploy credential"
        );

        String canonical = "13:credential_id=7:cred-42\n"
            + "11:incident_id=8:inc-7f3a\n"
            + "6:reason=24:Leaked deploy credential\n";
        assertThat(NormalPayloadCanonicalizer.canonical(payload)).isEqualTo(canonical);
        assertThat(NormalPayloadCanonicalizer.sha256(payload))
            .isEqualTo(CapabilityHashes.sha256Hex(canonical.getBytes(java.nio.charset.StandardCharsets.UTF_8)))
            .isEqualTo("ae81b52c2fded6d82d55b55aaa97e4d026f38c2a7acb185c20e8d200de4522aa");
    }

    @Test
    void theApplicationSignsExactlyWhatTheRuntimeRecomputes() {
        // Values where Java's own trim/length/order differ from the runtime's text rules.
        Map<String, String> payload = new LinkedHashMap<>();
        payload.put("reason", "\u00A0motivo: violação\u00A0");
        payload.put("summary", "controle \u001C dentro, quebra\nde linha, aspas \" e barra \\");
        payload.put("incident_id", "inc-😀-\uD83D\uDE80");
        payload.put("z_last", "é".repeat(256));

        assertThat(NormalPayloadCanonicalizer.sha256(payload)).isEqualTo(CapabilityHashes.normalPayloadHash(new TreeMap<>(payload)));
        assertThat(NormalPayloadCanonicalizer.canonical(payload)).isEqualTo(CapabilityHashes.normalPayloadCanonical(new TreeMap<>(payload)));
        // Lengths are UTF-8 bytes and the value is bound exactly as given, not trimmed.
        assertThat(NormalPayloadCanonicalizer.canonical(Map.of("reason", "\u00A0é"))).isEqualTo("6:reason=4:\u00A0é\n");
        assertThat(NormalPayloadCanonicalizer.sha256(Map.of("reason", "a"))).isNotEqualTo(NormalPayloadCanonicalizer.sha256(Map.of("reason", "a ")));
    }

    @Test
    void aValueTheRuntimeWouldRefuseIsRefusedBeforeItIsSigned() {
        // Empty under Unicode White_Space, although String.isBlank() says otherwise for a no-break space.
        for (String blank : new String[] {"", " ", "\u00A0", "\u2003\u00A0\t", "\u0085"}) {
            assertThatThrownBy(() -> NormalPayloadCanonicalizer.sha256(Map.of("reason", blank))).isInstanceOf(IllegalArgumentException.class);
        }
        // U+001C is not White_Space, so it is a (non-empty) value on both sides.
        assertThat(NormalPayloadCanonicalizer.sha256(Map.of("reason", "\u001C"))).hasSize(64);
        // The limit is in UTF-8 bytes: one two-byte character over half of it is too many, exactly half fits.
        int half = RemediationRules.MAX_NORMAL_VALUE_BYTES / 2;
        assertThatThrownBy(() -> NormalPayloadCanonicalizer.sha256(Map.of("reason", "é".repeat(half + 1)))).isInstanceOf(IllegalArgumentException.class);
        assertThat(NormalPayloadCanonicalizer.sha256(Map.of("reason", "é".repeat(half)))).hasSize(64);
        assertThatThrownBy(() -> NormalPayloadCanonicalizer.sha256(Map.of("reason", "lone \uD83D surrogate"))).isInstanceOf(IllegalArgumentException.class);
        Map<String, String> tooMany = new LinkedHashMap<>();
        for (int i = 0; i < 17; i++) tooMany.put("field_" + i, "x");
        assertThatThrownBy(() -> NormalPayloadCanonicalizer.sha256(tooMany)).isInstanceOf(IllegalArgumentException.class);
        Map<String, String> nullValue = new LinkedHashMap<>();
        nullValue.put("reason", null);
        assertThatThrownBy(() -> NormalPayloadCanonicalizer.sha256(nullValue)).isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    void rejectsInvalidKeysAndOversizedValues() {
        assertThatThrownBy(() -> NormalPayloadCanonicalizer.sha256(Map.of("Api-Key", "x")))
            .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> NormalPayloadCanonicalizer.sha256(Map.of("reason", "x".repeat(RemediationRules.MAX_NORMAL_VALUE_BYTES + 1))))
            .isInstanceOf(IllegalArgumentException.class);
        assertThat(NormalPayloadCanonicalizer.sha256(Map.of("reason", "x".repeat(RemediationRules.MAX_NORMAL_VALUE_BYTES)))).hasSize(64);
    }

    @Test
    void theRuntimeRulesThatAreNotAboutSizeAreAppliedBeforeSigningToo() {
        // The reserved marker and the contract-forbidden secret fields are refused by the runtime at execution.
        assertThatThrownBy(() -> NormalPayloadCanonicalizer.sha256(Map.of("reason", "see {{profile.email}}")))
            .isInstanceOf(IllegalArgumentException.class).hasMessageContaining("reserved placeholder marker");
        assertThatThrownBy(() -> NormalPayloadCanonicalizer.sha256(Map.of("reason", "closing }} only")))
            .isInstanceOf(IllegalArgumentException.class);
        for (String forbidden : PolicyDocumentParser.FORBIDDEN_SECRET_FIELDS) {
            assertThatThrownBy(() -> NormalPayloadCanonicalizer.sha256(Map.of(forbidden, "x")))
                .as(forbidden).isInstanceOf(IllegalArgumentException.class).hasMessageContaining("forbidden secret field");
        }
    }
}
