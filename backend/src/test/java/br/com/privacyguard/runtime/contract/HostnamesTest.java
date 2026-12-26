package br.com.privacyguard.runtime.contract;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.util.List;
import org.junit.jupiter.api.Test;

/** The single hostname rule shared by the approved destination, the capability claim, the endpoints and published policies. */
class HostnamesTest {
    @Test
    void canonicalFormIsTrimmedLowercaseAscii() {
        assertThat(Hostnames.canonicalize("Security-API.Internal", "invalid")).isEqualTo("security-api.internal");
        assertThat(Hostnames.canonicalize("\u00A0 localhost\t", "invalid")).isEqualTo("localhost");
        assertThat(Hostnames.canonicalize("a".repeat(63) + ".example", "invalid")).isEqualTo("a".repeat(63) + ".example");
        assertThat(Hostnames.canonicalize("xn--bcher-kva.example", "invalid")).isEqualTo("xn--bcher-kva.example");
        assertThat(Hostnames.canonicalize("10.0.0.5", "invalid")).isEqualTo("10.0.0.5");
    }

    @Test
    void anythingThatIsNotAPlainHostnameIsRefused() {
        for (String host : List.of("", "   ", "https://security.example", "security.example/path", "security.example:443", "user@security.example",
            "security.example?x=1", "security.example#top", "security.example.", ".security.example", "a..b", "-a.example", "a-.example",
            "a".repeat(64) + ".example", ("a".repeat(60) + ".").repeat(5), "bücher.example", "security api", "security\texample", "[::1]")) {
            assertThatThrownBy(() -> Hostnames.canonicalize(host, "invalid host")).as(host)
                .isInstanceOf(ContractRejectedException.class).hasMessage("invalid host");
        }
    }

    @Test
    void underscoreIsNotAHostnameCharacter() {
        // Not valid in a URL host: java.net.URI cannot address it, so such a destination could never be called.
        for (String host : List.of("security_api", "security_api.internal", "_dmarc.example")) {
            assertThatThrownBy(() -> Hostnames.canonicalize(host, "invalid host")).isInstanceOf(ContractRejectedException.class);
            assertThat(Hostnames.isCanonical(host)).isFalse();
            assertThat(java.net.URI.create("https://" + host + "/execute").getHost()).as(host).isNull();
        }
    }

    @Test
    void isCanonicalAcceptsOnlyTheExactCanonicalForm() {
        assertThat(Hostnames.isCanonical("security-api.internal")).isTrue();
        assertThat(Hostnames.isCanonical("localhost")).isTrue();
        assertThat(Hostnames.isCanonical("Security-API.internal")).isFalse();
        assertThat(Hostnames.isCanonical(" security-api.internal")).isFalse();
        assertThat(Hostnames.isCanonical("security-api.internal.")).isFalse();
        assertThat(Hostnames.isCanonical(null)).isFalse();
    }
}
