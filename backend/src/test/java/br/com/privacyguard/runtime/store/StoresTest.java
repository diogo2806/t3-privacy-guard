package br.com.privacyguard.runtime.store;

import static br.com.privacyguard.runtime.testing.CapabilityTokens.NOW;
import static br.com.privacyguard.runtime.testing.CapabilityTokens.PUBLIC_KEY_SPKI;
import static br.com.privacyguard.runtime.testing.CapabilityTokens.revokeRequest;
import static br.com.privacyguard.runtime.testing.CapabilityTokens.signedToken;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import br.com.privacyguard.runtime.authorization.AuthorizationClaims;
import br.com.privacyguard.runtime.authorization.CapabilityVerifier;
import br.com.privacyguard.runtime.contract.ContractRejectedException;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Base64;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class StoresTest {
    private static final Clock CLOCK = Clock.fixed(Instant.ofEpochMilli(NOW), ZoneOffset.UTC);

    @TempDir
    Path temp;

    private static AuthorizationClaims claims(String nonce) {
        return CapabilityVerifier.verify(signedToken(revokeRequest("agent:executor"), nonce), revokeRequest("agent:executor"), PUBLIC_KEY_SPKI, NOW);
    }

    @Test
    void consumedNoncesSurviveARestart() {
        Path file = temp.resolve("nested/replay.json");
        new FileReplayStore(file.toString(), new ObjectMapper()).consume(claims("nonce-store-0001"), NOW);
        FileReplayStore restarted = new FileReplayStore(file.toString(), new ObjectMapper());
        assertThatThrownBy(() -> restarted.consume(claims("nonce-store-0001"), NOW)).isInstanceOf(ContractRejectedException.class).hasMessageContaining("replay");
        restarted.consume(claims("nonce-store-0002"), NOW);
    }

    @Test
    void corruptReplayStateFailsClosed() throws Exception {
        Path file = temp.resolve("replay.json");
        Files.writeString(file, "not-json");
        assertThatThrownBy(() -> new FileReplayStore(file.toString(), new ObjectMapper()).consume(claims("nonce-store-0003"), NOW))
            .isInstanceOf(ContractRejectedException.class).hasMessage("authorization replay store is invalid");
    }

    @Test
    void aReplayFileHoldingNullIsCorruptNotEmpty() throws Exception {
        Path file = temp.resolve("replay.json");
        FileReplayStore store = new FileReplayStore(file.toString(), new ObjectMapper());
        store.consume(claims("nonce-store-0010"), NOW);
        for (String content : new String[] {"null", "{\"slot\":null}", "[]", "\"text\"", ""}) {
            Files.writeString(file, content);
            assertThatThrownBy(() -> store.consume(claims("nonce-store-0011"), NOW)).as(content)
                .isInstanceOfSatisfying(ContractRejectedException.class, ex -> {
                    assertThat(ex.getMessage()).isEqualTo("authorization replay store is invalid");
                    assertThat(ex.code()).isEqualTo("AUTHORIZATION_STATE_UNAVAILABLE");
                    assertThat(ex.egressStarted()).isFalse();
                });
            // The corrupt file is left as it is for inspection, not overwritten with an empty store.
            assertThat(Files.readString(file)).isEqualTo(content);
        }
    }

    @Test
    void aReplayIsRefusedWithItsOwnCodeAndTheStoreLeavesNoTemporaryFiles() throws Exception {
        Path file = temp.resolve("state/replay.json");
        FileReplayStore store = new FileReplayStore(file.toString(), new ObjectMapper());
        assertThat(store.writable()).isTrue();
        store.consume(claims("nonce-store-0020"), NOW);
        store.consume(claims("nonce-store-0021"), NOW);

        assertThatThrownBy(() -> store.consume(claims("nonce-store-0020"), NOW))
            .isInstanceOfSatisfying(ContractRejectedException.class, ex -> assertThat(ex.code()).isEqualTo("AUTHORIZATION_REPLAYED"));
        try (var files = Files.list(file.getParent())) {
            assertThat(files.map(path -> path.getFileName().toString())).containsExactly("replay.json");
        }
        assertThat(store.writable()).isTrue();
    }

    @Test
    void aReplayStoreThatCannotBeWrittenRefusesInsteadOfForgetting() throws Exception {
        Path file = temp.resolve("replay.json");
        // A non-empty directory in the place of the file: nothing can be read from it or moved over it.
        Files.createDirectories(file.resolve("occupied"));
        FileReplayStore store = new FileReplayStore(file.toString(), new ObjectMapper());

        assertThat(store.writable()).isFalse();
        assertThatThrownBy(() -> store.consume(claims("nonce-store-0030"), NOW))
            .isInstanceOfSatisfying(ContractRejectedException.class, ex -> assertThat(ex.code()).isEqualTo("AUTHORIZATION_STATE_UNAVAILABLE"));
        try (var files = Files.list(temp)) {
            assertThat(files.map(path -> path.getFileName().toString())).containsExactly("replay.json");
        }
    }

    @Test
    void privateConfigurationMapsEnvironmentToTheStoreKeys() {
        EnvironmentPrivateConfigStore store = new EnvironmentPrivateConfigStore(
            " https://security-a.example/execute ", "https://security-a.example/verify", " api-key-value-0123456789 ", false);
        assertThat(store.get("security_api_url")).contains("https://security-a.example/execute");
        assertThat(store.get("security_verification_url")).contains("https://security-a.example/verify");
        assertThat(store.get("security_api_key")).contains("api-key-value-0123456789");
        assertThat(store.get("remediation_auth_active_key_id")).isEmpty();
    }

    @Test
    void unsetPrivateConfigurationIsAbsent() {
        EnvironmentPrivateConfigStore store = new EnvironmentPrivateConfigStore("", " ", null, false);
        assertThat(store.get("security_api_url")).isEmpty();
        assertThat(store.get("security_verification_url")).isEmpty();
        assertThat(store.get("security_api_key")).isEmpty();
    }

    @Test
    void documentationPlaceholderApiKeyIsRejectedAtStartup() {
        assertThatThrownBy(() -> new EnvironmentPrivateConfigStore("", "", "replace-with-real-key", false))
            .isInstanceOf(IllegalStateException.class).hasMessageContaining("SECURITY_API_KEY");
    }

    @Test
    void endpointUrlsAreCheckedAtStartup() {
        String key = "api-key-value-0123456789";
        for (String url : new String[] {"http://security-a.example/execute", "https://security-a.example:8443/execute", "https://security_api/execute",
            "https://user:secret@security-a.example/execute", "https://security-a.example/execute?token=abc", "https://security-a.example/execute#frag",
            "ftp://security-a.example/execute", "security-a.example/execute", "https:///execute", "https://security a.example/x", "not a url"}) {
            assertThatThrownBy(() -> new EnvironmentPrivateConfigStore(url, "", key, false)).as(url)
                .isInstanceOf(IllegalStateException.class).hasMessageStartingWith("SECURITY_API_URL must be an https URL")
                // The configured value may carry a credential: it is never repeated.
                .satisfies(error -> assertThat(error.getMessage()).doesNotContain("secret").doesNotContain("abc"));
            assertThatThrownBy(() -> new EnvironmentPrivateConfigStore("", url, key, false)).as(url)
                .isInstanceOf(IllegalStateException.class).hasMessageStartingWith("SECURITY_VERIFICATION_URL must be");
        }
        // Plain http and an explicit port exist only for the single-container setup, behind the explicit switch.
        EnvironmentPrivateConfigStore local = new EnvironmentPrivateConfigStore(
            "http://localhost:8080/api/security/remediation/execute", "http://localhost:8080/api/security/remediation/verify", key, true);
        assertThat(local.get("security_api_url")).contains("http://localhost:8080/api/security/remediation/execute");
        for (String url : new String[] {"http://user:secret@localhost:8080/x", "http://localhost:8080/x?a=1", "http://local_host:8080/x", "ftp://localhost/x"}) {
            assertThatThrownBy(() -> new EnvironmentPrivateConfigStore(url, "", key, true)).as(url)
                .isInstanceOf(IllegalStateException.class).hasMessageContaining("SECURITY_API_URL");
        }
    }

    @Test
    void anApiKeyThatCannotTravelInAHeaderIsRejectedAtStartup() {
        for (String key : new String[] {"key with space", "chave-ç", "line\nbreak", "tab\tkey"}) {
            assertThatThrownBy(() -> new EnvironmentPrivateConfigStore("", "", key, false)).as(key)
                .isInstanceOf(IllegalStateException.class).hasMessage("SECURITY_API_KEY must be printable ASCII without spaces");
        }
        assertThat(new EnvironmentPrivateConfigStore("", "", "Abc-123_~!@#$%^&*()+=", false).get("security_api_key")).contains("Abc-123_~!@#$%^&*()+=");
    }

    @Test
    void theVerifiedEmailIsCheckedAtStartupWithoutEverBeingEchoed() {
        for (String invalid : new String[] {"not-an-email", "soc@", "@example.test", "soc@example", "a@b@example.test", "soc@example.test, other@example.test",
            "soc @example.test", "Sec Team <soc@example.test>", "soc@-example.test", "{{profile.verified_contacts.email.value}}", "x".repeat(250) + "@example.test"}) {
            assertThatThrownBy(() -> new ConfiguredPrivateProfileStore(invalid)).as(invalid)
                .isInstanceOf(IllegalStateException.class)
                .hasMessage("GUARD_RUNTIME_VERIFIED_EMAIL must be a single email address");
        }
        assertThatThrownBy(() -> new ConfiguredPrivateProfileStore("replace-with-verified@example.test"))
            .isInstanceOf(IllegalStateException.class).hasMessage("GUARD_RUNTIME_VERIFIED_EMAIL must be replaced with a runtime-specific value");
        ConfiguredPrivateProfileStore configured = new ConfiguredPrivateProfileStore("first.last+soc@sub.example.test");
        assertThat(configured.has(PrivateProfileStore.VERIFIED_EMAIL_PATH)).isTrue();
        assertThat(configured.has("profile.home_address")).isFalse();
        assertThat(new ConfiguredPrivateProfileStore(null).has(PrivateProfileStore.VERIFIED_EMAIL_PATH)).isFalse();
    }

    @Test
    void profileResolvesOnlyTheVerifiedEmailPath() {
        ConfiguredPrivateProfileStore profile = new ConfiguredPrivateProfileStore(" soc@example.test ");
        assertThat(profile.resolve("profile.verified_contacts.email.value")).contains("soc@example.test");
        assertThat(profile.resolve("profile.home_address")).isEmpty();
        assertThat(new ConfiguredPrivateProfileStore("").resolve("profile.verified_contacts.email.value")).isEmpty();
    }
}
