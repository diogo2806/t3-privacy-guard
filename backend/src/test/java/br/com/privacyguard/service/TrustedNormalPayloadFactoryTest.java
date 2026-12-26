package br.com.privacyguard.service;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import br.com.privacyguard.domain.InvalidRequestException;
import br.com.privacyguard.domain.Severity;
import br.com.privacyguard.persistence.IncidentEntity;
import java.time.Instant;
import java.util.List;
import org.junit.jupiter.api.Test;

class TrustedNormalPayloadFactoryTest {
    private final TrustedNormalPayloadFactory factory = new TrustedNormalPayloadFactory();
    private final IncidentEntity incident = new IncidentEntity(
        "3f6c1a52-0c4b-4d55-9f0e-1f2a3b4c5d6e", "Leaked deploy credential", Severity.HIGH,
        "Credential cred-42 found in a public paste", "siem", Instant.now(), Instant.now().plusSeconds(3600));

    @Test
    void everyValueComesFromTheStoredIncidentOrFromTheResource() {
        var payload = factory.create(incident, "revoke-credential", "credential:cred-42",
            List.of("incident_id", "credential_id", "reason", "severity", "summary", "source"));

        assertThat(payload).containsOnly(
            entry("incident_id", incident.getId()),
            entry("credential_id", "cred-42"),
            entry("reason", "Leaked deploy credential"),
            entry("severity", "high"),
            entry("summary", "Credential cred-42 found in a public paste"),
            entry("source", "siem")
        );
    }

    @Test
    void aFieldWithoutATrustedSourceIsLeftOutInsteadOfInvented() {
        var payload = factory.create(incident, "revoke-credential", "credential:cred-42",
            List.of("incident_id", "credential_id", "reason", "employee_department", "password", "api_key", "token", "unknown"));

        assertThat(payload).containsOnlyKeys("incident_id", "credential_id", "reason");
    }

    @Test
    void theAccountIdComesFromAnAccountResourceForAnyAction() {
        assertThat(factory.create(incident, "isolate-account", "account:acct-7", List.of("account_id", "reason")))
            .containsOnly(entry("account_id", "acct-7"), entry("reason", "Leaked deploy credential"));
        assertThat(factory.create(incident, "isolate-account", "host:web-1", List.of("account_id"))).isEmpty();
        // A credential id is only derived for the action that revokes a credential.
        assertThat(factory.create(incident, "isolate-account", "credential:cred-42", List.of("credential_id"))).isEmpty();
    }

    @Test
    void fieldNamesAreNormalizedAndCountedOnce() {
        var payload = factory.create(incident, "notify-security", "incident:leak", List.of(" Incident_ID ", "incident_id", "SEVERITY", "summary"));

        assertThat(payload).containsOnly(
            entry("incident_id", incident.getId()),
            entry("severity", "high"),
            entry("summary", "Credential cred-42 found in a public paste")
        );
    }

    @Test
    void anExecutableActionWhoseRequiredFieldCannotBeDerivedIsRefused() {
        for (String resource : List.of("production-security-api", "credential:", "credential:   ", "account:acct-7", "Credential:cred-42")) {
            assertThatThrownBy(() -> factory.create(incident, "revoke-credential", resource, List.of("incident_id", "credential_id", "reason")))
                .isInstanceOf(InvalidRequestException.class)
                .hasMessageContaining("credential:<id>");
        }
        // Not asking for the field is not an error here: the policy and the execution contract decide what such an action can do.
        assertThat(factory.create(incident, "revoke-credential", "production-security-api", List.of("incident_id", "reason")))
            .containsOnlyKeys("incident_id", "reason");
    }

    @Test
    void noLeftoverOfTheOldFixedValues() {
        var payload = factory.create(incident, "revoke-credential", "credential:cred-42",
            List.of("incident_id", "credential_id", "reason", "severity", "summary", "source", "account_id", "employee_department"));

        assertThat(payload.values()).noneMatch(value -> value.contains("demo-001") || value.contains("t3-privacy-guard")
            || value.equals("suspected compromise") || value.equals("synthetic security incident") || value.equals("finance"));
    }

    private static java.util.Map.Entry<String, String> entry(String key, String value) {
        return java.util.Map.entry(key, value);
    }
}
