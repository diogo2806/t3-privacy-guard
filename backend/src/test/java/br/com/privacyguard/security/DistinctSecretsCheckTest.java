package br.com.privacyguard.security;

import static org.assertj.core.api.Assertions.assertThatCode;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;

class DistinctSecretsCheckTest {
    private static final String MCP = "mcp-token-000000000000000000000000000001";
    private static final String METRICS = "metrics-token-0000000000000000000000002";
    private static final String SECURITY = "security-api-key-00000000000000000000003";
    private static final String AUDIT = "audit-integrity-key-0000000000000000004";
    private static final String OIDC = "oidc-client-secret-00000000000000000005";
    private static final String INTAKE = "intake-token-000000000000000000000000006";

    @Test
    void distinctSecretsAndUnsetOnesAreAccepted() {
        assertThatCode(() -> new DistinctSecretsCheck(MCP, METRICS, SECURITY, AUDIT, OIDC, intake(INTAKE))).doesNotThrowAnyException();
        // Empty values are simply not configured: several empty ones are not "the same secret".
        assertThatCode(() -> new DistinctSecretsCheck("", " ", null, AUDIT, "", intakeOff())).doesNotThrowAnyException();
    }

    @Test
    void anyTwoSecretsWithTheSameValueStopTheStartupNamingBothAndNeitherValue() {
        assertThatThrownBy(() -> new DistinctSecretsCheck(MCP, MCP, SECURITY, AUDIT, OIDC, intakeOff()))
            .isInstanceOf(IllegalStateException.class)
            .hasMessageContaining("MCP_TOKEN").hasMessageContaining("METRICS_TOKEN").hasMessageNotContaining(MCP);
        assertThatThrownBy(() -> new DistinctSecretsCheck(MCP, METRICS, METRICS, AUDIT, OIDC, intakeOff()))
            .hasMessageContaining("METRICS_TOKEN").hasMessageContaining("SECURITY_API_KEY");
        assertThatThrownBy(() -> new DistinctSecretsCheck(MCP, METRICS, SECURITY, SECURITY, OIDC, intakeOff()))
            .hasMessageContaining("SECURITY_API_KEY").hasMessageContaining("AUDIT_INTEGRITY_KEY");
        assertThatThrownBy(() -> new DistinctSecretsCheck(MCP, METRICS, SECURITY, AUDIT, "  " + AUDIT + " ", intakeOff()))
            .hasMessageContaining("AUDIT_INTEGRITY_KEY").hasMessageContaining("OIDC_CLIENT_SECRET");
        assertThatThrownBy(() -> new DistinctSecretsCheck(MCP, METRICS, SECURITY, AUDIT, OIDC, intake(MCP)))
            .isInstanceOf(IllegalStateException.class)
            .hasMessageContaining("MCP_TOKEN").hasMessageContaining("incident intake token of integration siem").hasMessageNotContaining(MCP);
    }

    private static IncidentIntakeCredentialRegistry intake(String token) {
        return new IncidentIntakeCredentialRegistry(true, "[{\"id\":\"siem\",\"name\":\"SIEM\",\"token\":\"" + token + "\"}]", "", new ObjectMapper());
    }

    private static IncidentIntakeCredentialRegistry intakeOff() {
        return new IncidentIntakeCredentialRegistry(false, "[]", "", new ObjectMapper());
    }
}
