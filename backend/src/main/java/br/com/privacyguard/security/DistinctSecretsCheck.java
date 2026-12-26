package br.com.privacyguard.security;

import java.util.LinkedHashMap;
import java.util.Map;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

/**
 * Stops the application at startup when two machine secrets have the same value. Each one opens a different door
 * (the MCP endpoint, the metrics, the security endpoint, the audit chain key, incident intake, the identity provider),
 * so a shared value would let whoever holds one of them use another. Empty values are ignored. Only names appear in
 * the error; the values are compared by SHA-256 fingerprint.
 */
@Component
public class DistinctSecretsCheck {
    public DistinctSecretsCheck(
        @Value("${privacy-guard.mcp.token:}") String mcpToken,
        @Value("${privacy-guard.metrics.token:}") String metricsToken,
        @Value("${privacy-guard.security-remediation.api-key:}") String securityApiKey,
        @Value("${privacy-guard.audit-integrity.key:}") String auditIntegrityKey,
        @Value("${privacy-guard.sso.client-secret:}") String oidcClientSecret,
        IncidentIntakeCredentialRegistry incidentIntake
    ) {
        Map<String, String> namesByFingerprint = new LinkedHashMap<>();
        register(namesByFingerprint, "MCP_TOKEN", mcpToken);
        register(namesByFingerprint, "METRICS_TOKEN", metricsToken);
        register(namesByFingerprint, "SECURITY_API_KEY", securityApiKey);
        register(namesByFingerprint, "AUDIT_INTEGRITY_KEY", auditIntegrityKey);
        register(namesByFingerprint, "OIDC_CLIENT_SECRET", oidcClientSecret);
        for (Map.Entry<String, String> intake : incidentIntake.tokenFingerprintsByIntegration().entrySet()) {
            registerFingerprint(namesByFingerprint, "the incident intake token of integration " + intake.getKey(), intake.getValue());
        }
    }

    private static void register(Map<String, String> namesByFingerprint, String name, String secret) {
        String normalized = secret == null ? "" : secret.trim();
        if (normalized.isEmpty()) return;
        registerFingerprint(namesByFingerprint, name, SecretFingerprints.of(normalized));
    }

    private static void registerFingerprint(Map<String, String> namesByFingerprint, String name, String fingerprint) {
        String other = namesByFingerprint.putIfAbsent(fingerprint, name);
        if (other != null) {
            throw new IllegalStateException(other + " and " + name + " must not have the same value; generate a separate secret for each");
        }
    }
}
