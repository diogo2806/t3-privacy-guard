package br.com.privacyguard.runtime.store;

import br.com.privacyguard.runtime.contract.ContractRejectedException;
import br.com.privacyguard.runtime.remediation.RemediationRules;
import br.com.privacyguard.security.RuntimeSecretPolicy;
import java.net.URI;
import java.util.HashMap;
import java.util.Map;
import java.util.Optional;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

/**
 * Private configuration of the protected egress, read from the process environment (SECURITY_*) and checked once at
 * startup, so a wrong URL or a documentation placeholder stops the application instead of failing the first execution.
 */
@Component
public class EnvironmentPrivateConfigStore implements PrivateConfigStore {
    private final Map<String, String> entries;

    public EnvironmentPrivateConfigStore(
        @Value("${privacy-guard.guard-runtime.remediation.security-api-url:}") String securityApiUrl,
        @Value("${privacy-guard.guard-runtime.remediation.security-verification-url:}") String securityVerificationUrl,
        @Value("${privacy-guard.guard-runtime.remediation.security-api-key:}") String securityApiKey,
        @Value("${privacy-guard.guard-runtime.egress.allow-insecure-http:false}") boolean allowInsecureHttp
    ) {
        Map<String, String> values = new HashMap<>();
        if (present(securityApiUrl)) values.put(SECURITY_API_URL, requireUrl(securityApiUrl.trim(), "SECURITY_API_URL", allowInsecureHttp));
        if (present(securityVerificationUrl)) {
            values.put(SECURITY_VERIFICATION_URL, requireUrl(securityVerificationUrl.trim(), "SECURITY_VERIFICATION_URL", allowInsecureHttp));
        }
        if (present(securityApiKey)) {
            String key = securityApiKey.trim();
            RuntimeSecretPolicy.rejectDocumentationPlaceholder(key, "SECURITY_API_KEY");
            // The key travels in an Authorization header: anything a header cannot carry would fail every call.
            if (!key.chars().allMatch(c -> c >= 0x21 && c <= 0x7E)) {
                throw new IllegalStateException("SECURITY_API_KEY must be printable ASCII without spaces");
            }
            values.put(SECURITY_API_KEY, key);
        }
        this.entries = Map.copyOf(values);
    }

    @Override
    public Optional<String> get(String key) {
        return Optional.ofNullable(entries.get(key));
    }

    /** The message names the variable and the rule, never the configured value. */
    private static String requireUrl(String url, String name, boolean allowInsecureHttp) {
        String rule = allowInsecureHttp
            ? " must be an http(s) URL with a plain hostname (letters, digits, '-' and '.'), without credentials, query or fragment"
            : " must be an https URL with a plain hostname (letters, digits, '-' and '.'), without port, credentials, query or fragment"
                + "; http and an explicit port need GUARD_RUNTIME_ALLOW_INSECURE_HTTP=true";
        try {
            RemediationRules.extractEgressHost(url, allowInsecureHttp);
            URI parsed = URI.create(url);
            if (parsed.getHost() == null || parsed.getUserInfo() != null || parsed.getQuery() != null || parsed.getFragment() != null) {
                throw new IllegalStateException(name + rule);
            }
        } catch (ContractRejectedException | IllegalArgumentException ex) {
            throw new IllegalStateException(name + rule);
        }
        return url;
    }

    private static boolean present(String value) {
        return value != null && !value.isBlank();
    }
}
