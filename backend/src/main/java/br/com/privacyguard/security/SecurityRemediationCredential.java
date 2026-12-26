package br.com.privacyguard.security;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

/** Bearer key of the built-in security endpoint. Without one, /api/security/remediation rejects every request. */
@Component
public class SecurityRemediationCredential extends StaticTokenCredential {
    public SecurityRemediationCredential(@Value("${privacy-guard.security-remediation.api-key:}") String apiKey) {
        super(apiKey, "SECURITY_API_KEY");
    }
}
