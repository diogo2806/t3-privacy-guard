package br.com.privacyguard.security;

public class SecurityRemediationAuthenticationFilter extends StaticTokenAuthenticationFilter {
    public static final String REMEDIATION_AUTHORITY = "SCOPE_security:remediation";

    public SecurityRemediationAuthenticationFilter(SecurityRemediationCredential credential) {
        super(credential, "guard-runtime-protected-remediation", REMEDIATION_AUTHORITY);
    }
}
