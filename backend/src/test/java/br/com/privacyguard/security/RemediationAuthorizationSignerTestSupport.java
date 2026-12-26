package br.com.privacyguard.security;

import br.com.privacyguard.integration.RuntimeRemediationClient;
import br.com.privacyguard.runtime.authorization.CapabilityKeyPair;
import com.fasterxml.jackson.databind.ObjectMapper;

/** Lets tests in other packages build the signer the way the application wires it. */
public final class RemediationAuthorizationSignerTestSupport {
    private RemediationAuthorizationSignerTestSupport() {}

    public static RemediationAuthorizationSigner signer(ObjectMapper mapper, CapabilityKeyPair keys, RuntimeRemediationClient remediation) {
        return new RemediationAuthorizationSigner(mapper, remediation, keys, 60);
    }
}
