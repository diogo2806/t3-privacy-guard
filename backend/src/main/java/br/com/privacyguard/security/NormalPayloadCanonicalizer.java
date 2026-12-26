package br.com.privacyguard.security;

import br.com.privacyguard.runtime.authorization.CapabilityHashes;
import br.com.privacyguard.runtime.contract.ContractRejectedException;
import br.com.privacyguard.runtime.remediation.RemediationRules;
import java.util.Map;

/**
 * The normal remediation payload as it is bound into the capability. The entries are checked with the guard runtime's
 * own rules ({@link RemediationRules#validateNormalPayloadEntries}), and the canonical form and hash are the runtime's
 * own ({@link CapabilityHashes}), so the value signed by the application is by construction a value the runtime
 * accepts and recomputes.
 */
public final class NormalPayloadCanonicalizer {
    private NormalPayloadCanonicalizer() {}

    public static String canonical(Map<String, String> payload) {
        return CapabilityHashes.normalPayloadCanonical(validated(payload));
    }

    public static String sha256(Map<String, String> payload) {
        return CapabilityHashes.normalPayloadHash(validated(payload));
    }

    /** Throws IllegalArgumentException, with the runtime's fixed rule text, for a payload the runtime would refuse. */
    public static Map<String, String> validated(Map<String, String> payload) {
        Map<String, String> values = payload == null ? Map.of() : payload;
        try {
            RemediationRules.validateNormalPayloadEntries(values);
        } catch (ContractRejectedException ex) {
            throw new IllegalArgumentException(ex.getMessage());
        }
        return values;
    }
}
