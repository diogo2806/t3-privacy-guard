package br.com.privacyguard.runtime.contract;

/**
 * The one hostname rule of the runtime, used for the approved destination, the capability claim, the configured
 * endpoints and the hosts of a policy being published: ASCII letters, digits and "-" in dot-separated labels of 1-63
 * characters, at most 253 in total, no scheme, port, path, credentials or trailing dot; compared in lowercase.
 *
 * <p>"_" is deliberately not accepted. It is not valid in a URL host (java.net.URI cannot address one), and an
 * application that runs in the same container as the security API reaches it as "localhost".
 */
public final class Hostnames {
    private Hostnames() {}

    public static String canonicalize(String value, String errorMessage) {
        String host = ContractText.trim(value);
        if (host.isEmpty() || host.length() > 253 || !ContractText.isAscii(host) || host.endsWith(".")
            || host.contains("://") || host.contains("/") || host.contains("@") || host.contains(":")
            || host.contains("?") || host.contains("#")) {
            throw new ContractRejectedException(errorMessage);
        }
        String canonical = ContractText.asciiLowercase(host);
        for (String label : canonical.split("\\.", -1)) {
            if (label.isEmpty() || label.length() > 63 || label.startsWith("-") || label.endsWith("-")
                || !label.chars().allMatch(c -> (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-')) {
                throw new ContractRejectedException(errorMessage);
            }
        }
        return canonical;
    }

    /** True when the value is already in the canonical form {@link #canonicalize} would return. */
    public static boolean isCanonical(String value) {
        if (value == null) return false;
        try {
            return canonicalize(value, "invalid hostname").equals(value);
        } catch (ContractRejectedException ex) {
            return false;
        }
    }
}
