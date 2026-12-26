package br.com.privacyguard.integration;

/**
 * The guard runtime refused the execution before anything was sent. Unlike an unknown outcome, this is definite: the
 * external system was not called, so the execution failed and can be recorded as such. {@code code} is the runtime's
 * stable reason code.
 */
public class RemediationRefusedException extends RemediationBlockedException {
    private final String code;

    public RemediationRefusedException(String code, String message) {
        super(message);
        this.code = code;
    }

    public String code() {
        return code;
    }
}
