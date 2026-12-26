package br.com.privacyguard.runtime.contract;

/**
 * The runtime refused to act. The message is a fixed rule text and never carries secrets or private values, so it can
 * be returned to the application. {@code code} is the stable reason (see {@link RejectionCodes}) callers branch on;
 * {@code egressStarted} tells whether the outbound call may already have left when the refusal happened, which is the
 * difference between "nothing was sent" and "the outcome is unknown".
 */
public class ContractRejectedException extends RuntimeException {
    private final String code;
    private final boolean egressStarted;

    public ContractRejectedException(String message) {
        this(null, message, false);
    }

    public ContractRejectedException(String code, String message) {
        this(code, message, false);
    }

    public ContractRejectedException(String code, String message, boolean egressStarted) {
        super(message);
        this.code = code;
        this.egressStarted = egressStarted;
    }

    /** Null when the rule that refused did not name a reason; the caller's phase supplies one (see {@link #orCode}). */
    public String code() {
        return code;
    }

    public boolean egressStarted() {
        return egressStarted;
    }

    /** This refusal, with {@code fallback} as its code when the rule did not set one. */
    public ContractRejectedException orCode(String fallback) {
        return code != null ? this : new ContractRejectedException(fallback, getMessage(), egressStarted);
    }
}
