package br.com.privacyguard.integration;

/** The model answered, but not with exactly one well-formed, policy-safe proposal. Nothing is persisted. */
public class InvalidAgentProposalException extends RuntimeException {
    private final String reason;

    public InvalidAgentProposalException(String code) {
        this(code, null);
    }

    /** {@code reason} is a sentence written for the operator; it never quotes what the model returned. */
    public InvalidAgentProposalException(String code, String reason) {
        super(code);
        this.reason = reason;
    }

    public String reason() {
        return reason;
    }
}
