package br.com.privacyguard.integration;

/** The guard runtime refused or cannot perform a policy administration request. The message is safe to show. */
public class PolicyAdministrationException extends RuntimeException {
    public enum Kind {
        /** The caller lacks manage-policy, or the policy is kept as a read-only file. */
        UNAVAILABLE,
        /** The current policy changed since it was read, the version was already published, or a stored version failed its hash check. */
        CONFLICT,
        NOT_FOUND,
        /** The document breaks a policy rule; the message is the runtime's reason. */
        INVALID
    }

    private final Kind kind;
    private final String code;

    public PolicyAdministrationException(Kind kind, String code, String message) {
        super(message);
        this.kind = kind;
        this.code = code;
    }

    public Kind kind() {
        return kind;
    }

    public String code() {
        return code;
    }
}
