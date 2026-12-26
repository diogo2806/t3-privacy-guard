package br.com.privacyguard.integration;

/**
 * An execution that ended before anything was sent to the external system. When the guard runtime made that decision,
 * the exception carries the sequence and hash of the runtime activity entry that recorded it, so the local audit
 * event can be reconciled with the runtime's own log.
 */
public abstract class RemediationBlockedException extends RuntimeException {
    private Long activitySequence;
    private String activityHash;

    protected RemediationBlockedException(String message) { super(message); }

    protected RemediationBlockedException(String message, Throwable cause) { super(message, cause); }

    /** Records the runtime activity entry of the refusal; both values stay null for a refusal decided locally. */
    public RemediationBlockedException withActivity(Long sequence, String hash) {
        this.activitySequence = sequence;
        this.activityHash = hash;
        return this;
    }

    public Long activitySequence() { return activitySequence; }

    public String activityHash() { return activityHash; }
}
