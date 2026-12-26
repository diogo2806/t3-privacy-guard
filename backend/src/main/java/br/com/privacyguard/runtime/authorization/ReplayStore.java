package br.com.privacyguard.runtime.authorization;

/** Remembers the nonce of every capability that was used, until the capability can no longer be valid. */
public interface ReplayStore {
    /**
     * Records the capability nonce or throws ContractRejectedException if it was already used. Check and record are
     * one atomic step: of two simultaneous calls with the same capability exactly one succeeds.
     */
    void consume(AuthorizationClaims claims, long nowMs);

    /** Whether a nonce could be recorded right now (the storage is writable). */
    default boolean writable() {
        return true;
    }
}
