package br.com.privacyguard.runtime.store;

import java.util.Optional;

/** Where the current operational policy document is read from. */
public interface PolicyStore {
    /** Empty when the policy cannot be read at all; the evaluator answers POLICY_UNAVAILABLE. */
    Optional<byte[]> current();
}
