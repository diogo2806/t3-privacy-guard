package br.com.privacyguard.runtime.store;

import java.util.Optional;

/**
 * The private values the runtime may add to an outbound call. Only the egress layer reads a value, at the moment of
 * the call; every other layer, the application and the model only ever handle the logical reference.
 */
public interface PrivateProfileStore {
    /** The path of the one private value mapped today: the verified email behind the verified_email reference. */
    String VERIFIED_EMAIL_PATH = "profile.verified_contacts.email.value";

    Optional<String> resolve(String path);

    /** Whether a value is configured, without handing it out. */
    default boolean has(String path) {
        return resolve(path).isPresent();
    }
}
