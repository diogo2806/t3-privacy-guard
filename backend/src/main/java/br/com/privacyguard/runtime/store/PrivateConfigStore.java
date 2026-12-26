package br.com.privacyguard.runtime.store;

import java.util.Optional;

/** Private configuration only the runtime reads: the security API endpoints and the key it presents to them. */
public interface PrivateConfigStore {
    String SECURITY_API_URL = "security_api_url";
    String SECURITY_VERIFICATION_URL = "security_verification_url";
    String SECURITY_API_KEY = "security_api_key";

    Optional<String> get(String key);
}
