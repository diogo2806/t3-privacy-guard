package br.com.privacyguard.runtime.store;

import br.com.privacyguard.security.RuntimeSecretPolicy;
import java.util.Optional;
import java.util.regex.Pattern;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

/** Single-tenant profile from configuration (GUARD_RUNTIME_VERIFIED_EMAIL); the only private value is the verified email. */
@Component
public class ConfiguredPrivateProfileStore implements PrivateProfileStore {
    private static final int MAX_EMAIL_LENGTH = 254;
    private static final Pattern EMAIL = Pattern.compile("[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?(?:\\.[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?)+");

    private final String verifiedEmail;

    public ConfiguredPrivateProfileStore(@Value("${privacy-guard.guard-runtime.profile.verified-email:}") String verifiedEmail) {
        this.verifiedEmail = verifiedEmail == null || verifiedEmail.isBlank() ? null : requireEmail(verifiedEmail.trim());
    }

    @Override
    public Optional<String> resolve(String path) {
        return VERIFIED_EMAIL_PATH.equals(path) ? Optional.ofNullable(verifiedEmail) : Optional.empty();
    }

    /** The message never repeats the configured value: it is private even when it is wrong. */
    private static String requireEmail(String value) {
        RuntimeSecretPolicy.rejectDocumentationPlaceholder(value, "GUARD_RUNTIME_VERIFIED_EMAIL");
        if (value.length() > MAX_EMAIL_LENGTH || !EMAIL.matcher(value).matches()) {
            throw new IllegalStateException("GUARD_RUNTIME_VERIFIED_EMAIL must be a single email address");
        }
        return value;
    }
}
