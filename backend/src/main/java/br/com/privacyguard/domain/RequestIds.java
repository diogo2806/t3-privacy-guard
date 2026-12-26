package br.com.privacyguard.domain;

import java.util.regex.Pattern;

/**
 * The alphabet of a request id. The id travels unchanged as the Idempotency-Key header and as request_id in the
 * outbound body, so an action is only created with an id that every hop accepts.
 */
public final class RequestIds {
    public static final String SAFE_PATTERN = "[A-Za-z0-9][A-Za-z0-9._:-]{0,127}";
    private static final Pattern SAFE = Pattern.compile(SAFE_PATTERN);

    private RequestIds() {}

    public static boolean isSafe(String value) {
        return value != null && SAFE.matcher(value).matches();
    }
}
