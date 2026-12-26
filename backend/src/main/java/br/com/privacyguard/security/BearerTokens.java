package br.com.privacyguard.security;

import jakarta.servlet.http.HttpServletRequest;
import org.springframework.http.HttpHeaders;

/** Reads the bearer token of a request. The scheme name is case-insensitive (RFC 9110), so every filter reads it here. */
final class BearerTokens {
    private static final String PREFIX = "Bearer ";

    private BearerTokens() {}

    /** The token after "Bearer ", trimmed, or null when the request carries no bearer credential. */
    static String from(HttpServletRequest request) {
        String header = request.getHeader(HttpHeaders.AUTHORIZATION);
        if (header == null || !header.regionMatches(true, 0, PREFIX, 0, PREFIX.length())) return null;
        String token = header.substring(PREFIX.length()).trim();
        return token.isEmpty() ? null : token;
    }
}
