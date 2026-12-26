package br.com.privacyguard.security;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;

/** SHA-256 fingerprints, so two secrets can be compared for equality without either being kept or printed. */
final class SecretFingerprints {
    private SecretFingerprints() {}

    static String of(String secret) {
        return of(secret.getBytes(StandardCharsets.UTF_8));
    }

    static String of(byte[] secret) {
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(secret));
        } catch (NoSuchAlgorithmException ex) {
            throw new IllegalStateException("SHA-256 is unavailable", ex);
        }
    }
}
