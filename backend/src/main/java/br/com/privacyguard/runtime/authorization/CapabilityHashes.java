package br.com.privacyguard.runtime.authorization;

import br.com.privacyguard.runtime.contract.CanonicalJson;
import br.com.privacyguard.runtime.contract.ContractText;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;

/**
 * Request bindings hashed into the capability. The application's signer calls these same methods, so what is signed
 * and what is verified can never be canonicalized differently.
 */
public final class CapabilityHashes {
    private CapabilityHashes() {}

    /** Values trimmed (Unicode White_Space), sorted by code point, written as a compact JSON array; SHA-256 hex. */
    public static String listHash(List<String> values) {
        List<String> canonical = new ArrayList<>(values.size());
        for (String value : values) canonical.add(ContractText.trim(value));
        canonical.sort(ContractText.CODE_POINT_ORDER);
        return sha256Hex(CanonicalJson.stringArray(canonical));
    }

    /** "<key bytes>:<key>=<value bytes>:<value>\n" per entry, keys in code point order. */
    public static String normalPayloadCanonical(Map<String, String> payload) {
        TreeMap<String, String> ordered = new TreeMap<>(ContractText.CODE_POINT_ORDER);
        ordered.putAll(payload);
        StringBuilder canonical = new StringBuilder();
        for (Map.Entry<String, String> entry : ordered.entrySet()) {
            canonical.append(ContractText.utf8Length(entry.getKey())).append(':').append(entry.getKey())
                .append('=').append(ContractText.utf8Length(entry.getValue())).append(':').append(entry.getValue())
                .append('\n');
        }
        return canonical.toString();
    }

    /** SHA-256 hex of {@link #normalPayloadCanonical}. */
    public static String normalPayloadHash(Map<String, String> payload) {
        return sha256Hex(normalPayloadCanonical(payload).getBytes(StandardCharsets.UTF_8));
    }

    public static String sha256Hex(byte[] bytes) {
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(bytes));
        } catch (NoSuchAlgorithmException ex) {
            throw new IllegalStateException("SHA-256 is unavailable", ex);
        }
    }
}
