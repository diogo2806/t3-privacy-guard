package br.com.privacyguard.security;

import br.com.privacyguard.integration.RuntimeRemediationClient;
import br.com.privacyguard.persistence.ActionProposalEntity;
import br.com.privacyguard.runtime.authorization.CapabilityHashes;
import br.com.privacyguard.runtime.authorization.CapabilityKeyPair;
import br.com.privacyguard.runtime.contract.ContractRejectedException;
import br.com.privacyguard.runtime.contract.Hostnames;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.function.Supplier;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

/**
 * Issues the one-time execution capability after human authorization: an Ed25519-signed statement binding the exact
 * request, the approved destination, the policy version and hash, the executor and the authorizing operator. The guard
 * runtime verifies it and burns its nonce before any outbound call. The key pair lives in memory for the life of the
 * process (see CapabilityKeyPair).
 *
 * <p>The hashes and the hostname in the claims are computed by the runtime's own code ({@link CapabilityHashes},
 * {@link Hostnames}), the same code that verifies them, so the two sides cannot canonicalize a value differently.
 */
@Component
public class RemediationAuthorizationSigner {
    private static final String TOKEN_VERSION = "v2";

    private final ObjectMapper mapper;
    private final CapabilityKeyPair keys;
    private final Duration ttl;
    private final Supplier<String> executorDidSupplier;

    @Autowired
    public RemediationAuthorizationSigner(
        ObjectMapper mapper,
        RuntimeRemediationClient remediation,
        CapabilityKeyPair keys,
        @Value("${privacy-guard.remediation-capability.ttl-seconds:60}") long ttlSeconds
    ) {
        this(mapper, keys, ttlSeconds, remediation::requireExecutorDid);
    }

    RemediationAuthorizationSigner(ObjectMapper mapper, CapabilityKeyPair keys, long ttlSeconds, Supplier<String> executorDidSupplier) {
        if (ttlSeconds < 10 || ttlSeconds > 300) {
            throw new IllegalStateException("REMEDIATION_CAPABILITY_TTL_SECONDS must be between 10 and 300");
        }
        this.mapper = mapper;
        this.keys = keys;
        this.ttl = Duration.ofSeconds(ttlSeconds);
        this.executorDidSupplier = executorDidSupplier;
    }

    public String issue(
        String incidentId, String actionId, String requestId, String decisionId, String action,
        String resource, String purpose, String approvedHost, List<String> fields, Map<String, String> normalPayload,
        List<String> privateRefs, String policyVersion, String policyHash,
        String remediationAuthorizedBy, Instant remediationAuthorizedAt
    ) {
        requireBoundValue(incidentId, "incidentId");
        requireBoundValue(actionId, "actionId");
        requireBoundValue(requestId, "requestId");
        requireBoundValue(decisionId, "decisionId");
        requireBoundValue(action, "action");
        requireBoundValue(resource, "resource");
        requireBoundValue(purpose, "purpose");
        if (policyVersion == null || policyVersion.isBlank() || policyHash == null || !policyHash.matches("[a-f0-9]{64}")) {
            throw new IllegalArgumentException("Versioned policy metadata is required for remediation authorization");
        }
        String canonicalApprovedHost = canonicalizeHost(approvedHost);
        String executorDid = executorDidSupplier.get();
        if (!ProtectedExecutorIdentity.isValid(executorDid)) {
            throw new IllegalStateException("Authenticated protected executor identity is required for remediation authorization");
        }
        String operatorPrincipalHash = operatorPrincipalHash(remediationAuthorizedBy);
        if (remediationAuthorizedAt == null) {
            throw new IllegalArgumentException("Persisted human authorization timestamp is required");
        }
        Instant now = Instant.now();
        // Compared in milliseconds, the precision the claims carry. The stored timestamp is rounded to microseconds by
        // the database, so on a coarse system clock it can be a fraction of a microsecond "after" a reading taken in
        // the same clock tick.
        if (remediationAuthorizedAt.toEpochMilli() > now.toEpochMilli()) {
            throw new IllegalArgumentException("Human authorization timestamp cannot be after capability issuance");
        }
        Claims claims = new Claims(
            keys.keyId(), incidentId, actionId, requestId, decisionId, action, resource, purpose, canonicalApprovedHost,
            listHash(fields), NormalPayloadCanonicalizer.sha256(normalPayload), listHash(privateRefs), policyVersion, policyHash, executorDid,
            operatorPrincipalHash, remediationAuthorizedAt.toEpochMilli(), now.toEpochMilli(), now.plus(ttl).toEpochMilli(), UUID.randomUUID().toString()
        );
        try {
            byte[] payload = mapper.writeValueAsBytes(claims);
            String encodedPayload = Base64.getUrlEncoder().withoutPadding().encodeToString(payload);
            String signingInput = TOKEN_VERSION + "." + encodedPayload;
            String signature = Base64.getUrlEncoder().withoutPadding()
                .encodeToString(keys.sign(signingInput.getBytes(StandardCharsets.US_ASCII)));
            return signingInput + "." + signature;
        } catch (Exception ex) {
            throw new IllegalStateException("Unable to issue remediation authorization proof", ex);
        }
    }

    public static String operatorPrincipalHash(String authenticatedPrincipal) {
        String principal = ActionProposalEntity.canonicalizeAuthenticatedPrincipal(authenticatedPrincipal);
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(principal.getBytes(StandardCharsets.UTF_8)));
        } catch (Exception ex) {
            throw new IllegalStateException("Unable to hash authenticated operator principal", ex);
        }
    }

    /** The runtime's hostname rule: what is signed here is exactly what the runtime will accept and compare. */
    public static String canonicalizeHost(String value) {
        if (value == null || value.isBlank()) throw new IllegalArgumentException("Approved remediation destination is required");
        try {
            return Hostnames.canonicalize(value, "Approved remediation destination must be a plain hostname without scheme, port, path or credentials");
        } catch (ContractRejectedException ex) {
            throw new IllegalArgumentException(ex.getMessage());
        }
    }

    private static void requireBoundValue(String value, String name) {
        if (value == null || value.isBlank()) throw new IllegalArgumentException(name + " is required for remediation authorization");
    }

    private static String listHash(List<String> values) {
        return CapabilityHashes.listHash(values == null ? List.of() : values);
    }

    public record Claims(
        String keyId,
        String incidentId,
        String actionId,
        String requestId,
        String decisionId,
        String action,
        String resource,
        String purpose,
        String approvedHost,
        String fieldsHash,
        String normalPayloadHash,
        String privateRefsHash,
        String policyVersion,
        String policyHash,
        String executorDid,
        String operatorPrincipalHash,
        long authorizedAt,
        long issuedAt,
        long expiresAt,
        String nonce
    ) {}
}
