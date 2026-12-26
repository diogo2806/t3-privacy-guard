package br.com.privacyguard.runtime.authorization;

import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.SecureRandom;
import java.security.Signature;
import java.util.Base64;
import java.util.HexFormat;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Component;

/**
 * Ed25519 key pair of the one-time remediation capability, generated in memory when the process starts. Nothing is
 * read from configuration and nothing is stored: a capability lives at most five minutes, so one issued before a
 * restart is simply refused afterwards (its key id is no longer the active one).
 */
@Component
public class CapabilityKeyPair {
    private final String keyId;
    private final PrivateKey privateKey;
    private final String publicKeySpki;

    @Autowired
    public CapabilityKeyPair() {
        this(randomKeyId(), generate());
    }

    public CapabilityKeyPair(String keyId, KeyPair keyPair) {
        if (!CapabilityVerifier.validKeyId(keyId)) throw new IllegalArgumentException("capability key id is invalid");
        this.keyId = keyId;
        this.privateKey = keyPair.getPrivate();
        this.publicKeySpki = Base64.getEncoder().encodeToString(keyPair.getPublic().getEncoded());
    }

    public String keyId() {
        return keyId;
    }

    /** DER SubjectPublicKeyInfo in base64, the form the verifier reads. */
    public String publicKeySpki() {
        return publicKeySpki;
    }

    /** The private key never leaves this object; callers hand over the bytes to sign. */
    public byte[] sign(byte[] signingInput) {
        try {
            Signature signer = Signature.getInstance("Ed25519");
            signer.initSign(privateKey);
            signer.update(signingInput);
            return signer.sign();
        } catch (GeneralSecurityException ex) {
            throw new IllegalStateException("Ed25519 signing is unavailable", ex);
        }
    }

    private static KeyPair generate() {
        try {
            return KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
        } catch (GeneralSecurityException ex) {
            throw new IllegalStateException("Ed25519 key generation is unavailable", ex);
        }
    }

    private static String randomKeyId() {
        byte[] random = new byte[8];
        new SecureRandom().nextBytes(random);
        return "boot-" + HexFormat.of().formatHex(random);
    }
}
