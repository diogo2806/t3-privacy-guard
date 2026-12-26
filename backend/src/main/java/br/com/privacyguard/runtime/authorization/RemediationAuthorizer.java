package br.com.privacyguard.runtime.authorization;

import br.com.privacyguard.runtime.contract.ContractRejectedException;
import br.com.privacyguard.runtime.remediation.RemediationExecutionRequest;
import org.springframework.stereotype.Component;

/** Checks the one-time capability against the process key pair and burns its nonce. */
@Component
public class RemediationAuthorizer {
    private final CapabilityKeyPair keys;
    private final ReplayStore replays;

    public RemediationAuthorizer(CapabilityKeyPair keys, ReplayStore replays) {
        this.keys = keys;
        this.replays = replays;
    }

    /** Signature, time bounds and request bindings. Deterministic and without side effects: the nonce is untouched. */
    public AuthorizationClaims verify(RemediationExecutionRequest request, long nowMs) {
        String keyId = CapabilityVerifier.extractKeyId(request.authorizationProof());
        if (!keys.keyId().equals(keyId)) {
            throw new ContractRejectedException("authorization verification key version is not active");
        }
        return CapabilityVerifier.verify(request.authorizationProof(), request, keys.publicKeySpki(), nowMs);
    }

    /** Records the nonce of verified claims, or refuses when it was already used. Atomic in the replay store. */
    public void consume(AuthorizationClaims claims, long nowMs) {
        replays.consume(claims, nowMs);
    }
}
