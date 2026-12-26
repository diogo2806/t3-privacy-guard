package br.com.privacyguard.runtime.status;

import br.com.privacyguard.runtime.activity.ActivityLog;
import br.com.privacyguard.runtime.activity.TenantIds;
import br.com.privacyguard.runtime.authorization.ReplayStore;
import br.com.privacyguard.runtime.contract.ContractRejectedException;
import br.com.privacyguard.runtime.policy.AppliedPolicy;
import br.com.privacyguard.runtime.policy.PolicyDocumentException;
import br.com.privacyguard.runtime.policy.PolicyDocumentParser;
import br.com.privacyguard.runtime.remediation.RemediationRules;
import br.com.privacyguard.runtime.store.ManagedPolicyStore;
import br.com.privacyguard.runtime.store.PolicyStore;
import br.com.privacyguard.runtime.store.PrivateConfigStore;
import br.com.privacyguard.runtime.store.PrivateProfileStore;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.io.IOException;
import java.util.Optional;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

@Service
public class RuntimeReadinessService {
    /** Version of the function interface (inputs, results and rule texts) the application reads; not the build version. */
    public static final String CONTRACT_VERSION = "1.0.0";

    private final PolicyStore policies;
    private final PrivateConfigStore secrets;
    private final PrivateProfileStore profiles;
    private final ActivityLog activity;
    private final ReplayStore replays;
    private final ObjectMapper mapper;
    private final String tenantId;
    private final boolean allowInsecureHttp;

    public RuntimeReadinessService(
        PolicyStore policies,
        PrivateConfigStore secrets,
        PrivateProfileStore profiles,
        ActivityLog activity,
        ReplayStore replays,
        ObjectMapper mapper,
        @Value("${privacy-guard.guard-runtime.tenant-id:default}") String tenantId,
        @Value("${privacy-guard.guard-runtime.egress.allow-insecure-http:false}") boolean allowInsecureHttp
    ) {
        this.policies = policies;
        this.secrets = secrets;
        this.profiles = profiles;
        this.activity = activity;
        this.replays = replays;
        this.mapper = mapper;
        this.tenantId = TenantIds.require(tenantId);
        this.allowInsecureHttp = allowInsecureHttp;
    }

    public RuntimeReadiness readiness() {
        String policyState = "UNAVAILABLE";
        AppliedPolicy applied = null;
        Optional<byte[]> bytes = policies.current();
        if (bytes.isPresent()) {
            try {
                applied = PolicyDocumentParser.parse(bytes.get());
                policyState = "AVAILABLE";
            } catch (PolicyDocumentException ex) {
                policyState = "INVALID";
            }
        }

        boolean endpointsValid = true;
        String executionHost = null;
        String verificationHost = null;
        try {
            executionHost = secrets.get(PrivateConfigStore.SECURITY_API_URL).map(url -> RemediationRules.extractEgressHost(url, allowInsecureHttp)).orElse(null);
            verificationHost = secrets.get(PrivateConfigStore.SECURITY_VERIFICATION_URL).map(url -> RemediationRules.extractEgressHost(url, allowInsecureHttp)).orElse(null);
        } catch (ContractRejectedException ex) {
            endpointsValid = false;
            executionHost = null;
            verificationHost = null;
        }

        return new RuntimeReadiness(
            ActivityLog.CONTRACT_ID,
            CONTRACT_VERSION,
            tenantId,
            policyState,
            applied == null ? null : applied.version(),
            applied == null ? null : applied.hash(),
            applied == null ? null : policyDocument(applied),
            endpointsValid,
            executionHost,
            verificationHost,
            allowInsecureHttp,
            secrets.get(PrivateConfigStore.SECURITY_API_KEY).isPresent(),
            // The capability key pair is generated at startup, so a verification key always exists.
            true,
            profiles.has(PrivateProfileStore.VERIFIED_EMAIL_PATH),
            storageWritable()
        );
    }

    private boolean storageWritable() {
        boolean policyWritable = !(policies instanceof ManagedPolicyStore managed) || managed.writable();
        return activity.writable() && replays.writable() && policyWritable;
    }

    private JsonNode policyDocument(AppliedPolicy applied) {
        try {
            return mapper.readTree(PolicyDocumentParser.canonicalBytes(applied.document()));
        } catch (IOException ex) {
            throw new IllegalStateException("canonical policy could not be re-read", ex);
        }
    }
}
