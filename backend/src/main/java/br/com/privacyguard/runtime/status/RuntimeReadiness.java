package br.com.privacyguard.runtime.status;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.PropertyNamingStrategies;
import com.fasterxml.jackson.databind.annotation.JsonNaming;

/**
 * What the application needs to report integration readiness. Endpoints are reduced to hostnames: full URLs, the API
 * key and the verified email never leave the runtime. {@code privateProfileConfigured} is what notify-security needs
 * beyond the credentials; {@code storageWritable} is false when the activity log, the replay store or the policy
 * directory cannot be written, in which case no execution can be recorded and none is attempted.
 */
@JsonNaming(PropertyNamingStrategies.SnakeCaseStrategy.class)
public record RuntimeReadiness(
    String contractId,
    String contractVersion,
    String tenantId,
    String policyState,
    String policyVersion,
    String policyHash,
    JsonNode policyDocument,
    boolean endpointConfigurationValid,
    String executionHost,
    String verificationHost,
    boolean insecureHttpAllowed,
    boolean credentialConfigured,
    boolean verificationKeyConfigured,
    boolean privateProfileConfigured,
    boolean storageWritable
) {}
