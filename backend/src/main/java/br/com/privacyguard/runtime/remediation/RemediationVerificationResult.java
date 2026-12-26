package br.com.privacyguard.runtime.remediation;

import com.fasterxml.jackson.annotation.JsonInclude;
import com.fasterxml.jackson.databind.PropertyNamingStrategies;
import com.fasterxml.jackson.databind.annotation.JsonNaming;

/**
 * observed_state is always present: null when the upstream named no state, a plain state name, or UNRECOGNIZED.
 * recipient_resolved is omitted when the upstream did not report it.
 */
@JsonNaming(PropertyNamingStrategies.SnakeCaseStrategy.class)
public record RemediationVerificationResult(
    String requestId,
    String status,
    String observedState,
    @JsonInclude(JsonInclude.Include.NON_NULL) Boolean recipientResolved
) {}
