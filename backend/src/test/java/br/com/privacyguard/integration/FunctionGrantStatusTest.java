package br.com.privacyguard.integration;

import static org.assertj.core.api.Assertions.assertThat;

import br.com.privacyguard.integration.RuntimeStatusClient.DelegationStatus;
import org.junit.jupiter.api.Test;

/** The function-grant status record tolerates values it does not know. */
class FunctionGrantStatusTest {
    @Test
    void malformedGrantStatusNormalizesToUnknownAndEmptyLists() {
        DelegationStatus malformed = new DelegationStatus("BOGUS", "INCOMPLETE", null, null, null, null, null);
        assertThat(malformed.memberState()).isEqualTo("UNKNOWN");
        assertThat(malformed.effectiveState()).isEqualTo("UNKNOWN");
        assertThat(malformed.functions()).isEmpty();
        assertThat(malformed.checkedFunctions()).isEmpty();
    }
}
