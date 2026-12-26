package br.com.privacyguard.service;

import br.com.privacyguard.domain.Severity;
import br.com.privacyguard.persistence.IncidentEntity;
import br.com.privacyguard.persistence.IncidentRepository;
import org.springframework.jdbc.core.JdbcTemplate;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import br.com.privacyguard.persistence.ActionProposalEntity;
import br.com.privacyguard.persistence.ActionProposalRepository;
import br.com.privacyguard.persistence.RemediationExecutionRepository;
import java.time.Instant;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;

@SpringBootTest
class RemediationQueryServiceTest {
    @Autowired RemediationQueryService query;
    @Autowired RemediationExecutionCoordinator coordinator;
    @Autowired ActionProposalRepository actions;
    @Autowired RemediationExecutionRepository executions;
    @Autowired IncidentRepository incidents;
    @Autowired JdbcTemplate jdbc;

    @BeforeEach
    void clear() {
        executions.deleteAll();
        actions.deleteAll();
        incidents.deleteAll();
        incidents.saveAndFlush(new IncidentEntity(
            "incident-1", "Query test", Severity.HIGH, "Stored state is read back", "test", Instant.now(), Instant.now().plusSeconds(3600)));
    }

    @Test
    void anExpiredIncidentIsGoneForThisReadLikeForEveryOther() {
        actions.saveAndFlush(action("action-expired", "incident-1", "request-expired"));
        coordinator.claim("action-expired", "request-expired");
        assertThat(query.get("incident-1", "action-expired").state()).isEqualTo("EXECUTING");

        jdbc.update("update incidents set expires_at = ? where id = ?", java.sql.Timestamp.from(Instant.now().minusSeconds(60)), "incident-1");

        // Not purged yet (the rows still exist), and already not readable.
        assertThat(executions.findByActionProposalId("action-expired")).isPresent();
        assertThatThrownBy(() -> query.get("incident-1", "action-expired"))
            .isInstanceOf(IncidentNotFoundException.class).hasMessage("Incident not found");
    }

    @Test
    void returnsPersistedStateWithoutTriggeringExecutionOrVerification() {
        actions.saveAndFlush(action("action-1", "incident-1", "request-1"));
        coordinator.claim("action-1", "request-1");
        coordinator.markPendingVerification("action-1", 202, "op-1");

        var result = query.get("incident-1", "action-1");

        assertThat(result.state()).isEqualTo("PENDING_VERIFICATION");
        assertThat(result.operationId()).isEqualTo("op-1");
        assertThat(result.verificationAttempts()).isZero();
        assertThat(executions.findByActionProposalId("action-1").orElseThrow().getVerificationAttempts()).isZero();
    }

    @Test
    void doesNotExposeExecutionThroughAnotherIncident() {
        actions.saveAndFlush(action("action-2", "incident-1", "request-2"));
        coordinator.claim("action-2", "request-2");

        assertThatThrownBy(() -> query.get("incident-other", "action-2"))
            .isInstanceOf(IncidentNotFoundException.class);
    }

    private ActionProposalEntity action(String id, String incidentId, String requestId) {
        return new ActionProposalEntity(
            id,
            incidentId,
            requestId,
            "revoke-credential",
            "credential:test",
            "incident-remediation",
            "security.example",
            "[\"incident_id\",\"credential_id\",\"reason\"]",
            "[]",
            Instant.now()
        );
    }
}
