package br.com.privacyguard.privacy;

import br.com.privacyguard.persistence.SecurityRemediationOperationEntity;
import br.com.privacyguard.persistence.SecurityRemediationOperationRepository;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import br.com.privacyguard.audit.AuditIntegrityService;
import br.com.privacyguard.domain.DecisionType;
import br.com.privacyguard.domain.Severity;
import br.com.privacyguard.persistence.ActionProposalEntity;
import br.com.privacyguard.persistence.ActionProposalRepository;
import br.com.privacyguard.persistence.AuditChainHeadRepository;
import br.com.privacyguard.persistence.AuditEventRepository;
import br.com.privacyguard.persistence.ExecutionTraceEventEntity;
import br.com.privacyguard.persistence.ExecutionTraceEventRepository;
import br.com.privacyguard.persistence.IncidentEntity;
import br.com.privacyguard.persistence.IncidentRepository;
import br.com.privacyguard.persistence.PolicyDecisionEntity;
import br.com.privacyguard.persistence.PolicyDecisionRepository;
import br.com.privacyguard.persistence.RemediationExecutionEntity;
import br.com.privacyguard.persistence.RemediationExecutionRepository;
import br.com.privacyguard.service.IncidentNotFoundException;
import br.com.privacyguard.service.IncidentService;
import java.time.Duration;
import java.time.Instant;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.jdbc.core.JdbcTemplate;

@SpringBootTest
class IncidentRetentionServiceTest {
    @Autowired IncidentRetentionService retention;
    @Autowired IncidentRetentionProperties properties;
    @Autowired IncidentService incidentService;
    @Autowired AuditIntegrityService auditIntegrity;
    @Autowired IncidentRepository incidents;
    @Autowired ActionProposalRepository actions;
    @Autowired PolicyDecisionRepository decisions;
    @Autowired RemediationExecutionRepository remediations;
    @Autowired ExecutionTraceEventRepository traces;
    @Autowired AuditEventRepository audits;
    @Autowired AuditChainHeadRepository auditHeads;
    @Autowired JdbcTemplate jdbc;
    @Autowired SecurityRemediationOperationRepository adapterOperations;

    @BeforeEach
    void clear() {
        adapterOperations.deleteAll();
        remediations.deleteAll();
        decisions.deleteAll();
        traces.deleteAll();
        actions.deleteAll();
        auditHeads.deleteAll();
        audits.deleteAll();
        incidents.deleteAll();
    }

    @Test
    void expiredIncidentIsHiddenBeforePurgeAndHardDeletedWithDependents() {
        Instant now = Instant.now();
        String incidentId = "incident-expired";
        String actionId = "action-expired";
        incidents.save(new IncidentEntity(
            incidentId, "Expired incident", Severity.HIGH, "Synthetic summary", "test", now.minus(Duration.ofDays(8)), now.minusSeconds(1)
        ));
        actions.save(new ActionProposalEntity(
            actionId, incidentId, "request-expired", "revoke-credential", "credential:test", "incident-remediation",
            "security.example", "[\"incident_id\"]", "[]", now.minus(Duration.ofDays(8))
        ));
        decisions.save(new PolicyDecisionEntity(
            "decision-expired", actionId, DecisionType.ALLOW, "POLICY_ALLOW", "Allowed",
            "[\"incident_id\"]", "[]", "[]", "[]",
            "2026-09-12.1", "a".repeat(64), true, now.minus(Duration.ofDays(8))
        ));
        remediations.save(new RemediationExecutionEntity("remediation-expired", actionId, "request-expired", now.minus(Duration.ofDays(8))));
        traces.save(new ExecutionTraceEventEntity(
            "trace-expired", incidentId, actionId, "request-expired", "trace-id-expired",
            "EXTERNAL_VERIFICATION", "VERIFIED", null, 12L, now.minus(Duration.ofDays(8))
        ));
        auditIntegrity.append(incidentId, "INCIDENT_CREATED", "Synthetic audit");
        // What the built-in security endpoint recorded for this incident's action, and for an action of another incident.
        adapterOperations.save(new SecurityRemediationOperationEntity("op_expired", "request-expired", "revoke-credential", "REVOKED", false, false, false, now));
        adapterOperations.save(new SecurityRemediationOperationEntity("op_other", "request-of-another-incident", "revoke-credential", "REVOKED", false, false, false, now));

        assertThat(incidentService.listIncidents()).isEmpty();
        assertThatThrownBy(() -> incidentService.getIncident(incidentId)).isInstanceOf(IncidentNotFoundException.class);
        assertThat(incidents.count()).isEqualTo(1);
        assertThat(auditHeads.count()).isEqualTo(1);

        assertThat(retention.scheduledPurge()).isEqualTo(1);
        assertThat(remediations.count()).isZero();
        assertThat(decisions.count()).isZero();
        assertThat(traces.count()).isZero();
        assertThat(actions.count()).isZero();
        assertThat(audits.count()).isZero();
        assertThat(auditHeads.count()).isZero();
        assertThat(incidents.count()).isZero();
        // The endpoint's record of the purged action goes with it; records of other requests stay.
        assertThat(adapterOperations.findByRequestId("request-expired")).isEmpty();
        assertThat(adapterOperations.findByRequestId("request-of-another-incident")).isPresent();
        assertThat(retention.scheduledPurge()).isZero();
    }

    @Test
    void activeIncidentIsNotPurged() {
        Instant now = Instant.now();
        incidents.save(new IncidentEntity(
            "incident-active", "Active incident", Severity.LOW, "Synthetic summary", "test", now, now.plus(properties.retention())
        ));

        assertThat(retention.scheduledPurge()).isZero();
        assertThat(incidents.count()).isEqualTo(1);
        assertThat(incidentService.listIncidents()).extracting(item -> item.id()).containsExactly("incident-active");
    }

    @Test
    void startupBackfillsLegacyExpiryUsingServerRetentionFormula() {
        Instant createdAt = Instant.now().minus(Duration.ofDays(1));
        jdbc.update(
            "insert into incidents (id, title, severity, summary, source, status, created_at, expires_at) values (?, ?, ?, ?, ?, ?, ?, null)",
            "incident-legacy", "Legacy incident", "MEDIUM", "Synthetic summary", "legacy-test", "OPEN", createdAt
        );

        retention.initializeRetention();

        IncidentEntity stored = incidents.findById("incident-legacy").orElseThrow();
        assertThat(stored.getExpiresAt()).isEqualTo(stored.getCreatedAt().plus(properties.retention()));
    }
}
