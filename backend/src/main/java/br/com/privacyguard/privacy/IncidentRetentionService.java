package br.com.privacyguard.privacy;

import br.com.privacyguard.observability.SafeErrorLog;
import br.com.privacyguard.persistence.SecurityRemediationOperationRepository;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import br.com.privacyguard.persistence.ActionProposalEntity;
import br.com.privacyguard.persistence.ActionProposalRepository;
import br.com.privacyguard.persistence.AuditChainHeadRepository;
import br.com.privacyguard.persistence.AuditEventRepository;
import br.com.privacyguard.persistence.ExecutionTraceEventRepository;
import br.com.privacyguard.persistence.IncidentEntity;
import br.com.privacyguard.persistence.IncidentRepository;
import br.com.privacyguard.persistence.PolicyDecisionRepository;
import br.com.privacyguard.persistence.RemediationExecutionRepository;
import java.time.Instant;
import java.util.List;
import org.springframework.boot.context.event.ApplicationReadyEvent;
import org.springframework.context.event.EventListener;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service
public class IncidentRetentionService {
    private static final Logger LOG = LoggerFactory.getLogger(IncidentRetentionService.class);

    private final IncidentRepository incidents;
    private final ActionProposalRepository actions;
    private final PolicyDecisionRepository decisions;
    private final RemediationExecutionRepository remediations;
    private final ExecutionTraceEventRepository traces;
    private final AuditEventRepository audits;
    private final AuditChainHeadRepository auditHeads;
    private final SecurityRemediationOperationRepository adapterOperations;
    private final IncidentRetentionProperties properties;

    public IncidentRetentionService(
        IncidentRepository incidents,
        ActionProposalRepository actions,
        PolicyDecisionRepository decisions,
        RemediationExecutionRepository remediations,
        ExecutionTraceEventRepository traces,
        AuditEventRepository audits,
        AuditChainHeadRepository auditHeads,
        SecurityRemediationOperationRepository adapterOperations,
        IncidentRetentionProperties properties
    ) {
        this.incidents = incidents;
        this.actions = actions;
        this.decisions = decisions;
        this.remediations = remediations;
        this.traces = traces;
        this.audits = audits;
        this.auditHeads = auditHeads;
        this.adapterOperations = adapterOperations;
        this.properties = properties;
    }

    @EventListener(ApplicationReadyEvent.class)
    @Transactional
    public void initializeRetention() {
        List<IncidentEntity> legacy = incidents.findByExpiresAtIsNull();
        for (IncidentEntity incident : legacy) {
            incident.assignExpiresAtIfMissing(incident.getCreatedAt().plus(properties.retention()));
        }
        if (!legacy.isEmpty()) incidents.saveAll(legacy);
        purgeExpiredAt(Instant.now());
    }

    @Scheduled(
        initialDelayString = "${privacy-guard.incident-retention.purge-initial-delay-ms:60000}",
        fixedDelayString = "${privacy-guard.incident-retention.purge-interval-ms:900000}"
    )
    @Transactional
    public int scheduledPurge() {
        return purgeExpiredAt(Instant.now());
    }

    private int purgeExpiredAt(Instant now) {
        try {
            List<IncidentEntity> expired = incidents.findByExpiresAtLessThanEqual(now);
            for (IncidentEntity incident : expired) purgeIncident(incident.getId());
            if (!expired.isEmpty()) LOG.info("Retention purge removed {} expired incident(s)", expired.size());
            return expired.size();
        } catch (RuntimeException ex) {
            // The transaction rolls back and the next run retries; without this line an expired incident would stay
            // stored past its retention with nothing in the log saying so.
            LOG.error("Retention purge failed; expired incidents remain stored until the next run. cause={}", SafeErrorLog.describe(ex));
            throw ex;
        }
    }

    private void purgeIncident(String incidentId) {
        List<ActionProposalEntity> incidentActions = actions.findByIncidentIdOrderByCreatedAtAsc(incidentId);
        List<String> actionIds = incidentActions.stream().map(ActionProposalEntity::getId).toList();
        List<String> requestIds = incidentActions.stream().map(ActionProposalEntity::getRequestId).toList();
        traces.deleteAllByIncidentId(incidentId);
        if (!actionIds.isEmpty()) {
            remediations.deleteAllByActionProposalIdIn(actionIds);
            decisions.deleteAllByActionProposalIdIn(actionIds);
            // What the built-in security endpoint recorded for these requests goes with the incident.
            adapterOperations.deleteAllByRequestIdIn(requestIds);
        }
        actions.deleteAllByIncidentId(incidentId);
        audits.deleteAllByIncidentId(incidentId);
        auditHeads.findById(incidentId).ifPresent(auditHeads::delete);
        incidents.deleteById(incidentId);
    }
}
