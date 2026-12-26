package br.com.privacyguard.service;

import io.micrometer.core.instrument.Metrics;
import br.com.privacyguard.audit.AuditIntegrityService;
import br.com.privacyguard.domain.RemediationStatus;
import br.com.privacyguard.persistence.ActionProposalEntity;
import br.com.privacyguard.persistence.ActionProposalRepository;
import br.com.privacyguard.persistence.RemediationExecutionEntity;
import br.com.privacyguard.persistence.RemediationExecutionRepository;
import br.com.privacyguard.privacy.IncidentDataMinimizer;
import br.com.privacyguard.security.CurrentOperator;
import java.time.Duration;
import java.time.Instant;
import java.util.Locale;
import java.util.Optional;
import java.util.UUID;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;

@Service
public class RemediationExecutionCoordinator {
    private static final Duration EXECUTION_STALE_AFTER = Duration.ofMinutes(2);

    private final ActionProposalRepository actions;
    private final RemediationExecutionRepository executions;
    private final AuditIntegrityService auditIntegrity;
    private final IncidentDataMinimizer minimizer;

    public RemediationExecutionCoordinator(
        ActionProposalRepository actions,
        RemediationExecutionRepository executions,
        AuditIntegrityService auditIntegrity,
        IncidentDataMinimizer minimizer
    ) {
        this.actions = actions;
        this.executions = executions;
        this.auditIntegrity = auditIntegrity;
        this.minimizer = minimizer;
    }

    @Transactional(propagation = Propagation.REQUIRES_NEW)
    public ClaimResult claim(String actionId, String requestId) {
        ActionProposalEntity action = actions.findByIdForExecutionClaim(actionId)
            .orElseThrow(() -> new IncidentNotFoundException("Action proposal not found"));
        Optional<RemediationExecutionEntity> existing = executions.findByActionProposalId(actionId);
        if (existing.isPresent()) return new ClaimResult(false, existing.get());

        String executionPrincipal = CurrentOperator.principalOrNull();
        RemediationExecutionEntity created = executions.saveAndFlush(new RemediationExecutionEntity(
            UUID.randomUUID().toString(), actionId, requestId, Instant.now(), executionPrincipal
        ));
        if (executionPrincipal != null) {
            // Same rule as the authorization event: the text is filtered, the operator is added by the one shared helper.
            auditIntegrity.append(
                action.getIncidentId(),
                "REMEDIATION_EXECUTION_STARTED",
                minimizer.auditMessageWithOperator("Protected execution of " + action.getAction() + " started", executionPrincipal)
            );
        }
        return new ClaimResult(true, created);
    }

    @Transactional(propagation = Propagation.REQUIRES_NEW)
    public RemediationExecutionEntity markPendingVerification(String actionId, int httpCode, String operationId) {
        RemediationExecutionEntity entity = require(actionId);
        entity.markPendingVerification(httpCode, operationId, Instant.now());
        return executions.saveAndFlush(entity);
    }

    @Transactional(propagation = Propagation.REQUIRES_NEW)
    public RemediationExecutionEntity markVerificationAttempt(String actionId) {
        RemediationExecutionEntity entity = require(actionId);
        entity.markVerificationAttempt(Instant.now());
        return executions.saveAndFlush(entity);
    }

    @Transactional(propagation = Propagation.REQUIRES_NEW)
    public RemediationExecutionEntity markCompleted(String actionId) {
        RemediationExecutionEntity entity = require(actionId);
        entity.markCompleted(Instant.now());
        Metrics.counter("privacy_guard.remediations", "outcome", "COMPLETED").increment();
        return executions.saveAndFlush(entity);
    }

    @Transactional(propagation = Propagation.REQUIRES_NEW)
    public RemediationExecutionEntity markUnverified(String actionId, String failureCode) {
        RemediationExecutionEntity entity = require(actionId);
        Instant now = Instant.now();
        if ("RECOVERY_EXECUTION_OUTCOME_UNKNOWN".equals(failureCode)
            && entity.getStatus() == RemediationStatus.EXECUTING
            && entity.getStartedAt().plus(EXECUTION_STALE_AFTER).isAfter(now)) {
            return entity;
        }
        // Counted once, when the remediation becomes UNVERIFIED; a later verification attempt that still fails is not a new one.
        boolean enteringUnverified = entity.getStatus() != RemediationStatus.UNVERIFIED;
        entity.markUnverified(safeCode(failureCode), now);
        if (enteringUnverified) Metrics.counter("privacy_guard.remediations", "outcome", "UNVERIFIED").increment();
        return executions.saveAndFlush(entity);
    }

    @Transactional(propagation = Propagation.REQUIRES_NEW)
    public RemediationExecutionEntity markFailed(String actionId, String failureCode) {
        RemediationExecutionEntity entity = require(actionId);
        entity.markFailed(safeCode(failureCode), Instant.now());
        Metrics.counter("privacy_guard.remediations", "outcome", "FAILED").increment();
        return executions.saveAndFlush(entity);
    }

    @Transactional(readOnly = true)
    public Optional<RemediationExecutionEntity> find(String actionId) {
        return executions.findByActionProposalId(actionId);
    }

    private RemediationExecutionEntity require(String actionId) {
        return executions.findByActionProposalId(actionId)
            .orElseThrow(() -> new IncidentNotFoundException("Remediation execution not found"));
    }

    private String safeCode(String value) {
        String normalized = value == null ? "UNKNOWN" : value.toUpperCase(Locale.ROOT).replaceAll("[^A-Z0-9_-]", "_");
        return normalized.substring(0, Math.min(normalized.length(), 120));
    }

    public record ClaimResult(boolean acquired, RemediationExecutionEntity execution) {}
}
