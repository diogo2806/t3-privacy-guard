package br.com.privacyguard.service;

import br.com.privacyguard.api.ApiModels.RemediationExecutionResponse;
import br.com.privacyguard.persistence.ActionProposalEntity;
import br.com.privacyguard.persistence.ActionProposalRepository;
import br.com.privacyguard.persistence.RemediationExecutionEntity;
import br.com.privacyguard.persistence.IncidentRepository;
import br.com.privacyguard.persistence.RemediationExecutionRepository;
import java.time.Instant;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service
public class RemediationQueryService {
    private final ActionProposalRepository actions;
    private final RemediationExecutionRepository executions;
    private final IncidentRepository incidents;

    public RemediationQueryService(ActionProposalRepository actions, RemediationExecutionRepository executions, IncidentRepository incidents) {
        this.actions = actions;
        this.executions = executions;
        this.incidents = incidents;
    }

    @Transactional(readOnly = true)
    public RemediationExecutionResponse get(String incidentId, String actionId) {
        // An expired incident is gone for every read, even in the minutes before the purge removes its rows.
        incidents.findByIdAndExpiresAtAfter(incidentId, Instant.now())
            .orElseThrow(() -> new IncidentNotFoundException("Incident not found"));
        ActionProposalEntity action = actions.findById(actionId)
            .orElseThrow(() -> new IncidentNotFoundException("Action proposal not found"));
        if (!action.getIncidentId().equals(incidentId)) {
            throw new IncidentNotFoundException("Action proposal not found for incident");
        }
        RemediationExecutionEntity execution = executions.findByActionProposalId(actionId)
            .orElseThrow(() -> new IncidentNotFoundException("Remediation execution not found"));
        return new RemediationExecutionResponse(
            incidentId,
            actionId,
            execution.getRequestId(),
            execution.getStatus().name(),
            execution.getHttpCode(),
            execution.getOperationId(),
            execution.getVerificationAttempts(),
            execution.getFailureCode(),
            execution.getStartedAt(),
            execution.getCompletedAt(),
            execution.getExecutionPrincipal()
        );
    }
}
