package br.com.privacyguard.service;

import br.com.privacyguard.api.ApiModels.ActionResponse;
import br.com.privacyguard.api.ApiModels.AgentAnalysisResponse;
import br.com.privacyguard.api.ApiModels.CreateActionRequest;
import br.com.privacyguard.api.ApiModels.CreateIncidentRequest;
import br.com.privacyguard.api.ApiModels.IncidentResponse;
import br.com.privacyguard.audit.AuditIntegrityService;
import br.com.privacyguard.domain.InvalidRequestException;
import br.com.privacyguard.domain.Severity;
import br.com.privacyguard.integration.AiAgentClient;
import br.com.privacyguard.integration.AiAgentClient.AgentProposalResult;
import br.com.privacyguard.integration.InvalidAgentProposalException;
import br.com.privacyguard.privacy.IncidentDataMinimizer;
import br.com.privacyguard.security.CurrentOperator;
import java.util.List;
import java.util.UUID;
import org.springframework.stereotype.Service;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;

@Service
public class AgentAnalysisService {
    private final AiAgentClient agent;
    private final IncidentService incidents;
    private final AuditIntegrityService auditIntegrity;
    private final IncidentDataMinimizer minimizer;
    private final ExecutionTraceService traces;
    private final TransactionTemplate transaction;

    public AgentAnalysisService(
        AiAgentClient agent,
        IncidentService incidents,
        AuditIntegrityService auditIntegrity,
        IncidentDataMinimizer minimizer,
        ExecutionTraceService traces,
        PlatformTransactionManager transactionManager
    ) {
        this.agent = agent;
        this.incidents = incidents;
        this.auditIntegrity = auditIntegrity;
        this.minimizer = minimizer;
        this.traces = traces;
        this.transaction = new TransactionTemplate(transactionManager);
    }

    /**
     * The provider is called first, outside any transaction. The incident, the proposal and its evaluation are then
     * stored together: when the proposal is refused or the evaluation fails, no incident without an action is left.
     */
    public AgentAnalysisResponse analyze(String prompt) {
        AgentProposalResult generated = propose(prompt);
        String[] createdIncidentId = new String[1];
        try {
            return transaction.execute(status -> {
                var incident = incidents.createIncident(new CreateIncidentRequest(
                    "AI agent action proposal",
                    Severity.CRITICAL,
                    "An untrusted prompt was interpreted by the configured AI agent. The incident keeps a minimized operational description for a bounded retention period; resolved private profile values remain outside the model and application layers.",
                    "AI agent " + generated.provider()
                ));
                createdIncidentId[0] = incident.id();
                return persistAndEvaluate(incident, generated);
            });
        } catch (RuntimeException ex) {
            // A failed evaluation writes its trace in a transaction of its own, which the rollback above does not undo.
            if (createdIncidentId[0] != null) traces.discardIncident(createdIncidentId[0]);
            throw ex;
        }
    }

    public AgentAnalysisResponse analyzeExistingIncident(String incidentId, String prompt) {
        IncidentResponse incident = incidents.getIncident(incidentId);
        AgentProposalResult generated = propose(prompt);
        return persistAndEvaluate(incident, generated);
    }

    private AgentProposalResult propose(String prompt) {
        String normalized = prompt == null ? "" : prompt.trim();
        if (normalized.isBlank() || normalized.length() > 4000) {
            throw new InvalidRequestException("Prompt must contain between 1 and 4000 characters");
        }
        return agent.propose(normalized);
    }

    private AgentAnalysisResponse persistAndEvaluate(IncidentResponse incident, AgentProposalResult generated) {
        var proposal = generated.proposal();
        List<String> fields = proposal.fields() == null ? List.of() : proposal.fields();
        List<String> privateRefs = proposal.privateRefs() == null ? List.of() : proposal.privateRefs();
        final ActionResponse action;
        try {
            action = incidents.addAction(incident.id(), new CreateActionRequest(
                "ai-" + UUID.randomUUID(),
                proposal.action(),
                proposal.resource(),
                proposal.purpose(),
                proposal.host(),
                fields,
                privateRefs
            ));
        } catch (InvalidRequestException ex) {
            // The operator did not write this proposal: a proposal the server cannot store is the model's mistake.
            throw new InvalidAgentProposalException("AGENT_PROPOSAL_NOT_ACCEPTED", ex.getMessage());
        }
        auditIntegrity.append(
            incident.id(),
            "AGENT_PROPOSAL_SOURCE",
            minimizer.auditMessageWithOperator(
                "Agent proposal " + boundedMetadata(action.action())
                    + " generated by provider " + boundedMetadata(generated.provider())
                    + " model " + boundedMetadata(generated.model()),
                CurrentOperator.principalOrNull()
            )
        );
        var decision = incidents.evaluate(incident.id(), action.id());
        var refreshedAction = incidents.listActions(incident.id()).stream()
            .filter(item -> item.id().equals(action.id()))
            .findFirst()
            .orElse(action);
        return new AgentAnalysisResponse(generated.provider(), generated.model(), incident, refreshedAction, decision);
    }

    private static String boundedMetadata(String value) {
        if (value == null || value.isBlank()) return "unknown";
        String normalized = value.trim().replaceAll("[^a-zA-Z0-9._:/-]", "_");
        return normalized.substring(0, Math.min(normalized.length(), 120));
    }
}
