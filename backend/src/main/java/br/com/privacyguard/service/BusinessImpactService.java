package br.com.privacyguard.service;

import br.com.privacyguard.api.BusinessImpactModels.BusinessImpactResponse;
import br.com.privacyguard.domain.DecisionType;
import br.com.privacyguard.domain.RemediationStatus;
import br.com.privacyguard.persistence.IncidentRepository;
import br.com.privacyguard.persistence.ActionProposalEntity;
import br.com.privacyguard.persistence.ActionProposalRepository;
import br.com.privacyguard.persistence.PolicyDecisionEntity;
import br.com.privacyguard.persistence.PolicyDecisionRepository;
import br.com.privacyguard.persistence.RemediationExecutionEntity;
import br.com.privacyguard.persistence.RemediationExecutionRepository;
import br.com.privacyguard.privacy.IncidentRetentionProperties;
import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.function.Function;
import java.util.stream.Collectors;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service
public class BusinessImpactService {
    private final IncidentRepository incidents;
    private final PolicyDecisionRepository decisions;
    private final ActionProposalRepository actions;
    private final RemediationExecutionRepository executions;
    private final IncidentRetentionProperties retentionProperties;
    private final ObjectMapper mapper;

    public BusinessImpactService(
        IncidentRepository incidents,
        PolicyDecisionRepository decisions,
        ActionProposalRepository actions,
        RemediationExecutionRepository executions,
        IncidentRetentionProperties retentionProperties,
        ObjectMapper mapper
    ) {
        this.incidents = incidents;
        this.decisions = decisions;
        this.actions = actions;
        this.executions = executions;
        this.retentionProperties = retentionProperties;
        this.mapper = mapper;
    }

    @Transactional(readOnly = true)
    public BusinessImpactResponse getImpact(String requestedWindow) {
        return getImpact(Window.parse(requestedWindow), Instant.now());
    }

    BusinessImpactResponse getImpact(Window window, Instant now) {
        Coverage coverage = coverage(window, now);
        List<String> retainedIds = incidents.findProjectedByExpiresAtAfter(now).stream()
            .map(IncidentRepository.RetainedId::getId).toList();
        List<ActionProposalEntity> retained = new ArrayList<>();
        for (int start = 0; start < retainedIds.size(); start += 500) {
            retained.addAll(actions.findByIncidentIdInOrderByCreatedAtAsc(
                retainedIds.subList(start, Math.min(start + 500, retainedIds.size()))));
        }
        Map<String, ActionProposalEntity> actionById = retained.stream()
            .collect(Collectors.toMap(ActionProposalEntity::getId, Function.identity()));
        List<PolicyDecisionEntity> observedDecisions = new ArrayList<>();
        List<RemediationExecutionEntity> observedExecutions = new ArrayList<>();
        List<String> ids = List.copyOf(actionById.keySet());
        for (int start = 0; start < ids.size(); start += 500) {
            List<String> batch = ids.subList(start, Math.min(start + 500, ids.size()));
            observedDecisions.addAll(decisions.findByActionProposalIdInAndEvaluatedAtBetween(batch, coverage.from(), coverage.to()));
            observedExecutions.addAll(executions.findByActionProposalIdInAndLastAttemptAtBetween(batch, coverage.from(), coverage.to()));
        }
        long humanAuthorized = retained.stream().map(ActionProposalEntity::getRemediationAuthorizedAt)
            .filter(time -> time != null && !time.isBefore(coverage.from()) && !time.isAfter(coverage.to())).count();

        long evaluated = observedDecisions.size();
        long denied = observedDecisions.stream().filter(item -> item.getDecision() == DecisionType.DENY).count();
        long minimized = observedDecisions.stream().filter(item -> item.getDecision() == DecisionType.REDACT).count();
        long redactedFields = observedDecisions.stream().mapToLong(item -> listSize(item.getRedactedFieldsJson())).sum();
        long redactedPrivateRefs = observedDecisions.stream().mapToLong(item -> listSize(item.getRedactedPrivateRefsJson())).sum();

        long completed = observedExecutions.stream().filter(item -> item.getStatus() == RemediationStatus.COMPLETED).count();
        long unverified = observedExecutions.stream().filter(item -> item.getStatus() == RemediationStatus.UNVERIFIED).count();
        long failed = observedExecutions.stream().filter(item -> item.getStatus() == RemediationStatus.FAILED).count();
        long finalized = completed + unverified + failed;

        List<Long> decisionLatencies = new ArrayList<>();
        for (PolicyDecisionEntity decision : observedDecisions) {
            ActionProposalEntity action = actionById.get(decision.getActionProposalId());
            addNonNegativeLatency(decisionLatencies, action == null ? null : action.getCreatedAt(), decision.getEvaluatedAt());
        }

        List<Long> verifiedOutcomeLatencies = new ArrayList<>();
        for (RemediationExecutionEntity execution : observedExecutions) {
            if (execution.getStatus() != RemediationStatus.COMPLETED || execution.getCompletedAt() == null) continue;
            ActionProposalEntity action = actionById.get(execution.getActionProposalId());
            addNonNegativeLatency(verifiedOutcomeLatencies, action == null ? null : action.getCreatedAt(), execution.getCompletedAt());
        }

        return new BusinessImpactResponse(
            window.apiValue,
            coverage.from(),
            coverage.to(),
            coverage.retentionLimited(),
            evaluated,
            denied,
            minimized,
            redactedFields,
            redactedPrivateRefs,
            humanAuthorized,
            completed,
            unverified,
            failed,
            finalized,
            percentage(denied, evaluated),
            percentage(completed, finalized),
            median(decisionLatencies),
            median(verifiedOutcomeLatencies)
        );
    }

    private Coverage coverage(Window window, Instant now) {
        Instant retentionFloor = now.minus(retentionProperties.retention());
        Instant requestedFrom = switch (window) {
            case RETAINED -> retentionFloor;
            case HOURS_24 -> now.minus(Duration.ofHours(24));
            case DAYS_7 -> now.minus(Duration.ofDays(7));
        };
        boolean retentionLimited = window != Window.RETAINED && retentionFloor.isAfter(requestedFrom);
        Instant effectiveFrom = retentionFloor.isAfter(requestedFrom) ? retentionFloor : requestedFrom;
        return new Coverage(effectiveFrom, now, retentionLimited);
    }

    private long listSize(String json) {
        try {
            List<String> values = mapper.readValue(json, new TypeReference<List<String>>() {});
            return values.size();
        } catch (JsonProcessingException | RuntimeException exception) {
            throw new IllegalStateException("Stored policy minimization metadata is invalid", exception);
        }
    }

    private static void addNonNegativeLatency(List<Long> target, Instant start, Instant end) {
        if (start == null || end == null || end.isBefore(start)) return;
        target.add(Duration.between(start, end).toMillis());
    }

    private static Double percentage(long numerator, long denominator) {
        if (denominator == 0) return null;
        return Math.round(((double) numerator / (double) denominator) * 1000.0d) / 10.0d;
    }

    private static Long median(List<Long> values) {
        if (values.isEmpty()) return null;
        values.sort(Comparator.naturalOrder());
        int middle = values.size() / 2;
        if (values.size() % 2 == 1) return values.get(middle);
        return Math.round((values.get(middle - 1) + values.get(middle)) / 2.0d);
    }

    enum Window {
        RETAINED("RETAINED"),
        HOURS_24("24H"),
        DAYS_7("7D");

        private final String apiValue;

        Window(String apiValue) {
            this.apiValue = apiValue;
        }

        static Window parse(String raw) {
            String value = raw == null ? "retained" : raw.trim().toLowerCase(Locale.ROOT);
            return switch (value) {
                case "retained" -> RETAINED;
                case "24h" -> HOURS_24;
                case "7d" -> DAYS_7;
                default -> throw new InvalidBusinessImpactWindowException("window must be one of retained, 24h or 7d");
            };
        }
    }

    private record Coverage(Instant from, Instant to, boolean retentionLimited) {}
}
