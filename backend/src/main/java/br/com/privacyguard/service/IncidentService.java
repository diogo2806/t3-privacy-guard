package br.com.privacyguard.service;

import io.micrometer.core.instrument.Metrics;
import br.com.privacyguard.api.ApiModels.ActionResponse;
import br.com.privacyguard.api.ApiModels.AuditResponse;
import br.com.privacyguard.api.ApiModels.CreateActionRequest;
import br.com.privacyguard.api.ApiModels.CreateIncidentRequest;
import br.com.privacyguard.api.ApiModels.DecisionResponse;
import br.com.privacyguard.api.ApiModels.ExecutionTraceResponse;
import br.com.privacyguard.api.ApiModels.IncidentResponse;
import br.com.privacyguard.api.ApiModels.RemediationAuthorizationResponse;
import br.com.privacyguard.api.ApiModels.RemediationExecutionResponse;
import br.com.privacyguard.audit.AuditIntegrityService;
import br.com.privacyguard.domain.DecisionType;
import br.com.privacyguard.domain.InvalidRequestException;
import br.com.privacyguard.domain.ProposalStatus;
import br.com.privacyguard.domain.RemediationStatus;
import br.com.privacyguard.domain.RequestIds;
import br.com.privacyguard.integration.RuntimePolicyClient;
import br.com.privacyguard.integration.RuntimePolicyClient.EvaluationRequest;
import br.com.privacyguard.integration.RuntimeRemediationClient;
import br.com.privacyguard.integration.RuntimeRemediationClient.RemediationRequest;
import br.com.privacyguard.integration.TrustRuntimeUnavailableException;
import br.com.privacyguard.integration.RemediationBlockedException;
import br.com.privacyguard.integration.RemediationDestinationChangedException;
import br.com.privacyguard.integration.RemediationPolicyChangedException;
import br.com.privacyguard.integration.RemediationRefusedException;
import br.com.privacyguard.persistence.ActionProposalEntity;
import br.com.privacyguard.persistence.ActionProposalRepository;
import br.com.privacyguard.persistence.IncidentEntity;
import br.com.privacyguard.persistence.IncidentRepository;
import br.com.privacyguard.persistence.PolicyDecisionEntity;
import br.com.privacyguard.persistence.PolicyDecisionRepository;
import br.com.privacyguard.persistence.RemediationExecutionEntity;
import br.com.privacyguard.privacy.IncidentDataMinimizer;
import br.com.privacyguard.privacy.IncidentRetentionProperties;
import br.com.privacyguard.observability.SafeErrorLog;
import br.com.privacyguard.runtime.contract.ContractRejectedException;
import br.com.privacyguard.runtime.remediation.RemediationRules;
import br.com.privacyguard.security.CurrentOperator;
import br.com.privacyguard.security.NormalPayloadCanonicalizer;
import br.com.privacyguard.security.RemediationAuthorizationSigner;
import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.TimeUnit;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.transaction.support.TransactionSynchronization;
import org.springframework.transaction.support.TransactionSynchronizationManager;

@Service
public class IncidentService {
    private static final Logger LOG = LoggerFactory.getLogger(IncidentService.class);
    private static final String REVOKE_CREDENTIAL_ACTION = RemediationRules.REVOKE_CREDENTIAL_ACTION;
    private static final String NOTIFY_SECURITY_ACTION = RemediationRules.NOTIFY_SECURITY_ACTION;
    private static final String VERIFIED_EMAIL_REF = "verified_email";
    private static final String REQUEST_ID_UNIQUE_CONSTRAINT = "uk_action_request_id";
    /** Column sizes of the action's stored JSON; a request that would not fit is refused instead of failing at the database. */
    private static final int MAX_FIELDS_JSON_LENGTH = 4000;
    private static final int MAX_NORMAL_PAYLOAD_JSON_LENGTH = 8000;
    private static final int MAX_PRIVATE_REFS_JSON_LENGTH = 1000;
    /** Failure code of an execution that stopped after the claim and before anything was sent. */
    static final String EXECUTION_PREPARATION_FAILED = "EXECUTION_PREPARATION_FAILED";
    private static final String FINAL_ACTION_HINT = "this action is final and will not run; propose a new action to try again";

    private final IncidentRepository incidents;
    private final ActionProposalRepository actions;
    private final PolicyDecisionRepository decisions;
    private final AuditIntegrityService auditIntegrity;
    private final RuntimePolicyClient policyRuntime;
    private final RuntimeRemediationClient remediation;
    private final RemediationAuthorizationSigner remediationAuthorizationSigner;
    private final RemediationExecutionCoordinator executionCoordinator;
    private final ExecutionTraceService traces;
    private final IncidentDataMinimizer minimizer;
    private final IncidentRetentionProperties retentionProperties;
    private final TrustedNormalPayloadFactory normalPayloadFactory;
    private final ObjectMapper mapper;

    public IncidentService(
        IncidentRepository incidents,
        ActionProposalRepository actions,
        PolicyDecisionRepository decisions,
        AuditIntegrityService auditIntegrity,
        RuntimePolicyClient policyRuntime,
        RuntimeRemediationClient remediation,
        RemediationAuthorizationSigner remediationAuthorizationSigner,
        RemediationExecutionCoordinator executionCoordinator,
        ExecutionTraceService traces,
        IncidentDataMinimizer minimizer,
        IncidentRetentionProperties retentionProperties,
        TrustedNormalPayloadFactory normalPayloadFactory,
        ObjectMapper mapper
    ) {
        this.incidents = incidents;
        this.actions = actions;
        this.decisions = decisions;
        this.auditIntegrity = auditIntegrity;
        this.policyRuntime = policyRuntime;
        this.remediation = remediation;
        this.remediationAuthorizationSigner = remediationAuthorizationSigner;
        this.executionCoordinator = executionCoordinator;
        this.traces = traces;
        this.minimizer = minimizer;
        this.retentionProperties = retentionProperties;
        this.normalPayloadFactory = normalPayloadFactory;
        this.mapper = mapper;
    }

    @Transactional
    public IncidentResponse createIncident(CreateIncidentRequest request) {
        // Database precision, so the creation response carries the same timestamps a later read returns.
        Instant now = Instant.now().truncatedTo(ChronoUnit.MICROS);
        var minimized = minimizer.minimize(request.title(), request.summary(), request.source());
        Instant expiresAt = now.plus(retentionProperties.retention());
        IncidentEntity entity = incidents.save(new IncidentEntity(
            UUID.randomUUID().toString(), minimized.title(), request.severity(), minimized.summary(), minimized.source(), now, expiresAt
        ));
        audit(entity.getId(), "INCIDENT_CREATED", "Incident created with severity " + entity.getSeverity());
        return incidentResponse(entity);
    }

    @Transactional(readOnly = true)
    public List<IncidentResponse> listIncidents() {
        return incidents.findByExpiresAtAfterOrderByCreatedAtDesc(Instant.now()).stream().map(this::incidentResponse).toList();
    }

    @Transactional(readOnly = true)
    public IncidentResponse getIncident(String id) { return incidentResponse(requireIncident(id)); }

    @Transactional
    public ActionResponse addAction(String incidentId, CreateActionRequest request) {
        IncidentEntity incident = requireIncident(incidentId);
        String requestId = request.requestId().trim();
        if (!RequestIds.isSafe(requestId)) {
            throw new InvalidRequestException(
                "requestId must start with a letter or digit and use only letters, digits, '.', '_', ':' and '-' (at most 128 characters)");
        }
        String action = request.action().trim();
        String resource = request.resource().trim();
        String purpose = request.purpose().trim();
        try {
            // The resource is sent to the external system as written, so the runtime's reserved marker is refused here too.
            RemediationRules.rejectReservedMarker(resource);
        } catch (ContractRejectedException ex) {
            throw new InvalidRequestException("resource must not contain the reserved markers {{ or }}");
        }
        List<String> privateRefs = normalizeLogicalPrivateRefs(request.privateRefs());
        String host = blankToNull(request.host());
        if (host != null) {
            try {
                host = RemediationAuthorizationSigner.canonicalizeHost(host);
            } catch (IllegalArgumentException ex) {
                throw new InvalidRequestException("host is not a valid destination hostname");
            }
        }
        if (actions.findByRequestId(requestId).isPresent()) throw new ConflictException("requestId already exists; duplicate/replay rejected");

        Map<String, String> normalPayload = normalPayloadFactory.create(incident, action, resource, request.fields());
        try {
            // The rules the guard runtime applies at execution, so no action is stored that could only fail there.
            NormalPayloadCanonicalizer.validated(normalPayload);
        } catch (IllegalArgumentException ex) {
            throw new InvalidRequestException("The incident data this action asks for cannot be sent: " + ex.getMessage());
        }
        String fieldsJson = writeJson(request.fields());
        String normalPayloadJson = writeJson(normalPayload);
        String privateRefsJson = writeJson(privateRefs);
        if (fieldsJson.length() > MAX_FIELDS_JSON_LENGTH || privateRefsJson.length() > MAX_PRIVATE_REFS_JSON_LENGTH) {
            throw new InvalidRequestException("The list of requested fields is too large to be stored");
        }
        if (normalPayloadJson.length() > MAX_NORMAL_PAYLOAD_JSON_LENGTH) {
            throw new InvalidRequestException("The incident data this action asks for is too large to be stored");
        }
        try {
            ActionProposalEntity entity = actions.saveAndFlush(new ActionProposalEntity(
                UUID.randomUUID().toString(), incidentId, requestId, action, resource, purpose,
                host, fieldsJson, normalPayloadJson, privateRefsJson, Instant.now()
            ));
            audit(incidentId, "ACTION_PROPOSED", "Action " + entity.getAction() + " proposed for resource " + entity.getResource());
            traces.record(entity, "AGENT_PROPOSAL", "RECEIVED", null, null);
            return actionResponse(entity);
        } catch (DataIntegrityViolationException ex) {
            // Only the request id index means a replay; any other constraint is reported as what it is.
            if (violatesRequestIdUniqueness(ex)) throw new ConflictException("requestId already exists; duplicate/replay rejected");
            throw ex;
        }
    }

    private static boolean violatesRequestIdUniqueness(DataIntegrityViolationException ex) {
        for (Throwable cause = ex; cause != null; cause = cause.getCause() == cause ? null : cause.getCause()) {
            if (cause instanceof org.hibernate.exception.ConstraintViolationException constraint
                && constraint.getConstraintName() != null
                && constraint.getConstraintName().toLowerCase(Locale.ROOT).contains(REQUEST_ID_UNIQUE_CONSTRAINT)) {
                return true;
            }
            String message = cause.getMessage();
            if (message != null && message.toLowerCase(Locale.ROOT).contains(REQUEST_ID_UNIQUE_CONSTRAINT)) return true;
        }
        return false;
    }

    @Transactional(readOnly = true)
    public List<ActionResponse> listActions(String incidentId) {
        requireIncident(incidentId);
        return actions.findByIncidentIdOrderByCreatedAtAsc(incidentId).stream().map(this::actionResponse).toList();
    }

    @Transactional
    public DecisionResponse evaluate(String incidentId, String actionId) {
        ActionProposalEntity action = lockAction(incidentId, actionId);
        Optional<PolicyDecisionEntity> existing = decisions.findByActionProposalId(actionId);
        if (existing.isPresent()) {
            PolicyDecisionEntity persisted = existing.get();
            traces.record(action, "POLICY_DECISION_REPLAY", decisionTraceState(persisted.getDecision()), "PERSISTED_DECISION", 0L);
            return decisionResponse(persisted);
        }

        long startedAt = System.nanoTime();
        RuntimePolicyClient.RuntimeDecision runtimeDecision;
        try {
            runtimeDecision = policyRuntime.evaluate(new EvaluationRequest(
                action.getRequestId(), action.getAction(), action.getResource(), action.getPurpose(), action.getHost(),
                readList(action.getFieldsJson()), readList(action.getPrivateRefsJson())
            ));
        } catch (TrustRuntimeUnavailableException ex) {
            traces.recordFailure(action, "POLICY_EVALUATION", "UNAVAILABLE", "RUNTIME_UNAVAILABLE", elapsedMillis(startedAt));
            throw ex;
        }
        if (!action.getRequestId().equals(runtimeDecision.requestId())) {
            traces.recordFailure(action, "POLICY_EVALUATION", "FAILED", "REQUEST_ID_MISMATCH", elapsedMillis(startedAt));
            throw new IllegalStateException("Policy decision request id mismatch");
        }
        validatePolicyMetadata(runtimeDecision);

        PolicyDecisionEntity entity = decisions.save(new PolicyDecisionEntity(
            UUID.randomUUID().toString(), actionId, runtimeDecision.decision(), safe(runtimeDecision.reasonCode(), 80), safe(runtimeDecision.reason(), 800),
            writeJson(runtimeDecision.allowedFields()), writeJson(runtimeDecision.redactedFields()),
            writeJson(runtimeDecision.allowedPrivateRefs()), writeJson(runtimeDecision.redactedPrivateRefs()),
            safeNullable(runtimeDecision.policyVersion(), 64), safeNullable(runtimeDecision.policyHash(), 64),
            runtimeDecision.requiresHumanAuthorization(), Instant.now()
        ));
        action.markEvaluated();
        actions.save(action);
        String outcome = entity.getDecision().name();
        TransactionSynchronizationManager.registerSynchronization(new TransactionSynchronization() {
            @Override public void afterCommit() {
                Metrics.counter("privacy_guard.decisions", "decision", outcome).increment();
            }
        });
        String policyAudit = entity.getPolicyVersion() == null
            ? " with fail-closed policy metadata unavailable"
            : " under policy " + entity.getPolicyVersion();
        audit(
            incidentId,
            "POLICY_DECISION",
            "Policy decision " + entity.getDecision() + " with reason " + entity.getReasonCode() + policyAudit,
            runtimeDecision.activitySequence(),
            runtimeDecision.activityHash(),
            "evaluate-action"
        );
        traces.record(action, "POLICY_EVALUATION", decisionTraceState(entity.getDecision()), entity.getReasonCode(), elapsedMillis(startedAt));
        return decisionResponse(entity);
    }

    @Transactional(readOnly = true)
    public DecisionResponse getDecision(String incidentId, String actionId) {
        requireAction(incidentId, actionId);
        return decisionResponse(decisions.findByActionProposalId(actionId).orElseThrow(() -> new IncidentNotFoundException("Policy decision not found")));
    }

    @Transactional
    public RemediationAuthorizationResponse authorizeRemediation(String incidentId, String actionId, String authenticatedPrincipal) {
        final String principal;
        try {
            principal = ActionProposalEntity.canonicalizeAuthenticatedPrincipal(authenticatedPrincipal);
        } catch (IllegalArgumentException ex) {
            throw new PolicyDeniedException("Authenticated operator principal is required for human authorization");
        }
        ActionProposalEntity action = lockAction(incidentId, actionId);
        requireSupportedRemediationExecutor(action);
        String approvedHost = requireApprovedHost(action);
        Map<String, String> normalPayload = requireNormalPayload(action);
        PolicyDecisionEntity decision = decisions.findByActionProposalId(actionId).orElseThrow(() -> new ConflictException("Action must be evaluated before remediation"));
        requireExecutableDecision(action, decision, normalPayload);
        requireVersionedPolicy(decision);
        auditIntegrity.assertAppendable(incidentId);
        final boolean newlyAuthorized;
        try {
            newlyAuthorized = action.authorizeRemediation(principal, Instant.now());
        } catch (IllegalStateException ex) {
            throw new ConflictException(ex.getMessage());
        }
        if (newlyAuthorized) {
            actions.save(action);
            // The structured fields keep the request id and the policy hash; the text names what a person reads.
            audit(
                incidentId,
                "REMEDIATION_AUTHORIZED",
                "Remediation " + action.getAction() + " authorized for approved destination " + approvedHost
                    + " with trusted normal payload binding under policy " + decision.getPolicyVersion(),
                null,
                null,
                null,
                principal
            );
            traces.record(action, "HUMAN_AUTHORIZATION", "AUTHORIZED", null, null);
        }
        return new RemediationAuthorizationResponse(
            incidentId,
            actionId,
            action.getRequestId(),
            action.getStatus().name(),
            action.getRemediationAuthorizedBy(),
            action.getRemediationAuthorizedAt()
        );
    }

    public RemediationExecutionResponse executeRemediation(String incidentId, String actionId) {
        ActionProposalEntity action = requireAction(incidentId, actionId);
        requireSupportedRemediationExecutor(action);
        String approvedHost = requireApprovedHost(action);
        Map<String, String> normalPayload = requireNormalPayload(action);
        if (action.getStatus() != ProposalStatus.REMEDIATION_AUTHORIZED && action.getStatus() != ProposalStatus.REMEDIATED) {
            throw new PolicyDeniedException("Remediation must be explicitly authorized before execution");
        }
        if (action.getRemediationAuthorizedBy() == null || action.getRemediationAuthorizedAt() == null) {
            throw new PolicyDeniedException("Human authorization provenance is not bound to this action; propose and authorize a new action");
        }
        PolicyDecisionEntity decision = decisions.findByActionProposalId(actionId)
            .orElseThrow(() -> new ConflictException("A persisted policy decision is required before remediation"));
        requireExecutableDecision(action, decision, normalPayload);
        requireVersionedPolicy(decision);
        auditIntegrity.assertAppendable(incidentId);

        RemediationExecutionCoordinator.ClaimResult claim = executionCoordinator.claim(actionId, action.getRequestId());
        if (!claim.acquired()) return reconcileExisting(incidentId, action, claim.execution());

        // Between the claim and the outbound call nothing has left the application. A failure here (issuing the
        // capability, recording the trace) ends the action as FAILED instead of leaving the claim in EXECUTING.
        final List<String> fields;
        final List<String> privateRefs;
        final String capability;
        try {
            fields = readList(action.getFieldsJson());
            privateRefs = readList(action.getPrivateRefsJson());
            capability = remediationAuthorizationSigner.issue(
                incidentId, actionId, action.getRequestId(), decision.getId(), action.getAction(), action.getResource(), action.getPurpose(), approvedHost,
                fields, normalPayload, privateRefs, decision.getPolicyVersion(), decision.getPolicyHash(),
                action.getRemediationAuthorizedBy(), action.getRemediationAuthorizedAt()
            );
            traces.record(action, "PROTECTED_EGRESS", "REQUESTED", null, null);
        } catch (RuntimeException ex) {
            LOG.error("Protected execution could not be prepared; nothing was sent. action={} cause={}", action.getAction(), SafeErrorLog.describe(ex));
            return blockedBeforeSending(
                incidentId, action, EXECUTION_PREPARATION_FAILED,
                "Protected execution could not be prepared, so nothing was sent to the external system; " + FINAL_ACTION_HINT,
                null, null
            );
        }

        long startedAt = System.nanoTime();
        final RuntimeRemediationClient.RemediationResult result;
        try {
            result = remediation.execute(new RemediationRequest(
                incidentId, actionId, decision.getId(), action.getRequestId(), action.getAction(), action.getResource(), action.getPurpose(), approvedHost,
                fields, normalPayload, privateRefs, decision.getPolicyVersion(), decision.getPolicyHash()
            ), capability);
        } catch (RemediationDestinationChangedException ex) {
            return blockedBeforeSending(
                incidentId, action, "EXECUTION_DESTINATION_CHANGED",
                "Protected execution was blocked because the configured destination no longer matched the destination approved by the human operator; "
                    + FINAL_ACTION_HINT,
                startedAt, ex
            );
        } catch (RemediationRefusedException ex) {
            // The runtime refused before the outbound call: nothing was sent, so this is a failure, not an unknown outcome.
            return blockedBeforeSending(
                incidentId, action, ex.code(),
                "Protected execution was refused before anything was sent to the external system (reason " + safeCodeText(ex.code()) + "); "
                    + FINAL_ACTION_HINT,
                startedAt, ex
            );
        } catch (RemediationPolicyChangedException ex) {
            return blockedBeforeSending(
                incidentId, action, "POLICY_CHANGED_AFTER_AUTHORIZATION",
                "Protected execution was blocked because a newer policy version became active after policy " + decision.getPolicyVersion()
                    + " was approved; " + FINAL_ACTION_HINT,
                startedAt, ex
            );
        } catch (TrustRuntimeUnavailableException ex) {
            LOG.warn("Protected execution outcome is unknown. action={} cause={}", action.getAction(), SafeErrorLog.describe(ex));
            return outcomeUnknown(incidentId, action, startedAt);
        } catch (RuntimeException ex) {
            // The call had started, so whether something was sent is not known: never FAILED, never retried.
            LOG.error("Protected execution failed unexpectedly after it started. action={} cause={}", action.getAction(), SafeErrorLog.describe(ex));
            return outcomeUnknown(incidentId, action, startedAt);
        }

        if (!action.getRequestId().equals(result.requestId())) {
            RemediationExecutionEntity state = executionCoordinator.markUnverified(actionId, "REQUEST_ID_MISMATCH");
            audit(
                incidentId,
                "REMEDIATION_UNVERIFIED",
                "Execution acknowledgement request id did not match; no automatic retry will occur",
                result.activitySequence(),
                result.activityHash(),
                "execute-remediation"
            );
            traces.record(action, "EXTERNAL_ACCEPTANCE", "FAILED", "REQUEST_ID_MISMATCH", elapsedMillis(startedAt));
            return remediationResponse(incidentId, actionId, state);
        }
        RemediationExecutionEntity pending = executionCoordinator.markPendingVerification(actionId, result.httpCode(), safeNullable(result.operationId(), 200));
        audit(
            incidentId,
            "REMEDIATION_ACCEPTED",
            "External request accepted for approved destination " + approvedHost + " under policy " + decision.getPolicyVersion()
                + "; normal payload was minimized to the policy-allowed subset and independent verification is required before completion",
            result.activitySequence(),
            result.activityHash(),
            "execute-remediation"
        );
        traces.record(action, "EXTERNAL_ACCEPTANCE", "ACCEPTED", "HTTP_" + result.httpCode(), elapsedMillis(startedAt));
        return verifyPersistedRemediation(incidentId, action, pending);
    }

    /**
     * Ends the execution as FAILED: decided before the outbound call, so nothing reached the external system. A refusal
     * made by the guard runtime is tied to the runtime activity entry that recorded it; one decided here is local only.
     */
    private RemediationExecutionResponse blockedBeforeSending(
        String incidentId, ActionProposalEntity action, String failureCode, String auditMessage, Long startedAt, RemediationBlockedException refusal
    ) {
        RemediationExecutionEntity state = executionCoordinator.markFailed(action.getId(), failureCode);
        Long activitySequence = refusal == null ? null : refusal.activitySequence();
        String activityHash = refusal == null ? null : refusal.activityHash();
        boolean recordedByRuntime = activitySequence != null && activityHash != null;
        audit(incidentId, "REMEDIATION_BLOCKED", auditMessage, activitySequence, activityHash, recordedByRuntime ? "execute-remediation" : null);
        traces.record(action, "PROTECTED_EGRESS", "DENIED", state.getFailureCode(), startedAt == null ? null : elapsedMillis(startedAt));
        return remediationResponse(incidentId, action.getId(), state);
    }

    private RemediationExecutionResponse outcomeUnknown(String incidentId, ActionProposalEntity action, long startedAt) {
        RemediationExecutionEntity state = executionCoordinator.markUnverified(action.getId(), "EXECUTION_RESULT_UNKNOWN");
        audit(
            incidentId,
            "REMEDIATION_UNVERIFIED",
            "Execution outcome is ambiguous or policy binding could not be confirmed; automatic re-execution is blocked",
            null,
            null,
            "execute-remediation"
        );
        traces.record(action, "EXTERNAL_ACCEPTANCE", "UNAVAILABLE", "EXECUTION_RESULT_UNKNOWN", elapsedMillis(startedAt));
        return remediationResponse(incidentId, action.getId(), state);
    }

    public RemediationExecutionResponse verifyRemediation(String incidentId, String actionId) {
        ActionProposalEntity action = requireAction(incidentId, actionId);
        requireSupportedRemediationExecutor(action);
        auditIntegrity.assertAppendable(incidentId);
        RemediationExecutionEntity execution = executionCoordinator.find(actionId)
            .orElseThrow(() -> new ConflictException("Remediation has not been started"));
        return reconcileExisting(incidentId, action, execution);
    }

    private RemediationExecutionResponse reconcileExisting(String incidentId, ActionProposalEntity action, RemediationExecutionEntity execution) {
        if (execution.getStatus() == RemediationStatus.COMPLETED || execution.getStatus() == RemediationStatus.FAILED) {
            return remediationResponse(incidentId, action.getId(), execution);
        }
        if (execution.getStatus() == RemediationStatus.EXECUTING && execution.getOperationId() == null) {
            RemediationExecutionEntity state = executionCoordinator.markUnverified(action.getId(), "RECOVERY_EXECUTION_OUTCOME_UNKNOWN");
            if (state.getStatus() == RemediationStatus.EXECUTING) {
                return remediationResponse(incidentId, action.getId(), state);
            }
            LOG.warn("Recovered a stale execution claim without a verifiable operation id. action={}", action.getAction());
            audit(incidentId, "REMEDIATION_UNVERIFIED", "Recovered a stale execution claim without a verifiable operation id; no automatic retry will occur");
            traces.record(action, "EXTERNAL_VERIFICATION", "FAILED", "RECOVERY_EXECUTION_OUTCOME_UNKNOWN", null);
            return remediationResponse(incidentId, action.getId(), state);
        }
        return verifyPersistedRemediation(incidentId, action, execution);
    }

    private RemediationExecutionResponse verifyPersistedRemediation(String incidentId, ActionProposalEntity action, RemediationExecutionEntity execution) {
        requireSupportedRemediationExecutor(action);
        if (execution.getOperationId() == null || execution.getOperationId().isBlank()) {
            RemediationExecutionEntity state = executionCoordinator.markUnverified(action.getId(), "MISSING_OPERATION_ID");
            audit(incidentId, "REMEDIATION_UNVERIFIED", "External acknowledgement did not provide an operation id for independent verification");
            traces.record(action, "EXTERNAL_VERIFICATION", "FAILED", "MISSING_OPERATION_ID", null);
            return remediationResponse(incidentId, action.getId(), state);
        }

        executionCoordinator.markVerificationAttempt(action.getId());
        long startedAt = System.nanoTime();
        String expectedState = expectedStateForAction(action.getAction());
        try {
            var verification = NOTIFY_SECURITY_ACTION.equals(action.getAction())
                ? remediation.verifyDelivery(execution.getRequestId(), execution.getOperationId())
                : remediation.verify(execution.getRequestId(), execution.getOperationId());
            if (!execution.getRequestId().equals(verification.requestId())) {
                RemediationExecutionEntity state = executionCoordinator.markUnverified(action.getId(), "VERIFICATION_REQUEST_ID_MISMATCH");
                audit(
                    incidentId,
                    "REMEDIATION_UNVERIFIED",
                    "Verification response request id did not match; completion remains unverified",
                    verification.activitySequence(),
                    verification.activityHash(),
                    "verify-remediation"
                );
                traces.record(action, "EXTERNAL_VERIFICATION", "FAILED", "VERIFICATION_REQUEST_ID_MISMATCH", elapsedMillis(startedAt));
                return remediationResponse(incidentId, action.getId(), state);
            }
            boolean privateResolutionVerified = !NOTIFY_SECURITY_ACTION.equals(action.getAction()) || Boolean.TRUE.equals(verification.recipientResolved());
            if ("VERIFIED".equals(verification.status()) && expectedState.equals(verification.observedState()) && privateResolutionVerified) {
                RemediationExecutionEntity completed = executionCoordinator.markCompleted(action.getId());
                action.markRemediated();
                actions.save(action);
                audit(
                    incidentId,
                    "REMEDIATION_VERIFIED",
                    "Independent read-back confirmed expected external state " + expectedState
                        + (NOTIFY_SECURITY_ACTION.equals(action.getAction()) ? " and confirmed private recipient resolution without returning the recipient value" : ""),
                    verification.activitySequence(),
                    verification.activityHash(),
                    "verify-remediation"
                );
                traces.record(action, "EXTERNAL_VERIFICATION", "VERIFIED", null, elapsedMillis(startedAt));
                return remediationResponse(incidentId, action.getId(), completed);
            }
            RemediationExecutionEntity state = executionCoordinator.markUnverified(action.getId(), "EXTERNAL_STATE_NOT_VERIFIED");
            audit(
                incidentId,
                "REMEDIATION_UNVERIFIED",
                "Independent read-back did not confirm the expected external state",
                verification.activitySequence(),
                verification.activityHash(),
                "verify-remediation"
            );
            traces.record(action, "EXTERNAL_VERIFICATION", "FAILED", "EXTERNAL_STATE_NOT_VERIFIED", elapsedMillis(startedAt));
            return remediationResponse(incidentId, action.getId(), state);
        } catch (TrustRuntimeUnavailableException ex) {
            LOG.warn("Independent verification is unavailable. action={} cause={}", action.getAction(), SafeErrorLog.describe(ex));
            RemediationExecutionEntity state = executionCoordinator.markUnverified(action.getId(), "VERIFICATION_UNAVAILABLE");
            audit(
                incidentId,
                "REMEDIATION_UNVERIFIED",
                "External verification is unavailable; no automatic re-execution will occur",
                null,
                null,
                "verify-remediation"
            );
            traces.record(action, "EXTERNAL_VERIFICATION", "UNAVAILABLE", "VERIFICATION_UNAVAILABLE", elapsedMillis(startedAt));
            return remediationResponse(incidentId, action.getId(), state);
        }
    }

    @Transactional(readOnly = true)
    public List<AuditResponse> history(String incidentId) {
        requireIncident(incidentId);
        return auditIntegrity.verify(incidentId).events().stream()
            .map(event -> new AuditResponse(event.getId(), event.getIncidentId(), event.getType(), event.getMessage(), event.getCreatedAt())).toList();
    }

    @Transactional(readOnly = true)
    public List<ExecutionTraceResponse> executionTrace(String incidentId, String actionId) {
        requireAction(incidentId, actionId);
        return traces.timeline(incidentId, actionId);
    }

    private IncidentEntity requireIncident(String id) {
        return incidents.findByIdAndExpiresAtAfter(id, Instant.now()).orElseThrow(() -> new IncidentNotFoundException("Incident not found"));
    }

    private ActionProposalEntity lockAction(String incidentId, String actionId) {
        requireIncident(incidentId);
        return actions.findByIdForExecutionClaim(actionId)
            .filter(action -> incidentId.equals(action.getIncidentId()))
            .orElseThrow(() -> new IncidentNotFoundException("Action proposal not found for incident"));
    }

    private ActionProposalEntity requireAction(String incidentId, String id) {
        requireIncident(incidentId);
        ActionProposalEntity action = actions.findById(id).orElseThrow(() -> new IncidentNotFoundException("Action proposal not found"));
        if (!action.getIncidentId().equals(incidentId)) throw new IncidentNotFoundException("Action proposal not found for incident");
        return action;
    }

    private void requireSupportedRemediationExecutor(ActionProposalEntity action) {
        if (!RemediationRules.isExecutableAction(action.getAction())) {
            throw new PolicyDeniedException("Protected remediation is not implemented for this action");
        }
    }

    private static String expectedStateForAction(String action) {
        return switch (action) {
            case REVOKE_CREDENTIAL_ACTION -> "REVOKED";
            case NOTIFY_SECURITY_ACTION -> "DELIVERED";
            default -> throw new PolicyDeniedException("Protected remediation verification is not implemented for this action");
        };
    }

    private static Set<String> requiredFieldsForAction(String action) {
        return RemediationRules.isExecutableAction(action) ? Set.copyOf(RemediationRules.requiredNormalFields(action)) : Set.of();
    }

    private String requireApprovedHost(ActionProposalEntity action) {
        try {
            return RemediationAuthorizationSigner.canonicalizeHost(action.getHost());
        } catch (IllegalArgumentException ex) {
            throw new PolicyDeniedException("Protected remediation requires a valid approved destination; propose a new action with one");
        }
    }

    private Map<String, String> requireNormalPayload(ActionProposalEntity action) {
        if (action.getNormalPayloadJson() == null || action.getNormalPayloadJson().isBlank()) {
            throw new ConflictException("This action predates trusted normal payload binding and cannot authorize remediation; propose a new action");
        }
        Map<String, String> payload = readMap(action.getNormalPayloadJson());
        if (payload.isEmpty()) throw new PolicyDeniedException("Protected remediation requires a trusted normal payload");
        Set<String> requested = Set.copyOf(readList(action.getFieldsJson()).stream().map(TrustedNormalPayloadFactory::normalizeKey).toList());
        if (!requested.containsAll(payload.keySet())) {
            throw new ConflictException("Stored normal payload is inconsistent with the requested field set");
        }
        try {
            // Same rules the guard runtime applies, checked before anything is authorized or claimed.
            NormalPayloadCanonicalizer.sha256(payload);
        } catch (IllegalArgumentException ex) {
            throw new PolicyDeniedException("Trusted normal payload cannot be bound to an authorization; propose a new action");
        }
        return payload;
    }

    private void requireExecutableDecision(ActionProposalEntity action, PolicyDecisionEntity decision, Map<String, String> normalPayload) {
        if (decision.getDecision() == DecisionType.DENY) {
            throw new PolicyDeniedException("Remediation cannot execute after a DENY policy decision");
        }
        Set<String> required = requiredFieldsForAction(action.getAction());
        Set<String> allowed = Set.copyOf(readList(decision.getAllowedFieldsJson()));
        if (!allowed.containsAll(required)) {
            throw new PolicyDeniedException("Protected remediation no longer has all required normal fields after policy minimization");
        }
        if (!normalPayload.keySet().containsAll(required)) {
            throw new PolicyDeniedException("Trusted normal payload is missing required remediation values");
        }

        List<String> privateRefs = readList(action.getPrivateRefsJson());
        if (REVOKE_CREDENTIAL_ACTION.equals(action.getAction())) {
            if (!"incident-remediation".equals(action.getPurpose()) || !privateRefs.isEmpty()) {
                throw new PolicyDeniedException("Credential revocation no longer matches its closed protected-execution contract");
            }
            return;
        }
        if (!"incident-notification".equals(action.getPurpose()) || privateRefs.size() != 1 || !VERIFIED_EMAIL_REF.equals(privateRefs.get(0))) {
            throw new PolicyDeniedException("Security notification requires exactly the logical private reference verified_email");
        }
        List<String> allowedPrivateRefs = readList(decision.getAllowedPrivateRefsJson());
        if (!allowedPrivateRefs.contains(VERIFIED_EMAIL_REF)) {
            throw new PolicyDeniedException("Security notification requires verified_email to remain policy-allowed for protected execution");
        }
    }

    /** The references as they are stored and later compared: trimmed and lower case, so what was validated is what is kept. */
    private static List<String> normalizeLogicalPrivateRefs(List<String> refs) {
        if (refs == null) return List.of();
        List<String> normalized = new java.util.ArrayList<>(refs.size());
        for (String ref : refs) {
            String value = ref == null ? "" : ref.trim().toLowerCase(Locale.ROOT);
            if (!VERIFIED_EMAIL_REF.equals(value)) {
                throw new InvalidRequestException(
                    "Only the logical private reference verified_email is supported; plaintext and profile placeholder strings are not accepted");
            }
            normalized.add(value);
        }
        return List.copyOf(normalized);
    }

    private void validatePolicyMetadata(RuntimePolicyClient.RuntimeDecision decision) {
        boolean failClosedWithoutPolicy = decision.decision() == DecisionType.DENY
            && ("POLICY_UNAVAILABLE".equals(decision.reasonCode()) || "POLICY_INVALID".equals(decision.reasonCode()));
        if (decision.policyVersion() == null || decision.policyHash() == null) {
            if (!failClosedWithoutPolicy) throw new IllegalStateException("Guard runtime decision omitted required versioned policy metadata");
            return;
        }
        if (decision.policyVersion().isBlank() || decision.policyVersion().length() > 64 || !decision.policyHash().matches("[a-f0-9]{64}") || decision.requiresHumanAuthorization() == null) {
            throw new IllegalStateException("Guard runtime decision returned invalid versioned policy metadata");
        }
    }

    private void requireVersionedPolicy(PolicyDecisionEntity decision) {
        if (decision.getPolicyVersion() == null || decision.getPolicyVersion().isBlank()
            || decision.getPolicyHash() == null || !decision.getPolicyHash().matches("[a-f0-9]{64}")) {
            throw new ConflictException("This decision predates versioned policy metadata and cannot authorize remediation; propose a new action");
        }
    }

    private void audit(String incidentId, String type, String message) {
        audit(incidentId, type, message, null, null, null);
    }

    private void audit(String incidentId, String type, String message, Long runtimeSequence, String runtimeHash, String runtimeFunction) {
        audit(incidentId, type, message, runtimeSequence, runtimeHash, runtimeFunction, CurrentOperator.principalOrNull());
    }

    /** Every event names the signed-in operator who caused it, when there is one; a machine call records none. */
    private void audit(
        String incidentId, String type, String message, Long runtimeSequence, String runtimeHash, String runtimeFunction, String operatorPrincipal
    ) {
        Long networkSequence = runtimeSequence != null && runtimeSequence >= 0 ? runtimeSequence : null;
        String function = safeNullable(runtimeFunction, 120);
        String hash = networkSequence == null ? null : safeNullable(runtimeHash, 128);
        auditIntegrity.append(
            incidentId,
            type,
            minimizer.auditMessageWithOperator(message, operatorPrincipal),
            networkSequence,
            hash,
            function
        );
    }

    private static String safeCodeText(String code) {
        return code == null ? "UNKNOWN" : code.toUpperCase(Locale.ROOT).replaceAll("[^A-Z0-9_-]", "_");
    }

    private IncidentResponse incidentResponse(IncidentEntity entity) {
        return new IncidentResponse(
            entity.getId(), entity.getTitle(), entity.getSeverity(), entity.getSummary(), entity.getSource(), entity.getStatus(),
            entity.getCreatedAt(), entity.getExpiresAt(), "ACTIVE"
        );
    }

    private ActionResponse actionResponse(ActionProposalEntity entity) {
        Map<String, String> normalPayload = entity.getNormalPayloadJson() == null || entity.getNormalPayloadJson().isBlank()
            ? Map.of()
            : readMap(entity.getNormalPayloadJson());
        return new ActionResponse(
            entity.getId(), entity.getIncidentId(), entity.getRequestId(), entity.getAction(), entity.getResource(), entity.getPurpose(), entity.getHost(),
            readList(entity.getFieldsJson()), normalPayload, readList(entity.getPrivateRefsJson()), entity.getStatus(), entity.getCreatedAt(),
            entity.getRemediationAuthorizedBy(), entity.getRemediationAuthorizedAt()
        );
    }

    private DecisionResponse decisionResponse(PolicyDecisionEntity entity) {
        return new DecisionResponse(
            entity.getId(), entity.getActionProposalId(), entity.getDecision(), entity.getReasonCode(), entity.getReason(),
            readList(entity.getAllowedFieldsJson()), readList(entity.getRedactedFieldsJson()),
            readList(entity.getAllowedPrivateRefsJson()), readList(entity.getRedactedPrivateRefsJson()),
            entity.getPolicyVersion(), entity.getPolicyHash(), entity.getRequiresHumanAuthorization(), entity.getEvaluatedAt()
        );
    }

    private RemediationExecutionResponse remediationResponse(String incidentId, String actionId, RemediationExecutionEntity entity) {
        return new RemediationExecutionResponse(
            incidentId, actionId, entity.getRequestId(), entity.getStatus().name(), entity.getHttpCode(), entity.getOperationId(),
            entity.getVerificationAttempts(), entity.getFailureCode(), entity.getStartedAt(), entity.getCompletedAt()
        );
    }

    private String writeJson(Object value) {
        try { return mapper.writeValueAsString(value == null ? List.of() : value); }
        catch (JsonProcessingException ex) { throw new IllegalArgumentException("Unable to encode request metadata", ex); }
    }

    private List<String> readList(String json) {
        try { return mapper.readValue(json, new TypeReference<List<String>>() {}); }
        catch (JsonProcessingException ex) { throw new IllegalStateException("Stored metadata is invalid", ex); }
    }

    private Map<String, String> readMap(String json) {
        try { return mapper.readValue(json, new TypeReference<Map<String, String>>() {}); }
        catch (JsonProcessingException ex) { throw new IllegalStateException("Stored normal payload is invalid", ex); }
    }

    private static String decisionTraceState(DecisionType decision) {
        return switch (decision) {
            case ALLOW -> "ACCEPTED";
            case REDACT -> "REDACTED";
            case DENY -> "DENIED";
        };
    }

    private static long elapsedMillis(long startedAt) {
        return TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - startedAt);
    }

    private static String blankToNull(String value) { return value == null || value.isBlank() ? null : value.trim(); }
    private static String safe(String value, int max) {
        String result = value == null ? "" : value.replaceAll("(?i)(api[_-]?key|password|private[_-]?key|token)\\s*[:=]\\s*\\S+", "$1=[REDACTED]");
        return result.substring(0, Math.min(result.length(), max));
    }
    private static String safeNullable(String value, int max) { return value == null ? null : safe(value, max); }
}
