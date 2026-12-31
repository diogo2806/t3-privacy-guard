package br.com.privacyguard.service;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.reset;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import br.com.privacyguard.api.ApiModels.CreateActionRequest;
import br.com.privacyguard.api.ApiModels.CreateIncidentRequest;
import br.com.privacyguard.domain.DecisionType;
import br.com.privacyguard.domain.Severity;
import br.com.privacyguard.integration.RemediationPolicyChangedException;
import br.com.privacyguard.integration.RemediationRefusedException;
import br.com.privacyguard.integration.RuntimePolicyClient;
import br.com.privacyguard.integration.RuntimePolicyClient.RuntimeDecision;
import br.com.privacyguard.integration.RuntimeRemediationClient;
import br.com.privacyguard.integration.RuntimeRemediationClient.RemediationRequest;
import br.com.privacyguard.integration.RuntimeRemediationClient.RemediationResult;
import br.com.privacyguard.integration.RuntimeRemediationClient.VerificationResult;
import br.com.privacyguard.integration.TrustRuntimeUnavailableException;
import br.com.privacyguard.persistence.ActionProposalRepository;
import br.com.privacyguard.persistence.AuditEventRepository;
import br.com.privacyguard.persistence.IncidentRepository;
import br.com.privacyguard.persistence.PolicyDecisionRepository;
import br.com.privacyguard.persistence.RemediationExecutionRepository;
import br.com.privacyguard.audit.AuditIntegrityService;
import br.com.privacyguard.audit.AuditIntegrityState;
import br.com.privacyguard.domain.InvalidRequestException;
import br.com.privacyguard.privacy.IncidentDataMinimizer;
import io.micrometer.core.instrument.Metrics;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.test.context.bean.override.mockito.MockitoBean;

@SpringBootTest
class IncidentServiceTest {
    private static final String POLICY_VERSION = "2026-09-12.1";
    private static final String POLICY_HASH = "a".repeat(64);
    private static final String OPERATOR = "ops-reviewer";

    @Autowired IncidentService service;
    @Autowired IncidentRepository incidents;
    @Autowired ActionProposalRepository actions;
    @Autowired PolicyDecisionRepository decisions;
    @Autowired AuditEventRepository audits;
    @Autowired RemediationExecutionRepository remediations;
    @Autowired JdbcTemplate jdbc;
    @Autowired AuditIntegrityService auditIntegrity;
    @MockitoBean RuntimePolicyClient policyRuntime;
    @MockitoBean RuntimeRemediationClient remediation;

    @BeforeEach
    void clear() {
        remediations.deleteAll(); audits.deleteAll(); decisions.deleteAll(); actions.deleteAll(); incidents.deleteAll();
        reset(policyRuntime, remediation);
        when(remediation.requireExecutorDid()).thenReturn("agent:protected-executor-test");
    }

    @Test void rejectsDuplicateRequestIdAsReplay() {
        var incident = createIncident("Leak"); var input = safeAction("req-1"); service.addAction(incident.id(), input);
        assertThatThrownBy(() -> service.addAction(incident.id(), input)).isInstanceOf(ConflictException.class);
    }

    @Test void rejectsRawPlaceholderOrUnknownPrivateReferenceBeforePersistence() {
        var incident = createIncident("Private data");
        assertThatThrownBy(() -> service.addAction(incident.id(), new CreateActionRequest(
            "raw-1", "notify-security", "incident:test", "incident-notification", "security.example",
            List.of("incident_id"), List.of("{{profile.verified_contacts.email.value}}")
        ))).isInstanceOf(InvalidRequestException.class);
        assertThat(actions.count()).isZero();
    }

    @Test void canonicalizesApprovedDestinationBeforePersistence() {
        var incident = createIncident("Destination binding");
        var action = service.addAction(incident.id(), new CreateActionRequest(
            "host-canonical", "revoke-credential", "credential:test", "incident-remediation", "Security.EXAMPLE",
            List.of("incident_id", "credential_id", "reason"), List.of()
        ));
        assertThat(action.host()).isEqualTo("security.example");
        assertThat(actions.findById(action.id()).orElseThrow().getHost()).isEqualTo("security.example");
    }

    @Test void rejectsUrlInsteadOfHostnameBeforePersistence() {
        var incident = createIncident("Destination validation");
        assertThatThrownBy(() -> service.addAction(incident.id(), new CreateActionRequest(
            "host-url", "revoke-credential", "credential:test", "incident-remediation", "https://security.example/post",
            List.of("incident_id", "credential_id", "reason"), List.of()
        ))).isInstanceOf(InvalidRequestException.class).hasMessageContaining("host");
        assertThat(actions.count()).isZero();
    }

    @Test void persistsOnlyLogicalPrivateReferenceAndPropagatesPolicyResult() {
        var incident = createIncident("Private data");
        var action = service.addAction(incident.id(), notifyAction("private-1"));
        when(policyRuntime.evaluate(any())).thenReturn(notifyDecision("private-1"));
        var decision = service.evaluate(incident.id(), action.id());
        assertThat(service.listActions(incident.id()).get(0).privateRefs()).containsExactly("verified_email");
        assertThat(decision.allowedPrivateRefs()).containsExactly("verified_email");
        assertThat(decision.policyVersion()).isEqualTo(POLICY_VERSION);
        assertThat(decision.policyHash()).isEqualTo(POLICY_HASH);
    }

    @Test void denyCannotAuthorizeRemediation() {
        var incident = createIncident("Attack"); var action = service.addAction(incident.id(), safeAction("req-2"));
        when(policyRuntime.evaluate(any())).thenReturn(decision("req-2", DecisionType.DENY, "HOST_NOT_ALLOWED", List.of(), List.of()));
        service.evaluate(incident.id(), action.id());
        assertThatThrownBy(() -> service.authorizeRemediation(incident.id(), action.id(), OPERATOR)).isInstanceOf(PolicyDeniedException.class);
    }

    @Test void authorizationPersistsAuthenticatedPrincipalAndRetryKeepsOriginalTimestamp() {
        var incident = createIncident("Approval provenance");
        var action = service.addAction(incident.id(), safeAction("req-provenance"));
        allow("req-provenance");
        service.evaluate(incident.id(), action.id());

        var first = service.authorizeRemediation(incident.id(), action.id(), "  ops-reviewer  ");
        var persisted = actions.findById(action.id()).orElseThrow();
        var firstTimestamp = persisted.getRemediationAuthorizedAt();
        var second = service.authorizeRemediation(incident.id(), action.id(), OPERATOR);

        assertThat(first.authorizedBy()).isEqualTo(OPERATOR);
        assertThat(first.authorizedAt()).isNotNull();
        assertThat(second.authorizedBy()).isEqualTo(OPERATOR);
        assertThat(second.authorizedAt()).isEqualTo(firstTimestamp);
        assertThat(actions.findById(action.id()).orElseThrow().getRemediationAuthorizedAt()).isEqualTo(firstTimestamp);
        assertThat(audits.findAll()).filteredOn(event -> "REMEDIATION_AUTHORIZED".equals(event.getType())).hasSize(1);
        assertThat(audits.findAll()).anyMatch(event -> "REMEDIATION_AUTHORIZED".equals(event.getType())
            && event.getMessage().endsWith("(operator " + OPERATOR + ")"));
    }

    @Test void anOperatorWhoseLoginIsAnEmailAddressStaysNamedInTheAuthorizationAndExecutionEvents() {
        String ssoPrincipal = "alice.reviewer@corp.example";
        var incident = createIncident("Single sign-on approval");
        var action = service.addAction(incident.id(), safeAction("req-sso-principal"));
        allow("req-sso-principal");
        service.evaluate(incident.id(), action.id());
        service.authorizeRemediation(incident.id(), action.id(), ssoPrincipal);
        when(remediation.execute(any(), anyString())).thenReturn(remediation("req-sso-principal", 202, "op-sso"));
        when(remediation.verify("req-sso-principal", "op-sso")).thenReturn(new VerificationResult("req-sso-principal", "VERIFIED", "REVOKED"));

        signInAs("bob.executor@corp.example", "ROLE_EXECUTOR");
        try {
            service.executeRemediation(incident.id(), action.id());
        } finally {
            SecurityContextHolder.clearContext();
        }

        var events = audits.findByIncidentIdOrderByCreatedAtAscIdAsc(incident.id());
        assertThat(events).filteredOn(event -> "REMEDIATION_AUTHORIZED".equals(event.getType())).singleElement()
            .satisfies(event -> assertThat(event.getMessage()).startsWith("Remediation revoke-credential authorized").endsWith("(operator " + ssoPrincipal + ")"));
        assertThat(events).filteredOn(event -> "REMEDIATION_EXECUTION_STARTED".equals(event.getType())).singleElement()
            .satisfies(event -> assertThat(event.getMessage()).isEqualTo("Protected execution of revoke-credential started (operator bob.executor@corp.example)"));
        assertThat(events).noneMatch(event -> event.getMessage().contains("Sensitive details were omitted"));
        assertThat(remediations.findByActionProposalId(action.id()).orElseThrow().getExecutionPrincipal()).isEqualTo("bob.executor@corp.example");
    }

    @Test void eventsNameTheSignedInOperatorAndAMachineCallNamesNone() {
        signInAs("ana.analyst@corp.example", "ROLE_ANALYST");
        final String incidentId;
        try {
            var incident = createIncident("Operator provenance");
            incidentId = incident.id();
            var action = service.addAction(incidentId, safeAction("req-actor"));
            allow("req-actor");
            service.evaluate(incidentId, action.id());
        } finally {
            SecurityContextHolder.clearContext();
        }
        assertThat(audits.findByIncidentIdOrderByCreatedAtAscIdAsc(incidentId))
            .extracting(event -> event.getType() + "|" + event.getMessage())
            .containsExactly(
                "INCIDENT_CREATED|Incident created with severity CRITICAL (operator ana.analyst@corp.example)",
                "ACTION_PROPOSED|Action revoke-credential proposed for resource credential:test (operator ana.analyst@corp.example)",
                "POLICY_DECISION|Policy decision ALLOW with reason POLICY_ALLOW under policy " + POLICY_VERSION + " (operator ana.analyst@corp.example)"
            );

        signInAs("siem-integration", "SCOPE_incident:intake");
        final String machineIncidentId;
        try {
            machineIncidentId = createIncident("Machine provenance").id();
        } finally {
            SecurityContextHolder.clearContext();
        }
        assertThat(audits.findByIncidentIdOrderByCreatedAtAscIdAsc(machineIncidentId)).singleElement()
            .satisfies(event -> assertThat(event.getMessage()).isEqualTo("Incident created with severity CRITICAL"));
    }

    @Test void auditTextCarriesNoMachineGeneratedIdAndNoFullHash() {
        var context = authorizedAction("req-readable-audit");
        when(remediation.execute(any(), anyString())).thenReturn(remediation("req-readable-audit", 202, "op-readable"));
        when(remediation.verify("req-readable-audit", "op-readable")).thenReturn(new VerificationResult("req-readable-audit", "VERIFIED", "REVOKED"));
        service.executeRemediation(context.incidentId(), context.actionId());

        assertThat(audits.findByIncidentIdOrderByCreatedAtAscIdAsc(context.incidentId())).isNotEmpty().allSatisfy(event ->
            assertThat(event.getMessage())
                .doesNotContain("req-readable-audit").doesNotContain(POLICY_HASH)
                .doesNotContain(context.incidentId()).doesNotContain(context.actionId())
                .doesNotContainPattern("[a-f0-9]{32,}")
                .doesNotContainPattern("[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"));
        // The chain is computed over what was stored, so the shorter texts verify like any other event.
        assertThat(auditIntegrity.verify(context.incidentId()).state()).isEqualTo(AuditIntegrityState.VERIFIED);
    }

    @Test void thePayloadIsBuiltFromTheStoredIncidentAndFieldsWithoutASourceAreLeftOut() {
        var incident = service.createIncident(new CreateIncidentRequest(
            "Leaked deploy credential", Severity.HIGH, "Credential cred-42 found in a public paste", "siem"));
        var action = service.addAction(incident.id(), new CreateActionRequest(
            "req-real-payload", "revoke-credential", "credential:cred-42", "incident-remediation", "security.example",
            List.of("incident_id", "credential_id", "reason", "employee_department"), List.of()));

        assertThat(action.normalPayload()).containsOnly(
            Map.entry("incident_id", incident.id()), Map.entry("credential_id", "cred-42"), Map.entry("reason", "Leaked deploy credential"));
        assertThat(action.fields()).contains("employee_department");
    }

    @Test void anActionThatCouldNeverExecuteIsRefusedWhenItIsCreated() {
        var incident = createIncident("Creation rules");
        List<CreateActionRequest> refused = List.of(
            // revoke-credential asks for credential_id but the resource does not name a credential
            new CreateActionRequest("bad-resource", "revoke-credential", "production-security-api", "incident-remediation", "security.example",
                List.of("incident_id", "credential_id", "reason"), List.of()),
            // the reserved marker would be refused by the runtime at execution
            new CreateActionRequest("bad-marker", "revoke-credential", "credential:{{profile.email}}", "incident-remediation", "security.example",
                List.of("incident_id", "credential_id", "reason"), List.of()),
            // a request id the Idempotency-Key header and the security endpoint do not accept
            new CreateActionRequest("bad id with spaces", "revoke-credential", "credential:test", "incident-remediation", "security.example",
                List.of("incident_id", "credential_id", "reason"), List.of()),
            new CreateActionRequest("requisição-1", "revoke-credential", "credential:test", "incident-remediation", "security.example",
                List.of("incident_id", "credential_id", "reason"), List.of())
        );
        for (CreateActionRequest input : refused) {
            assertThatThrownBy(() -> service.addAction(incident.id(), input)).as(input.requestId()).isInstanceOf(InvalidRequestException.class);
        }
        assertThat(actions.count()).isZero();
        assertThat(audits.findByIncidentIdOrderByCreatedAtAscIdAsc(incident.id())).extracting(event -> event.getType()).containsExactly("INCIDENT_CREATED");
    }

    @Test void incidentTextTheRuntimeWouldRefuseStopsTheActionNotTheIncident() {
        var incident = service.createIncident(new CreateIncidentRequest(
            "Template marker in report", Severity.LOW, "Alert text was {{ unrendered }} in the report", "siem"));

        assertThatThrownBy(() -> service.addAction(incident.id(), notifyAction("req-marker-summary")))
            .isInstanceOf(InvalidRequestException.class).hasMessageContaining("reserved placeholder marker");
        // The same incident can still carry an action that does not send that text.
        assertThat(service.addAction(incident.id(), new CreateActionRequest(
            "req-marker-free", "notify-security", "incident:test", "incident-notification", "security.example",
            List.of("incident_id", "severity"), List.of("verified_email"))).normalPayload()).containsOnlyKeys("incident_id", "severity");
    }

    @Test void theLongestIncidentTextIsStoredWholeAndFitsThePayload() {
        String title = "T".repeat(IncidentDataMinimizer.MAX_TITLE_LENGTH);
        String summary = "é".repeat(IncidentDataMinimizer.MAX_SUMMARY_LENGTH);
        String source = "s".repeat(IncidentDataMinimizer.MAX_SOURCE_LENGTH);
        var incident = service.createIncident(new CreateIncidentRequest(title, Severity.MEDIUM, summary, source));
        assertThat(incident.title()).isEqualTo(title);
        assertThat(incident.summary()).isEqualTo(summary);
        assertThat(incident.source()).isEqualTo(source);

        var action = service.addAction(incident.id(), new CreateActionRequest(
            "req-longest", "notify-security", "incident:test", "incident-notification", "security.example",
            List.of("incident_id", "severity", "summary", "reason", "source"), List.of("verified_email")));
        assertThat(action.normalPayload()).containsEntry("summary", summary).containsEntry("reason", title).containsEntry("source", source);

        assertThatThrownBy(() -> service.createIncident(new CreateIncidentRequest(title + "T", Severity.MEDIUM, "ok", "ok")))
            .isInstanceOf(InvalidRequestException.class).hasMessageContaining("title");
        assertThatThrownBy(() -> service.createIncident(new CreateIncidentRequest("ok", Severity.MEDIUM, summary + "é", "ok")))
            .isInstanceOf(InvalidRequestException.class).hasMessageContaining("summary");
        assertThatThrownBy(() -> service.createIncident(new CreateIncidentRequest("ok", Severity.MEDIUM, "ok", source + "s")))
            .isInstanceOf(InvalidRequestException.class).hasMessageContaining("source");
    }

    @Test void thePrivateReferenceIsStoredInItsNormalizedForm() {
        var incident = createIncident("Reference normalization");
        var action = service.addAction(incident.id(), new CreateActionRequest(
            "req-ref-normalized", "notify-security", "incident:test", "incident-notification", "security.example",
            List.of("incident_id", "severity", "summary"), List.of("  Verified_Email ")));

        assertThat(action.privateRefs()).containsExactly("verified_email");
        assertThat(actions.findById(action.id()).orElseThrow().getPrivateRefsJson()).isEqualTo("[\"verified_email\"]");
    }

    @Test void aFailureBetweenTheClaimAndTheOutboundCallEndsTheActionAsFailedNotStuckInExecuting() {
        var context = authorizedAction("req-prepare-fails");
        // The capability cannot be issued: the executor identity is unavailable after the claim.
        when(remediation.requireExecutorDid()).thenThrow(new TrustRuntimeUnavailableException("executor identity unavailable"));

        var first = service.executeRemediation(context.incidentId(), context.actionId());
        var second = service.executeRemediation(context.incidentId(), context.actionId());

        assertThat(first.state()).isEqualTo("FAILED");
        assertThat(first.failureCode()).isEqualTo("EXECUTION_PREPARATION_FAILED");
        assertThat(second.state()).isEqualTo("FAILED");
        assertThat(remediations.findByActionProposalId(context.actionId()).orElseThrow().getStatus().name()).isEqualTo("FAILED");
        assertThat(service.history(context.incidentId())).anySatisfy(event -> {
            assertThat(event.type()).isEqualTo("REMEDIATION_BLOCKED");
            assertThat(event.message()).contains("nothing was sent").contains("propose a new action");
        });
        assertThat(service.executionTrace(context.incidentId(), context.actionId()))
            .anySatisfy(event -> {
                assertThat(event.stage()).isEqualTo("PROTECTED_EGRESS");
                assertThat(event.state()).isEqualTo("DENIED");
                assertThat(event.reasonCode()).isEqualTo("EXECUTION_PREPARATION_FAILED");
            })
            .noneSatisfy(event -> assertThat(event.state()).isEqualTo("REQUESTED"));
        verify(remediation, times(0)).execute(any(), anyString());
    }

    @Test void anUnexpectedFailureOfTheCallItselfIsAnUnknownOutcomeNeverAFailureAndNeverRetried() {
        var context = authorizedAction("req-unexpected");
        when(remediation.execute(any(), anyString())).thenThrow(new IllegalStateException("unexpected"));

        var first = service.executeRemediation(context.incidentId(), context.actionId());
        var second = service.executeRemediation(context.incidentId(), context.actionId());

        assertThat(first.state()).isEqualTo("UNVERIFIED");
        assertThat(first.failureCode()).isEqualTo("EXECUTION_RESULT_UNKNOWN");
        assertThat(second.state()).isEqualTo("UNVERIFIED");
        verify(remediation, times(1)).execute(any(), anyString());
    }

    @Test void aFinalFailureTellsTheOperatorToProposeANewAction() {
        var context = authorizedAction("req-final-text");
        when(remediation.execute(any(), anyString())).thenThrow(new RemediationPolicyChangedException("Active policy changed after human authorization"));
        service.executeRemediation(context.incidentId(), context.actionId());

        assertThat(service.history(context.incidentId())).filteredOn(event -> "REMEDIATION_BLOCKED".equals(event.type())).singleElement()
            .satisfies(event -> assertThat(event.message()).contains("propose a new action").doesNotContain("re-authorization").doesNotContain("re-evaluation"));
    }

    @Test void aRemediationIsCountedAsUnverifiedOnceHoweverManyVerificationsFail() {
        var counter = Metrics.counter("privacy_guard.remediations", "outcome", "UNVERIFIED");
        double before = counter.count();
        var context = authorizedAction("req-unverified-once");
        when(remediation.execute(any(), anyString())).thenReturn(remediation("req-unverified-once", 202, "op-once"));
        when(remediation.verify("req-unverified-once", "op-once")).thenThrow(new TrustRuntimeUnavailableException("verification offline"));

        assertThat(service.executeRemediation(context.incidentId(), context.actionId()).state()).isEqualTo("UNVERIFIED");
        assertThat(service.verifyRemediation(context.incidentId(), context.actionId()).state()).isEqualTo("UNVERIFIED");
        assertThat(service.verifyRemediation(context.incidentId(), context.actionId()).verificationAttempts()).isEqualTo(3);

        assertThat(counter.count() - before).isEqualTo(1.0);
    }

    @Test void concurrentEvaluationsReturnOnePersistedDecision() throws Exception {
        var incident = createIncident("Concurrent evaluation");
        var action = service.addAction(incident.id(), safeAction("req-race-eval"));
        allow("req-race-eval");
        var start = new CompletableFuture<Void>();
        var left = start.thenApplyAsync(ignored -> service.evaluate(incident.id(), action.id()));
        var right = start.thenApplyAsync(ignored -> service.evaluate(incident.id(), action.id()));
        start.complete(null);
        assertThat(left.get(10, TimeUnit.SECONDS).id()).isEqualTo(right.get(10, TimeUnit.SECONDS).id());
        assertThat(decisions.count()).isEqualTo(1);
        verify(policyRuntime, times(1)).evaluate(any());
    }

    @Test void concurrentApprovalsBindOnlyOneOperator() throws Exception {
        var incident = createIncident("Concurrent approval");
        var action = service.addAction(incident.id(), safeAction("req-race-approval"));
        allow("req-race-approval");
        service.evaluate(incident.id(), action.id());
        var start = new CompletableFuture<Void>();
        var attempts = List.of("first", "second").stream().map(operator -> start.thenApplyAsync(ignored -> {
            try {
                return service.authorizeRemediation(incident.id(), action.id(), operator).authorizedBy();
            } catch (ConflictException conflict) {
                return "conflict";
            }
        })).toList();
        start.complete(null);
        var first = attempts.get(0).get(10, TimeUnit.SECONDS);
        var second = attempts.get(1).get(10, TimeUnit.SECONDS);
        var saved = actions.findById(action.id()).orElseThrow();
        assertThat(saved.getRemediationAuthorizedBy()).isIn("first", "second");
        assertThat(List.of(first, second)).containsExactlyInAnyOrder("conflict", saved.getRemediationAuthorizedBy());
        assertThat(audits.findAll()).filteredOn(event -> "REMEDIATION_AUTHORIZED".equals(event.getType())).hasSize(1);
    }

    @Test void differentOperatorCannotOverwriteExistingAuthorization() {
        var incident = createIncident("Approval conflict");
        var action = service.addAction(incident.id(), safeAction("req-approval-conflict"));
        allow("req-approval-conflict");
        service.evaluate(incident.id(), action.id());
        service.authorizeRemediation(incident.id(), action.id(), OPERATOR);
        var firstTimestamp = actions.findById(action.id()).orElseThrow().getRemediationAuthorizedAt();

        assertThatThrownBy(() -> service.authorizeRemediation(incident.id(), action.id(), "other-operator"))
            .isInstanceOf(ConflictException.class)
            .hasMessageContaining("another operator");
        var persisted = actions.findById(action.id()).orElseThrow();
        assertThat(persisted.getRemediationAuthorizedBy()).isEqualTo(OPERATOR);
        assertThat(persisted.getRemediationAuthorizedAt()).isEqualTo(firstTimestamp);
    }

    @Test void supportedRemediationWithoutApprovedDestinationFailsClosed() {
        var incident = createIncident("Missing destination");
        var action = service.addAction(incident.id(), new CreateActionRequest(
            "host-missing", "revoke-credential", "credential:test", "incident-remediation", null,
            List.of("incident_id", "credential_id", "reason"), List.of()
        ));
        allow("host-missing");
        service.evaluate(incident.id(), action.id());
        assertThatThrownBy(() -> service.authorizeRemediation(incident.id(), action.id(), OPERATOR))
            .isInstanceOf(PolicyDeniedException.class)
            .hasMessageContaining("approved destination");
        verify(remediation, times(0)).execute(any(), anyString());
    }

    @Test void persistedDecisionPreventsSecondRuntimeEvaluation() {
        var incident = createIncident("Attack");
        var action = service.addAction(incident.id(), new CreateActionRequest(
            "req-3", "create-incident", "incident:test", "incident-recording", null,
            List.of("incident_id", "severity", "summary"), List.of()
        ));
        when(policyRuntime.evaluate(any())).thenReturn(decision("req-3", DecisionType.ALLOW, "POLICY_ALLOW", List.of("incident_id"), List.of()));
        service.evaluate(incident.id(), action.id()); service.evaluate(incident.id(), action.id());
        verify(policyRuntime, times(1)).evaluate(any());
    }

    @Test void policyOnlyActionsRemainEvaluableButCannotEnterProtectedExecution() {
        List<CreateActionRequest> unsupported = List.of(
            new CreateActionRequest("req-isolate", "isolate-account", "account:demo", "incident-remediation", "security.example", List.of("incident_id", "account_id", "reason"), List.of()),
            new CreateActionRequest("req-record", "create-incident", "incident:demo", "incident-recording", null, List.of("incident_id", "severity", "summary", "source"), List.of())
        );

        for (CreateActionRequest input : unsupported) {
            var incident = createIncident("Policy-only " + input.action());
            var action = service.addAction(incident.id(), input);
            when(policyRuntime.evaluate(any())).thenReturn(new RuntimeDecision(
                input.requestId(), DecisionType.ALLOW, "POLICY_ALLOW", "Allowed",
                input.fields(), List.of(), input.privateRefs(), List.of(), POLICY_VERSION, POLICY_HASH, true
            ));

            assertThat(service.evaluate(incident.id(), action.id()).decision()).isEqualTo(DecisionType.ALLOW);
            assertThatThrownBy(() -> service.authorizeRemediation(incident.id(), action.id(), OPERATOR))
                .isInstanceOf(PolicyDeniedException.class)
                .hasMessage("Protected remediation is not implemented for this action");
            assertThat(actions.findById(action.id()).orElseThrow().getStatus().name()).isEqualTo("EVALUATED");
        }

        assertThat(remediations.count()).isZero();
        verify(remediation, times(0)).execute(any(), anyString());
        verify(remediation, times(0)).verify(anyString(), anyString());
        verify(remediation, times(0)).verifyDelivery(anyString(), anyString());
    }

    @Test void notifySecurityUsesLogicalPrivateReferenceAndRequiresVerifiedDelivery() {
        var incident = createIncident("Private notification");
        var action = service.addAction(incident.id(), notifyAction("req-notify"));
        when(policyRuntime.evaluate(any())).thenReturn(notifyDecision("req-notify"));
        service.evaluate(incident.id(), action.id());
        service.authorizeRemediation(incident.id(), action.id(), OPERATOR);
        when(remediation.execute(any(), anyString())).thenReturn(remediation("req-notify", 202, "op-notify"));
        when(remediation.verifyDelivery("req-notify", "op-notify"))
            .thenReturn(new VerificationResult("req-notify", "VERIFIED", "DELIVERED", true));

        var result = service.executeRemediation(incident.id(), action.id());

        assertThat(result.state()).isEqualTo("COMPLETED");
        ArgumentCaptor<RemediationRequest> request = ArgumentCaptor.forClass(RemediationRequest.class);
        verify(remediation).execute(request.capture(), anyString());
        assertThat(request.getValue().action()).isEqualTo("notify-security");
        assertThat(request.getValue().purpose()).isEqualTo("incident-notification");
        assertThat(request.getValue().privateRefs()).containsExactly("verified_email");
        // The values sent are the stored incident's, not fixed samples.
        assertThat(request.getValue().normalPayload()).containsOnly(
            Map.entry("incident_id", incident.id()), Map.entry("severity", "critical"), Map.entry("summary", "Synthetic incident"));
        verify(remediation, times(1)).verifyDelivery("req-notify", "op-notify");
        verify(remediation, times(0)).verify(anyString(), anyString());
    }

    @Test void notifySecurityWithoutConfirmedPrivateResolutionRemainsUnverified() {
        var incident = createIncident("Private notification unresolved");
        var action = service.addAction(incident.id(), notifyAction("req-notify-unresolved"));
        when(policyRuntime.evaluate(any())).thenReturn(notifyDecision("req-notify-unresolved"));
        service.evaluate(incident.id(), action.id());
        service.authorizeRemediation(incident.id(), action.id(), OPERATOR);
        when(remediation.execute(any(), anyString())).thenReturn(remediation("req-notify-unresolved", 202, "op-notify-unresolved"));
        when(remediation.verifyDelivery("req-notify-unresolved", "op-notify-unresolved"))
            .thenReturn(new VerificationResult("req-notify-unresolved", "VERIFIED", "DELIVERED", false));

        var result = service.executeRemediation(incident.id(), action.id());

        assertThat(result.state()).isEqualTo("UNVERIFIED");
        assertThat(result.failureCode()).isEqualTo("EXTERNAL_STATE_NOT_VERIFIED");
    }

    @Test void notifySecurityMissingAllowedPrivateReferenceCannotAuthorize() {
        var incident = createIncident("Private reference removed");
        var action = service.addAction(incident.id(), notifyAction("req-notify-private-deny"));
        when(policyRuntime.evaluate(any())).thenReturn(new RuntimeDecision(
            "req-notify-private-deny", DecisionType.ALLOW, "POLICY_ALLOW", "Allowed",
            List.of("incident_id", "severity", "summary"), List.of(), List.of(), List.of("verified_email"),
            POLICY_VERSION, POLICY_HASH, true
        ));
        service.evaluate(incident.id(), action.id());

        assertThatThrownBy(() -> service.authorizeRemediation(incident.id(), action.id(), OPERATOR))
            .isInstanceOf(PolicyDeniedException.class)
            .hasMessageContaining("verified_email");
        verify(remediation, times(0)).execute(any(), anyString());
    }

    @Test void executionCarriesApprovedDestinationAndHumanAuthorizationBinding() {
        var context = authorizedAction("req-host-bound");
        when(remediation.execute(any(), anyString())).thenReturn(remediation("req-host-bound", 202, "op-host"));
        when(remediation.verify("req-host-bound", "op-host")).thenReturn(new VerificationResult("req-host-bound", "VERIFIED", "REVOKED"));

        service.executeRemediation(context.incidentId(), context.actionId());

        ArgumentCaptor<RemediationRequest> request = ArgumentCaptor.forClass(RemediationRequest.class);
        verify(remediation).execute(request.capture(), anyString());
        assertThat(request.getValue().approvedHost()).isEqualTo("security.example");
        assertThat(request.getValue().normalPayload()).containsOnly(
            Map.entry("incident_id", context.incidentId()), Map.entry("credential_id", "test"), Map.entry("reason", "Credential"));
    }

    @Test void legacyAuthorizationWithoutProvenanceCannotExecute() {
        var context = authorizedAction("req-legacy-authorization");
        jdbc.update("update action_proposals set remediation_authorized_by = null, remediation_authorized_at = null where id = ?", context.actionId());

        assertThatThrownBy(() -> service.executeRemediation(context.incidentId(), context.actionId()))
            .isInstanceOf(PolicyDeniedException.class)
            .hasMessageContaining("provenance is not bound");
        verify(remediation, times(0)).execute(any(), anyString());
    }

    @Test void completedRequiresIndependentReadBackAndReplayDoesNotReexecute() {
        var context = authorizedAction("req-4");
        when(remediation.execute(any(), anyString())).thenReturn(remediation("req-4", 202, "op-1"));
        when(remediation.verify("req-4", "op-1")).thenReturn(new VerificationResult("req-4", "VERIFIED", "REVOKED"));

        var first = service.executeRemediation(context.incidentId(), context.actionId());
        var second = service.executeRemediation(context.incidentId(), context.actionId());

        assertThat(first.state()).isEqualTo("COMPLETED");
        assertThat(second.state()).isEqualTo("COMPLETED");
        assertThat(second.operationId()).isEqualTo("op-1");
        assertThat(second.verificationAttempts()).isEqualTo(1);
        verify(remediation, times(1)).execute(any(), anyString());
        verify(remediation, times(1)).verify("req-4", "op-1");
    }

    @Test void concurrentRequestsProduceOnlyOneExternalExecution() throws Exception {
        var context = authorizedAction("req-concurrent");
        when(remediation.execute(any(), anyString())).thenReturn(remediation("req-concurrent", 202, "op-concurrent"));
        when(remediation.verify("req-concurrent", "op-concurrent")).thenReturn(new VerificationResult("req-concurrent", "VERIFIED", "REVOKED"));
        CountDownLatch start = new CountDownLatch(1);

        CompletableFuture<?> first = CompletableFuture.supplyAsync(() -> {
            await(start); return service.executeRemediation(context.incidentId(), context.actionId());
        });
        CompletableFuture<?> second = CompletableFuture.supplyAsync(() -> {
            await(start); return service.executeRemediation(context.incidentId(), context.actionId());
        });
        start.countDown();
        CompletableFuture.allOf(first, second).get(10, TimeUnit.SECONDS);

        verify(remediation, times(1)).execute(any(), anyString());
        assertThat(remediations.findByActionProposalId(context.actionId())).isPresent();
        assertThat(remediations.findByActionProposalId(context.actionId()).orElseThrow().getStatus().name()).isEqualTo("COMPLETED");
    }

    @Test void acceptedHttpWithoutVerifiedExternalStateIsUnverifiedNotCompleted() {
        var context = authorizedAction("req-lying-200");
        when(remediation.execute(any(), anyString())).thenReturn(remediation("req-lying-200", 200, "op-lie"));
        when(remediation.verify("req-lying-200", "op-lie")).thenReturn(new VerificationResult("req-lying-200", "UNVERIFIED", "ACTIVE"));

        var result = service.executeRemediation(context.incidentId(), context.actionId());

        assertThat(result.state()).isEqualTo("UNVERIFIED");
        assertThat(result.failureCode()).isEqualTo("EXTERNAL_STATE_NOT_VERIFIED");
        verify(remediation, times(1)).execute(any(), anyString());
    }

    @Test void ambiguousExecutionOutcomeIsPersistedAndNeverAutomaticallyRetried() {
        var context = authorizedAction("req-timeout");
        when(remediation.execute(any(), anyString())).thenThrow(new TrustRuntimeUnavailableException("timeout after send"));

        var first = service.executeRemediation(context.incidentId(), context.actionId());
        var second = service.executeRemediation(context.incidentId(), context.actionId());

        assertThat(first.state()).isEqualTo("UNVERIFIED");
        assertThat(first.failureCode()).isEqualTo("EXECUTION_RESULT_UNKNOWN");
        assertThat(second.state()).isEqualTo("UNVERIFIED");
        verify(remediation, times(1)).execute(any(), anyString());
    }

    @Test void aPolicyChangeAfterAuthorizationIsADefiniteRefusalNotAnUnknownOutcome() {
        var context = authorizedAction("req-stale-policy");
        when(remediation.execute(any(), anyString())).thenThrow(
            new RemediationPolicyChangedException("Active policy changed after human authorization").withActivity(7L, "a".repeat(64)));

        var result = service.executeRemediation(context.incidentId(), context.actionId());

        assertThat(result.state()).isEqualTo("FAILED");
        assertThat(result.failureCode()).isEqualTo("POLICY_CHANGED_AFTER_AUTHORIZATION");
        assertThat(service.history(context.incidentId())).anySatisfy(event -> {
            assertThat(event.type()).isEqualTo("REMEDIATION_BLOCKED");
            assertThat(event.message()).contains("newer policy version");
        });
        // The refusal was recorded by the guard runtime, so the local event points at that activity entry.
        assertThat(audits.findByIncidentIdOrderByCreatedAtAscIdAsc(context.incidentId()))
            .filteredOn(event -> "REMEDIATION_BLOCKED".equals(event.getType()))
            .singleElement()
            .satisfies(event -> {
                assertThat(event.getRuntimeSequence()).isEqualTo(7L);
                assertThat(event.getRuntimeHash()).isEqualTo("a".repeat(64));
                assertThat(event.getRuntimeFunction()).isEqualTo("execute-remediation");
            });
        verify(remediation, times(1)).execute(any(), anyString());
    }

    @Test void aRefusalBeforeAnythingIsSentIsAFailureWithTheRuntimeCodeNotAnUnknownOutcome() {
        var context = authorizedAction("req-refused-before-egress");
        when(remediation.execute(any(), anyString()))
            .thenThrow(new RemediationRefusedException("CONFIGURATION_MISSING", "The guard runtime refused the execution before anything was sent"));

        var first = service.executeRemediation(context.incidentId(), context.actionId());
        var second = service.executeRemediation(context.incidentId(), context.actionId());

        assertThat(first.state()).isEqualTo("FAILED");
        assertThat(first.failureCode()).isEqualTo("CONFIGURATION_MISSING");
        assertThat(second.state()).isEqualTo("FAILED");
        assertThat(second.failureCode()).isEqualTo("CONFIGURATION_MISSING");
        assertThat(service.history(context.incidentId())).anySatisfy(event -> {
            assertThat(event.type()).isEqualTo("REMEDIATION_BLOCKED");
            assertThat(event.message()).contains("before anything was sent").contains("CONFIGURATION_MISSING");
        });
        assertThat(service.history(context.incidentId())).noneSatisfy(event -> assertThat(event.type()).isEqualTo("REMEDIATION_UNVERIFIED"));
        // A refusal that never reached the guard runtime has no runtime activity entry to be matched against.
        assertThat(audits.findByIncidentIdOrderByCreatedAtAscIdAsc(context.incidentId()))
            .filteredOn(event -> "REMEDIATION_BLOCKED".equals(event.getType()))
            .singleElement()
            .satisfies(event -> {
                assertThat(event.getRuntimeSequence()).isNull();
                assertThat(event.getRuntimeFunction()).isNull();
            });
        // A failed execution is final for this authorization: it is not sent again behind the operator's back.
        verify(remediation, times(1)).execute(any(), anyString());
        verify(remediation, times(0)).verify(anyString(), anyString());
    }

    @Test void verificationOutageDoesNotTriggerSecondEgressAndCanBeRechecked() {
        var context = authorizedAction("req-verification-outage");
        when(remediation.execute(any(), anyString())).thenReturn(remediation("req-verification-outage", 202, "op-outage"));
        when(remediation.verify("req-verification-outage", "op-outage"))
            .thenThrow(new TrustRuntimeUnavailableException("verification offline"))
            .thenReturn(new VerificationResult("req-verification-outage", "VERIFIED", "REVOKED"));

        var first = service.executeRemediation(context.incidentId(), context.actionId());
        var second = service.verifyRemediation(context.incidentId(), context.actionId());

        assertThat(first.state()).isEqualTo("UNVERIFIED");
        assertThat(second.state()).isEqualTo("COMPLETED");
        assertThat(second.verificationAttempts()).isEqualTo(2);
        verify(remediation, times(1)).execute(any(), anyString());
        verify(remediation, times(2)).verify("req-verification-outage", "op-outage");
    }

    @Test void runtimeUnavailableFailsClosedWithoutPersistingDecision() {
        var incident = createIncident("Runtime failure"); var action = service.addAction(incident.id(), safeAction("req-5"));
        when(policyRuntime.evaluate(any())).thenThrow(new TrustRuntimeUnavailableException("runtime unavailable"));
        assertThatThrownBy(() -> service.evaluate(incident.id(), action.id())).isInstanceOf(TrustRuntimeUnavailableException.class);
        assertThat(decisions.count()).isZero();
        assertThatThrownBy(() -> service.authorizeRemediation(incident.id(), action.id(), OPERATOR)).isInstanceOf(ConflictException.class);
    }

    @Test void mismatchedPolicyResponseRequestIdFailsClosed() {
        var incident = createIncident("Tampered response"); var action = service.addAction(incident.id(), safeAction("req-6"));
        when(policyRuntime.evaluate(any())).thenReturn(decision("another-request", DecisionType.ALLOW, "POLICY_ALLOW", List.of("incident_id", "credential_id", "reason"), List.of()));
        assertThatThrownBy(() -> service.evaluate(incident.id(), action.id())).isInstanceOf(IllegalStateException.class).hasMessageContaining("request id mismatch");
        assertThat(decisions.count()).isZero();
    }

    @Test void remediationCannotExecuteBeforeExplicitAuthorization() {
        var incident = createIncident("Unauthorized execution"); var action = service.addAction(incident.id(), safeAction("req-7"));
        allow("req-7"); service.evaluate(incident.id(), action.id());
        assertThatThrownBy(() -> service.executeRemediation(incident.id(), action.id())).isInstanceOf(PolicyDeniedException.class);
        verify(remediation, times(0)).execute(any(), anyString());
    }

    @Test void mismatchedExecutionRequestIdBecomesUnverifiedAndIsNotRetried() {
        var context = authorizedAction("req-8");
        when(remediation.execute(any(), anyString())).thenReturn(remediation("another-request", 202, "op-8"));
        var result = service.executeRemediation(context.incidentId(), context.actionId());
        assertThat(result.state()).isEqualTo("UNVERIFIED");
        assertThat(result.failureCode()).isEqualTo("REQUEST_ID_MISMATCH");
        verify(remediation, times(1)).execute(any(), anyString());
        verify(remediation, times(0)).verify(anyString(), anyString());
    }

    private AuthorizedAction authorizedAction(String requestId) {
        var incident = createIncident("Credential");
        var action = service.addAction(incident.id(), safeAction(requestId));
        allow(requestId);
        service.evaluate(incident.id(), action.id());
        service.authorizeRemediation(incident.id(), action.id(), OPERATOR);
        return new AuthorizedAction(incident.id(), action.id());
    }

    private br.com.privacyguard.api.ApiModels.IncidentResponse createIncident(String title) {
        return service.createIncident(new CreateIncidentRequest(title, Severity.CRITICAL, "Synthetic incident", "adversarial-test"));
    }

    private CreateActionRequest safeAction(String requestId) {
        return new CreateActionRequest(requestId, "revoke-credential", "credential:test", "incident-remediation", "security.example", List.of("incident_id", "credential_id", "reason"), List.of());
    }

    private CreateActionRequest notifyAction(String requestId) {
        return new CreateActionRequest(requestId, "notify-security", "incident:test", "incident-notification", "security.example",
            List.of("incident_id", "severity", "summary"), List.of("verified_email"));
    }

    private RuntimeDecision decision(String requestId, DecisionType type, String code, List<String> allowed, List<String> redacted) {
        return new RuntimeDecision(
            requestId, type, code, type == DecisionType.ALLOW ? "Allowed" : "Denied", allowed, redacted, List.of(), List.of(),
            POLICY_VERSION, POLICY_HASH, true
        );
    }

    private RuntimeDecision notifyDecision(String requestId) {
        return new RuntimeDecision(
            requestId, DecisionType.ALLOW, "POLICY_ALLOW", "Allowed",
            List.of("incident_id", "severity", "summary"), List.of(), List.of("verified_email"), List.of(),
            POLICY_VERSION, POLICY_HASH, true
        );
    }

    private RemediationResult remediation(String requestId, int httpCode, String operationId) {
        return new RemediationResult(requestId, "PENDING_VERIFICATION", httpCode, operationId, POLICY_VERSION, POLICY_HASH);
    }

    private void allow(String requestId) {
        when(policyRuntime.evaluate(any())).thenReturn(decision(requestId, DecisionType.ALLOW, "POLICY_ALLOW", List.of("incident_id", "credential_id", "reason"), List.of()));
    }

    private static void await(CountDownLatch latch) {
        try { latch.await(5, TimeUnit.SECONDS); }
        catch (InterruptedException ex) { Thread.currentThread().interrupt(); throw new IllegalStateException(ex); }
    }

    private static void signInAs(String principal, String authority) {
        SecurityContextHolder.getContext().setAuthentication(
            new UsernamePasswordAuthenticationToken(principal, "n/a", List.of(new SimpleGrantedAuthority(authority))));
    }

    private record AuthorizedAction(String incidentId, String actionId) {}
}
