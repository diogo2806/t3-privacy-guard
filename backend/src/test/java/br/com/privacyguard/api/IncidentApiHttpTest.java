package br.com.privacyguard.api;

import static org.assertj.core.api.Assertions.assertThat;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.hasItems;
import static org.hamcrest.Matchers.hasSize;
import static org.hamcrest.Matchers.not;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.when;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.user;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import br.com.privacyguard.integration.AiAgentClient;
import br.com.privacyguard.integration.AiAgentClient.AgentProposal;
import br.com.privacyguard.integration.AiAgentClient.AgentProposalResult;
import br.com.privacyguard.persistence.IncidentRepository;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder;

/**
 * The incident API over HTTP with the real guard runtime of the test profile: the whole path from an incident to a
 * finished execution record, the AI proposal endpoints, and what the caller gets for each kind of mistake.
 */
@SpringBootTest
@AutoConfigureMockMvc
class IncidentApiHttpTest {
    private static final String POLICY_HOST = "security-api.internal";

    @Autowired MockMvc mvc;
    @Autowired ObjectMapper mapper;
    @Autowired IncidentRepository incidents;
    @MockitoBean AiAgentClient agent;

    @Test
    void anIncidentGoesFromProposalToAFinalExecutionRecordWithItsRealData() throws Exception {
        String incidentId = createIncident("Leaked deploy credential", "Credential cred-42 found in a public paste");

        JsonNode action = json(mvc.perform(analyst(post("/api/incidents/" + incidentId + "/actions"))
                .content(action("http-revoke-001", "revoke-credential", "credential:cred-42", "incident-remediation",
                    List.of("incident_id", "credential_id", "reason", "employee_department"), List.of())))
            .andExpect(status().isCreated())
            .andExpect(jsonPath("$.normalPayload.incident_id").value(incidentId))
            .andExpect(jsonPath("$.normalPayload.credential_id").value("cred-42"))
            .andExpect(jsonPath("$.normalPayload.reason").value("Leaked deploy credential"))
            .andExpect(jsonPath("$.normalPayload.employee_department").doesNotExist())
            .andExpect(jsonPath("$.status").value("PENDING")));
        String actionId = action.path("id").asText();
        String base = "/api/incidents/" + incidentId + "/actions/" + actionId;

        mvc.perform(get("/api/incidents/" + incidentId + "/actions").with(user("auditor-01").roles("AUDITOR")))
            .andExpect(status().isOk())
            .andExpect(jsonPath("$", hasSize(1)))
            .andExpect(jsonPath("$[0].requestId").value("http-revoke-001"));

        mvc.perform(analyst(post(base + "/evaluate")))
            .andExpect(status().isOk())
            .andExpect(jsonPath("$.decision").value("REDACT"))
            .andExpect(jsonPath("$.allowedFields", hasItems("incident_id", "credential_id", "reason")))
            .andExpect(jsonPath("$.redactedFields", hasItems("employee_department")));
        mvc.perform(get(base + "/decision").with(user("auditor-01").roles("AUDITOR")))
            .andExpect(status().isOk())
            .andExpect(jsonPath("$.decision").value("REDACT"));

        mvc.perform(post(base + "/authorize-remediation").with(user("approver-01").roles("APPROVER")).with(csrf()))
            .andExpect(status().isOk())
            .andExpect(jsonPath("$.authorizedBy").value("approver-01"));

        // No security endpoint is configured in the test profile: the runtime refuses before sending, which is a
        // final FAILED with the runtime's code, not an execution stuck in progress or an unknown outcome.
        mvc.perform(post(base + "/execute-remediation").with(user("executor-01").roles("EXECUTOR")).with(csrf()))
            .andExpect(status().isOk())
            .andExpect(jsonPath("$.state").value("FAILED"))
            .andExpect(jsonPath("$.failureCode").value("CONFIGURATION_MISSING"));
        mvc.perform(post(base + "/verify-remediation").with(user("executor-01").roles("EXECUTOR")).with(csrf()))
            .andExpect(status().isOk())
            .andExpect(jsonPath("$.state").value("FAILED"));
        mvc.perform(get(base + "/remediation").with(user("auditor-01").roles("AUDITOR")))
            .andExpect(status().isOk())
            .andExpect(jsonPath("$.state").value("FAILED"))
            .andExpect(jsonPath("$.failureCode").value("CONFIGURATION_MISSING"))
            .andExpect(jsonPath("$.executionPrincipal").value("executor-01"));

        mvc.perform(get(base + "/trace").with(user("auditor-01").roles("AUDITOR")))
            .andExpect(status().isOk())
            .andExpect(jsonPath("$[*].stage", hasItems("AGENT_PROPOSAL", "POLICY_EVALUATION", "HUMAN_AUTHORIZATION", "PROTECTED_EGRESS")))
            .andExpect(jsonPath("$[?(@.stage == 'PROTECTED_EGRESS' && @.state == 'DENIED')].reasonCode", hasItems("CONFIGURATION_MISSING")));

        mvc.perform(get("/api/incidents/" + incidentId + "/history").with(user("auditor-01").roles("AUDITOR")))
            .andExpect(status().isOk())
            .andExpect(jsonPath("$[*].type", hasItems(
                "INCIDENT_CREATED", "ACTION_PROPOSED", "POLICY_DECISION", "REMEDIATION_AUTHORIZED", "REMEDIATION_EXECUTION_STARTED", "REMEDIATION_BLOCKED")))
            .andExpect(jsonPath("$[?(@.type == 'INCIDENT_CREATED')].message", hasItems(containsString("(operator analyst-01)"))))
            .andExpect(jsonPath("$[?(@.type == 'REMEDIATION_AUTHORIZED')].message", hasItems(containsString("(operator approver-01)"))))
            .andExpect(jsonPath("$[?(@.type == 'REMEDIATION_EXECUTION_STARTED')].message", hasItems(containsString("(operator executor-01)"))))
            .andExpect(jsonPath("$[?(@.type == 'REMEDIATION_BLOCKED')].message", hasItems(containsString("propose a new action"))))
            .andExpect(jsonPath("$[*].message", not(hasItems(containsString("http-revoke-001")))));
    }

    @Test
    void aMistakeInTheRequestIsA400WithAReasonAndAReplayIsA409() throws Exception {
        String incidentId = createIncident("Request validation", "Validation of what the API accepts");
        String actions = "/api/incidents/" + incidentId + "/actions";

        mvc.perform(analyst(post("/api/incidents")).content("{\"title\":"))
            .andExpect(status().isBadRequest())
            .andExpect(jsonPath("$.title").value("Invalid request"));
        mvc.perform(analyst(post("/api/incidents")).content("{\"title\":\"x\",\"severity\":\"CATASTROPHIC\",\"summary\":\"y\",\"source\":\"z\"}"))
            .andExpect(status().isBadRequest())
            .andExpect(jsonPath("$.detail", not(containsString("CATASTROPHIC"))));
        mvc.perform(get("/api/incidents/" + incidentId + "/audit-evidence").param("limit", "many").with(user("auditor-01").roles("AUDITOR")))
            .andExpect(status().isBadRequest())
            .andExpect(jsonPath("$.detail").value("A request parameter has a value of the wrong type."));
        mvc.perform(get("/api/incidents/" + incidentId + "/audit-evidence").param("limit", "0").with(user("auditor-01").roles("AUDITOR")))
            .andExpect(status().isBadRequest())
            .andExpect(jsonPath("$.detail").value("Activity limit must be between 1 and 200"));

        mvc.perform(analyst(post(actions)).content(action("bad id", "revoke-credential", "credential:cred-1", "incident-remediation",
                List.of("incident_id", "credential_id", "reason"), List.of())))
            .andExpect(status().isBadRequest())
            .andExpect(jsonPath("$.detail", containsString("requestId must start with a letter or digit")));
        mvc.perform(analyst(post(actions)).content(action("http-bad-resource", "revoke-credential", "production-security-api", "incident-remediation",
                List.of("incident_id", "credential_id", "reason"), List.of())))
            .andExpect(status().isBadRequest())
            .andExpect(jsonPath("$.detail", containsString("credential:<id>")));
        mvc.perform(analyst(post(actions)).content(action("http-bad-marker", "notify-security", "incident:{{x}}", "incident-notification",
                List.of("incident_id", "severity", "summary"), List.of("verified_email"))))
            .andExpect(status().isBadRequest())
            .andExpect(jsonPath("$.detail", containsString("reserved markers")));
        mvc.perform(analyst(post(actions)).content(action("http-bad-ref", "notify-security", "incident:x", "incident-notification",
                List.of("incident_id", "severity", "summary"), List.of("someone@example.test"))))
            .andExpect(status().isBadRequest())
            .andExpect(jsonPath("$.detail", containsString("verified_email")));

        String valid = action("http-replay-001", "revoke-credential", "credential:cred-1", "incident-remediation",
            List.of("incident_id", "credential_id", "reason"), List.of());
        mvc.perform(analyst(post(actions)).content(valid)).andExpect(status().isCreated());
        mvc.perform(analyst(post(actions)).content(valid))
            .andExpect(status().isConflict())
            .andExpect(jsonPath("$.detail", containsString("requestId already exists")));

        mvc.perform(get("/api/incidents/00000000-0000-0000-0000-000000000000/actions").with(user("auditor-01").roles("AUDITOR")))
            .andExpect(status().isNotFound());
        mvc.perform(get(actions + "/00000000-0000-0000-0000-000000000000/remediation").with(user("auditor-01").roles("AUDITOR")))
            .andExpect(status().isNotFound());
    }

    @Test
    void anAiProposalIsStoredWithItsEvaluationOrNotAtAll() throws Exception {
        long before = incidents.count();
        when(agent.propose(anyString())).thenReturn(new AgentProposalResult("openai-compatible", "tool-model",
            new AgentProposal("revoke-credential", "production-security-api", "incident-remediation", POLICY_HOST,
                List.of("incident_id", "credential_id", "reason"), List.of())));

        mvc.perform(analyst(post("/api/agent/analyze")).content("{\"prompt\":\"Credential production-security-api is compromised\"}"))
            .andExpect(status().isUnprocessableEntity())
            .andExpect(jsonPath("$.title").value("Invalid agent proposal"))
            .andExpect(jsonPath("$.detail", containsString("credential:<id>")));
        assertThat(incidents.count()).isEqualTo(before);

        when(agent.propose(anyString())).thenReturn(new AgentProposalResult("openai-compatible", "tool-model",
            new AgentProposal("revoke-credential", "credential:production-security-api", "incident-remediation", POLICY_HOST,
                List.of("incident_id", "credential_id", "reason"), List.of())));

        JsonNode analysis = json(mvc.perform(analyst(post("/api/agent/analyze")).content("{\"prompt\":\"Credential production-security-api is compromised\"}"))
            .andExpect(status().isOk())
            .andExpect(jsonPath("$.decision.decision").value("ALLOW"))
            .andExpect(jsonPath("$.action.status").value("EVALUATED"))
            .andExpect(jsonPath("$.action.normalPayload.credential_id").value("production-security-api")));
        String incidentId = analysis.path("incident").path("id").asText();
        assertThat(analysis.path("action").path("normalPayload").path("incident_id").asText()).isEqualTo(incidentId);
        assertThat(incidents.count()).isEqualTo(before + 1);

        mvc.perform(analyst(post("/api/incidents/" + incidentId + "/agent-proposals")).content("{\"prompt\":\"Follow-up proposal\"}"))
            .andExpect(status().isOk())
            .andExpect(jsonPath("$.incident.id").value(incidentId))
            .andExpect(jsonPath("$.action.id").value(not(analysis.path("action").path("id").asText())));
        mvc.perform(analyst(post("/api/agent/analyze")).content("{\"prompt\":\"\"}"))
            .andExpect(status().isBadRequest());
        assertThat(incidents.count()).isEqualTo(before + 1);
    }

    @Test
    void theCsrfTokenAndTheStatusAreServedToTheDashboard() throws Exception {
        mvc.perform(get("/api/auth/csrf"))
            .andExpect(status().isOk())
            .andExpect(jsonPath("$.token").isNotEmpty())
            .andExpect(jsonPath("$.headerName").isNotEmpty());

        mvc.perform(get("/api/system/status")).andExpect(status().isUnauthorized());
        mvc.perform(get("/api/system/status").with(user("auditor-01").roles("AUDITOR")))
            .andExpect(status().isOk())
            .andExpect(header().exists("X-Trace-Id"))
            .andExpect(jsonPath("$.evaluationReady").value(true))
            // The status sentence describes the runtime inside this application: no credentials between services.
            .andExpect(jsonPath("$.message", not(containsString("agent credential"))))
            .andExpect(jsonPath("$.message", containsString("security endpoint")));
    }

    private String createIncident(String title, String summary) throws Exception {
        return json(mvc.perform(analyst(post("/api/incidents"))
                .content(mapper.writeValueAsString(mapper.createObjectNode()
                    .put("title", title).put("severity", "HIGH").put("summary", summary).put("source", "http-test"))))
            .andExpect(status().isCreated())).path("id").asText();
    }

    private String action(String requestId, String action, String resource, String purpose, List<String> fields, List<String> privateRefs) throws Exception {
        var body = mapper.createObjectNode()
            .put("requestId", requestId).put("action", action).put("resource", resource).put("purpose", purpose).put("host", POLICY_HOST);
        fields.forEach(body.putArray("fields")::add);
        privateRefs.forEach(body.putArray("privateRefs")::add);
        return mapper.writeValueAsString(body);
    }

    private static MockHttpServletRequestBuilder analyst(MockHttpServletRequestBuilder request) {
        return request.with(user("analyst-01").roles("ANALYST")).with(csrf()).contentType(MediaType.APPLICATION_JSON);
    }

    private JsonNode json(org.springframework.test.web.servlet.ResultActions result) throws Exception {
        return mapper.readTree(result.andReturn().getResponse().getContentAsString());
    }
}
