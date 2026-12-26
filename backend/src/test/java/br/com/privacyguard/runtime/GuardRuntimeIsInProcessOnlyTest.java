package br.com.privacyguard.runtime;

import static org.assertj.core.api.Assertions.assertThat;
import static org.hamcrest.Matchers.containsString;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.user;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.nio.charset.StandardCharsets;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.boot.test.autoconfigure.actuate.observability.AutoConfigureObservability;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.context.ApplicationContext;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.stereotype.Controller;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.servlet.mvc.method.annotation.RequestMappingHandlerMapping;

/**
 * The guard runtime is a module of the application: it has no HTTP surface of its own, and its call counter is
 * published with the application's metrics.
 */
@SpringBootTest
@AutoConfigureMockMvc
@AutoConfigureObservability
class GuardRuntimeIsInProcessOnlyTest {
    private static final String EVALUATE = """
        {"request_id":"req-in-process","agent_did":"agent:proposal","action":"revoke-credential","resource":"credential:cred-42",
         "purpose":"incident-remediation","host":"security-api.internal","fields":["incident_id"],"private_refs":[]}""";

    @Autowired MockMvc mvc;
    @Autowired GuardRuntime runtime;
    @Autowired ApplicationContext context;
    @Autowired @Qualifier("requestMappingHandlerMapping") RequestMappingHandlerMapping mappings;

    @Test
    void noControllerLivesInTheRuntimeModuleAndNoRouteStartsWithV1() {
        assertThat(context.getBeansWithAnnotation(Controller.class).values())
            .noneMatch(bean -> bean.getClass().getName().startsWith("br.com.privacyguard.runtime."));
        assertThat(context.getBeansWithAnnotation(RestController.class).values())
            .noneMatch(bean -> bean.getClass().getName().startsWith("br.com.privacyguard.runtime."));
        assertThat(mappings.getHandlerMethods().keySet())
            .flatExtracting(info -> List.copyOf(info.getPatternValues()))
            .isNotEmpty()
            .noneMatch(pattern -> pattern.startsWith("/v1"));
    }

    @Test
    void formerRuntimeRoutesAnswerNothingEvenToAFullyPrivilegedSession() throws Exception {
        var operator = user("operator").roles("ANALYST", "APPROVER", "EXECUTOR", "AUDITOR", "POLICY_ADMIN");
        for (String path : List.of("/v1/caller", "/v1/readiness", "/v1/activity", "/v1/policy", "/v1/policy/history", "/v1/policy/versions/x")) {
            mvc.perform(get(path).with(operator)).andExpect(status().isNotFound());
        }
        for (String path : List.of("/v1/functions/evaluate-action", "/v1/functions/execute-remediation", "/v1/functions/verify-remediation",
            "/v1/policy/validate", "/v1/policy/publish", "/v1/policy/rollback")) {
            mvc.perform(post(path).with(operator).with(csrf()).header(HttpHeaders.AUTHORIZATION, "Bearer any-token-0123456789abcdef0123456789")
                    .contentType(MediaType.APPLICATION_JSON).content(EVALUATE))
                .andExpect(status().isNotFound());
        }
        mvc.perform(post("/v1/functions/evaluate-action").contentType(MediaType.APPLICATION_JSON).content(EVALUATE))
            .andExpect(result -> assertThat(result.getResponse().getStatus()).isIn(401, 403, 404));
    }

    @Test
    void runtimeCallsAreCountedInTheApplicationMetrics() throws Exception {
        assertThat(runtime.evaluateAction("agent:proposal", EVALUATE.getBytes(StandardCharsets.UTF_8)).status()).isEqualTo(GuardRuntime.STATUS_OK);
        assertThat(runtime.evaluateAction("agent:executor", EVALUATE.getBytes(StandardCharsets.UTF_8)).status()).isEqualTo(GuardRuntime.STATUS_NOT_GRANTED);

        mvc.perform(get("/actuator/prometheus").header(HttpHeaders.AUTHORIZATION, "Bearer test-metrics-token-1234567890123456789012"))
            .andExpect(status().isOk())
            .andExpect(content().string(containsString("guard_runtime_calls_total{function=\"evaluate-action\",outcome=\"success\"")))
            .andExpect(content().string(containsString("guard_runtime_calls_total{function=\"evaluate-action\",outcome=\"denied\"")));
        mvc.perform(get("/actuator/prometheus")).andExpect(status().isUnauthorized());
    }
}
