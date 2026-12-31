package br.com.privacyguard.integration;

import br.com.privacyguard.runtime.GuardRuntime;
import br.com.privacyguard.runtime.caller.InternalCallers;
import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.util.function.Function;
import org.springframework.stereotype.Component;

/**
 * In-process access to the guard runtime module. Each call names the workload it is made for, and the runtime checks
 * that workload's grant: the proposal agent may only evaluate, the protected executor may only execute and verify, and
 * the policy administrator may only manage policy versions. Requests cross as JSON bytes, so the runtime's size limit
 * and strict parsing apply to everything the application sends.
 */
@Component
public class GuardRuntimeClient {
    public enum Caller {
        PROPOSAL(InternalCallers.PROPOSAL.id()),
        EXECUTOR(InternalCallers.EXECUTOR.id()),
        POLICY_ADMIN(InternalCallers.POLICY_ADMIN.id());

        private final String id;

        Caller(String id) {
            this.id = id;
        }

        public String id() {
            return id;
        }
    }

    /** status is one of the runtime's STATUS_* codes; activitySequence/activityHash name the call's activity log entry. */
    public record Response(int status, JsonNode body, Long activitySequence, String activityHash) {
        public boolean ok() {
            return status >= 200 && status < 300;
        }
    }

    private final GuardRuntime runtime;
    private final ObjectMapper mapper;

    public GuardRuntimeClient(GuardRuntime runtime, ObjectMapper mapper) {
        this.runtime = runtime;
        this.mapper = mapper;
    }

    public String proposalAgentId() {
        return Caller.PROPOSAL.id();
    }

    public String executorId() {
        return Caller.EXECUTOR.id();
    }

    public Response evaluateAction(Caller caller, Object body) {
        return call(body, input -> runtime.evaluateAction(caller.id(), input));
    }

    public Response executeRemediation(Caller caller, Object body) {
        return call(body, input -> runtime.executeRemediation(caller.id(), input));
    }

    public Response verifyRemediation(Caller caller, Object body) {
        return call(body, input -> runtime.verifyRemediation(caller.id(), input));
    }

    public Response caller(Caller caller) {
        return response(runtime.caller(caller.id()));
    }

    public Response readiness(Caller caller) {
        return response(runtime.readiness(caller.id()));
    }

    public Response activity(Caller caller, long fromMs, long toMs, int limit) {
        return activity(caller, null, fromMs, toMs, limit);
    }

    public Response activity(Caller caller, Long beforeSeq, long fromMs, long toMs, int limit) {
        return response(runtime.activity(caller.id(), beforeSeq, fromMs, toMs, limit));
    }

    public Response policy(Caller caller) {
        return response(runtime.policy(caller.id()));
    }

    public Response policyHistory(Caller caller, int limit) {
        return response(runtime.policyHistory(caller.id(), limit));
    }

    public Response policyVersion(Caller caller, String version) {
        return response(runtime.policyVersion(caller.id(), version));
    }

    public Response validatePolicy(Caller caller, Object body) {
        return call(body, input -> runtime.validatePolicy(caller.id(), input));
    }

    public Response publishPolicy(Caller caller, Object body) {
        return call(body, input -> runtime.publishPolicy(caller.id(), input));
    }

    public Response rollbackPolicy(Caller caller, Object body) {
        return call(body, input -> runtime.rollbackPolicy(caller.id(), input));
    }

    private Response call(Object body, Function<byte[], GuardRuntime.Result> function) {
        byte[] input;
        try {
            input = mapper.writeValueAsBytes(body);
        } catch (JsonProcessingException ex) {
            throw new TrustRuntimeUnavailableException("Guard runtime request could not be encoded", ex);
        }
        return response(function.apply(input));
    }

    private Response response(GuardRuntime.Result result) {
        JsonNode body;
        try {
            body = result.body() == null ? null : mapper.valueToTree(result.body());
        } catch (IllegalArgumentException ex) {
            throw new TrustRuntimeUnavailableException("Guard runtime result could not be read", ex);
        }
        Long sequence = result.activity() == null ? null : result.activity().sequence();
        String hash = result.activity() == null ? null : result.activity().hash();
        return new Response(result.status(), body, sequence, hash);
    }
}
