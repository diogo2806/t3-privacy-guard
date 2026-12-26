package br.com.privacyguard.runtime.policy;

import java.util.List;

/** Input of evaluate-action. The JSON field names (agent_did included) are fixed: the application and stored records use them. */
public record PolicyEvaluationRequest(
    String requestId,
    String agentId,
    String action,
    String resource,
    String purpose,
    String host,
    List<String> fields,
    List<String> privateRefs
) {
    public PolicyEvaluationRequest {
        fields = List.copyOf(fields);
        privateRefs = List.copyOf(privateRefs);
    }
}
