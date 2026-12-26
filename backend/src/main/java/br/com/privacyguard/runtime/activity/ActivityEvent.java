package br.com.privacyguard.runtime.activity;

import java.util.List;

/** One recorded call. The field names are the persisted format of the activity file and of the audit reconciliation. */
public record ActivityEvent(
    long sequence,
    String hash,
    long timestampMs,
    String callerType,
    String actorDid,
    String onBehalfOfDid,
    String contractId,
    String function,
    String outcome,
    List<String> roles
) {
    public ActivityEvent {
        roles = List.copyOf(roles);
    }
}
