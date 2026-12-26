package br.com.privacyguard.service;

import br.com.privacyguard.domain.InvalidRequestException;
import br.com.privacyguard.persistence.IncidentEntity;
import br.com.privacyguard.runtime.remediation.RemediationRules;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import org.springframework.stereotype.Component;

/**
 * Builds the normal (non-private) values an action will send. The proposer only names the fields it wants; every
 * value comes from what the server already stores: the incident the action belongs to and the resource written in
 * the proposal the human reviews. A field without such a source is left out, so nothing reaches the external system
 * that was invented by the proposer or by this application.
 *
 * <pre>
 * incident_id    incident id
 * severity       incident severity, lower case
 * summary        incident summary (minimized when the incident was stored)
 * source         incident source
 * reason         incident title
 * credential_id  the id in resource "credential:&lt;id&gt;", only for revoke-credential
 * account_id     the id in resource "account:&lt;id&gt;"
 * </pre>
 */
@Component
public class TrustedNormalPayloadFactory {
    static final String CREDENTIAL_RESOURCE_PREFIX = "credential:";
    static final String ACCOUNT_RESOURCE_PREFIX = "account:";

    public Map<String, String> create(IncidentEntity incident, String action, String resource, List<String> requestedFields) {
        if (incident == null || incident.getId() == null || incident.getId().isBlank()) {
            throw new IllegalStateException("A persisted incident is required to build the trusted payload");
        }
        Set<String> requested = new LinkedHashSet<>();
        for (String raw : requestedFields == null ? List.<String>of() : requestedFields) {
            String key = normalizeKey(raw);
            if (!key.isEmpty()) requested.add(key);
        }

        LinkedHashMap<String, String> result = new LinkedHashMap<>();
        for (String key : requested) {
            String value = derive(key, incident, action, resource);
            if (value != null && !value.isBlank()) result.put(key, value);
        }

        if (RemediationRules.isExecutableAction(action)) {
            for (String required : RemediationRules.requiredNormalFields(action)) {
                if (requested.contains(required) && !result.containsKey(required)) {
                    throw new InvalidRequestException(missingSource(required, action));
                }
            }
        }
        return Map.copyOf(result);
    }

    private static String derive(String key, IncidentEntity incident, String action, String resource) {
        return switch (key) {
            case "incident_id" -> incident.getId();
            case "severity" -> incident.getSeverity() == null ? null : incident.getSeverity().name().toLowerCase(Locale.ROOT);
            case "summary" -> incident.getSummary();
            case "source" -> incident.getSource();
            case "reason" -> incident.getTitle();
            case "credential_id" -> RemediationRules.REVOKE_CREDENTIAL_ACTION.equals(action)
                ? resourceId(resource, CREDENTIAL_RESOURCE_PREFIX)
                : null;
            case "account_id" -> resourceId(resource, ACCOUNT_RESOURCE_PREFIX);
            default -> null;
        };
    }

    /** The id in "prefix:id", or null when the resource is not written that way. */
    private static String resourceId(String resource, String prefix) {
        if (resource == null) return null;
        String trimmed = resource.trim();
        if (!trimmed.startsWith(prefix)) return null;
        String id = trimmed.substring(prefix.length()).trim();
        return id.isEmpty() ? null : id;
    }

    private static String missingSource(String field, String action) {
        if ("credential_id".equals(field)) {
            return "Action " + action + " needs the resource written as credential:<id>; the credential id is taken from it";
        }
        return "Action " + action + " asks for field " + field + ", which has no trusted source in this incident";
    }

    static String normalizeKey(String value) {
        return value == null ? "" : value.trim().toLowerCase(Locale.ROOT);
    }
}
