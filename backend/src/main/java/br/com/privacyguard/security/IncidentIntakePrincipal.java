package br.com.privacyguard.security;

import java.security.Principal;

public record IncidentIntakePrincipal(String integrationId, String displayName) implements Principal {
    @Override
    public String getName() {
        return integrationId;
    }
}
