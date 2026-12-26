package br.com.privacyguard.security;

import br.com.privacyguard.persistence.ActionProposalEntity;
import org.springframework.security.authentication.AnonymousAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolder;

/**
 * The human operator behind the current call, for the audit trail and the execution record. A machine credential
 * (incident intake, MCP, metrics, the remediation adapter) carries a SCOPE_ authority and is never an operator.
 */
public final class CurrentOperator {
    private CurrentOperator() {}

    /** The canonical login name of the signed-in operator, or null when no operator is behind this call. */
    public static String principalOrNull() {
        Authentication authentication = SecurityContextHolder.getContext().getAuthentication();
        if (authentication == null || !authentication.isAuthenticated() || authentication instanceof AnonymousAuthenticationToken) return null;
        for (GrantedAuthority authority : authentication.getAuthorities()) {
            String name = authority.getAuthority();
            if (name != null && name.startsWith("SCOPE_")) return null;
        }
        try {
            return ActionProposalEntity.canonicalizeAuthenticatedPrincipal(authentication.getName());
        } catch (IllegalArgumentException exception) {
            return null;
        }
    }
}
