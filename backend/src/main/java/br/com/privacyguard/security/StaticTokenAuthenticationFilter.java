package br.com.privacyguard.security;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.util.List;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.web.filter.OncePerRequestFilter;

/** Authenticates a request carrying the configured static bearer token as a fixed machine principal. */
public class StaticTokenAuthenticationFilter extends OncePerRequestFilter {

    private final StaticTokenCredential credential;
    private final String principal;
    private final String authority;

    public StaticTokenAuthenticationFilter(StaticTokenCredential credential, String principal, String authority) {
        this.credential = credential;
        this.principal = principal;
        this.authority = authority;
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain filterChain)
        throws ServletException, IOException {
        String token = BearerTokens.from(request);
        if (token != null && credential.matches(token)) {
            SecurityContextHolder.getContext().setAuthentication(
                new UsernamePasswordAuthenticationToken(principal, null, List.of(new SimpleGrantedAuthority(authority)))
            );
        }
        filterChain.doFilter(request, response);
    }
}
