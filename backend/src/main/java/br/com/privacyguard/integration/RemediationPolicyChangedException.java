package br.com.privacyguard.integration;

/** The guard runtime refused execution before anything was sent because the active policy is not the approved one. */
public class RemediationPolicyChangedException extends RemediationBlockedException {
    public RemediationPolicyChangedException(String message) { super(message); }
}
