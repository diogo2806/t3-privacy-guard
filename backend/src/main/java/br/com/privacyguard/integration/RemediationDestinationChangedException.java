package br.com.privacyguard.integration;

public class RemediationDestinationChangedException extends RemediationBlockedException {
    public RemediationDestinationChangedException(String message) { super(message); }
    public RemediationDestinationChangedException(String message, Throwable cause) { super(message, cause); }
}
