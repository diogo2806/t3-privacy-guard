package br.com.privacyguard.service;

public class IncidentNotFoundException extends RuntimeException {
    public IncidentNotFoundException(String message) { super(message); }
}
