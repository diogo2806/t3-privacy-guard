package br.com.privacyguard.domain;

/**
 * A request the caller has to change before it can be accepted. The message is written for the caller: it names the
 * rule that was broken and never carries a stored value, a secret or an internal detail, so the API returns it as is
 * with status 400.
 */
public class InvalidRequestException extends IllegalArgumentException {
    public InvalidRequestException(String message) {
        super(message);
    }
}
