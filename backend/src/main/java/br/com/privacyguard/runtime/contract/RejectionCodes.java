package br.com.privacyguard.runtime.contract;

/**
 * Stable reason codes of a refused remediation call. The application stores and shows them, so a code is never renamed
 * or reused for another meaning. Codes up to {@link #PRIVATE_VALUE_UNAVAILABLE} are decided before anything is sent.
 */
public final class RejectionCodes {
    /** The request itself is malformed or breaks a closed rule (missing id, bad host, reserved marker, bad payload). */
    public static final String REQUEST_INVALID = "REQUEST_INVALID";
    /** The capability is missing, malformed, expired, not signed by this process or bound to another request. */
    public static final String AUTHORIZATION_INVALID = "AUTHORIZATION_INVALID";
    /** The capability's nonce was already used. */
    public static final String AUTHORIZATION_REPLAYED = "AUTHORIZATION_REPLAYED";
    /** The nonce could not be recorded, so the call was not made. */
    public static final String AUTHORIZATION_STATE_UNAVAILABLE = "AUTHORIZATION_STATE_UNAVAILABLE";
    /** There is no readable, valid current policy. */
    public static final String POLICY_UNAVAILABLE = "POLICY_UNAVAILABLE";
    /** The current policy is not the version and hash the human approved. */
    public static final String POLICY_CHANGED = "POLICY_CHANGED";
    /** The current policy does not allow this request (or what is left of it after minimization). */
    public static final String POLICY_DENIED = "POLICY_DENIED";
    /** The security API URL or key is not configured. */
    public static final String CONFIGURATION_MISSING = "CONFIGURATION_MISSING";
    /** The configured security API URL cannot be used. */
    public static final String ENDPOINT_INVALID = "ENDPOINT_INVALID";
    /** The configured destination is no longer the host the human approved. */
    public static final String EXECUTION_DESTINATION_CHANGED = "EXECUTION_DESTINATION_CHANGED";
    /** The private value the action needs (the verified email) is not configured. */
    public static final String PRIVATE_VALUE_UNAVAILABLE = "PRIVATE_VALUE_UNAVAILABLE";
    /** The upstream answered with a non-2xx status. */
    public static final String UPSTREAM_REJECTED = "UPSTREAM_REJECTED";
    /** The connection failed or broke; the request may or may not have arrived. */
    public static final String UPSTREAM_FAILED = "UPSTREAM_FAILED";
    /** No complete answer arrived within the deadline. */
    public static final String UPSTREAM_TIMEOUT = "UPSTREAM_TIMEOUT";
    /** The upstream answer is larger than the runtime accepts; it was discarded, not truncated. */
    public static final String UPSTREAM_RESPONSE_TOO_LARGE = "UPSTREAM_RESPONSE_TOO_LARGE";
    /** An unexpected failure inside the runtime; details are in the application log only. */
    public static final String INTERNAL_ERROR = "INTERNAL_ERROR";
    /** A rule refused without naming a reason. */
    public static final String REJECTED = "REJECTED";

    private RejectionCodes() {}
}
