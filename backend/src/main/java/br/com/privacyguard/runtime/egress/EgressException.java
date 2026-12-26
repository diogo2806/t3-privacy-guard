package br.com.privacyguard.runtime.egress;

/** Why an outbound call produced no usable answer. The detail never carries request or response content. */
public class EgressException extends RuntimeException {
    public enum Kind {
        /** A private value the body needs is not configured. Nothing was sent. */
        PRIVATE_VALUE_UNAVAILABLE(false),
        /** The request could not be built (URL, header or body encoding). Nothing was sent. */
        REQUEST_NOT_BUILT(false),
        /** Connection or protocol failure; the request may have arrived. */
        UPSTREAM_ERROR(true),
        /** No complete answer (headers and body) within the deadline. */
        UPSTREAM_TIMEOUT(true),
        /** The answer exceeds the size limit and was discarded. */
        RESPONSE_TOO_LARGE(true);

        private final boolean requestMayHaveLeft;

        Kind(boolean requestMayHaveLeft) {
            this.requestMayHaveLeft = requestMayHaveLeft;
        }

        public boolean requestMayHaveLeft() {
            return requestMayHaveLeft;
        }
    }

    private final Kind kind;

    public EgressException(Kind kind, String detail) {
        super(detail);
        this.kind = kind;
    }

    public Kind kind() {
        return kind;
    }
}
