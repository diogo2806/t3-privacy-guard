package br.com.privacyguard.runtime.egress;

import java.util.Map;
import java.util.SortedMap;

/**
 * The one place where bytes leave the runtime. {@code body} holds literal values and is sent exactly as given: nothing
 * in it is ever interpreted. {@code privateFields} names the body fields the runtime itself adds from the private
 * profile (field name to profile path); they are resolved only here, right before the request is written, so no other
 * layer ever holds the private value.
 */
public interface ProtectedEgress {
    Response post(String url, Map<String, String> headers, SortedMap<String, String> body, Map<String, String> privateFields);

    record Response(int code, byte[] payload) {
        public Response {
            payload = payload.clone();
        }

        @Override
        public byte[] payload() {
            return payload.clone();
        }
    }
}
