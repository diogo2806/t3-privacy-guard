package br.com.privacyguard.runtime.egress;

import br.com.privacyguard.runtime.store.PrivateProfileStore;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.net.http.HttpTimeoutException;
import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.SortedMap;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionStage;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.Flow;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

/**
 * HTTP POST with a JSON object body. The deadline covers the whole exchange (connect, headers and body), redirects are
 * never followed, and an answer above {@link #MAX_RESPONSE_BYTES} is refused instead of being cut short.
 */
@Component
public class HttpProtectedEgress implements ProtectedEgress {
    public static final int MAX_RESPONSE_BYTES = 64 * 1024;
    public static final long MIN_TIMEOUT_MS = 1_000;
    public static final long MAX_TIMEOUT_MS = 120_000;

    private final PrivateProfileStore profiles;
    private final ObjectMapper mapper;
    private final HttpClient client;
    private final Duration timeout;

    public HttpProtectedEgress(
        PrivateProfileStore profiles,
        ObjectMapper mapper,
        @Value("${privacy-guard.guard-runtime.egress.timeout-ms:15000}") long timeoutMs
    ) {
        if (timeoutMs < MIN_TIMEOUT_MS || timeoutMs > MAX_TIMEOUT_MS) {
            throw new IllegalStateException("GUARD_RUNTIME_EGRESS_TIMEOUT_MS must be between " + MIN_TIMEOUT_MS + " and " + MAX_TIMEOUT_MS);
        }
        this.profiles = profiles;
        this.mapper = mapper;
        this.timeout = Duration.ofMillis(timeoutMs);
        this.client = HttpClient.newBuilder()
            .connectTimeout(Duration.ofMillis(Math.min(timeoutMs, 5_000)))
            .followRedirects(HttpClient.Redirect.NEVER)
            .build();
    }

    @Override
    public Response post(String url, Map<String, String> headers, SortedMap<String, String> body, Map<String, String> privateFields) {
        byte[] payload = serialize(assemble(body, privateFields));
        HttpRequest request;
        try {
            HttpRequest.Builder builder = HttpRequest.newBuilder(URI.create(url))
                .timeout(timeout)
                .POST(HttpRequest.BodyPublishers.ofByteArray(payload));
            headers.forEach(builder::header);
            request = builder.build();
        } catch (IllegalArgumentException | IllegalStateException ex) {
            throw new EgressException(EgressException.Kind.REQUEST_NOT_BUILT, ex.getClass().getSimpleName());
        }
        CompletableFuture<HttpResponse<Captured>> exchange = client.sendAsync(request, info -> new CappedBody(MAX_RESPONSE_BYTES));
        try {
            HttpResponse<Captured> response = exchange.get(timeout.toMillis(), TimeUnit.MILLISECONDS);
            if (response.body().tooLarge()) {
                throw new EgressException(EgressException.Kind.RESPONSE_TOO_LARGE, "response exceeds " + MAX_RESPONSE_BYTES + " bytes");
            }
            return new Response(response.statusCode(), response.body().bytes());
        } catch (TimeoutException ex) {
            exchange.cancel(true);
            throw new EgressException(EgressException.Kind.UPSTREAM_TIMEOUT, "deadline exceeded");
        } catch (ExecutionException ex) {
            Throwable cause = ex.getCause() == null ? ex : ex.getCause();
            if (cause instanceof HttpTimeoutException) throw new EgressException(EgressException.Kind.UPSTREAM_TIMEOUT, "deadline exceeded");
            throw new EgressException(EgressException.Kind.UPSTREAM_ERROR, cause.getClass().getSimpleName());
        } catch (InterruptedException ex) {
            exchange.cancel(true);
            Thread.currentThread().interrupt();
            throw new EgressException(EgressException.Kind.UPSTREAM_ERROR, "interrupted");
        }
    }

    /**
     * Literal values are copied as they are; each private field is then read from the profile. Values are written as
     * JSON strings, so neither a literal nor a private value can alter the JSON structure.
     */
    ObjectNode assemble(SortedMap<String, String> body, Map<String, String> privateFields) {
        ObjectNode assembled = mapper.createObjectNode();
        body.forEach(assembled::put);
        privateFields.forEach((field, path) -> assembled.put(field, profiles.resolve(path)
            .orElseThrow(() -> new EgressException(EgressException.Kind.PRIVATE_VALUE_UNAVAILABLE, "private value is not configured"))));
        return assembled;
    }

    private byte[] serialize(ObjectNode body) {
        try {
            return mapper.writeValueAsBytes(body);
        } catch (IOException ex) {
            throw new EgressException(EgressException.Kind.REQUEST_NOT_BUILT, "encoding failed");
        }
    }

    private record Captured(byte[] bytes, boolean tooLarge) {}

    /** Collects the body up to the limit; one byte more cancels the transfer and marks the answer as too large. */
    private static final class CappedBody implements HttpResponse.BodySubscriber<Captured> {
        private final int limit;
        private final CompletableFuture<Captured> result = new CompletableFuture<>();
        private final ByteArrayOutputStream collected = new ByteArrayOutputStream();
        private Flow.Subscription subscription;

        CappedBody(int limit) {
            this.limit = limit;
        }

        @Override
        public CompletionStage<Captured> getBody() {
            return result;
        }

        @Override
        public void onSubscribe(Flow.Subscription subscription) {
            this.subscription = subscription;
            subscription.request(Long.MAX_VALUE);
        }

        @Override
        public void onNext(List<ByteBuffer> buffers) {
            if (result.isDone()) return;
            for (ByteBuffer buffer : buffers) {
                if (collected.size() + buffer.remaining() > limit) {
                    subscription.cancel();
                    result.complete(new Captured(new byte[0], true));
                    return;
                }
                byte[] chunk = new byte[buffer.remaining()];
                buffer.get(chunk);
                collected.writeBytes(chunk);
            }
        }

        @Override
        public void onError(Throwable error) {
            result.completeExceptionally(error);
        }

        @Override
        public void onComplete() {
            result.complete(new Captured(collected.toByteArray(), false));
        }
    }
}
