package br.com.privacyguard.runtime.egress;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import br.com.privacyguard.runtime.store.PrivateProfileStore;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.TreeMap;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

/** The only place a private value exists: written into its own JSON string field right before sending. */
class HttpProtectedEgressTest {
    private static final ObjectMapper MAPPER = new ObjectMapper();
    private static final String EMAIL_PATH = PrivateProfileStore.VERIFIED_EMAIL_PATH;
    private static final Map<String, String> RECIPIENT = Map.of("recipient", EMAIL_PATH);
    private final List<String> receivedBodies = new ArrayList<>();
    private final List<String> receivedAuthorization = new ArrayList<>();
    private final CountDownLatch release = new CountDownLatch(1);
    private HttpServer server;

    @BeforeEach
    void start() throws Exception {
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.setExecutor(Executors.newCachedThreadPool());
        server.createContext("/execute", exchange -> {
            receivedBodies.add(new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8));
            receivedAuthorization.add(exchange.getRequestHeaders().getFirst("Authorization"));
            respond(exchange, 202, "{\"operation_id\":\"op-1\"}".getBytes(StandardCharsets.UTF_8));
        });
        server.createContext("/redirect", exchange -> {
            exchange.getResponseHeaders().add("Location", "/execute");
            exchange.sendResponseHeaders(302, -1);
            exchange.close();
        });
        // Headers arrive at once; the body starts and then stalls until the test ends.
        server.createContext("/slow-body", exchange -> {
            exchange.getRequestBody().readAllBytes();
            exchange.sendResponseHeaders(200, 0);
            try (OutputStream out = exchange.getResponseBody()) {
                out.write("{\"operation_id\":".getBytes(StandardCharsets.UTF_8));
                out.flush();
                await();
            }
        });
        // Nothing is answered until the test ends.
        server.createContext("/slow-headers", exchange -> {
            exchange.getRequestBody().readAllBytes();
            await();
            exchange.close();
        });
        server.createContext("/at-limit", exchange -> respond(exchange, 200, new byte[HttpProtectedEgress.MAX_RESPONSE_BYTES]));
        server.createContext("/over-limit", exchange -> respond(exchange, 200, new byte[HttpProtectedEgress.MAX_RESPONSE_BYTES + 1]));
        // Chunked, so the size is not announced: the limit must hold while reading.
        server.createContext("/over-limit-chunked", exchange -> {
            exchange.getRequestBody().readAllBytes();
            exchange.sendResponseHeaders(200, 0);
            try (OutputStream out = exchange.getResponseBody()) {
                byte[] chunk = new byte[8 * 1024];
                for (int written = 0; written <= HttpProtectedEgress.MAX_RESPONSE_BYTES; written += chunk.length) out.write(chunk);
            } catch (IOException ignored) {
                // The client stops reading once the limit is passed.
            }
        });
        server.start();
    }

    @AfterEach
    void stop() {
        release.countDown();
        server.stop(0);
    }

    private void await() {
        try {
            release.await(30, TimeUnit.SECONDS);
        } catch (InterruptedException ex) {
            Thread.currentThread().interrupt();
        }
    }

    private static void respond(HttpExchange exchange, int status, byte[] body) throws IOException {
        exchange.getRequestBody().readAllBytes();
        exchange.sendResponseHeaders(status, body.length);
        exchange.getResponseBody().write(body);
        exchange.close();
    }

    private String url(String path) {
        return "http://127.0.0.1:" + server.getAddress().getPort() + path;
    }

    private static PrivateProfileStore profile(String verifiedEmail) {
        return path -> EMAIL_PATH.equals(path) ? Optional.ofNullable(verifiedEmail) : Optional.empty();
    }

    private static HttpProtectedEgress egress(String verifiedEmail) {
        return new HttpProtectedEgress(profile(verifiedEmail), MAPPER, 5_000);
    }

    private static HttpProtectedEgress shortDeadline() {
        return new HttpProtectedEgress(profile("soc@example.test"), MAPPER, HttpProtectedEgress.MIN_TIMEOUT_MS);
    }

    private static TreeMap<String, String> notificationBody() {
        return new TreeMap<>(Map.of("request_id", "r2", "action", "notify-security"));
    }

    private static EgressException.Kind kindOf(Throwable error) {
        return ((EgressException) error).kind();
    }

    @Test
    void thePrivateValueIsAddedOnlyInTheBytesSentUpstream() throws Exception {
        ProtectedEgress.Response response = egress("soc@example.test")
            .post(url("/execute"), Map.of("Authorization", "Bearer key-123"), notificationBody(), RECIPIENT);

        assertThat(response.code()).isEqualTo(202);
        assertThat(new String(response.payload(), StandardCharsets.UTF_8)).isEqualTo("{\"operation_id\":\"op-1\"}");
        assertThat(receivedAuthorization).containsExactly("Bearer key-123");
        JsonNode sent = MAPPER.readTree(receivedBodies.get(0));
        assertThat(sent.get("recipient").asText()).isEqualTo("soc@example.test");
        assertThat(sent.get("request_id").asText()).isEqualTo("r2");
    }

    @Test
    void literalValuesAreNeverInterpretedEvenWhenTheyLookLikeAMarker() throws Exception {
        String marker = "{{" + EMAIL_PATH + "}}";
        TreeMap<String, String> body = notificationBody();
        body.put("request_id", marker);
        body.put("summary", "template " + marker + " and {{profile.home_address}} and {{unknown}}");

        egress("soc@example.test").post(url("/execute"), Map.of(), body, Map.of());

        JsonNode sent = MAPPER.readTree(receivedBodies.get(0));
        assertThat(sent.get("request_id").asText()).isEqualTo(marker);
        assertThat(sent.get("summary").asText()).isEqualTo("template " + marker + " and {{profile.home_address}} and {{unknown}}");
        assertThat(receivedBodies.get(0)).doesNotContain("soc@example.test");
        assertThat(sent.has("recipient")).isFalse();
    }

    @Test
    void aPrivateFieldReplacesALiteralOfTheSameNameInsteadOfLeavingBoth() throws Exception {
        TreeMap<String, String> body = notificationBody();
        body.put("recipient", "attacker@example.test");
        egress("soc@example.test").post(url("/execute"), Map.of(), body, RECIPIENT);
        assertThat(receivedBodies.get(0)).doesNotContain("attacker@example.test").contains("soc@example.test");
    }

    @Test
    void aPrivateValueCannotChangeTheJsonStructure() throws Exception {
        egress("x\",\"action\":\"delete-everything").post(url("/execute"), Map.of(), notificationBody(), RECIPIENT);
        JsonNode sent = MAPPER.readTree(receivedBodies.get(0));
        assertThat(sent.get("action").asText()).isEqualTo("notify-security");
        assertThat(sent.get("recipient").asText()).isEqualTo("x\",\"action\":\"delete-everything");
    }

    @Test
    void aMissingPrivateValueFailsBeforeAnyRequest() {
        assertThatThrownBy(() -> egress(null).post(url("/execute"), Map.of(), notificationBody(), RECIPIENT))
            .isInstanceOf(EgressException.class)
            .satisfies(error -> {
                assertThat(kindOf(error)).isEqualTo(EgressException.Kind.PRIVATE_VALUE_UNAVAILABLE);
                assertThat(kindOf(error).requestMayHaveLeft()).isFalse();
            });
        assertThatThrownBy(() -> egress("soc@example.test").post(url("/execute"), Map.of(), notificationBody(), Map.of("address", "profile.home_address")))
            .isInstanceOf(EgressException.class)
            .satisfies(error -> assertThat(kindOf(error)).isEqualTo(EgressException.Kind.PRIVATE_VALUE_UNAVAILABLE));
        assertThat(receivedBodies).isEmpty();
    }

    @Test
    void aRequestThatCannotBeBuiltIsRefusedBeforeAnythingIsSent() {
        assertThatThrownBy(() -> egress("soc@example.test").post(url("/execute"), Map.of("Idempotency-Key", "line\nbreak"), notificationBody(), Map.of()))
            .isInstanceOf(EgressException.class)
            .satisfies(error -> {
                assertThat(kindOf(error)).isEqualTo(EgressException.Kind.REQUEST_NOT_BUILT);
                assertThat(kindOf(error).requestMayHaveLeft()).isFalse();
            });
        assertThatThrownBy(() -> egress("soc@example.test").post("http://bad host/execute", Map.of(), notificationBody(), Map.of()))
            .isInstanceOf(EgressException.class)
            .satisfies(error -> assertThat(kindOf(error)).isEqualTo(EgressException.Kind.REQUEST_NOT_BUILT));
        assertThat(receivedBodies).isEmpty();
    }

    @Test
    void redirectsAreNotFollowed() {
        ProtectedEgress.Response response = egress("soc@example.test").post(url("/redirect"), Map.of(), notificationBody(), RECIPIENT);
        assertThat(response.code()).isEqualTo(302);
        assertThat(receivedBodies).isEmpty();
    }

    @Test
    void unreachableUpstreamIsAnUpstreamError() {
        String closed = url("/execute");
        server.stop(0);
        assertThatThrownBy(() -> egress("soc@example.test").post(closed, Map.of(), notificationBody(), RECIPIENT))
            .isInstanceOf(EgressException.class)
            .satisfies(error -> {
                assertThat(kindOf(error)).isEqualTo(EgressException.Kind.UPSTREAM_ERROR);
                assertThat(kindOf(error).requestMayHaveLeft()).isTrue();
            });
    }

    @Test
    void theDeadlineCoversTheBodyNotOnlyTheHeaders() {
        long startedAt = System.nanoTime();
        assertThatThrownBy(() -> shortDeadline().post(url("/slow-body"), Map.of(), notificationBody(), Map.of()))
            .isInstanceOf(EgressException.class)
            .satisfies(error -> {
                assertThat(kindOf(error)).isEqualTo(EgressException.Kind.UPSTREAM_TIMEOUT);
                assertThat(kindOf(error).requestMayHaveLeft()).isTrue();
            });
        // The server would hold the body for 30 s; the call returns close to the 1 s deadline.
        assertThat(TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - startedAt)).isBetween(900L, 6_000L);
    }

    @Test
    void anUpstreamThatNeverAnswersIsATimeout() {
        long startedAt = System.nanoTime();
        assertThatThrownBy(() -> shortDeadline().post(url("/slow-headers"), Map.of(), notificationBody(), Map.of()))
            .isInstanceOf(EgressException.class)
            .satisfies(error -> assertThat(kindOf(error)).isEqualTo(EgressException.Kind.UPSTREAM_TIMEOUT));
        assertThat(TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - startedAt)).isBetween(900L, 6_000L);
    }

    @Test
    void anAnswerAboveTheLimitIsRefusedNotTruncated() {
        assertThat(egress("soc@example.test").post(url("/at-limit"), Map.of(), notificationBody(), Map.of()).payload())
            .hasSize(HttpProtectedEgress.MAX_RESPONSE_BYTES);
        for (String path : List.of("/over-limit", "/over-limit-chunked")) {
            assertThatThrownBy(() -> egress("soc@example.test").post(url(path), Map.of(), notificationBody(), Map.of()))
                .isInstanceOf(EgressException.class)
                .satisfies(error -> {
                    assertThat(kindOf(error)).isEqualTo(EgressException.Kind.RESPONSE_TOO_LARGE);
                    assertThat(kindOf(error).requestMayHaveLeft()).isTrue();
                });
        }
    }

    @Test
    void theDeadlineIsCheckedAtStartup() {
        for (long invalid : new long[] {0, -1, 999, 120_001, Long.MAX_VALUE}) {
            assertThatThrownBy(() -> new HttpProtectedEgress(profile(null), MAPPER, invalid))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("GUARD_RUNTIME_EGRESS_TIMEOUT_MS");
        }
        new HttpProtectedEgress(profile(null), MAPPER, 1_000);
        new HttpProtectedEgress(profile(null), MAPPER, 120_000);
    }
}
