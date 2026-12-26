package br.com.privacyguard.runtime.testing;

import br.com.privacyguard.runtime.GuardRuntime;
import br.com.privacyguard.runtime.activity.FileActivityLog;
import br.com.privacyguard.runtime.authorization.CapabilityKeyPair;
import br.com.privacyguard.runtime.authorization.RemediationAuthorizer;
import br.com.privacyguard.runtime.egress.ProtectedEgress;
import br.com.privacyguard.runtime.remediation.RemediationService;
import br.com.privacyguard.runtime.status.RuntimeReadinessService;
import br.com.privacyguard.runtime.store.ConfiguredPrivateProfileStore;
import br.com.privacyguard.runtime.store.FilePolicyStore;
import br.com.privacyguard.runtime.store.FileReplayStore;
import br.com.privacyguard.runtime.store.PolicyStore;
import br.com.privacyguard.runtime.store.VersionedPolicyStore;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Clock;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.SortedMap;

/**
 * The real guard runtime wired by hand in a temporary directory, with only the outbound HTTP call replaced by a
 * recorder. Tests of the application's runtime clients use it to exercise the true in-process path end to end.
 */
public final class RuntimeFixture {
    public static final String POLICY = """
        {"version":"2026-10-28.1","actions":{
          "create-incident":{"purpose":"incident-recording","allowed_fields":["incident_id"],"allowed_hosts":[],"allowed_private_refs":[],"requires_host":false,"requires_human_authorization":false},
          "notify-security":{"purpose":"incident-notification","allowed_fields":["incident_id","severity","summary"],"allowed_hosts":["security.example"],"allowed_private_refs":["verified_email"],"requires_host":true,"requires_human_authorization":true},
          "revoke-credential":{"purpose":"incident-remediation","allowed_fields":["incident_id","credential_id","reason"],"allowed_hosts":["security.example","other.example"],"allowed_private_refs":[],"requires_host":true,"requires_human_authorization":true}}}""";

    /** One outbound call as the egress layer received it. */
    public record EgressCall(String url, Map<String, String> headers, SortedMap<String, String> body, Map<String, String> privateFields) {}

    public final ObjectMapper mapper = new ObjectMapper();
    public final Map<String, String> secrets = new HashMap<>();
    public final List<EgressCall> calls = new ArrayList<>();
    public final CapabilityKeyPair keys = new CapabilityKeyPair();
    public final GuardRuntime runtime;
    public final Path directory;
    /** What the recorder answers next; a failure, when set, wins. */
    public ProtectedEgress.Response nextResponse =
        new ProtectedEgress.Response(202, "{\"operation_id\":\"op-1\"}".getBytes(StandardCharsets.UTF_8));
    public RuntimeException nextFailure;

    private RuntimeFixture(Path directory, boolean managedPolicy, String verifiedEmail) {
        this.directory = directory;
        secrets.put("security_api_url", "https://security.example/api/security/remediation/execute");
        secrets.put("security_verification_url", "https://security.example/api/security/remediation/verify");
        secrets.put("security_api_key", "fixture-security-api-key-0123456789");
        Clock clock = Clock.systemUTC();
        Path seed = directory.resolve("seed.json");
        try {
            Files.writeString(seed, POLICY);
        } catch (IOException ex) {
            throw new UncheckedIOException(ex);
        }
        PolicyStore policies = managedPolicy
            ? new VersionedPolicyStore(directory.resolve("policy"), seed, mapper, clock)
            : new FilePolicyStore(seed.toString());
        ProtectedEgress recorder = (url, headers, body, privateFields) -> {
            if (nextFailure != null) throw nextFailure;
            calls.add(new EgressCall(url, Map.copyOf(headers), body, Map.copyOf(privateFields)));
            return nextResponse;
        };
        ConfiguredPrivateProfileStore profiles = new ConfiguredPrivateProfileStore(verifiedEmail);
        FileReplayStore replays = new FileReplayStore(directory.resolve("replay.json").toString(), mapper);
        RemediationAuthorizer authorizer = new RemediationAuthorizer(keys, replays);
        RemediationService remediation = new RemediationService(
            authorizer, policies, key -> Optional.ofNullable(secrets.get(key)), profiles, recorder, clock, false);
        FileActivityLog activity = new FileActivityLog(directory.resolve("activity.jsonl").toString(), "acme", mapper, clock);
        RuntimeReadinessService readiness = new RuntimeReadinessService(
            policies, key -> Optional.ofNullable(secrets.get(key)), profiles, activity, replays, mapper, "acme", false);
        this.runtime = new GuardRuntime(policies, remediation, readiness, activity, mapper);
    }

    /** Versioned policy directory, seeded with {@link #POLICY}, and a verified email configured. */
    public static RuntimeFixture managed(Path directory) {
        return new RuntimeFixture(directory, true, "soc-private@example.test");
    }

    /** The policy is a read-only file: nothing can be published. */
    public static RuntimeFixture fileOnly(Path directory) {
        return new RuntimeFixture(directory, false, "soc-private@example.test");
    }

    public static RuntimeFixture withoutVerifiedEmail(Path directory) {
        return new RuntimeFixture(directory, true, "");
    }
}
