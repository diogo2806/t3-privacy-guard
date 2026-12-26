package br.com.privacyguard.runtime.store;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import br.com.privacyguard.runtime.policy.AppliedPolicy;
import br.com.privacyguard.runtime.policy.PolicyDocumentParser;
import br.com.privacyguard.runtime.store.ManagedPolicyStore.Change;
import br.com.privacyguard.runtime.store.ManagedPolicyStore.HistoryEntry;
import br.com.privacyguard.runtime.store.ManagedPolicyStore.PolicyChangeException;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.io.UncheckedIOException;
import java.util.HexFormat;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class VersionedPolicyStoreTest {
    private static final Clock CLOCK = Clock.fixed(Instant.parse("2026-10-28T12:00:00Z"), ZoneOffset.UTC);
    private static final ObjectMapper MAPPER = new ObjectMapper();

    @TempDir
    Path temp;

    @Test
    void seedFileBecomesTheFirstVersionAndSurvivesARestart() throws IOException {
        Path seed = writeSeed(policy("v1", "incident_id"));
        VersionedPolicyStore store = store(seed);

        assertThat(current(store).version()).isEqualTo("v1");
        assertThat(store.history()).singleElement().satisfies(entry -> {
            assertThat(entry.operation()).isEqualTo("seed");
            assertThat(entry.caller()).isEqualTo(VersionedPolicyStore.SEED_CALLER);
        });

        VersionedPolicyStore restarted = store(seed);
        assertThat(restarted.history()).hasSize(1);
        assertThat(restarted.current()).get().isEqualTo(store.current().orElseThrow());
    }

    @Test
    void publishRequiresTheCurrentHashAndANewVersion() {
        VersionedPolicyStore store = store(writeSeed(policy("v1", "incident_id")));
        String v1 = current(store).hash();

        assertThatThrownBy(() -> store.publish(policy("v2", "incident_id"), "0".repeat(64), "agent:admin", "alice"))
            .isInstanceOfSatisfying(PolicyChangeException.class, ex -> assertThat(ex.code()).isEqualTo(PolicyChangeException.POLICY_CHANGED));

        Change published = store.publish(policy("v2", "incident_id", "reason"), v1, "agent:admin", "alice");
        assertThat(published.changed()).isTrue();
        assertThat(published.previousVersion()).isEqualTo("v1");
        assertThat(current(store).version()).isEqualTo("v2");

        assertThatThrownBy(() -> store.publish(policy("v1", "incident_id", "reason"), published.hash(), "agent:admin", "alice"))
            .isInstanceOfSatisfying(PolicyChangeException.class, ex -> assertThat(ex.code()).isEqualTo(PolicyChangeException.VERSION_EXISTS));
    }

    @Test
    void republishingTheCurrentDocumentIsANoOp() {
        VersionedPolicyStore store = store(writeSeed(policy("v1", "incident_id")));
        String v1 = current(store).hash();

        Change change = store.publish(policy("v1", "incident_id"), v1, "agent:admin", "alice");

        assertThat(change.changed()).isFalse();
        assertThat(store.history()).hasSize(1);
    }

    @Test
    void invalidDocumentsAreRefusedAndChangeNothing() {
        VersionedPolicyStore store = store(writeSeed(policy("v1", "incident_id")));
        String v1 = current(store).hash();

        assertThatThrownBy(() -> store.publish(policy("v2", "api_key"), v1, "agent:admin", "alice"))
            .isInstanceOfSatisfying(PolicyChangeException.class, ex -> {
                assertThat(ex.code()).isEqualTo(PolicyChangeException.POLICY_INVALID);
                assertThat(ex.getMessage()).contains("forbidden secret field");
            });
        assertThat(current(store).version()).isEqualTo("v1");
    }

    @Test
    void rollbackRestoresAnEarlierVersionAndIsRecorded() {
        VersionedPolicyStore store = store(writeSeed(policy("v1", "incident_id")));
        String v1 = current(store).hash();
        Change v2 = store.publish(policy("v2", "incident_id", "reason"), v1, "agent:admin", "alice");

        Change rolledBack = store.rollback("v1", v2.hash(), "agent:admin", "bob");

        assertThat(rolledBack.changed()).isTrue();
        assertThat(rolledBack.hash()).isEqualTo(v1);
        assertThat(store.history()).extracting(ManagedPolicyStore.HistoryEntry::operation).containsExactly("seed", "publish", "rollback");
        assertThat(store.history().get(2).requestedBy()).isEqualTo("bob");
        assertThatThrownBy(() -> store.rollback("v9", v1, "agent:admin", "bob"))
            .isInstanceOfSatisfying(PolicyChangeException.class, ex -> assertThat(ex.code()).isEqualTo(PolicyChangeException.VERSION_NOT_FOUND));
    }

    @Test
    void aRollbackSurvivesARestartEvenWithTheSeedFileUnchanged() {
        Path seed = writeSeed(policy("v1", "incident_id"));
        VersionedPolicyStore store = store(seed);
        Change v2 = store.publish(policy("v2", "incident_id", "reason"), current(store).hash(), "agent:admin", "alice");
        store.rollback("v1", v2.hash(), "agent:admin", "alice");
        store.publish(policy("v3", "incident_id", "credential_id"), current(store).hash(), "agent:admin", "alice");

        assertThat(current(store(seed)).version()).isEqualTo("v3");
    }

    @Test
    void aSeedWithANewVersionIsPublishedOnRestart() {
        Path seed = writeSeed(policy("v1", "incident_id"));
        store(seed);
        writeSeed(policy("v2", "incident_id", "reason"));

        VersionedPolicyStore restarted = store(seed);

        assertThat(current(restarted).version()).isEqualTo("v2");
        assertThat(restarted.history()).extracting(ManagedPolicyStore.HistoryEntry::operation).containsExactly("seed", "seed");
    }

    @Test
    void versionNamesThatDifferOnlyByCaseOrUseColonsAreStoredSeparately() {
        VersionedPolicyStore store = store(writeSeed(policy("Release:1", "incident_id")));
        store.publish(policy("release:1", "incident_id", "reason"), current(store).hash(), "agent:admin", "alice");

        assertThat(store.version("Release:1").orElseThrow().document().actions().get("revoke-credential").allowedFields()).containsExactly("incident_id");
        assertThat(store.version("release:1").orElseThrow().document().actions().get("revoke-credential").allowedFields())
            .containsExactly("incident_id", "reason");
        assertThat(store.version("../escape")).isEmpty();
    }

    @Test
    void anEditedHistoryStopsStartup() throws IOException {
        Path seed = writeSeed(policy("v1", "incident_id"));
        VersionedPolicyStore store = store(seed);
        store.publish(policy("v2", "incident_id", "reason"), current(store).hash(), "agent:admin", "alice");
        Path history = temp.resolve("policy/history.jsonl");
        Files.writeString(history, Files.readString(history).replace("alice", "mallory"));

        assertThatThrownBy(() -> store(seed)).isInstanceOf(IllegalStateException.class).hasMessageContaining("hash chain is broken");
    }

    @Test
    void aReplacedVersionFileStopsStartup() throws IOException {
        Path seed = writeSeed(policy("v1", "incident_id"));
        store(seed);
        try (var files = Files.list(temp.resolve("policy/versions"))) {
            Path stored = files.findFirst().orElseThrow();
            Files.write(stored, policy("v1", "incident_id", "reason"));
        }

        assertThatThrownBy(() -> store(seed)).isInstanceOf(IllegalStateException.class).hasMessageContaining("does not match its recorded hash");
    }

    @Test
    void withoutSeedOrHistoryThereIsNoPolicyUntilOneIsPublished() {
        VersionedPolicyStore store = store(temp.resolve("missing.json"));
        assertThat(store.current()).isEmpty();

        store.publish(policy("v1", "incident_id"), null, "agent:admin", "alice");

        assertThat(PolicyDocumentParser.parse(store.current().orElseThrow()).version()).isEqualTo("v1");
    }

    // --- a stored version is only what the history says it is ---

    @Test
    void rollbackToAVersionWhoseFileWasEditedIsRefused() throws IOException {
        VersionedPolicyStore store = store(writeSeed(policy("v1", "incident_id")));
        Change v2 = store.publish(policy("v2", "incident_id", "reason"), current(store).hash(), "agent:admin", "alice");
        // Still a well-formed policy named v1, but not the one that was published.
        Files.write(versionFile("v1"), canonical(policy("v1", "incident_id", "credential_id", "reason")));

        assertThatThrownBy(() -> store.rollback("v1", v2.hash(), "agent:admin", "mallory"))
            .isInstanceOfSatisfying(PolicyChangeException.class, ex -> assertThat(ex.code()).isEqualTo(PolicyChangeException.VERSION_INTEGRITY_FAILED));
        assertThatThrownBy(() -> store.version("v1"))
            .isInstanceOfSatisfying(PolicyChangeException.class, ex -> assertThat(ex.code()).isEqualTo(PolicyChangeException.VERSION_INTEGRITY_FAILED));
        assertThat(current(store).version()).isEqualTo("v2");
        assertThat(store.history()).hasSize(2);
        // The current version is untouched, so a restart still works and still refuses the edited one.
        VersionedPolicyStore restarted = store(temp.resolve("missing.json"));
        assertThat(current(restarted).version()).isEqualTo("v2");
        assertThatThrownBy(() -> restarted.rollback("v1", v2.hash(), "agent:admin", "mallory")).isInstanceOf(PolicyChangeException.class);
    }

    @Test
    void aStoredVersionThatIsUnreadableOrMissingIsAnIntegrityFailureNotANewVersion() throws IOException {
        VersionedPolicyStore store = store(writeSeed(policy("v1", "incident_id")));
        Change v2 = store.publish(policy("v2", "incident_id", "reason"), current(store).hash(), "agent:admin", "alice");

        for (byte[] content : List.of("not json".getBytes(StandardCharsets.UTF_8), canonical(policy("v7", "incident_id")))) {
            Files.write(versionFile("v1"), content);
            assertThatThrownBy(() -> store.rollback("v1", v2.hash(), "agent:admin", "bob"))
                .isInstanceOfSatisfying(PolicyChangeException.class, ex -> assertThat(ex.code()).isEqualTo(PolicyChangeException.VERSION_INTEGRITY_FAILED));
        }
        Files.delete(versionFile("v1"));
        assertThatThrownBy(() -> store.rollback("v1", v2.hash(), "agent:admin", "bob"))
            .isInstanceOfSatisfying(PolicyChangeException.class, ex -> assertThat(ex.code()).isEqualTo(PolicyChangeException.VERSION_INTEGRITY_FAILED));
        // It was published once, so the name stays taken: it cannot be re-published with other content.
        assertThatThrownBy(() -> store.publish(policy("v1", "incident_id", "reason"), v2.hash(), "agent:admin", "bob"))
            .isInstanceOfSatisfying(PolicyChangeException.class, ex -> assertThat(ex.code()).isEqualTo(PolicyChangeException.VERSION_EXISTS));
        assertThat(current(store).version()).isEqualTo("v2");
    }

    @Test
    void aFileDroppedIntoTheVersionsDirectoryIsNeverActivated() throws IOException {
        VersionedPolicyStore store = store(writeSeed(policy("v1", "incident_id")));
        String v1 = current(store).hash();
        Files.write(versionFile("v9"), canonical(policy("v9", "incident_id", "credential_id", "reason")));

        assertThat(store.version("v9")).isEmpty();
        assertThatThrownBy(() -> store.rollback("v9", v1, "agent:admin", "mallory"))
            .isInstanceOfSatisfying(PolicyChangeException.class, ex -> assertThat(ex.code()).isEqualTo(PolicyChangeException.VERSION_NOT_FOUND));
        assertThat(current(store(temp.resolve("missing.json"))).version()).isEqualTo("v1");
    }

    @Test
    void aVersionFileLeftWithoutHistoryDoesNotBlockPublishingThatVersion() throws IOException {
        VersionedPolicyStore store = store(writeSeed(policy("v1", "incident_id")));
        // What a crash between the two writes leaves behind: the file, and no history entry.
        Files.write(versionFile("v2"), canonical(policy("v2", "incident_id", "credential_id")));

        Change published = store.publish(policy("v2", "incident_id", "reason"), current(store).hash(), "agent:admin", "alice");

        assertThat(published.changed()).isTrue();
        assertThat(Files.readAllBytes(versionFile("v2"))).isEqualTo(canonical(policy("v2", "incident_id", "reason")));
        VersionedPolicyStore restarted = store(temp.resolve("missing.json"));
        assertThat(current(restarted).hash()).isEqualTo(published.hash());
        assertThat(restarted.version("v2").orElseThrow().hash()).isEqualTo(published.hash());
    }

    @Test
    void aSeedIsPublishedOverALeftoverFileOfItsVersion() throws IOException {
        Files.createDirectories(temp.resolve("policy/versions"));
        Files.write(versionFile("v1"), canonical(policy("v1", "incident_id", "credential_id")));

        VersionedPolicyStore store = store(writeSeed(policy("v1", "incident_id")));

        assertThat(current(store).hash()).isEqualTo(PolicyDocumentParser.parse(policy("v1", "incident_id")).hash());
        assertThat(store.history()).singleElement().satisfies(entry -> assertThat(entry.operation()).isEqualTo("seed"));
    }

    @Test
    void aFailedHistoryWriteLeavesNoVersionBehindAndNothingChanges() throws IOException {
        VersionedPolicyStore store = store(temp.resolve("missing.json"));
        Path history = temp.resolve("policy/history.jsonl");
        // A directory in the place of the history file: the version file can be written, the history entry cannot.
        Files.createDirectories(history);
        assertThat(store.writable()).isFalse();

        assertThatThrownBy(() -> store.publish(policy("v1", "incident_id"), null, "agent:admin", "alice")).isInstanceOf(UncheckedIOException.class);

        assertThat(versionFile("v1")).doesNotExist();
        try (var files = Files.list(temp.resolve("policy/versions"))) {
            assertThat(files).isEmpty();
        }
        assertThat(store.current()).isEmpty();
        assertThat(store.history()).isEmpty();

        Files.delete(history);
        assertThat(store.writable()).isTrue();
        assertThat(store.publish(policy("v1", "incident_id"), null, "agent:admin", "alice").changed()).isTrue();
        assertThat(current(store(temp.resolve("missing.json"))).version()).isEqualTo("v1");
    }

    // --- hosts: strict for what is published now, tolerant for what was published before ---

    @Test
    void aPolicyWithAHostThatCouldNeverBeCalledIsNotPublished() {
        VersionedPolicyStore store = store(writeSeed(policy("v1", "incident_id")));
        String v1 = current(store).hash();
        for (String host : List.of("security_api", "security.example.", "-security.example", "sécurité.example", "a..b")) {
            assertThatThrownBy(() -> store.publish(policyForHost("v2", host), v1, "agent:admin", "alice"))
                .isInstanceOfSatisfying(PolicyChangeException.class, ex -> {
                    assertThat(ex.code()).isEqualTo(PolicyChangeException.POLICY_INVALID);
                    assertThat(ex.getMessage()).contains("cannot be executed");
                });
        }
        assertThat(store.history()).hasSize(1);
        assertThat(store.publish(policyForHost("v2", "security-api.internal"), v1, "agent:admin", "alice").changed()).isTrue();
    }

    @Test
    void aSeedWithAHostThatCouldNeverBeCalledIsIgnored() {
        VersionedPolicyStore store = store(writeSeed(policyForHost("v1", "security_api")));
        assertThat(store.current()).isEmpty();
        assertThat(store.history()).isEmpty();
    }

    @Test
    void aVolumeWrittenBeforeTheStricterHostRuleStillOpens() throws IOException {
        // A version published when "security_api" was still accepted: file and history entry written as they were then.
        AppliedPolicy old = PolicyDocumentParser.parse(policyForHost("v1", "security_api"));
        Files.createDirectories(temp.resolve("policy/versions"));
        Files.write(versionFile("v1"), PolicyDocumentParser.canonicalBytes(old.document()));
        HistoryEntry unsigned = new HistoryEntry(1, "", CLOCK.millis(), "seed", "v1", old.hash(), null, null, VersionedPolicyStore.SEED_CALLER, null);
        HistoryEntry entry = new HistoryEntry(1, VersionedPolicyStore.chainHash("0".repeat(64), unsigned), unsigned.timestampMs(), "seed", "v1", old.hash(),
            null, null, VersionedPolicyStore.SEED_CALLER, null);
        Files.writeString(temp.resolve("policy/history.jsonl"), MAPPER.writeValueAsString(entry) + "\n");

        VersionedPolicyStore store = store(temp.resolve("missing.json"));

        assertThat(current(store).hash()).isEqualTo(old.hash());
        Change v2 = store.publish(policy("v2", "incident_id"), old.hash(), "agent:admin", "alice");
        assertThat(store.rollback("v1", v2.hash(), "agent:admin", "alice").hash()).isEqualTo(old.hash());
    }

    private static AppliedPolicy current(VersionedPolicyStore store) {
        return PolicyDocumentParser.parse(store.current().orElseThrow());
    }

    private Path versionFile(String version) {
        return temp.resolve("policy/versions").resolve(HexFormat.of().formatHex(version.getBytes(StandardCharsets.UTF_8)) + ".json");
    }

    private static byte[] canonical(byte[] document) {
        return PolicyDocumentParser.canonicalBytes(PolicyDocumentParser.parse(document).document());
    }

    private static byte[] policyForHost(String version, String host) {
        return new String(policy(version, "incident_id"), StandardCharsets.UTF_8).replace("security.example", host).getBytes(StandardCharsets.UTF_8);
    }

    private VersionedPolicyStore store(Path seed) {
        return new VersionedPolicyStore(temp.resolve("policy"), seed, MAPPER, CLOCK);
    }

    private Path writeSeed(byte[] document) {
        try {
            Path seed = temp.resolve("seed.json");
            Files.write(seed, document);
            return seed;
        } catch (IOException ex) {
            throw new IllegalStateException(ex);
        }
    }

    private static byte[] policy(String version, String... revokeFields) {
        String fields = String.join("\",\"", List.of(revokeFields));
        return ("""
            {"version":"%s","actions":{"revoke-credential":{"purpose":"incident-remediation","allowed_fields":["%s"],
            "allowed_hosts":["security.example"],"allowed_private_refs":[],"requires_host":true,"requires_human_authorization":true}}}"""
            .formatted(version, fields)).getBytes(StandardCharsets.UTF_8);
    }
}
