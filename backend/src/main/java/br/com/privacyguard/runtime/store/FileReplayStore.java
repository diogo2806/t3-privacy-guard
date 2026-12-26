package br.com.privacyguard.runtime.store;

import br.com.privacyguard.runtime.authorization.AuthorizationClaims;
import br.com.privacyguard.runtime.authorization.ReplayBucket;
import br.com.privacyguard.runtime.authorization.ReplayStore;
import br.com.privacyguard.runtime.contract.ContractRejectedException;
import br.com.privacyguard.runtime.contract.RejectionCodes;
import com.fasterxml.jackson.annotation.JsonProperty;
import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

/**
 * Nonce buckets in one JSON file, read-modify-write under a lock, forced to disk and replaced atomically. Correct for
 * a single application instance; several instances need a shared transactional store instead.
 */
@Component
public class FileReplayStore implements ReplayStore {
    private static final TypeReference<Map<String, StoredBucket>> STORED = new TypeReference<>() {};

    private final Path file;
    private final ObjectMapper mapper;

    public FileReplayStore(@Value("${privacy-guard.guard-runtime.replay-file:}") String file, ObjectMapper mapper) {
        if (file == null || file.isBlank()) throw new IllegalStateException("GUARD_RUNTIME_REPLAY_FILE is required");
        this.file = Path.of(file.trim()).toAbsolutePath().normalize();
        this.mapper = mapper;
    }

    @Override
    public synchronized void consume(AuthorizationClaims claims, long nowMs) {
        Map<String, StoredBucket> buckets = read();
        String slot = ReplayBucket.slotKey(claims);
        StoredBucket stored = buckets.get(slot);
        ReplayBucket current = stored == null ? ReplayBucket.empty() : stored.toBucket();
        buckets.put(slot, StoredBucket.from(current.consume(claims, nowMs)));
        write(buckets);
    }

    @Override
    public boolean writable() {
        return DurableFiles.writable(file);
    }

    private Map<String, StoredBucket> read() {
        byte[] bytes;
        try {
            bytes = Files.readAllBytes(file);
        } catch (NoSuchFileException ex) {
            return new LinkedHashMap<>();
        } catch (IOException ex) {
            throw new ContractRejectedException(RejectionCodes.AUTHORIZATION_STATE_UNAVAILABLE, "authorization replay store is unavailable");
        }
        Map<String, StoredBucket> stored;
        try {
            stored = mapper.readValue(bytes, STORED);
        } catch (IOException ex) {
            throw new ContractRejectedException(RejectionCodes.AUTHORIZATION_STATE_UNAVAILABLE, "authorization replay store is invalid");
        }
        // A file holding JSON null (or a null bucket) is not an empty store: treating it as one would forget used nonces.
        if (stored == null || stored.containsValue(null)) {
            throw new ContractRejectedException(RejectionCodes.AUTHORIZATION_STATE_UNAVAILABLE, "authorization replay store is invalid");
        }
        return new LinkedHashMap<>(stored);
    }

    private void write(Map<String, StoredBucket> buckets) {
        try {
            DurableFiles.replace(file, mapper.writeValueAsBytes(buckets));
        } catch (IOException ex) {
            throw new ContractRejectedException(RejectionCodes.AUTHORIZATION_STATE_UNAVAILABLE, "authorization replay state could not be persisted");
        }
    }

    /** Persisted shape; field names are fixed because existing files must keep opening. */
    private record StoredBucket(long epoch, List<StoredEntry> entries) {
        static StoredBucket from(ReplayBucket bucket) {
            return new StoredBucket(bucket.epoch(), bucket.entries().stream()
                .map(entry -> new StoredEntry(entry.nonceHash(), entry.expiresAt())).toList());
        }

        ReplayBucket toBucket() {
            return new ReplayBucket(epoch, entries == null ? List.of() : entries.stream()
                .map(entry -> new ReplayBucket.Entry(entry.nonceHash(), entry.expiresAt())).toList());
        }
    }

    private record StoredEntry(@JsonProperty("nonce_hash") String nonceHash, @JsonProperty("expires_at") long expiresAt) {}
}
