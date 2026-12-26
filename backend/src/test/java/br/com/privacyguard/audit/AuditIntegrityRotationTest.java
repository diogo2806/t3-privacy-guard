package br.com.privacyguard.audit;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import br.com.privacyguard.domain.Severity;
import br.com.privacyguard.persistence.AuditChainHeadRepository;
import br.com.privacyguard.persistence.AuditEventRepository;
import br.com.privacyguard.persistence.IncidentEntity;
import br.com.privacyguard.persistence.IncidentRepository;
import java.time.Instant;
import java.util.UUID;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;

@SpringBootTest
class AuditIntegrityRotationTest {
    private static final String OLD_KEY = "old-audit-integrity-secret-123456789012345";
    private static final String NEW_KEY = "new-audit-integrity-secret-123456789012345";
    private static final String WRONG_KEY = "wrong-audit-integrity-secret-1234567890123";
    private static final String MCP_TOKEN = "mcp-client-test-secret-123456789012345678901";
    private static final String SECURITY_API_KEY = "security-api-test-secret-1234567890123456";
    private static final String OPERATOR_PASSWORD = "operator-test-password-12345678901234567";

    @Autowired AuditEventRepository audits;
    @Autowired AuditChainHeadRepository heads;
    @Autowired IncidentRepository incidents;
    @Autowired PlatformTransactionManager transactionManager;

    private TransactionTemplate transactions;

    @BeforeEach
    void clear() {
        transactions = new TransactionTemplate(transactionManager);
        heads.deleteAll();
        audits.deleteAll();
        incidents.deleteAll();
    }

    @Test
    void rotatedKeyCanVerifyOldEventsAndAppendWithNewVersion() {
        String incidentId = incident();
        AuditIntegrityService oldService = service(OLD_KEY, "old", "");
        inTransaction(() -> oldService.append(incidentId, "INCIDENT_CREATED", "Created"));

        AuditIntegrityService rotatedService = service(NEW_KEY, "new", "old=" + OLD_KEY);
        assertThat(rotatedService.verify(incidentId).state()).isEqualTo(AuditIntegrityState.VERIFIED);

        inTransaction(() -> rotatedService.append(incidentId, "ACTION_PROPOSED", "Action proposed"));
        var verification = rotatedService.verify(incidentId);

        assertThat(verification.state()).isEqualTo(AuditIntegrityState.VERIFIED);
        assertThat(verification.eventsChecked()).isEqualTo(2);
        assertThat(verification.events().getFirst().getIntegrityKeyId()).isEqualTo("old");
        assertThat(verification.events().getLast().getIntegrityKeyId()).isEqualTo("new");
        assertThat(heads.findById(incidentId).orElseThrow().getIntegrityKeyId()).isEqualTo("new");
    }

    @Test
    void restartWithWrongMaterialForSameKeyIdBreaksVerification() {
        String incidentId = incident();
        AuditIntegrityService original = service(OLD_KEY, "old", "");
        inTransaction(() -> original.append(incidentId, "INCIDENT_CREATED", "Created"));

        AuditIntegrityService wrongRestart = service(WRONG_KEY, "old", "");

        assertThat(wrongRestart.verify(incidentId).state()).isEqualTo(AuditIntegrityState.BROKEN);
    }

    @Test
    void currentAuditKeyCannotReuseOtherBackendSecrets() {
        assertThatThrownBy(() -> new AuditIntegrityKeyring(
            MCP_TOKEN,
            "audit",
            "",
            MCP_TOKEN,
            SECURITY_API_KEY,
            OPERATOR_PASSWORD
        )).isInstanceOf(IllegalStateException.class)
          .hasMessageContaining("MCP_TOKEN");
        assertThatThrownBy(() -> new AuditIntegrityKeyring(SECURITY_API_KEY, "audit", "", MCP_TOKEN, SECURITY_API_KEY, OPERATOR_PASSWORD))
            .isInstanceOf(IllegalStateException.class).hasMessageContaining("SECURITY_API_KEY");
        assertThatThrownBy(() -> new AuditIntegrityKeyring(OPERATOR_PASSWORD, "audit", "", MCP_TOKEN, SECURITY_API_KEY, OPERATOR_PASSWORD))
            .isInstanceOf(IllegalStateException.class).hasMessageContaining("OPERATOR_PASSWORD");
    }

    private AuditIntegrityService service(String key, String keyId, String previousKeys) {
        AuditIntegrityKeyring keyring = new AuditIntegrityKeyring(
            key,
            keyId,
            previousKeys,
            MCP_TOKEN,
            SECURITY_API_KEY,
            OPERATOR_PASSWORD
        );
        return new AuditIntegrityService(incidents, audits, heads, keyring, false);
    }

    private String incident() {
        String id = UUID.randomUUID().toString();
        Instant now = Instant.now();
        incidents.saveAndFlush(new IncidentEntity(id, "Synthetic", Severity.CRITICAL, "Synthetic incident", "test", now, now.plusSeconds(3600)));
        return id;
    }

    private void inTransaction(Runnable operation) {
        transactions.executeWithoutResult(status -> operation.run());
    }
}
