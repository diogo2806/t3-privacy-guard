package br.com.privacyguard.persistence;

import java.time.Instant;
import java.util.List;
import java.util.Optional;
import org.springframework.data.jpa.repository.JpaRepository;

public interface RemediationExecutionRepository extends JpaRepository<RemediationExecutionEntity,String>{
    Optional<RemediationExecutionEntity> findByActionProposalId(String actionProposalId);
    List<RemediationExecutionEntity> findByActionProposalIdIn(List<String> actionProposalIds);
    List<RemediationExecutionEntity> findByActionProposalIdInAndLastAttemptAtBetween(List<String> ids, Instant from, Instant to);
    List<RemediationExecutionEntity> findByLastAttemptAtBetweenOrderByLastAttemptAtAsc(Instant from, Instant to);
    void deleteAllByActionProposalIdIn(List<String> actionProposalIds);
}
