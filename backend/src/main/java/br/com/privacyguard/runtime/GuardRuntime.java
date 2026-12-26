package br.com.privacyguard.runtime;

import br.com.privacyguard.runtime.activity.ActivityEvent;
import br.com.privacyguard.runtime.activity.ActivityLog;
import br.com.privacyguard.runtime.activity.ActivityLog.Outcome;
import br.com.privacyguard.runtime.caller.Caller;
import br.com.privacyguard.runtime.caller.GuardFunction;
import br.com.privacyguard.runtime.caller.InternalCallers;
import br.com.privacyguard.runtime.contract.ContractRejectedException;
import br.com.privacyguard.runtime.contract.InvalidContractInputException;
import br.com.privacyguard.runtime.contract.RejectionCodes;
import br.com.privacyguard.runtime.contract.StrictJson;
import br.com.privacyguard.runtime.policy.AppliedPolicy;
import br.com.privacyguard.runtime.policy.PolicyDocumentException;
import br.com.privacyguard.runtime.policy.PolicyDocumentParser;
import br.com.privacyguard.runtime.policy.PolicyEvaluator;
import br.com.privacyguard.runtime.remediation.RemediationExecutionRequest;
import br.com.privacyguard.runtime.remediation.RemediationService;
import br.com.privacyguard.runtime.remediation.RemediationVerificationRequest;
import br.com.privacyguard.runtime.status.RuntimeReadinessService;
import br.com.privacyguard.runtime.store.ManagedPolicyStore;
import br.com.privacyguard.runtime.store.ManagedPolicyStore.Change;
import br.com.privacyguard.runtime.store.ManagedPolicyStore.HistoryEntry;
import br.com.privacyguard.runtime.store.ManagedPolicyStore.PolicyChangeException;
import br.com.privacyguard.runtime.store.PolicyStore;
import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import io.micrometer.core.instrument.Metrics;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.function.BiFunction;
import java.util.function.Supplier;
import java.util.regex.Pattern;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;

/**
 * The guard runtime as the rest of the application sees it: one in-process entry point for policy evaluation,
 * protected execution, read-back, policy administration and the control-plane reads. Nothing here is reachable over
 * the network.
 *
 * <p>Every call names one of the three internal callers and is checked against that caller's function grant before
 * any policy code runs. Input arrives as JSON bytes, limited in size and parsed strictly, so a request is validated
 * the same way whoever builds it. Each function call lands in the hash-chained activity log and in the
 * {@code guard_runtime.calls} metric. The result carries a status from a small closed set (the {@code STATUS_*}
 * constants) and a body made of fixed codes and rule messages, never of secrets or private values.
 *
 * <p>No exception leaves this class: an unexpected failure is logged with its cause and answered as
 * {@code STATUS_INTERNAL_ERROR}. A refused remediation ({@code STATUS_REJECTED}) carries {@code reason_code}, a stable
 * code from {@link RejectionCodes}, and {@code egress_started}, which is false exactly when nothing was sent. The
 * statuses decided before a function runs (unknown caller, missing grant, invalid or oversized input) never involve
 * an outbound call.
 */
@Component
public class GuardRuntime {
    public static final int MAX_INPUT_BYTES = 64 * 1024;
    public static final int STATUS_OK = 200;
    public static final int STATUS_INVALID_INPUT = 400;
    public static final int STATUS_UNKNOWN_CALLER = 401;
    public static final int STATUS_NOT_GRANTED = 403;
    public static final int STATUS_NOT_FOUND = 404;
    public static final int STATUS_CONFLICT = 409;
    public static final int STATUS_INPUT_TOO_LARGE = 413;
    public static final int STATUS_REJECTED = 422;
    public static final int STATUS_INTERNAL_ERROR = 500;
    public static final int STATUS_STORE_UNAVAILABLE = 503;

    private static final Logger LOG = LoggerFactory.getLogger(GuardRuntime.class);
    private static final Pattern REQUESTED_BY = Pattern.compile("[A-Za-z0-9][A-Za-z0-9._:@-]{0,127}");
    private static final Pattern POLICY_HASH = Pattern.compile("[a-f0-9]{64}");
    private static final int MAX_PAGE_LIMIT = 200;
    private static final Set<String> VALIDATE_FIELDS = Set.of("document");
    private static final Set<String> PUBLISH_FIELDS = Set.of("document", "expected_current_hash", "requested_by");
    private static final Set<String> ROLLBACK_FIELDS = Set.of("version", "expected_current_hash", "requested_by");

    private final PolicyStore policies;
    private final RemediationService remediation;
    private final RuntimeReadinessService readiness;
    private final ActivityLog activity;
    private final ObjectMapper mapper;

    public GuardRuntime(
        PolicyStore policies,
        RemediationService remediation,
        RuntimeReadinessService readiness,
        ActivityLog activity,
        ObjectMapper mapper
    ) {
        this.policies = policies;
        this.remediation = remediation;
        this.readiness = readiness;
        this.activity = activity;
        this.mapper = mapper;
    }

    /** {@code activity} is the activity log entry of this call, or null when the call is not logged or the log failed. */
    public record Result(int status, Object body, ActivityEvent activity) {
        public boolean ok() {
            return status == STATUS_OK;
        }

        Result withActivity(ActivityEvent event) {
            return new Result(status, body, event);
        }
    }

    // --- functions -------------------------------------------------------------------------------------------------

    public Result evaluateAction(String callerId, byte[] input) {
        return invoke(callerId, GuardFunction.EVALUATE_ACTION, input,
            (caller, bytes) -> PolicyEvaluator.evaluate(PolicyEvaluator.parseRequest(bytes), policies.current(), caller::hasId));
    }

    public Result executeRemediation(String callerId, byte[] input) {
        return invoke(callerId, GuardFunction.EXECUTE_REMEDIATION, input,
            (caller, bytes) -> remediation.execute(RemediationExecutionRequest.parse(bytes), caller));
    }

    public Result verifyRemediation(String callerId, byte[] input) {
        return invoke(callerId, GuardFunction.VERIFY_REMEDIATION, input,
            (caller, bytes) -> remediation.verify(RemediationVerificationRequest.parse(bytes)));
    }

    private Result invoke(String callerId, GuardFunction function, byte[] input, BiFunction<Caller, byte[], Object> handler) {
        Optional<Caller> known = InternalCallers.find(callerId);
        if (known.isEmpty()) return error(STATUS_UNKNOWN_CALLER, "UNAUTHENTICATED");
        Caller caller = known.get();
        if (!caller.mayCall(function)) {
            return recorded(caller, function, Outcome.DENIED, error(STATUS_NOT_GRANTED, "FUNCTION_NOT_GRANTED"));
        }
        if (input == null) return recorded(caller, function, Outcome.ERROR, error(STATUS_INVALID_INPUT, "INVALID_INPUT"));
        if (input.length > MAX_INPUT_BYTES) {
            return recorded(caller, function, Outcome.ERROR, error(STATUS_INPUT_TOO_LARGE, "INPUT_TOO_LARGE"));
        }
        try {
            return recorded(caller, function, Outcome.SUCCESS, ok(handler.apply(caller, input)));
        } catch (InvalidContractInputException ex) {
            return recorded(caller, function, Outcome.ERROR, error(STATUS_INVALID_INPUT, "INVALID_INPUT"));
        } catch (ContractRejectedException ex) {
            return recorded(caller, function, Outcome.ERROR, new Result(STATUS_REJECTED, rejectionBody(ex), null));
        } catch (RuntimeException ex) {
            // Never let an unexpected failure leave without an activity entry and a controlled result.
            LOG.error("Guard runtime function {} failed unexpectedly", function.wireName(), ex);
            return recorded(caller, function, Outcome.ERROR, error(STATUS_INTERNAL_ERROR, "INTERNAL_ERROR"));
        }
    }

    private static Map<String, Object> rejectionBody(ContractRejectedException ex) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("error", "CONTRACT_REJECTED");
        body.put("reason", ex.getMessage());
        body.put("reason_code", ex.code() == null ? RejectionCodes.REJECTED : ex.code());
        body.put("egress_started", ex.egressStarted());
        return body;
    }

    // --- control-plane reads ---------------------------------------------------------------------------------------

    /** Who the caller is and what it was granted: the effective-access check. */
    public Result caller(String callerId) {
        Optional<Caller> caller = InternalCallers.find(callerId);
        if (caller.isEmpty()) return error(STATUS_UNKNOWN_CALLER, "UNAUTHENTICATED");
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("id", caller.get().id());
        body.put("functions", caller.get().functions().stream().map(GuardFunction::wireName).sorted().toList());
        return ok(body);
    }

    public Result readiness(String callerId) {
        if (InternalCallers.find(callerId).isEmpty()) return error(STATUS_UNKNOWN_CALLER, "UNAUTHENTICATED");
        return read("readiness", () -> ok(readiness.readiness()));
    }

    public Result activity(String callerId, Long beforeSeq, Long fromMs, Long toMs, int limit) {
        if (InternalCallers.find(callerId).isEmpty()) return error(STATUS_UNKNOWN_CALLER, "UNAUTHENTICATED");
        boolean invalid = limit < 1 || limit > MAX_PAGE_LIMIT
            || (beforeSeq != null && beforeSeq < 0) || (fromMs != null && fromMs < 0) || (toMs != null && toMs < 0)
            || (fromMs != null && toMs != null && fromMs > toMs);
        if (invalid) return error(STATUS_INVALID_INPUT, "INVALID_QUERY");
        return read("activity", () -> ok(activity.read(beforeSeq, fromMs, toMs, limit)));
    }

    /** A control-plane read is not a function call (no activity entry), but it still never throws. */
    private static Result read(String what, Supplier<Result> read) {
        try {
            return read.get();
        } catch (UncheckedIOException ex) {
            LOG.error("Guard runtime {} could not be read from storage", what, ex);
            return error(STATUS_STORE_UNAVAILABLE, "POLICY_STORE_UNAVAILABLE");
        } catch (RuntimeException ex) {
            LOG.error("Guard runtime {} read failed unexpectedly", what, ex);
            return error(STATUS_INTERNAL_ERROR, "INTERNAL_ERROR");
        }
    }

    // --- policy administration (manage-policy) ---------------------------------------------------------------------

    public Result policy(String callerId) {
        Authorization auth = authorizePolicy(callerId);
        if (auth.refusal() != null) return auth.refusal();
        return read("policy", () -> {
            Map<String, Object> body = new LinkedHashMap<>();
            body.put("managed", policies instanceof ManagedPolicyStore);
            Optional<byte[]> bytes = policies.current();
            if (bytes.isEmpty()) {
                body.put("state", "UNAVAILABLE");
                return ok(body);
            }
            try {
                AppliedPolicy policy = PolicyDocumentParser.parse(bytes.get());
                body.put("state", "AVAILABLE");
                body.putAll(policyBody(policy));
            } catch (PolicyDocumentException ex) {
                body.put("state", "INVALID");
                body.put("reason", ex.getMessage());
            }
            return ok(body);
        });
    }

    public Result policyHistory(String callerId, int limit) {
        Authorization auth = authorizePolicy(callerId);
        if (auth.refusal() != null) return auth.refusal();
        if (!(policies instanceof ManagedPolicyStore managed)) return managementDisabled();
        if (limit < 1 || limit > MAX_PAGE_LIMIT) return error(STATUS_INVALID_INPUT, "INVALID_QUERY");
        return read("policy history", () -> {
            List<HistoryEntry> entries = managed.history();
            List<Map<String, Object>> newestFirst = new ArrayList<>();
            for (int index = entries.size() - 1; index >= 0 && newestFirst.size() < limit; index--) {
                newestFirst.add(historyBody(entries.get(index)));
            }
            Map<String, Object> body = new LinkedHashMap<>();
            body.put("entries", newestFirst);
            body.put("total", entries.size());
            return ok(body);
        });
    }

    public Result policyVersion(String callerId, String version) {
        Authorization auth = authorizePolicy(callerId);
        if (auth.refusal() != null) return auth.refusal();
        if (!(policies instanceof ManagedPolicyStore managed)) return managementDisabled();
        return read("policy version", () -> {
            try {
                return managed.version(version)
                    .map(policy -> ok(policyBody(policy)))
                    .orElseGet(() -> error(STATUS_NOT_FOUND, PolicyChangeException.VERSION_NOT_FOUND));
            } catch (PolicyChangeException ex) {
                // The stored version does not match the hash recorded when it was published.
                LOG.error("Stored policy version failed its integrity check: {}", ex.getMessage());
                return new Result(STATUS_CONFLICT, reasoned(ex.code(), ex.getMessage()), null);
            }
        });
    }

    public Result validatePolicy(String callerId, byte[] input) {
        Authorization auth = authorizePolicy(callerId);
        if (auth.refusal() != null) return auth.refusal();
        return read("policy validation", () -> {
            try {
                ObjectNode request = readBody(input, VALIDATE_FIELDS);
                AppliedPolicy policy = PolicyDocumentParser.parse(documentBytes(request));
                PolicyDocumentParser.requireExecutableHosts(policy);
                Map<String, Object> result = new LinkedHashMap<>();
                result.put("valid", true);
                result.putAll(policyBody(policy));
                return ok(result);
            } catch (PolicyDocumentException ex) {
                Map<String, Object> result = new LinkedHashMap<>();
                result.put("valid", false);
                result.put("reason", ex.getMessage());
                return ok(result);
            } catch (InvalidContractInputException ex) {
                return error(STATUS_INVALID_INPUT, "INVALID_INPUT");
            }
        });
    }

    public Result publishPolicy(String callerId, byte[] input) {
        return change(callerId, input, PUBLISH_FIELDS, (managed, caller, body) -> managed.publish(
            documentBytes(body), expectedHash(body), caller.id(), requestedBy(body)));
    }

    public Result rollbackPolicy(String callerId, byte[] input) {
        return change(callerId, input, ROLLBACK_FIELDS, (managed, caller, body) -> managed.rollback(
            StrictJson.requiredString(body, "version"), expectedHash(body), caller.id(), requestedBy(body)));
    }

    /** Publishing and rollback land in the activity log; which version and who asked is in the policy history. */
    private Result change(String callerId, byte[] input, Set<String> fields, PolicyOperation operation) {
        Authorization auth = authorizePolicy(callerId);
        if (auth.caller() == null) return auth.refusal();
        Caller caller = auth.caller();
        if (auth.refusal() != null) return recorded(caller, GuardFunction.MANAGE_POLICY, Outcome.DENIED, auth.refusal());
        if (!(policies instanceof ManagedPolicyStore managed)) {
            return recorded(caller, GuardFunction.MANAGE_POLICY, Outcome.ERROR, managementDisabled());
        }
        Result result;
        Outcome outcome = Outcome.ERROR;
        try {
            Change change = operation.apply(managed, caller, readBody(input, fields));
            Map<String, Object> body = new LinkedHashMap<>();
            body.put("changed", change.changed());
            body.put("version", change.version());
            body.put("hash", change.hash());
            body.put("previous_version", change.previousVersion());
            body.put("previous_hash", change.previousHash());
            result = ok(body);
            outcome = Outcome.SUCCESS;
        } catch (InvalidContractInputException ex) {
            result = error(STATUS_INVALID_INPUT, "INVALID_INPUT");
        } catch (PolicyChangeException ex) {
            if (PolicyChangeException.VERSION_INTEGRITY_FAILED.equals(ex.code())) {
                LOG.error("Policy change refused: {}", ex.getMessage());
            }
            result = switch (ex.code()) {
                case PolicyChangeException.POLICY_INVALID -> new Result(STATUS_REJECTED, reasoned(ex.code(), ex.getMessage()), null);
                case PolicyChangeException.VERSION_NOT_FOUND -> error(STATUS_NOT_FOUND, ex.code());
                default -> new Result(STATUS_CONFLICT, reasoned(ex.code(), ex.getMessage()), null);
            };
        } catch (UncheckedIOException ex) {
            LOG.error("Policy store could not persist a change", ex);
            result = error(STATUS_STORE_UNAVAILABLE, "POLICY_STORE_UNAVAILABLE");
        } catch (RuntimeException ex) {
            LOG.error("Policy administration failed unexpectedly", ex);
            result = error(STATUS_INTERNAL_ERROR, "INTERNAL_ERROR");
        }
        return recorded(caller, GuardFunction.MANAGE_POLICY, outcome, result);
    }

    private static Authorization authorizePolicy(String callerId) {
        Optional<Caller> caller = InternalCallers.find(callerId);
        if (caller.isEmpty()) return new Authorization(null, error(STATUS_UNKNOWN_CALLER, "UNAUTHENTICATED"));
        if (!caller.get().mayCall(GuardFunction.MANAGE_POLICY)) {
            return new Authorization(caller.get(), error(STATUS_NOT_GRANTED, "FUNCTION_NOT_GRANTED"));
        }
        return new Authorization(caller.get(), null);
    }

    private static ObjectNode readBody(byte[] input, Set<String> fields) {
        if (input == null || input.length > MAX_INPUT_BYTES) throw new InvalidContractInputException("input is missing or too large");
        ObjectNode body = StrictJson.parseObject(input);
        StrictJson.rejectUnknownFields(body, fields);
        return body;
    }

    private byte[] documentBytes(ObjectNode body) {
        try {
            return mapper.writeValueAsBytes(StrictJson.requiredObject(body, "document"));
        } catch (JsonProcessingException ex) {
            throw new InvalidContractInputException("document could not be read");
        }
    }

    private static String expectedHash(ObjectNode body) {
        String hash = StrictJson.optionalString(body, "expected_current_hash");
        if (hash != null && !POLICY_HASH.matcher(hash).matches()) throw new InvalidContractInputException("expected_current_hash is invalid");
        return hash;
    }

    private static String requestedBy(ObjectNode body) {
        String value = StrictJson.optionalString(body, "requested_by");
        if (value != null && !REQUESTED_BY.matcher(value).matches()) throw new InvalidContractInputException("requested_by is invalid");
        return value;
    }

    private Map<String, Object> policyBody(AppliedPolicy policy) {
        JsonNode document;
        try {
            document = mapper.readTree(PolicyDocumentParser.canonicalBytes(policy.document()));
        } catch (IOException ex) {
            throw new UncheckedIOException(ex);
        }
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("version", policy.version());
        body.put("hash", policy.hash());
        body.put("document", document);
        return body;
    }

    private static Map<String, Object> historyBody(HistoryEntry entry) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("sequence", entry.sequence());
        body.put("operation", entry.operation());
        body.put("version", entry.version());
        body.put("hash", entry.policyHash());
        body.put("previous_version", entry.previousVersion());
        body.put("previous_hash", entry.previousPolicyHash());
        body.put("caller", entry.caller());
        body.put("requested_by", entry.requestedBy());
        body.put("timestamp", Instant.ofEpochMilli(entry.timestampMs()).toString());
        body.put("entry_hash", entry.entryHash());
        return body;
    }

    // --- shared ----------------------------------------------------------------------------------------------------

    /**
     * Counts the call and appends it to the activity log. A failed append must not hide the result of a side effect
     * that already happened: the result is returned without an activity entry, and the missing entry shows up in the
     * application's reconciliation as a local-only event.
     */
    private Result recorded(Caller caller, GuardFunction function, Outcome outcome, Result result) {
        Metrics.counter("guard_runtime.calls", "function", function.wireName(), "outcome", outcome.wireName()).increment();
        try {
            return result.withActivity(activity.append(caller, function, outcome));
        } catch (RuntimeException ex) {
            LOG.error("Activity log append failed for {} {}", function.wireName(), outcome.wireName(), ex);
            return result;
        }
    }

    private static Result ok(Object body) {
        return new Result(STATUS_OK, body, null);
    }

    private static Result error(int status, String code) {
        return new Result(status, Map.of("error", code), null);
    }

    private static Map<String, Object> reasoned(String code, String reason) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("error", code);
        body.put("reason", reason);
        return body;
    }

    private static Result managementDisabled() {
        return error(STATUS_CONFLICT, "POLICY_MANAGEMENT_DISABLED");
    }

    private record Authorization(Caller caller, Result refusal) {}

    @FunctionalInterface
    private interface PolicyOperation {
        Change apply(ManagedPolicyStore managed, Caller caller, ObjectNode body);
    }
}
