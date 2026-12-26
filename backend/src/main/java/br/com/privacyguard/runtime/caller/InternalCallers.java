package br.com.privacyguard.runtime.caller;

import java.util.List;
import java.util.Optional;
import java.util.Set;

/**
 * The application's three workloads and the functions each one may call. The runtime runs inside the application
 * process, so there is no credential to present: the caller is named by the code that calls, and an unknown id or a
 * function outside the grant is refused before any policy code runs.
 */
public final class InternalCallers {
    public static final Caller PROPOSAL = new Caller("agent:proposal", Set.of(GuardFunction.EVALUATE_ACTION));
    public static final Caller EXECUTOR = new Caller(
        "agent:executor", Set.of(GuardFunction.EXECUTE_REMEDIATION, GuardFunction.VERIFY_REMEDIATION));
    public static final Caller POLICY_ADMIN = new Caller("agent:policy-admin", Set.of(GuardFunction.MANAGE_POLICY));

    private static final List<Caller> ALL = List.of(PROPOSAL, EXECUTOR, POLICY_ADMIN);

    private InternalCallers() {}

    public static Optional<Caller> find(String id) {
        return ALL.stream().filter(caller -> caller.hasId(id)).findFirst();
    }

    /** Whether the id is the caller allowed to propose; remediation re-evaluates the policy for that agent. */
    public static boolean isProposalAgent(String id) {
        return find(id).filter(caller -> caller.mayCall(GuardFunction.EVALUATE_ACTION)).isPresent();
    }
}
