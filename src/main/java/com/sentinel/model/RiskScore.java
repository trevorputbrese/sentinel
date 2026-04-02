package com.sentinel.model;

import java.util.Map;

/**
 * The computed risk score for a single user, as produced by the Rs formula:
 * <pre>Rs = Σ(w_a · A_i) + (w_s · S_j)</pre>
 *
 * <p>{@code score} is a value in [0.0, 1.0] where 1.0 represents maximum risk.
 *
 * <p>{@code signalContributions} maps each named signal to its weighted contribution,
 * allowing the agent and UI to explain which factors drove the score. Keys match the
 * weight names in {@code sentinel.risk.weights.*} in {@code application.yml}.
 *
 * <p>{@code terminationPending} is derived from a non-null {@link LdapEntry#endDate()};
 * it is surfaced here so the agent does not need to re-derive it from raw LDAP data.
 */
public record RiskScore(
        String userId,
        String department,
        double score,
        Map<String, Double> signalContributions,
        boolean terminationPending
) {
    /**
     * Returns a human-readable summary suitable for inclusion in agent reasoning steps
     * and LLM tool call responses.
     */
    @Override
    public String toString() {
        return String.format(
                "RiskScore[user=%s, dept=%s, score=%.3f, terminationPending=%b, signals=%s]",
                userId, department, score, terminationPending, signalContributions
        );
    }
}
