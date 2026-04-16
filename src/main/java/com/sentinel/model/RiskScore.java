package com.sentinel.model;

import java.util.List;
import java.util.Map;

/**
 * The computed risk score for a single employee, sourced from either the
 * Greenplum Gold layer (MADlib anomaly score) or the CSV fallback Rs formula.
 *
 * <h3>Gold layer path</h3>
 * {@code score} = {@code anomalyScore} from {@code EmployeeRiskWindow} (MADlib output).
 * {@code percentile} and {@code tier} are read directly from the Gold record.
 * {@code department} is carried through from the latest HRIS enrichment applied
 * by {@code EmployeeRiskWindowIngestionService}. The Rs formula is <em>not</em>
 * recomputed.
 *
 * <h3>CSV fallback path</h3>
 * {@code score} = Rs = Σ(w_a · A_i) from {@link com.sentinel.service.RiskScoringService}.
 * {@code percentile} = 0.0, {@code clusterId} = -1 (unavailable from CSV).
 *
 * <h3>Frontend compatibility note</h3>
 * {@code userId}, {@code department}, and {@code signalContributions} are retained
 * for the {@code RiskHeatmap} React component which reads these JSON field names.
 * New fields ({@code percentile}, {@code tier}, {@code crossDomainCount},
 * {@code clusterId}, {@code contributingFactors}) are additive.
 */
public record RiskScore(

        // ── Identity (frontend reads userId and department) ───────────────────
        String userId,           // employeeId from EmployeeRiskWindow
        String department,       // CSV column or HRIS enrichment for Gold records

        // ── Score (frontend reads score) ──────────────────────────────────────
        double score,            // anomalyScore (Gold) or Rs (CSV)
        double percentile,       // anomalyPercentile (Gold) or 0.0 (CSV)
        String tier,             // HIGH | MEDIUM | LOW

        // ── Cluster / cross-domain context ────────────────────────────────────
        int crossDomainCount,    // crossDomainAnomalyCount (Gold) or signals-fired count (CSV)
        int clusterId,           // k-means cluster ID (Gold) or -1 (CSV)

        // ── Signal detail (frontend reads signalContributions as Map) ─────────
        List<String> contributingFactors,          // human-readable signal list
        Map<String, Double> signalContributions    // keyed for frontend signal-tag display
) {
    /**
     * Human-readable summary for agent reasoning steps and LLM tool responses.
     * Format is intentionally preserved from the prior implementation so
     * {@code AgentReasoningFeed} can parse {@code score=} and {@code signals=}.
     */
    @Override
    public String toString() {
        return String.format(
                "RiskScore[user=%s, score=%.3f, percentile=%.1f, tier=%s, "
                        + "crossDomain=%d, cluster=%d, signals=%s]",
                userId, score, percentile, tier,
                crossDomainCount, clusterId, signalContributions
        );
    }
}
