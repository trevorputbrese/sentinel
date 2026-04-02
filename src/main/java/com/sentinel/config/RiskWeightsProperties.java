package com.sentinel.config;

import org.springframework.boot.context.properties.ConfigurationProperties;

/**
 * Binds the {@code sentinel.risk} block from {@code application.yml} into a typed,
 * immutable configuration record. All scoring logic reads weights and thresholds
 * from here — nothing is hardcoded in service classes.
 *
 * <p>Signals map to columns in {@code ThreatObservation}:
 * <pre>
 * sentinel:
 *   risk:
 *     weights:
 *       files-burned: 0.30           # total_files_burned > threshold
 *       after-hours-access: 0.25     # late_exit_flag OR entry_during_weekend
 *       travel-risk: 0.25            # is_abroad AND hostility_country_level >= min
 *       personal-risk-flag: 0.20     # has_criminal_record OR has_foreign_citizenship
 *     thresholds:
 *       files-burned-count: 5
 *       hostility-level-min: 1
 * </pre>
 */
@ConfigurationProperties("sentinel.risk")
public record RiskWeightsProperties(Weights weights, Thresholds thresholds) {

    /**
     * Anomaly signal weights (w_a) and static risk factor weights (w_s).
     * All four weights should sum to 1.0.
     */
    public record Weights(
            double filesBurned,         // exfiltration via USB/optical media
            double afterHoursAccess,    // late exit or weekend building entry
            double travelRisk,          // abroad in a hostile country
            double personalRiskFlag     // criminal record or foreign citizenship
    ) {}

    /**
     * Thresholds that determine whether a signal fires (binary 0/1).
     * {@code filesBurnedCount}: minimum {@code total_files_burned} to trigger the signal.
     * {@code hostilityLevelMin}: minimum {@code hostility_country_level} (inclusive) to
     * trigger the travel-risk signal when {@code is_abroad} is also true.
     */
    public record Thresholds(
            int filesBurnedCount,
            int hostilityLevelMin
    ) {}
}
