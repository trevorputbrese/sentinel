package com.sentinel.config;

import org.springframework.boot.context.properties.ConfigurationProperties;

import java.time.LocalTime;

/**
 * Binds the {@code sentinel.risk} block from {@code application.yml} into a typed,
 * immutable configuration record. All agent and scoring logic reads weights and
 * thresholds from here — nothing is hardcoded in service classes.
 *
 * <p>Example YAML structure:
 * <pre>
 * sentinel:
 *   risk:
 *     weights:
 *       usb-activity: 0.30
 *       after-hours-logon: 0.20
 *       ...
 *     thresholds:
 *       file-transfer-mb: 100
 *       external-email-ratio: 0.5
 *       after-hours-start: "18:00"
 *       after-hours-end: "06:00"
 * </pre>
 */
@ConfigurationProperties("sentinel.risk")
public record RiskWeightsProperties(Weights weights, Thresholds thresholds) {

    /**
     * Anomaly signal weights (w_a) and static risk factor weights (w_s) in the
     * Rs formula: Rs = Σ(w_a · A_i) + (w_s · S_j).
     */
    public record Weights(
            double usbActivity,
            double afterHoursLogon,
            double largeFileTransfer,
            double highExternalEmailRatio,
            double staticPipStatus,
            double staticTerminationPending
    ) {}

    /**
     * Threshold values that determine whether an anomaly signal fires (binary 0/1).
     * {@code afterHoursStart} and {@code afterHoursEnd} define the after-hours window;
     * when start is later than end the window wraps midnight (e.g. 18:00–06:00).
     */
    public record Thresholds(
            double fileTransferMb,
            double externalEmailRatio,
            LocalTime afterHoursStart,
            LocalTime afterHoursEnd
    ) {}
}
