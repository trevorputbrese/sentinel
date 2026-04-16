package com.sentinel.model;

import java.time.Instant;
import java.time.LocalDate;

/**
 * A single employee's aggregated risk window as produced by the MADlib k-means
 * anomaly scoring pipeline in the Gold layer of the Tanzu Data Intelligence
 * Greenplum Lakehouse ({@code insider_threat_gold.employee_risk_features}).
 *
 * <p>Grain: one record per {@code employeeId} + {@code windowEndDate}.
 * The application always queries the most recent {@code window_end_date} only.
 *
 * <p><b>Scoring contract:</b> {@code anomalyScore} and {@code anomalyTier} are
 * computed by the MADlib pipeline — do <em>not</em> recompute them in application
 * code when this record originates from the Gold layer. The Rs formula is retained
 * only for the CSV fallback path ({@code modelRunId = "csv-fallback-v1"}).
 *
 * <p><b>Profile enrichment:</b> when records originate from Greenplum, the app
 * enriches Gold feature rows with the latest {@code insider_threat_silver.sv_hris}
 * row so analyst-facing fields such as {@code department} and {@code position}
 * remain available to the React investigation panel. {@code position} is mapped
 * from the HRIS {@code role_title} column. {@code contractor} is still CSV-only.
 *
 * <h3>Signal groups</h3>
 * <ul>
 *   <li><b>PACS</b>: {@link #badgeSwipesOutlier}, {@link #afterHoursPacsScore}</li>
 *   <li><b>Network</b>: {@link #afterHoursNetworkScore}, {@link #vpnAnomalyScore}</li>
 *   <li><b>DLP</b>: {@link #usbExfiltrationScore}, {@link #fileMovementOutlier},
 *       {@link #cloudUploadOutlier}</li>
 *   <li><b>Comms</b>: {@link #commsVolumeDelta}, {@link #externalCommsRatio}</li>
 *   <li><b>PAI</b>: {@link #sentimentTrend}</li>
 *   <li><b>Adjudication</b>: {@link #clearanceAnomalyFlag}, {@link #impossibleTravelFlag}</li>
 * </ul>
 */
public record EmployeeRiskWindow(

        // ── Identity ─────────────────────────────────────────────────────────
        String employeeId,
        LocalDate windowEndDate,
        LocalDate windowStartDate,

        // ── HR profile (CSV or Greenplum HRIS enrichment) ────────────────────
        String department,
        String position,
        double seniorityYears,
        boolean contractor,

        // ── MADlib anomaly output ─────────────────────────────────────────────
        double anomalyScore,          // [0.0, 1.0] — do not recompute from Gold
        double anomalyPercentile,     // [0.0, 100.0] — percentile rank within window
        String anomalyTier,           // HIGH | MEDIUM | LOW
        int crossDomainAnomalyCount,  // number of signal domains with active anomalies
        int clusterId,                // k-means cluster assignment

        // ── PACS signals ─────────────────────────────────────────────────────
        double badgeSwipesOutlier,    // physical access outlier score
        double afterHoursPacsScore,   // after-hours badge activity score

        // ── Network signals ───────────────────────────────────────────────────
        double afterHoursNetworkScore, // after-hours network activity score
        double vpnAnomalyScore,        // VPN usage anomaly score

        // ── DLP signals ───────────────────────────────────────────────────────
        double usbExfiltrationScore,  // USB/removable media exfiltration score
        double fileMovementOutlier,   // abnormal file movement score
        double cloudUploadOutlier,    // cloud upload outlier score

        // ── Comms signals ─────────────────────────────────────────────────────
        double commsVolumeDelta,      // change in communications volume
        double externalCommsRatio,    // ratio of external to internal communications

        // ── PAI signals ───────────────────────────────────────────────────────
        double sentimentTrend,        // sentiment trend score (negative = deteriorating)

        // ── Adjudication flags ────────────────────────────────────────────────
        boolean clearanceAnomalyFlag, // anomalous clearance-related activity
        boolean impossibleTravelFlag, // geolocation-derived impossible travel detected

        // ── Lineage ───────────────────────────────────────────────────────────
        String modelRunId,  // pipeline run ID; "csv-fallback-v1" in CSV mode
        Instant scoredAt    // timestamp when the pipeline scored this record
) {}
