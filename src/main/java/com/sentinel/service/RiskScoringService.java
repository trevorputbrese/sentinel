package com.sentinel.service;

import com.sentinel.config.RiskWeightsProperties;
import com.sentinel.model.EmployeeRiskWindow;
import com.sentinel.model.RiskScore;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;

import java.io.IOException;
import java.util.*;

/**
 * Computes {@link RiskScore} records from {@link EmployeeRiskWindow} data.
 *
 * <h3>Gold layer path (GP_HOST set, modelRunId ≠ "csv-fallback-v1")</h3>
 * Reads {@code anomalyScore}, {@code anomalyPercentile}, and {@code anomalyTier}
 * directly from the MADlib k-means output. Analyst-facing identity fields such
 * as {@code department} are passed through from the enriched
 * {@link EmployeeRiskWindow}. The Rs formula is <em>not</em> recomputed — the
 * Gold layer is the authoritative source.
 *
 * <h3>CSV fallback path (GP_HOST absent, modelRunId = "csv-fallback-v1")</h3>
 * Retains the configurable Rs formula:
 * <pre>Rs = Σ(w_a · A_i)</pre>
 * derived from the signal scores embedded in the {@link EmployeeRiskWindow} by
 * {@link EmployeeRiskWindowIngestionService#load()}.
 *
 * <p>All weights come from {@link RiskWeightsProperties}; nothing is hardcoded.
 */
@Service
public class RiskScoringService {

    private static final Logger log = LoggerFactory.getLogger(RiskScoringService.class);
    private static final String CSV_FALLBACK_MODEL_ID = "csv-fallback-v1";

    private final EmployeeRiskWindowIngestionService ingestionService;
    private final RiskWeightsProperties props;

    public RiskScoringService(EmployeeRiskWindowIngestionService ingestionService,
                              RiskWeightsProperties props) {
        this.ingestionService = ingestionService;
        this.props = props;
    }

    /**
     * Computes the risk score for a single employee by ID.
     *
     * @param userId the employee ID string
     * @return a {@link RiskScore}; returns a zero score if the employee is not found
     */
    public RiskScore computeScore(String userId) {
        log.debug("Computing risk score for userId={}", userId);
        try {
            Optional<EmployeeRiskWindow> match = ingestionService.load().stream()
                    .filter(w -> w.employeeId().equals(userId))
                    .findFirst();

            if (match.isEmpty()) {
                log.warn("No EmployeeRiskWindow found for userId={}", userId);
                return zeroScore(userId);
            }
            return scoreFromWindow(match.get());

        } catch (IOException ex) {
            log.error("Failed to load dataset for userId={}: {}", userId, ex.getMessage());
            return zeroScore(userId);
        }
    }

    /**
     * Computes risk scores for all employees in the active data source.
     *
     * @return list of {@link RiskScore} records
     * @throws IOException if the CSV source cannot be read
     */
    public List<RiskScore> computeAllScores() throws IOException {
        log.debug("Computing risk scores for all EmployeeRiskWindow records");
        List<EmployeeRiskWindow> all = ingestionService.load();
        List<RiskScore> scores = all.stream().map(this::scoreFromWindow).toList();
        log.debug("Scored {} windows", scores.size());
        return scores;
    }

    // ── Routing ───────────────────────────────────────────────────────────────

    private RiskScore scoreFromWindow(EmployeeRiskWindow w) {
        return CSV_FALLBACK_MODEL_ID.equals(w.modelRunId())
                ? scoreFromCsvWindow(w)
                : scoreFromGoldWindow(w);
    }

    // ── Gold path: read MADlib output directly ────────────────────────────────

    private RiskScore scoreFromGoldWindow(EmployeeRiskWindow w) {
        List<String> factors = new ArrayList<>();
        Map<String, Double> contributions = new LinkedHashMap<>();

        // Map Gold domain scores to legacy frontend signal keys for RiskHeatmap display
        double usbScore = w.usbExfiltrationScore();
        contributions.put("filesBurned", usbScore);
        if (usbScore > 0)              factors.add("USB/Media Exfiltration");
        if (w.fileMovementOutlier() > 0)  factors.add("File Movement Anomaly");
        if (w.cloudUploadOutlier() > 0)   factors.add("Cloud Upload Activity");

        double afterHours = Math.max(w.afterHoursPacsScore(), w.afterHoursNetworkScore());
        contributions.put("afterHoursAccess", afterHours);
        if (afterHours > 0)            factors.add("After-Hours Activity");
        if (w.vpnAnomalyScore() > 0)   factors.add("VPN Anomaly");

        double travelScore = w.impossibleTravelFlag() ? 1.0 : 0.0;
        contributions.put("travelRisk", travelScore);
        if (w.impossibleTravelFlag())  factors.add("Impossible Travel");

        double personalScore = w.clearanceAnomalyFlag() ? 1.0 : 0.0;
        contributions.put("personalRiskFlag", personalScore);
        if (w.clearanceAnomalyFlag())       factors.add("Clearance Anomaly");
        if (w.sentimentTrend() < 0)         factors.add("Negative Sentiment Trend");
        if (w.externalCommsRatio() > 0.3)   factors.add("High External Comms Ratio");
        if (w.commsVolumeDelta() > 0)       factors.add("Communications Volume Spike");

        return new RiskScore(
                w.employeeId(), w.department(),
                w.anomalyScore(), w.anomalyPercentile(), tierFromPercentile(w.anomalyPercentile()),
                w.crossDomainAnomalyCount(), w.clusterId(),
                Collections.unmodifiableList(factors),
                Collections.unmodifiableMap(contributions)
        );
    }

    // ── CSV fallback path: apply Rs formula ───────────────────────────────────

    private RiskScore scoreFromCsvWindow(EmployeeRiskWindow w) {
        Map<String, Double> contributions = new LinkedHashMap<>();
        List<String> factors = new ArrayList<>();

        contributions.put("filesBurned", w.usbExfiltrationScore() * props.weights().filesBurned());
        if (w.usbExfiltrationScore() > 0) factors.add("Files Burned to Media");

        double afterScore = Math.max(w.afterHoursPacsScore(), w.afterHoursNetworkScore());
        contributions.put("afterHoursAccess", afterScore * props.weights().afterHoursAccess());
        if (afterScore > 0) factors.add("After-Hours Access");

        double travelScore = w.impossibleTravelFlag() ? 1.0 : 0.0;
        contributions.put("travelRisk", travelScore * props.weights().travelRisk());
        if (w.impossibleTravelFlag()) factors.add("Travel Risk");

        double personalScore = w.clearanceAnomalyFlag() ? 1.0 : 0.0;
        contributions.put("personalRiskFlag", personalScore * props.weights().personalRiskFlag());
        if (w.clearanceAnomalyFlag()) factors.add("Personal Risk Factor");

        double rs = Math.min(1.0, contributions.values().stream()
                .mapToDouble(Double::doubleValue).sum());

        String tier = rs > 0.6 ? "HIGH" : rs > 0.3 ? "MEDIUM" : "LOW";

        return new RiskScore(
                w.employeeId(), w.department(),
                rs, 0.0, tier,
                w.crossDomainAnomalyCount(), -1,
                Collections.unmodifiableList(factors),
                Collections.unmodifiableMap(contributions)
        );
    }

    /** Derives risk tier from MADlib anomaly percentile — the single authoritative formula. */
    private static String tierFromPercentile(double percentile) {
        if (percentile >= 90.0) return "HIGH";
        if (percentile >= 50.0) return "MEDIUM";
        return "LOW";
    }

    private RiskScore zeroScore(String userId) {
        return new RiskScore(
                userId, "",
                0.0, 0.0, "LOW",
                0, -1,
                List.of(),
                Map.of("filesBurned", 0.0, "afterHoursAccess", 0.0,
                        "travelRisk", 0.0, "personalRiskFlag", 0.0)
        );
    }
}
