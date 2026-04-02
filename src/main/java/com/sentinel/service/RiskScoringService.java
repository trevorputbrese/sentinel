package com.sentinel.service;

import com.sentinel.config.RiskWeightsProperties;
import com.sentinel.model.RiskScore;
import com.sentinel.model.ThreatObservation;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;

import java.io.IOException;
import java.util.*;

/**
 * Computes risk scores from {@link ThreatObservation} records using the Rs formula:
 * <pre>Rs = Σ(w_a · A_i)</pre>
 *
 * <h3>Signals derived from the pre-aggregated dataset</h3>
 * <ul>
 *   <li><b>filesBurned</b> — {@code total_files_burned > sentinel.risk.thresholds.files-burned-count}</li>
 *   <li><b>afterHoursAccess</b> — {@code late_exit_flag = true OR entry_during_weekend = true}</li>
 *   <li><b>travelRisk</b> — {@code is_abroad = true AND hostility_country_level >= sentinel.risk.thresholds.hostility-level-min}</li>
 *   <li><b>personalRiskFlag</b> — {@code has_criminal_record = true OR has_foreign_citizenship = true}</li>
 * </ul>
 *
 * <p>{@code is_malicious} from the dataset is <em>never</em> read by this class —
 * it is the ground-truth label and must not influence the score.
 *
 * <p>All weights and thresholds come from {@link RiskWeightsProperties} bound from
 * {@code application.yml}; nothing is hardcoded here.
 */
@Service
public class RiskScoringService {

    private static final Logger log = LoggerFactory.getLogger(RiskScoringService.class);

    private final ThreatObservationIngestionService observationService;
    private final RiskWeightsProperties props;

    public RiskScoringService(ThreatObservationIngestionService observationService,
                              RiskWeightsProperties props) {
        this.observationService = observationService;
        this.props = props;
    }

    /**
     * Computes the Rs score for a single employee identified by their synthetic row ID.
     *
     * <p>Loads the full dataset on each call. For bulk scoring use
     * {@link #computeAllScores()} which loads the dataset only once.
     *
     * @param userId string representation of {@link ThreatObservation#employeeId()}
     * @return {@link RiskScore} with signal contributions; returns a zero score if the
     *         user is not found or data cannot be loaded
     */
    public RiskScore computeScore(String userId) {
        log.debug("Computing risk score for userId={}", userId);
        try {
            Optional<ThreatObservation> match = observationService.load().stream()
                    .filter(o -> String.valueOf(o.employeeId()).equals(userId))
                    .findFirst();

            if (match.isEmpty()) {
                log.warn("No ThreatObservation found for userId={}", userId);
                return zeroScore(userId);
            }
            return scoreFromObservation(match.get());

        } catch (IOException ex) {
            log.error("Failed to load dataset for userId={}: {}", userId, ex.getMessage());
            return zeroScore(userId);
        }
    }

    /**
     * Computes Rs scores for every observation in the dataset, loading the CSV once.
     *
     * @return list of {@link RiskScore} records in source-file row order
     * @throws IOException if the dataset CSV cannot be read
     */
    public List<RiskScore> computeAllScores() throws IOException {
        log.debug("Computing risk scores for all observations");
        List<ThreatObservation> all = observationService.load();
        List<RiskScore> scores = all.stream()
                .map(this::scoreFromObservation)
                .toList();
        log.debug("Scored {} observations", scores.size());
        return scores;
    }

    // ── Core formula ──────────────────────────────────────────────────────────

    private RiskScore scoreFromObservation(ThreatObservation obs) {
        Map<String, Double> contributions = new LinkedHashMap<>();

        // Signal 1 — Exfiltration: proportional ramp from 0 → full weight over 0..2×threshold.
        // At the threshold count the signal is halfway; at 2× it reaches the full weight.
        // This ensures users who burned 1 file score lower than users who burned 20.
        int fileThreshold = props.thresholds().filesBurnedCount();
        double fileRatio = fileThreshold > 0
                ? Math.min(1.0, (double) obs.totalFilesBurned() / (fileThreshold * 2.0))
                : (obs.totalFilesBurned() > 0 ? 1.0 : 0.0);
        contributions.put("filesBurned", fileRatio * props.weights().filesBurned());

        // Signal 2 — After-hours physical access: two independent sub-signals.
        // Late exit contributes 60 % of the signal weight; weekend entry contributes 40 %.
        // Both flags firing yields the full signal weight; either alone yields a partial score.
        double afterScore = (obs.lateExitFlag() ? 0.6 : 0.0)
                          + (obs.entryDuringWeekend() ? 0.4 : 0.0);
        contributions.put("afterHoursAccess", afterScore * props.weights().afterHoursAccess());

        // Signal 3 — Travel to hostile country: proportional to the hostility level (0–3 range).
        // Minimum hostility threshold still applies; above it the score scales linearly to 1.0.
        double travelScore = 0.0;
        if (obs.isAbroad() && obs.hostilityCountryLevel() >= props.thresholds().hostilityLevelMin()) {
            travelScore = Math.min(1.0, obs.hostilityCountryLevel() / 3.0);
        }
        contributions.put("travelRisk", travelScore * props.weights().travelRisk());

        // Signal 4 — Personal adjudication risk factors: two independent sub-signals.
        // Criminal record contributes 60 % of the signal weight; foreign citizenship 40 %.
        double personalScore = (obs.hasCriminalRecord() ? 0.6 : 0.0)
                             + (obs.hasForeignCitizenship() ? 0.4 : 0.0);
        contributions.put("personalRiskFlag", personalScore * props.weights().personalRiskFlag());

        double raw = contributions.values().stream().mapToDouble(Double::doubleValue).sum();
        double score = Math.min(1.0, Math.max(0.0, raw));

        return new RiskScore(
                String.valueOf(obs.employeeId()),
                obs.employeeDepartment(),
                score,
                Collections.unmodifiableMap(contributions),
                false
        );
    }

    private RiskScore zeroScore(String userId) {
        Map<String, Double> empty = Map.of(
                "filesBurned", 0.0,
                "afterHoursAccess", 0.0,
                "travelRisk", 0.0,
                "personalRiskFlag", 0.0
        );
        return new RiskScore(userId, "", 0.0, empty, false);
    }
}
