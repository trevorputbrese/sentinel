package com.sentinel.api;

import com.sentinel.model.RiskScore;
import com.sentinel.service.RiskScoringService;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.io.IOException;
import java.util.List;
import java.util.Map;

/**
 * Serves risk scores for all employees to the React {@code RiskHeatmap} component.
 *
 * <p>Delegates entirely to {@link RiskScoringService#computeAllScores()}, which loads
 * the pre-aggregated dataset once and applies the Rs formula to every observation.
 *
 * <p>Endpoint: {@code GET /api/users/risk-scores}
 */
@RestController
@RequestMapping("/api/users")
public class RiskScoreController {

    private static final Logger log = LoggerFactory.getLogger(RiskScoreController.class);

    private final RiskScoringService riskScoringService;

    public RiskScoreController(RiskScoringService riskScoringService) {
        this.riskScoringService = riskScoringService;
    }

    /**
     * Returns the computed {@link RiskScore} for every employee in the dataset.
     *
     * @return {@code 200 OK} with a JSON array of {@link RiskScore} objects,
     *         or {@code 503 Service Unavailable} if the dataset cannot be loaded
     */
    @GetMapping("/risk-scores")
    public ResponseEntity<List<RiskScore>> getRiskScores() {
        log.debug("GET /api/users/risk-scores");
        try {
            List<RiskScore> scores = riskScoringService.computeAllScores();
            log.debug("Returning {} risk scores", scores.size());
            return ResponseEntity.ok(scores);
        } catch (IOException ex) {
            log.error("Failed to load dataset for risk score computation", ex);
            return ResponseEntity.status(HttpStatus.SERVICE_UNAVAILABLE).build();
        }
    }

    @ExceptionHandler(Exception.class)
    public ResponseEntity<Map<String, String>> handleUnexpected(Exception ex) {
        log.error("Unexpected error in RiskScoreController", ex);
        return ResponseEntity.internalServerError()
                .body(Map.of("error", ex.getMessage()));
    }
}
