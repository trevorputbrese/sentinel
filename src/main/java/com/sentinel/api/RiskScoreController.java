package com.sentinel.api;

import com.sentinel.model.LdapEntry;
import com.sentinel.model.RiskScore;
import com.sentinel.service.LdapIngestionService;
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
 * Serves risk scores for all known users to the React {@code RiskHeatmap} component.
 *
 * <p>Loads the full LDAP user roster, runs the Rs formula for each user via
 * {@link RiskScoringService}, and returns the results as a JSON array. The heatmap
 * polls or subscribes to this endpoint to colour-code user tiles by risk level.
 *
 * <p>Endpoint: {@code GET /api/users/risk-scores}
 */
@RestController
@RequestMapping("/api/users")
public class RiskScoreController {

    private static final Logger log = LoggerFactory.getLogger(RiskScoreController.class);

    private final LdapIngestionService ldapService;
    private final RiskScoringService riskScoringService;

    public RiskScoreController(LdapIngestionService ldapService,
                               RiskScoringService riskScoringService) {
        this.ldapService = ldapService;
        this.riskScoringService = riskScoringService;
    }

    /**
     * Returns the computed {@link RiskScore} for every user in the LDAP dataset.
     *
     * <p>Each entry in the returned list contains the weighted signal contributions
     * ({@code signalContributions}) so the heatmap tooltip can show which signals
     * drove the score, not just the final number.
     *
     * @return {@code 200 OK} with a JSON array of {@link RiskScore} objects,
     *         or {@code 503 Service Unavailable} if the dataset cannot be loaded
     */
    @GetMapping("/risk-scores")
    public ResponseEntity<List<RiskScore>> getRiskScores() {
        log.debug("GET /api/users/risk-scores — loading all user risk scores");

        List<LdapEntry> users;
        try {
            users = ldapService.load();
        } catch (IOException ex) {
            log.error("Failed to load LDAP dataset for risk score computation", ex);
            return ResponseEntity.status(HttpStatus.SERVICE_UNAVAILABLE).build();
        }

        List<RiskScore> scores = users.stream()
                .map(u -> riskScoringService.computeScore(u.employeeName()))
                .toList();

        log.debug("Returning {} risk scores", scores.size());
        return ResponseEntity.ok(scores);
    }

    @ExceptionHandler(Exception.class)
    public ResponseEntity<Map<String, String>> handleUnexpected(Exception ex) {
        log.error("Unexpected error in RiskScoreController", ex);
        return ResponseEntity.internalServerError()
                .body(Map.of("error", ex.getMessage()));
    }
}
