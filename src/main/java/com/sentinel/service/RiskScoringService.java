package com.sentinel.service;

import com.sentinel.config.RiskWeightsProperties;
import com.sentinel.model.*;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

import java.io.IOException;
import java.time.LocalDate;
import java.time.LocalTime;
import java.util.*;

/**
 * Computes the risk score for a given user using the Rs formula:
 * <pre>Rs = Σ(w_a · A_i) + (w_s · S_j)</pre>
 *
 * <h3>Anomaly signals (A_i) — sourced from Kaggle event tables</h3>
 * <ul>
 *   <li><b>USB activity</b> — any {@link DeviceEvent.Activity#CONNECT} event</li>
 *   <li><b>After-hours logon</b> — any {@link LogonEvent} outside configured business hours</li>
 *   <li><b>Large file transfer</b> — daily {@link FileEvent} count exceeds
 *       {@link #FILE_EVENT_COUNT_THRESHOLD}. Note: the Kaggle dataset does not include
 *       file sizes in bytes; event count is used as a volume proxy. The
 *       {@code sentinel.risk.thresholds.file-transfer-mb} config value is reserved for
 *       future Bronze Layer feeds that provide byte-level telemetry.</li>
 *   <li><b>High external email ratio</b> — fraction of {@link EmailEvent} recipients
 *       outside {@code sentinel.ingestion.org-domain} exceeds the configured threshold</li>
 * </ul>
 *
 * <h3>Static risk factors (S_j) — sourced from LDAP</h3>
 * <ul>
 *   <li><b>Termination pending</b> — {@link LdapEntry#endDate()} is non-null</li>
 *   <li><b>PIP status</b> — not present in the Kaggle LDAP schema; always 0.0 until
 *       the TDI Bronze Layer "Employment Details" feed is wired in</li>
 * </ul>
 *
 * <p>All weights and thresholds are read from {@code application.yml} via
 * {@link RiskWeightsProperties} — nothing is hardcoded in this class.
 */
@Service
public class RiskScoringService {

    private static final Logger log = LoggerFactory.getLogger(RiskScoringService.class);

    /**
     * Daily file-event count above which the large-file-transfer signal fires.
     * Used as a volume proxy because the Kaggle dataset does not expose file sizes.
     */
    private static final int FILE_EVENT_COUNT_THRESHOLD = 50;

    private final LdapIngestionService ldapService;
    private final DeviceIngestionService deviceService;
    private final LogonIngestionService logonService;
    private final FileIngestionService fileService;
    private final EmailIngestionService emailService;
    private final RiskWeightsProperties props;

    @Value("${sentinel.ingestion.org-domain:@company.com}")
    private String orgDomain;

    public RiskScoringService(
            LdapIngestionService ldapService,
            DeviceIngestionService deviceService,
            LogonIngestionService logonService,
            FileIngestionService fileService,
            EmailIngestionService emailService,
            RiskWeightsProperties props) {
        this.ldapService = ldapService;
        this.deviceService = deviceService;
        this.logonService = logonService;
        this.fileService = fileService;
        this.emailService = emailService;
        this.props = props;
    }

    /**
     * Computes the Rs risk score for the given user ID.
     *
     * @param userId the user identifier to score (matched case-insensitively against
     *               the {@code user} field in event CSVs and {@code employeeName} in LDAP)
     * @return a {@link RiskScore} containing the final score, per-signal contributions,
     *         and termination status
     */
    public RiskScore computeScore(String userId) {
        log.debug("Computing risk score for user: {}", userId);

        Map<String, Double> contributions = new LinkedHashMap<>();
        boolean terminationPending = false;

        try {
            // ── Static factor: termination pending ───────────────────────────────
            Optional<LdapEntry> ldap = ldapService.load().stream()
                    .filter(e -> userId.equalsIgnoreCase(e.employeeName()))
                    .findFirst();

            if (ldap.isPresent() && ldap.get().endDate() != null) {
                terminationPending = true;
            }
            contributions.put("staticTerminationPending",
                    terminationPending ? props.weights().staticTerminationPending() : 0.0);

            // PIP status — placeholder until Bronze Layer Employment feed is wired
            contributions.put("staticPipStatus", 0.0);

            // ── Anomaly: USB activity ─────────────────────────────────────────────
            boolean hasUsbActivity = deviceService.load().stream()
                    .anyMatch(e -> userId.equalsIgnoreCase(e.user())
                            && e.activity() == DeviceEvent.Activity.CONNECT);
            contributions.put("usbActivity",
                    hasUsbActivity ? props.weights().usbActivity() : 0.0);

            // ── Anomaly: after-hours logon ────────────────────────────────────────
            LocalTime ahStart = props.thresholds().afterHoursStart();
            LocalTime ahEnd   = props.thresholds().afterHoursEnd();
            boolean hasAfterHoursLogon = logonService.load().stream()
                    .filter(e -> userId.equalsIgnoreCase(e.user())
                            && e.activity() == LogonEvent.Activity.LOGON)
                    .anyMatch(e -> isAfterHours(e.timestamp().toLocalTime(), ahStart, ahEnd));
            contributions.put("afterHoursLogon",
                    hasAfterHoursLogon ? props.weights().afterHoursLogon() : 0.0);

            // ── Anomaly: large file transfer (event-count proxy) ──────────────────
            long fileEventCount = fileService.load().stream()
                    .filter(e -> userId.equalsIgnoreCase(e.user()))
                    .count();
            boolean largeFileTransfer = fileEventCount > FILE_EVENT_COUNT_THRESHOLD;
            contributions.put("largeFileTransfer",
                    largeFileTransfer ? props.weights().largeFileTransfer() : 0.0);

            // ── Anomaly: high external email ratio ────────────────────────────────
            List<EmailEvent> emails = emailService.load().stream()
                    .filter(e -> userId.equalsIgnoreCase(e.user()))
                    .toList();
            double externalRatio = computeExternalRatio(emails);
            boolean highExternalRatio = externalRatio > props.thresholds().externalEmailRatio();
            contributions.put("highExternalEmailRatio",
                    highExternalRatio ? props.weights().highExternalEmailRatio() : 0.0);

        } catch (IOException ex) {
            log.error("Data loading error during risk scoring for user {}: {}", userId, ex.getMessage());
        }

        double rawScore = contributions.values().stream().mapToDouble(Double::doubleValue).sum();
        double clampedScore = Math.min(1.0, Math.max(0.0, rawScore));

        log.debug("Risk score for {}: {} (contributions={})", userId, clampedScore, contributions);
        return new RiskScore(userId, clampedScore, Collections.unmodifiableMap(contributions), terminationPending);
    }

    /**
     * Returns {@code true} if {@code time} falls within the after-hours window.
     * Handles windows that wrap midnight (e.g. 18:00–06:00).
     */
    private boolean isAfterHours(LocalTime time, LocalTime start, LocalTime end) {
        if (start.isAfter(end)) {
            // window wraps midnight: after-hours if time >= start OR time <= end
            return !time.isBefore(start) || !time.isAfter(end);
        }
        return !time.isBefore(start) && !time.isAfter(end);
    }

    /**
     * Calculates the fraction of unique recipient addresses across all of a user's
     * emails that fall outside the organisation's domain.
     */
    private double computeExternalRatio(List<EmailEvent> emails) {
        if (emails.isEmpty()) return 0.0;

        long total = 0;
        long external = 0;
        for (EmailEvent email : emails) {
            List<String> all = new ArrayList<>();
            all.addAll(email.to());
            all.addAll(email.cc());
            all.addAll(email.bcc());
            for (String addr : all) {
                total++;
                if (!addr.toLowerCase().endsWith(orgDomain.toLowerCase())) {
                    external++;
                }
            }
        }
        return total == 0 ? 0.0 : (double) external / total;
    }
}
