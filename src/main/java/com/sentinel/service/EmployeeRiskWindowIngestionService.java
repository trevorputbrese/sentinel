package com.sentinel.service;

import com.opencsv.CSVReaderHeaderAware;
import com.opencsv.exceptions.CsvValidationException;
import com.sentinel.config.RiskWeightsProperties;
import com.sentinel.model.EmployeeRiskWindow;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.core.io.ResourceLoader;
import org.springframework.dao.DataAccessException;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.lang.Nullable;
import org.springframework.stereotype.Service;

import java.io.IOException;
import java.io.InputStreamReader;
import java.io.Reader;
import java.time.Instant;
import java.time.LocalDate;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicReference;

/**
 * Loads {@link EmployeeRiskWindow} records from the Greenplum Gold layer
 * ({@code insider_threat_gold.employee_risk_features}) or falls back to the
 * Kaggle Insider Threat CSV when {@code GP_HOST} is not set.
 *
 * <h3>Greenplum path</h3>
 * Queries the most recent {@code window_end_date} partition only. Records are
 * pre-scored by the MADlib k-means pipeline — anomaly scores are read directly,
 * not recomputed in the application. Because the Gold feature table does not
 * carry analyst-facing HR metadata, the query enriches each Gold record with
 * the latest HRIS row from {@code insider_threat_silver.sv_hris}, mapping
 * {@code role_title -> position}.
 *
 * <h3>CSV fallback path</h3>
 * Maps the 22-column Kaggle dataset to {@link EmployeeRiskWindow} on a
 * best-effort basis. The Rs formula (from {@link RiskWeightsProperties}) is used
 * to derive {@code anomalyScore}. Records are tagged with
 * {@code modelRunId = "csv-fallback-v1"} so consumers can detect the source.
 */
@Service
public class EmployeeRiskWindowIngestionService {

    private static final Logger log = LoggerFactory.getLogger(EmployeeRiskWindowIngestionService.class);

    @Value("${sentinel.ingestion.observations.path:classpath:data/insider_threat_clean_dataset.csv}")
    private String csvPath;

    @Value("${sentinel.data.gold-schema:insider_threat_gold}")
    private String goldSchema;

    @Value("${sentinel.data.gold-table:employee_risk_features}")
    private String goldTable;

    @Value("${sentinel.data.silver-schema:insider_threat_silver}")
    private String silverSchema;

    @Value("${sentinel.data.hris-table:sv_hris}")
    private String hrisTable;

    private static final long CACHE_TTL_MS = 5 * 60 * 1000L; // 5 minutes

    private final ResourceLoader resourceLoader;
    private final RiskWeightsProperties props;

    @Nullable
    @Autowired(required = false)
    @Qualifier("greenplumJdbcTemplate")
    private JdbcTemplate jdbcTemplate;

    // Simple TTL cache — avoids repeated Greenplum timeout + CSV reload per request
    private final AtomicReference<List<EmployeeRiskWindow>> cache = new AtomicReference<>();
    private volatile long cacheLoadedAt = 0L;

    public EmployeeRiskWindowIngestionService(ResourceLoader resourceLoader,
                                              RiskWeightsProperties props) {
        this.resourceLoader = resourceLoader;
        this.props = props;
    }

    /**
     * Loads all {@link EmployeeRiskWindow} records from the active data source.
     * Uses Greenplum Gold layer when {@code GP_HOST} is set; CSV otherwise.
     *
     * @return list of risk windows; ordered by {@code anomaly_score DESC} from
     *         Greenplum, or by row index from CSV
     * @throws IOException if the CSV source cannot be read
     */
    public List<EmployeeRiskWindow> load() throws IOException {
        List<EmployeeRiskWindow> cached = cache.get();
        if (cached != null && (System.currentTimeMillis() - cacheLoadedAt) < CACHE_TTL_MS) {
            log.debug("Returning cached EmployeeRiskWindows ({} records)", cached.size());
            return cached;
        }
        List<EmployeeRiskWindow> fresh;
        if (jdbcTemplate != null) {
            log.info("GP_HOST detected — loading EmployeeRiskWindows from Greenplum Gold layer");
            fresh = loadFromGreenplum();
        } else {
            log.debug("No DataSource available — loading from CSV: {}", csvPath);
            fresh = loadFromCsv();
        }
        cache.set(fresh);
        cacheLoadedAt = System.currentTimeMillis();
        return fresh;
    }

    // ── Greenplum path ────────────────────────────────────────────────────────

    private List<EmployeeRiskWindow> loadFromGreenplum() throws IOException {
        try {
            return loadFromGreenplumInternal();
        } catch (DataAccessException e) {
            log.warn("Greenplum Gold query failed ({}), falling back to CSV",
                    e.getMostSpecificCause().getMessage());
            return loadFromCsv();
        }
    }

    private List<EmployeeRiskWindow> loadFromGreenplumInternal() {
        String sql = String.format("""
                WITH latest_hris AS (
                    SELECT employee_id, department, role_title, start_date
                    FROM (
                        SELECT
                            employee_id,
                            department,
                            role_title,
                            start_date,
                            ROW_NUMBER() OVER (
                                PARTITION BY employee_id
                                ORDER BY event_timestamp DESC, ingested_at DESC
                            ) AS rn
                        FROM %s.%s
                    ) ranked_hris
                    WHERE rn = 1
                )
                SELECT
                    e.*,
                    COALESCE(h.department, '') AS employee_department,
                    COALESCE(h.role_title, '') AS employee_position,
                    h.start_date               AS employee_start_date
                FROM %s.%s e
                LEFT JOIN latest_hris h USING (employee_id)
                WHERE window_end_date = (
                    SELECT MAX(window_end_date) FROM %s.%s
                )
                ORDER BY anomaly_score DESC
                """, silverSchema, hrisTable, goldSchema, goldTable, goldSchema, goldTable);

        List<EmployeeRiskWindow> results = jdbcTemplate.query(sql, (rs, rowNum) ->
                new EmployeeRiskWindow(
                        rs.getString("employee_id"),
                        rs.getDate("window_end_date").toLocalDate(),
                        rs.getDate("window_start_date").toLocalDate(),
                        trimToEmpty(rs.getString("employee_department")),
                        trimToEmpty(rs.getString("employee_position")),
                        yearsBetween(rs.getDate("employee_start_date"), rs.getDate("window_end_date")),
                        false, // contractor is unavailable in Gold + HRIS path
                        rs.getDouble("anomaly_score"),
                        rs.getDouble("anomaly_percentile"),
                        rs.getString("anomaly_tier"),
                        rs.getInt("cross_domain_anomaly_count"),
                        rs.getInt("cluster_id"),
                        rs.getDouble("badge_swipes_outlier"),
                        rs.getDouble("after_hours_pacs_score"),
                        rs.getDouble("after_hours_network_score"),
                        rs.getDouble("vpn_anomaly_score"),
                        rs.getDouble("usb_exfiltration_score"),
                        rs.getDouble("file_movement_outlier"),
                        rs.getDouble("cloud_upload_outlier"),
                        rs.getDouble("comms_volume_delta"),
                        rs.getDouble("external_comms_ratio"),
                        rs.getDouble("sentiment_trend"),
                        rs.getBoolean("clearance_anomaly_flag"),
                        rs.getBoolean("impossible_travel_flag"),
                        rs.getString("model_run_id"),
                        rs.getTimestamp("scored_at") != null
                                ? rs.getTimestamp("scored_at").toInstant()
                                : Instant.now()
                )
        );
        log.info("Loaded {} EmployeeRiskWindow records from Greenplum Gold layer (schema={}.{})",
                results.size(), goldSchema, goldTable);
        return results;
    }

    // ── CSV fallback path ─────────────────────────────────────────────────────

    private List<EmployeeRiskWindow> loadFromCsv() throws IOException {
        List<EmployeeRiskWindow> results = new ArrayList<>();

        try (Reader reader = new InputStreamReader(
                resourceLoader.getResource(csvPath).getInputStream());
             CSVReaderHeaderAware csv = new CSVReaderHeaderAware(reader)) {

            Map<String, String> row;
            int rowIndex = 0;
            while ((row = csv.readMap()) != null) {
                rowIndex++;
                results.add(mapCsvRow(rowIndex, row));
            }
        } catch (CsvValidationException e) {
            throw new IOException("Failed to parse CSV: " + csvPath, e);
        }

        log.debug("Loaded {} EmployeeRiskWindow records from CSV (fallback)", results.size());
        return results;
    }

    private EmployeeRiskWindow mapCsvRow(int rowIndex, Map<String, String> row) {
        // Best-effort signal mapping from Kaggle 22-col schema → EmployeeRiskWindow
        String department    = str(row, "employee_department");
        String position      = str(row, "employee_position");
        double seniorityYears = doubleVal(row, "employee_seniority_years");
        boolean contractor   = bool(row, "is_contractor");

        int filesBurned  = intVal(row, "total_files_burned");
        boolean lateExit = bool(row, "late_exit_flag");
        boolean weekend  = bool(row, "entry_during_weekend");
        boolean abroad   = bool(row, "is_abroad");
        int hostility    = intVal(row, "hostility_country_level");
        boolean criminal = bool(row, "has_criminal_record");
        boolean foreign  = bool(row, "has_foreign_citizenship");
        boolean malicious = bool(row, "is_malicious");

        // DLP — USB exfiltration score normalised over 0..2×threshold
        int threshold = props.thresholds().filesBurnedCount();
        double usbScore = threshold > 0
                ? Math.min(1.0, (double) filesBurned / (threshold * 2.0))
                : (filesBurned > 0 ? 1.0 : 0.0);

        // Rs anomaly score (CSV fallback only — not used when Gold data is present)
        double afterScore  = (lateExit ? 0.6 : 0.0) + (weekend ? 0.4 : 0.0);
        double travelScore = (abroad && hostility >= props.thresholds().hostilityLevelMin())
                ? Math.min(1.0, hostility / 3.0) : 0.0;
        double personalScore = (criminal ? 0.6 : 0.0) + (foreign ? 0.4 : 0.0);

        double anomalyScore = Math.min(1.0,
                usbScore       * props.weights().filesBurned()
                + afterScore   * props.weights().afterHoursAccess()
                + travelScore  * props.weights().travelRisk()
                + personalScore * props.weights().personalRiskFlag());

        // Tier: spec says is_malicious=1 → HIGH, else LOW (CSV fallback only)
        String tier = malicious ? "HIGH" : "LOW";

        // Cross-domain count: number of signal domains that fired
        int crossDomain = (filesBurned > threshold ? 1 : 0)
                + (lateExit || weekend ? 1 : 0)
                + (abroad && travelScore > 0 ? 1 : 0)
                + (criminal || foreign ? 1 : 0);

        LocalDate today = LocalDate.now();

        return new EmployeeRiskWindow(
                String.valueOf(rowIndex),          // employeeId
                today,                             // windowEndDate
                today.minusDays(6),                // windowStartDate (7-day window)
                department,                        // department
                position,                          // position
                seniorityYears,                    // seniorityYears
                contractor,                        // contractor
                anomalyScore,                      // anomalyScore — Rs formula fallback
                0.0,                               // anomalyPercentile — unavailable from CSV
                tier,                              // anomalyTier
                crossDomain,                       // crossDomainAnomalyCount
                -1,                                // clusterId — unavailable from CSV
                intVal(row, "num_entries") / 100.0, // badgeSwipesOutlier — normalised
                lateExit ? 1.0 : 0.0,             // afterHoursPacsScore
                weekend  ? 1.0 : 0.0,             // afterHoursNetworkScore
                0.0,                               // vpnAnomalyScore — unavailable
                usbScore,                          // usbExfiltrationScore
                0.0,                               // fileMovementOutlier — unavailable
                0.0,                               // cloudUploadOutlier — unavailable
                0.0,                               // commsVolumeDelta — unavailable
                0.0,                               // externalCommsRatio — unavailable
                0.0,                               // sentimentTrend — unavailable
                criminal,                          // clearanceAnomalyFlag
                hostility > 0,                     // impossibleTravelFlag
                "csv-fallback-v1",                 // modelRunId
                Instant.now()                      // scoredAt
        );
    }

    // ── Parsing helpers ────────────────────────────────────────────────────────

    private String str(Map<String, String> row, String col) {
        String v = row.get(col);
        return (v == null) ? "" : v.trim();
    }

    private boolean bool(Map<String, String> row, String col) {
        return "1".equals(str(row, col));
    }

    private double doubleVal(Map<String, String> row, String col) {
        String v = str(row, col);
        if (v.isEmpty()) return 0.0;
        try { return Double.parseDouble(v); } catch (NumberFormatException e) { return 0.0; }
    }

    private int intVal(Map<String, String> row, String col) {
        String v = str(row, col);
        if (v.isEmpty()) return 0;
        try {
            return Integer.parseInt(v);
        } catch (NumberFormatException e) {
            try {
                return (int) Double.parseDouble(v);
            } catch (NumberFormatException ex) {
                return 0;
            }
        }
    }

    private String trimToEmpty(@Nullable String value) {
        return value == null ? "" : value.trim();
    }

    private double yearsBetween(@Nullable java.sql.Date startDate, @Nullable java.sql.Date endDate) {
        if (startDate == null || endDate == null) return 0.0;
        LocalDate start = startDate.toLocalDate();
        LocalDate end = endDate.toLocalDate();
        if (start.isAfter(end)) return 0.0;
        return ChronoUnit.DAYS.between(start, end) / 365.25;
    }
}
