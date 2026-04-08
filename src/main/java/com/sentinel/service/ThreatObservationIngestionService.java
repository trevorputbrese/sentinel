package com.sentinel.service;

import com.opencsv.CSVReaderHeaderAware;
import com.opencsv.exceptions.CsvValidationException;
import com.sentinel.model.ThreatObservation;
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
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

/**
 * Loads all {@link ThreatObservation} records from the pre-aggregated Kaggle Insider
 * Threat clean dataset CSV ({@code insider_threat_clean_dataset.csv}).
 *
 * <p>The CSV contains 118,614 rows and 22 columns. Rows are parsed by header name
 * (column order is not assumed). A synthetic {@link ThreatObservation#employeeId()}
 * is assigned as the 1-based row index because the source file has no user-identifier
 * column.
 *
 * <p>Boolean columns (0/1 integers in the CSV) are parsed as {@code true} iff the
 * cell value equals {@code "1"}.
 *
 * <p>The CSV path is configurable via:
 * <pre>sentinel.ingestion.observations.path</pre>
 * defaulting to {@code classpath:data/insider_threat_clean_dataset.csv}.
 *
 * <p><b>Data source routing:</b> When {@code GP_HOST} is present in the environment,
 * {@link com.sentinel.config.DataSourceConfig} activates and a
 * {@link JdbcTemplate} qualified as {@code greenplumJdbcTemplate} is injected.
 * {@link #load()} then queries the {@code threat_observations} Greenplum table
 * (Phase 2/3). When no DataSource is available the method falls back to CSV
 * loading (Phase 1 mode) — no code change is needed in callers.
 *
 * <p><b>Performance note:</b> Both paths load the full dataset into memory on
 * every {@link #load()} call. Phase 2 should add result caching on top of
 * the Greenplum path.
 */
@Service
public class ThreatObservationIngestionService {

    private static final Logger log = LoggerFactory.getLogger(ThreatObservationIngestionService.class);

    private static final String GREENPLUM_QUERY = """
            SELECT employee_department, employee_campus, employee_position,
                   employee_seniority_years, is_contractor, employee_classification,
                   employee_origin_country, has_foreign_citizenship, has_criminal_record,
                   has_medical_history, total_printed_pages, num_printed_pages_off_hours,
                   total_files_burned, burned_from_other, is_abroad, trip_day_number,
                   hostility_country_level, num_entries, num_unique_campus,
                   late_exit_flag, entry_during_weekend, is_malicious
            FROM threat_observations
            """;

    @Value("${sentinel.ingestion.observations.path:classpath:data/insider_threat_clean_dataset.csv}")
    private String csvPath;

    private final ResourceLoader resourceLoader;

    @Nullable
    @Autowired(required = false)
    @Qualifier("greenplumJdbcTemplate")
    private JdbcTemplate jdbcTemplate;

    public ThreatObservationIngestionService(ResourceLoader resourceLoader) {
        this.resourceLoader = resourceLoader;
    }

    /**
     * Loads all {@link ThreatObservation} records from whichever source is active.
     * Greenplum is used when {@code GP_HOST} is set; CSV is the fallback.
     *
     * @return list of observations; {@link ThreatObservation#employeeId()} is the
     *         1-based row index regardless of source
     * @throws IOException if the CSV source cannot be read (Greenplum errors are
     *         propagated as unchecked {@link org.springframework.dao.DataAccessException})
     */
    public List<ThreatObservation> load() throws IOException {
        if (jdbcTemplate != null) {
            log.info("GP_HOST detected — loading ThreatObservations from Greenplum");
            return loadFromGreenplum();
        }
        log.debug("No DataSource available — falling back to CSV: {}", csvPath);
        return loadFromCsv();
    }

    // ── Greenplum path ────────────────────────────────────────────────────────

    private List<ThreatObservation> loadFromGreenplum() throws IOException {
        try {
            return loadFromGreenplumInternal();
        } catch (DataAccessException e) {
            log.warn("Greenplum query failed ({}), falling back to CSV", e.getMostSpecificCause().getMessage());
            return loadFromCsv();
        }
    }

    private List<ThreatObservation> loadFromGreenplumInternal() {
        List<ThreatObservation> results = jdbcTemplate.query(GREENPLUM_QUERY, (rs, rowNum) ->
                new ThreatObservation(
                        rowNum + 1,
                        rs.getString("employee_department"),
                        rs.getString("employee_campus"),
                        rs.getString("employee_position"),
                        rs.getDouble("employee_seniority_years"),
                        rs.getBoolean("is_contractor"),
                        rs.getString("employee_classification"),
                        rs.getString("employee_origin_country"),
                        rs.getBoolean("has_foreign_citizenship"),
                        rs.getBoolean("has_criminal_record"),
                        rs.getBoolean("has_medical_history"),
                        rs.getInt("total_printed_pages"),
                        rs.getInt("num_printed_pages_off_hours"),
                        rs.getInt("total_files_burned"),
                        rs.getInt("burned_from_other"),
                        rs.getBoolean("is_abroad"),
                        rs.getInt("trip_day_number"),
                        rs.getInt("hostility_country_level"),
                        rs.getInt("num_entries"),
                        rs.getInt("num_unique_campus"),
                        rs.getBoolean("late_exit_flag"),
                        rs.getBoolean("entry_during_weekend"),
                        rs.getBoolean("is_malicious")
                )
        );
        log.info("Loaded {} ThreatObservation records from Greenplum", results.size());
        return results;
    }

    // ── CSV path (Phase 1 fallback) ───────────────────────────────────────────

    private List<ThreatObservation> loadFromCsv() throws IOException {
        List<ThreatObservation> results = new ArrayList<>();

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
            throw new IOException("Failed to parse ThreatObservation CSV: " + csvPath, e);
        }

        log.debug("Loaded {} ThreatObservation records from CSV", results.size());
        return results;
    }

    private ThreatObservation mapCsvRow(int employeeId, Map<String, String> row) {
        return new ThreatObservation(
                employeeId,
                str(row, "employee_department"),
                str(row, "employee_campus"),
                str(row, "employee_position"),
                dbl(row, "employee_seniority_years"),
                bool(row, "is_contractor"),
                str(row, "employee_classification"),
                str(row, "employee_origin_country"),
                bool(row, "has_foreign_citizenship"),
                bool(row, "has_criminal_record"),
                bool(row, "has_medical_history"),
                intVal(row, "total_printed_pages"),
                intVal(row, "num_printed_pages_off_hours"),
                intVal(row, "total_files_burned"),
                intVal(row, "burned_from_other"),
                bool(row, "is_abroad"),
                intVal(row, "trip_day_number"),
                intVal(row, "hostility_country_level"),
                intVal(row, "num_entries"),
                intVal(row, "num_unique_campus"),
                bool(row, "late_exit_flag"),
                bool(row, "entry_during_weekend"),
                bool(row, "is_malicious")
        );
    }

    // ── Parsing helpers ───────────────────────────────────────────────────────

    private String str(Map<String, String> row, String col) {
        String v = row.get(col);
        return (v == null) ? "" : v.trim();
    }

    /** Binary flag: "1" → true, anything else → false. */
    private boolean bool(Map<String, String> row, String col) {
        return "1".equals(str(row, col));
    }

    private int intVal(Map<String, String> row, String col) {
        String v = str(row, col);
        if (v.isEmpty()) return 0;
        try {
            return Integer.parseInt(v);
        } catch (NumberFormatException e) {
            // CSV stores some integer columns as floats (e.g. "0.0") — parse via double
            try {
                return (int) Double.parseDouble(v);
            } catch (NumberFormatException ex) {
                log.warn("Unparseable value '{}' in column '{}' — defaulting to 0", v, col);
                return 0;
            }
        }
    }

    private double dbl(Map<String, String> row, String col) {
        String v = str(row, col);
        if (v.isEmpty()) return 0.0;
        try {
            return Double.parseDouble(v);
        } catch (NumberFormatException e) {
            log.warn("Non-numeric value '{}' in column '{}' — defaulting to 0.0", v, col);
            return 0.0;
        }
    }
}
