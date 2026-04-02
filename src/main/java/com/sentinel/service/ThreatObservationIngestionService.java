package com.sentinel.service;

import com.opencsv.CSVReaderHeaderAware;
import com.opencsv.exceptions.CsvValidationException;
import com.sentinel.model.ThreatObservation;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.core.io.ResourceLoader;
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
 * <p><b>Performance note:</b> This service loads the full dataset into memory on
 * every {@link #load()} call. For Phase 1 (demo), this is acceptable. Phase 2 should
 * replace this with a Greenplum PXF-backed repository and add result caching.
 */
@Service
public class ThreatObservationIngestionService {

    private static final Logger log = LoggerFactory.getLogger(ThreatObservationIngestionService.class);

    @Value("${sentinel.ingestion.observations.path:classpath:data/insider_threat_clean_dataset.csv}")
    private String csvPath;

    private final ResourceLoader resourceLoader;

    public ThreatObservationIngestionService(ResourceLoader resourceLoader) {
        this.resourceLoader = resourceLoader;
    }

    /**
     * Parses all rows from the configured CSV source into {@link ThreatObservation} records.
     *
     * @return list of observations in source-file row order; row index is used as
     *         {@link ThreatObservation#employeeId()} (1-based)
     * @throws IOException if the file cannot be opened or a row cannot be parsed
     */
    public List<ThreatObservation> load() throws IOException {
        log.debug("Loading ThreatObservations from {}", csvPath);
        List<ThreatObservation> results = new ArrayList<>();

        try (Reader reader = new InputStreamReader(
                resourceLoader.getResource(csvPath).getInputStream());
             CSVReaderHeaderAware csv = new CSVReaderHeaderAware(reader)) {

            Map<String, String> row;
            int rowIndex = 0;
            while ((row = csv.readMap()) != null) {
                rowIndex++;
                results.add(mapRow(rowIndex, row));
            }
        } catch (CsvValidationException e) {
            throw new IOException("Failed to parse ThreatObservation CSV: " + csvPath, e);
        }

        log.debug("Loaded {} ThreatObservation records", results.size());
        return results;
    }

    private ThreatObservation mapRow(int employeeId, Map<String, String> row) {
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
            log.warn("Non-integer value '{}' in column '{}' at row — defaulting to 0", v, col);
            return 0;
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
