package com.sentinel.service;

import com.opencsv.CSVReaderHeaderAware;
import com.opencsv.exceptions.CsvValidationException;
import com.sentinel.model.LdapEntry;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.core.io.ResourceLoader;
import org.springframework.stereotype.Service;

import java.io.IOException;
import java.io.InputStreamReader;
import java.io.Reader;
import java.time.LocalDate;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

/**
 * Loads LDAP directory records from the Kaggle Insider Threat Dataset CSV.
 *
 * <p>Expected columns (header-name mapped, order-independent):
 * {@code employee_name, dept, role, start_date, end_date}
 *
 * <p>Date format: {@code MM/dd/yyyy} (Kaggle dataset default).
 * An empty or blank {@code end_date} is treated as {@code null} (employee still active).
 */
@Service
public class LdapIngestionService {

    private static final Logger log = LoggerFactory.getLogger(LdapIngestionService.class);
    private static final DateTimeFormatter DATE_FMT = DateTimeFormatter.ofPattern("MM/dd/yyyy");

    @Value("${sentinel.ingestion.ldap.path:classpath:data/ldap.csv}")
    private String csvPath;

    private final ResourceLoader resourceLoader;

    public LdapIngestionService(ResourceLoader resourceLoader) {
        this.resourceLoader = resourceLoader;
    }

    /**
     * Parses all LDAP records from the configured CSV source.
     *
     * @return immutable-friendly list of {@link LdapEntry} records
     * @throws IOException if the file cannot be opened or a row fails to parse
     */
    public List<LdapEntry> load() throws IOException {
        log.debug("Loading LDAP records from {}", csvPath);
        List<LdapEntry> results = new ArrayList<>();

        try (Reader reader = new InputStreamReader(
                resourceLoader.getResource(csvPath).getInputStream());
             CSVReaderHeaderAware csv = new CSVReaderHeaderAware(reader)) {

            Map<String, String> row;
            while ((row = csv.readMap()) != null) {
                results.add(new LdapEntry(
                        row.get("employee_name"),
                        row.get("dept"),
                        row.get("role"),
                        LocalDate.parse(row.get("start_date").trim(), DATE_FMT),
                        parseNullableDate(row.get("end_date"))
                ));
            }
        } catch (CsvValidationException e) {
            throw new IOException("Failed to parse LDAP CSV: " + csvPath, e);
        }

        log.debug("Loaded {} LDAP records", results.size());
        return results;
    }

    private LocalDate parseNullableDate(String raw) {
        return (raw == null || raw.isBlank()) ? null
                : LocalDate.parse(raw.trim(), DATE_FMT);
    }
}
