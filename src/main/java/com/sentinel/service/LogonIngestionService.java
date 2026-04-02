package com.sentinel.service;

import com.opencsv.CSVReaderHeaderAware;
import com.opencsv.exceptions.CsvValidationException;
import com.sentinel.model.LogonEvent;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.core.io.ResourceLoader;
import org.springframework.stereotype.Service;

import java.io.IOException;
import java.io.InputStreamReader;
import java.io.Reader;
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

/**
 * Loads workstation logon/logoff events from the Kaggle Insider Threat Dataset CSV.
 *
 * <p>Expected columns (header-name mapped, order-independent):
 * {@code user, pc, date, activity}
 *
 * <p>Date format: {@code MM/dd/yyyy HH:mm:ss} (Kaggle dataset default).
 * The {@code activity} column must contain {@code Logon} or {@code Logoff}
 * (case-insensitive); unrecognised values cause the row to be skipped with a warning.
 */
@Service
public class LogonIngestionService {

    private static final Logger log = LoggerFactory.getLogger(LogonIngestionService.class);
    private static final DateTimeFormatter DT_FMT =
            DateTimeFormatter.ofPattern("MM/dd/yyyy HH:mm:ss");

    @Value("${sentinel.ingestion.logon.path:classpath:data/logon.csv}")
    private String csvPath;

    private final ResourceLoader resourceLoader;

    public LogonIngestionService(ResourceLoader resourceLoader) {
        this.resourceLoader = resourceLoader;
    }

    /**
     * Parses all logon/logoff events from the configured CSV source.
     *
     * @return immutable-friendly list of {@link LogonEvent} records
     * @throws IOException if the file cannot be opened or a row fails to parse
     */
    public List<LogonEvent> load() throws IOException {
        log.debug("Loading Logon events from {}", csvPath);
        List<LogonEvent> results = new ArrayList<>();

        try (Reader reader = new InputStreamReader(
                resourceLoader.getResource(csvPath).getInputStream());
             CSVReaderHeaderAware csv = new CSVReaderHeaderAware(reader)) {

            Map<String, String> row;
            while ((row = csv.readMap()) != null) {
                LogonEvent.Activity activity = parseActivity(row.get("activity"));
                if (activity == null) continue;

                results.add(new LogonEvent(
                        row.get("user"),
                        row.get("pc"),
                        LocalDateTime.parse(row.get("date").trim(), DT_FMT),
                        activity
                ));
            }
        } catch (CsvValidationException e) {
            throw new IOException("Failed to parse Logon CSV: " + csvPath, e);
        }

        log.debug("Loaded {} Logon events", results.size());
        return results;
    }

    private LogonEvent.Activity parseActivity(String raw) {
        if (raw == null) return null;
        return switch (raw.trim().toLowerCase()) {
            case "logon"  -> LogonEvent.Activity.LOGON;
            case "logoff" -> LogonEvent.Activity.LOGOFF;
            default -> {
                log.warn("Unrecognised logon activity value '{}' — row skipped", raw);
                yield null;
            }
        };
    }
}
