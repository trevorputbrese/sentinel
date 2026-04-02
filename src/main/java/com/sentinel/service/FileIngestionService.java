package com.sentinel.service;

import com.opencsv.CSVReaderHeaderAware;
import com.opencsv.exceptions.CsvValidationException;
import com.sentinel.model.FileEvent;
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
 * Loads file operation events from the Kaggle Insider Threat Dataset CSV.
 *
 * <p>Expected columns (header-name mapped, order-independent):
 * {@code user, pc, date, filename, url}
 *
 * <p>Date format: {@code MM/dd/yyyy HH:mm:ss} (Kaggle dataset default).
 * The {@code url} column may be empty for local file operations; it is stored
 * as {@code null} in the resulting {@link FileEvent} record, which signals a
 * local-only transfer. A non-null URL indicates a web/cloud destination and
 * maps to the future TDI Bronze Layer "Data Movement" feed.
 */
@Service
public class FileIngestionService {

    private static final Logger log = LoggerFactory.getLogger(FileIngestionService.class);
    private static final DateTimeFormatter DT_FMT =
            DateTimeFormatter.ofPattern("MM/dd/yyyy HH:mm:ss");

    @Value("${sentinel.ingestion.file.path:classpath:data/file.csv}")
    private String csvPath;

    private final ResourceLoader resourceLoader;

    public FileIngestionService(ResourceLoader resourceLoader) {
        this.resourceLoader = resourceLoader;
    }

    /**
     * Parses all file events from the configured CSV source.
     *
     * @return immutable-friendly list of {@link FileEvent} records
     * @throws IOException if the file cannot be opened or a row fails to parse
     */
    public List<FileEvent> load() throws IOException {
        log.debug("Loading File events from {}", csvPath);
        List<FileEvent> results = new ArrayList<>();

        try (Reader reader = new InputStreamReader(
                resourceLoader.getResource(csvPath).getInputStream());
             CSVReaderHeaderAware csv = new CSVReaderHeaderAware(reader)) {

            Map<String, String> row;
            while ((row = csv.readMap()) != null) {
                String url = row.get("url");
                results.add(new FileEvent(
                        row.get("user"),
                        row.get("pc"),
                        LocalDateTime.parse(row.get("date").trim(), DT_FMT),
                        row.get("filename"),
                        (url == null || url.isBlank()) ? null : url.trim()
                ));
            }
        } catch (CsvValidationException e) {
            throw new IOException("Failed to parse File CSV: " + csvPath, e);
        }

        log.debug("Loaded {} File events", results.size());
        return results;
    }
}
