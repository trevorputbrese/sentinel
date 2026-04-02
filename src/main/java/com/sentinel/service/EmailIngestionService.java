package com.sentinel.service;

import com.opencsv.CSVReaderHeaderAware;
import com.opencsv.exceptions.CsvValidationException;
import com.sentinel.model.EmailEvent;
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
import java.util.Arrays;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Map;

/**
 * Loads outbound email events from the Kaggle Insider Threat Dataset CSV.
 *
 * <p>Expected columns (header-name mapped, order-independent):
 * {@code user, pc, date, to, cc, bcc, size, attachments}
 *
 * <p>Date format: {@code MM/dd/yyyy HH:mm:ss} (Kaggle dataset default).
 *
 * <p>Address fields ({@code to}, {@code cc}, {@code bcc}) are whitespace-delimited
 * within a single CSV cell. Empty cells produce an empty list.
 *
 * <p>The {@code attachments} column in the Kaggle dataset is an integer count.
 * It is preserved here as a list sized to that count, where each element is
 * the placeholder string {@code "(attachment)"}, reflecting that the dataset
 * does not expose individual attachment filenames. Downstream risk-scoring
 * logic should use {@code attachments().size()} rather than inspect the values.
 *
 * <p>The {@code size} column (bytes in the raw dataset) is converted to megabytes
 * for alignment with the {@code sentinel.risk.thresholds.file-transfer-mb} threshold.
 */
@Service
public class EmailIngestionService {

    private static final Logger log = LoggerFactory.getLogger(EmailIngestionService.class);
    private static final DateTimeFormatter DT_FMT =
            DateTimeFormatter.ofPattern("MM/dd/yyyy HH:mm:ss");
    private static final double BYTES_TO_MB = 1_048_576.0;

    @Value("${sentinel.ingestion.email.path:classpath:data/email.csv}")
    private String csvPath;

    private final ResourceLoader resourceLoader;

    public EmailIngestionService(ResourceLoader resourceLoader) {
        this.resourceLoader = resourceLoader;
    }

    /**
     * Parses all email events from the configured CSV source.
     *
     * @return immutable-friendly list of {@link EmailEvent} records
     * @throws IOException if the file cannot be opened or a row fails to parse
     */
    public List<EmailEvent> load() throws IOException {
        log.debug("Loading Email events from {}", csvPath);
        List<EmailEvent> results = new ArrayList<>();

        try (Reader reader = new InputStreamReader(
                resourceLoader.getResource(csvPath).getInputStream());
             CSVReaderHeaderAware csv = new CSVReaderHeaderAware(reader)) {

            Map<String, String> row;
            while ((row = csv.readMap()) != null) {
                results.add(new EmailEvent(
                        row.get("user"),
                        row.get("pc"),
                        LocalDateTime.parse(row.get("date").trim(), DT_FMT),
                        parseAddresses(row.get("to")),
                        parseAddresses(row.get("cc")),
                        parseAddresses(row.get("bcc")),
                        parseBytes(row.get("size")),
                        parseAttachmentCount(row.get("attachments"))
                ));
            }
        } catch (CsvValidationException e) {
            throw new IOException("Failed to parse Email CSV: " + csvPath, e);
        }

        log.debug("Loaded {} Email events", results.size());
        return results;
    }

    /** Splits a whitespace-delimited address cell into a list; empty cell → empty list. */
    private List<String> parseAddresses(String raw) {
        if (raw == null || raw.isBlank()) return Collections.emptyList();
        return Arrays.stream(raw.trim().split("\\s+"))
                .filter(s -> !s.isBlank())
                .toList();
    }

    /** Converts raw byte count string to megabytes. */
    private double parseBytes(String raw) {
        if (raw == null || raw.isBlank()) return 0.0;
        try {
            return Long.parseLong(raw.trim()) / BYTES_TO_MB;
        } catch (NumberFormatException e) {
            log.warn("Unparseable email size '{}', defaulting to 0", raw);
            return 0.0;
        }
    }

    /**
     * Converts an integer attachment count into a sized list of placeholder strings.
     * Downstream code should call {@code .size()} rather than inspect the values.
     */
    private List<String> parseAttachmentCount(String raw) {
        if (raw == null || raw.isBlank()) return Collections.emptyList();
        try {
            int count = Integer.parseInt(raw.trim());
            return count > 0 ? Collections.nCopies(count, "(attachment)") : Collections.emptyList();
        } catch (NumberFormatException e) {
            log.warn("Unparseable attachment count '{}', defaulting to 0", raw);
            return Collections.emptyList();
        }
    }
}
