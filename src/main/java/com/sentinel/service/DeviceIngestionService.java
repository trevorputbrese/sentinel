package com.sentinel.service;

import com.opencsv.CSVReaderHeaderAware;
import com.opencsv.exceptions.CsvValidationException;
import com.sentinel.model.DeviceEvent;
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
 * Loads removable device (USB) connect/disconnect events from the Kaggle
 * Insider Threat Dataset CSV.
 *
 * <p>Expected columns (header-name mapped, order-independent):
 * {@code user, pc, date, activity}
 *
 * <p>Date format: {@code MM/dd/yyyy HH:mm:ss} (Kaggle dataset default).
 * The {@code activity} column must contain {@code Connect} or {@code Disconnect}
 * (case-insensitive); unrecognised values cause the row to be skipped with a warning.
 *
 * <p>Device events carry the highest anomaly weight (A_i) in the Rs formula.
 * The risk-scoring service correlates these records with {@code LdapEntry.endDate}
 * and co-incident {@code FileEvent} records on the same PC.
 */
@Service
public class DeviceIngestionService {

    private static final Logger log = LoggerFactory.getLogger(DeviceIngestionService.class);
    private static final DateTimeFormatter DT_FMT =
            DateTimeFormatter.ofPattern("MM/dd/yyyy HH:mm:ss");

    @Value("${sentinel.ingestion.device.path:classpath:data/device.csv}")
    private String csvPath;

    private final ResourceLoader resourceLoader;

    public DeviceIngestionService(ResourceLoader resourceLoader) {
        this.resourceLoader = resourceLoader;
    }

    /**
     * Parses all device connect/disconnect events from the configured CSV source.
     *
     * @return immutable-friendly list of {@link DeviceEvent} records
     * @throws IOException if the file cannot be opened or a row fails to parse
     */
    public List<DeviceEvent> load() throws IOException {
        log.debug("Loading Device events from {}", csvPath);
        List<DeviceEvent> results = new ArrayList<>();

        try (Reader reader = new InputStreamReader(
                resourceLoader.getResource(csvPath).getInputStream());
             CSVReaderHeaderAware csv = new CSVReaderHeaderAware(reader)) {

            Map<String, String> row;
            while ((row = csv.readMap()) != null) {
                DeviceEvent.Activity activity = parseActivity(row.get("activity"));
                if (activity == null) continue;

                results.add(new DeviceEvent(
                        row.get("user"),
                        row.get("pc"),
                        LocalDateTime.parse(row.get("date").trim(), DT_FMT),
                        activity
                ));
            }
        } catch (CsvValidationException e) {
            throw new IOException("Failed to parse Device CSV: " + csvPath, e);
        }

        log.debug("Loaded {} Device events", results.size());
        return results;
    }

    private DeviceEvent.Activity parseActivity(String raw) {
        if (raw == null) return null;
        return switch (raw.trim().toLowerCase()) {
            case "connect"    -> DeviceEvent.Activity.CONNECT;
            case "disconnect" -> DeviceEvent.Activity.DISCONNECT;
            default -> {
                log.warn("Unrecognised device activity value '{}' — row skipped", raw);
                yield null;
            }
        };
    }
}
