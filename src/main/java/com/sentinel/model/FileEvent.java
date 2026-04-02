package com.sentinel.model;

import java.time.LocalDateTime;

/**
 * Represents a file operation (download, copy, open) observed on a workstation.
 *
 * <p>File events are the primary evidence of data staging before exfiltration.
 * Aggregate file transfer volume per session (derived by summing across events for
 * a given {@code user}/{@code pc}/{@code timestamp} window) contributes an anomaly
 * signal (A_i) when it exceeds the configurable threshold in {@code application.yml}
 * ({@code sentinel.risk.thresholds.file-transfer-mb}). Correlation with a same-window
 * {@link DeviceEvent#Activity#CONNECT} on the same {@code pc} is the canonical
 * USB-exfiltration indicator.
 *
 * <p>{@code url} is non-null when the file operation involves a web destination
 * (cloud upload), which maps to the future TDI Bronze Layer "Data Movement" feed.
 *
 * <p>Source table: {@code file.csv} in the Kaggle Insider Threat Dataset.
 */
public record FileEvent(
        String user,
        String pc,
        LocalDateTime timestamp,
        String filename,
        String url          // null for local file ops; non-null for web/cloud destinations
) {}
