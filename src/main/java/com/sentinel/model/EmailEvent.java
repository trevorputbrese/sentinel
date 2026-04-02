package com.sentinel.model;

import java.time.LocalDateTime;
import java.util.List;

/**
 * Represents a single outbound email event.
 *
 * <p>Two independent anomaly signals (A_i) are derived from this record:
 * <ol>
 *   <li><b>External recipient ratio</b> — the fraction of {@code to}, {@code cc},
 *       and {@code bcc} addresses that are outside the organisation's domain.
 *       Exceeding the configurable threshold ({@code sentinel.risk.thresholds
 *       .external-email-ratio}) is a data-exfiltration precursor signal.</li>
 *   <li><b>Attachment volume</b> — large {@code sizeMb} values combined with
 *       a non-empty {@code attachments} list indicate bulk data transfer via email,
 *       corroborated when the same user has recent {@link FileEvent} activity.</li>
 * </ol>
 *
 * <p>Together these map directly to the "Communication" category in the future
 * TDI Bronze Layer and to the Email/Slack metadata signals described in the spec.
 *
 * <p>Source table: {@code email.csv} in the Kaggle Insider Threat Dataset.
 */
public record EmailEvent(
        String user,
        String pc,
        LocalDateTime timestamp,
        List<String> to,
        List<String> cc,
        List<String> bcc,
        double sizeMb,
        List<String> attachments   // filenames; empty list = no attachments
) {}
