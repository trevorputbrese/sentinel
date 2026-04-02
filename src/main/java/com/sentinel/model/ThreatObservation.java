package com.sentinel.model;

/**
 * A single pre-aggregated employee observation row from the Kaggle Insider Threat
 * clean dataset ({@code insider_threat_clean_dataset.csv}).
 *
 * <p>Each record represents one employee's aggregated activity metrics. The dataset
 * contains 118,614 rows with 22 source columns; a synthetic {@code employeeId}
 * (1-based row index) is assigned during ingestion since the CSV has no explicit
 * user-identifier column.
 *
 * <h3>Signal groups used by {@code RiskScoringService}</h3>
 * <ul>
 *   <li><b>Exfiltration</b>: {@link #totalFilesBurned}, {@link #burnedFromOther}</li>
 *   <li><b>After-hours access</b>: {@link #lateExitFlag}, {@link #entryDuringWeekend}</li>
 *   <li><b>Travel risk</b>: {@link #isAbroad}, {@link #hostilityCountryLevel},
 *       {@link #tripDayNumber}</li>
 *   <li><b>Personal risk</b>: {@link #hasCriminalRecord}, {@link #hasForeignCitizenship}</li>
 * </ul>
 *
 * <p>{@link #isMalicious} is the ground-truth label from the dataset. It is carried
 * through for validation and auditing purposes <em>only</em> — it must never be used
 * as an input to the risk scoring formula (that would be circular/cheating in a real
 * threat detection system).
 */
public record ThreatObservation(

        // ── Synthetic identifier ─────────────────────────────────────────────
        /** 1-based row index assigned during CSV ingestion; not present in the source file. */
        int employeeId,

        // ── Employment attributes ────────────────────────────────────────────
        String employeeDepartment,        // employee_department
        String employeeCampus,            // employee_campus
        String employeePosition,          // employee_position
        double employeeSeniorityYears,    // employee_seniority_years
        boolean isContractor,             // is_contractor  (0 = false, 1 = true)
        String employeeClassification,    // employee_classification (clearance level)
        String employeeOriginCountry,     // employee_origin_country

        // ── Personal / adjudication factors ─────────────────────────────────
        boolean hasForeignCitizenship,    // has_foreign_citizenship
        boolean hasCriminalRecord,        // has_criminal_record
        boolean hasMedicalHistory,        // has_medical_history

        // ── Data movement / exfiltration indicators ──────────────────────────
        int totalPrintedPages,            // total_printed_pages
        int numPrintedPagesOffHours,      // num_printed_pages_off_hours
        int totalFilesBurned,             // total_files_burned  (USB/optical media)
        int burnedFromOther,              // burned_from_other   (files burned from external sources)

        // ── Travel & physical access signals ────────────────────────────────
        boolean isAbroad,                 // is_abroad
        int tripDayNumber,                // trip_day_number
        int hostilityCountryLevel,        // hostility_country_level (0 = benign … higher = hostile)
        int numEntries,                   // num_entries     (physical access swipes)
        int numUniqueCampus,              // num_unique_campus

        // ── After-hours behavioural flags ────────────────────────────────────
        boolean lateExitFlag,             // late_exit_flag         (exited building late)
        boolean entryDuringWeekend,       // entry_during_weekend

        // ── Ground truth (validation only — never used as scoring input) ─────
        boolean isMalicious               // is_malicious  — dataset label, not a feature
) {}
