package com.sentinel.model;

import java.time.LocalDateTime;

/**
 * Represents a single workstation logon or logoff event.
 *
 * <p>After-hours logons — where {@code timestamp} falls outside normal business
 * hours — contribute to the anomaly signal (A_i) in the Rs formula. Correlating
 * this record with {@link LdapEntry#endDate} detects terminated employees who
 * retain active system access. Correlating with {@link DeviceEvent} on the same
 * {@code pc} and {@code timestamp} window surfaces USB-coupled after-hours sessions.
 *
 * <p>Source table: {@code logon.csv} in the Kaggle Insider Threat Dataset.
 */
public record LogonEvent(
        String user,
        String pc,
        LocalDateTime timestamp,
        Activity activity
) {
    /** The type of logon activity recorded for this event. */
    public enum Activity { LOGON, LOGOFF }
}
