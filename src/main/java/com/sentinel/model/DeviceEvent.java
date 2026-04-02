package com.sentinel.model;

import java.time.LocalDateTime;

/**
 * Represents a removable device (e.g., USB drive) connect or disconnect event.
 *
 * <p>USB activity is the strongest single anomaly signal (A_i) in the Rs formula.
 * A {@code CONNECT} event for a user whose {@link LdapEntry#endDate} is imminent
 * or already passed — particularly when co-incident with a {@link FileEvent} on
 * the same {@code pc} — constitutes a high-confidence data exfiltration pattern.
 * After-hours device connections (outside normal business hours) further elevate
 * the risk score.
 *
 * <p>Source table: {@code device.csv} in the Kaggle Insider Threat Dataset.
 */
public record DeviceEvent(
        String user,
        String pc,
        LocalDateTime timestamp,
        Activity activity
) {
    /** The type of device activity recorded for this event. */
    public enum Activity { CONNECT, DISCONNECT }
}
