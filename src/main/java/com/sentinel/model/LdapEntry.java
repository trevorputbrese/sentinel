package com.sentinel.model;

import java.time.LocalDate;

/**
 * Represents a single LDAP directory record for an employee.
 *
 * <p>This is the primary identity anchor for all threat correlation. A non-null
 * {@code endDate} signals termination or contract expiry — when combined with
 * activity in {@link DeviceEvent} or {@link FileEvent} after that date, it is
 * a high-confidence exfiltration indicator. {@code role} and {@code dept} feed
 * the static risk factor (S_j) in the Rs formula as proxies for access privilege.
 *
 * <p>Source table: {@code ldap.csv} in the Kaggle Insider Threat Dataset.
 */
public record LdapEntry(
        String employeeName,
        String dept,
        String role,
        LocalDate startDate,
        LocalDate endDate   // null = still active; non-null = terminated/contract ended
) {}
