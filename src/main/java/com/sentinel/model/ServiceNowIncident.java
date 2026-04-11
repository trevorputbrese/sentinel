package com.sentinel.model;

import java.time.Instant;

/**
 * Mock ServiceNow incident record for demo purposes.
 */
public record ServiceNowIncident(
        String incidentNumber,
        String priority,
        String assignmentGroup,
        String state,
        String sla,
        Instant createdAt,
        String employeeId,
        double anomalyScore,
        String anomalyTier,
        String llmSummary
) {}
