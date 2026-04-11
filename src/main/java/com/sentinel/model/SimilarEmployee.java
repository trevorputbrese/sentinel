package com.sentinel.model;

/**
 * A single result from the behavioral similarity search.
 */
public record SimilarEmployee(
        String employeeId,
        String anomalyTier,
        double anomalyScore,
        double anomalyPercentile,
        double similarityScore,
        String department,
        int crossDomainAnomalyCount
) {}
