package com.sentinel.model;

import java.time.Instant;
import java.util.List;

/**
 * A single investigation audit record, stored in-memory for M-25-21 compliance
 * demonstration. Mutable class (not a record) so ServiceNow incident number
 * can be attached after the investigation completes.
 */
public class InvestigationAuditEntry {
    private final String id;
    private final Instant investigatedAt;
    private final String employeeId;
    private final String department;
    private final String position;
    private final String anomalyTier;
    private final double anomalyScore;
    private final double anomalyPercentile;
    private final int crossDomainAnomalyCount;
    private final String llmRecommendation;
    private final String llmNarrativeSummary;
    private final String caseId;
    private final String investigationPattern;
    private final List<String> toolCallSequence;
    private final List<String> similarEmployeeIds;
    private final String similarityDataSource;
    private volatile String serviceNowIncidentNumber;
    private volatile Instant incidentCreatedAt;

    public InvestigationAuditEntry(
            String id, Instant investigatedAt, String employeeId,
            String department, String position, String anomalyTier,
            double anomalyScore, double anomalyPercentile, int crossDomainAnomalyCount,
            String llmRecommendation, String llmNarrativeSummary, String caseId,
            String investigationPattern, List<String> toolCallSequence,
            List<String> similarEmployeeIds, String similarityDataSource) {
        this.id = id;
        this.investigatedAt = investigatedAt;
        this.employeeId = employeeId;
        this.department = department;
        this.position = position;
        this.anomalyTier = anomalyTier;
        this.anomalyScore = anomalyScore;
        this.anomalyPercentile = anomalyPercentile;
        this.crossDomainAnomalyCount = crossDomainAnomalyCount;
        this.llmRecommendation = llmRecommendation;
        this.llmNarrativeSummary = llmNarrativeSummary;
        this.caseId = caseId;
        this.investigationPattern = investigationPattern;
        this.toolCallSequence = toolCallSequence;
        this.similarEmployeeIds = similarEmployeeIds;
        this.similarityDataSource = similarityDataSource;
    }

    public String getId() { return id; }
    public Instant getInvestigatedAt() { return investigatedAt; }
    public String getEmployeeId() { return employeeId; }
    public String getDepartment() { return department; }
    public String getPosition() { return position; }
    public String getAnomalyTier() { return anomalyTier; }
    public double getAnomalyScore() { return anomalyScore; }
    public double getAnomalyPercentile() { return anomalyPercentile; }
    public int getCrossDomainAnomalyCount() { return crossDomainAnomalyCount; }
    public String getLlmRecommendation() { return llmRecommendation; }
    public String getLlmNarrativeSummary() { return llmNarrativeSummary; }
    public String getCaseId() { return caseId; }
    public String getInvestigationPattern() { return investigationPattern; }
    public List<String> getToolCallSequence() { return toolCallSequence; }
    public List<String> getSimilarEmployeeIds() { return similarEmployeeIds; }
    public String getSimilarityDataSource() { return similarityDataSource; }
    public String getServiceNowIncidentNumber() { return serviceNowIncidentNumber; }
    public Instant getIncidentCreatedAt() { return incidentCreatedAt; }

    public void setServiceNowIncidentNumber(String serviceNowIncidentNumber) {
        this.serviceNowIncidentNumber = serviceNowIncidentNumber;
    }

    public void setIncidentCreatedAt(Instant incidentCreatedAt) {
        this.incidentCreatedAt = incidentCreatedAt;
    }
}
