package com.sentinel.service;

import com.sentinel.model.ServiceNowIncident;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;

import java.time.Instant;
import java.util.concurrent.ThreadLocalRandom;

/**
 * Mock ServiceNow integration for demo purposes.
 * Generates realistic incident records without calling a real ServiceNow instance.
 */
@Service
public class ServiceNowService {

    private static final Logger log = LoggerFactory.getLogger(ServiceNowService.class);

    private final AuditLogService auditLogService;

    public ServiceNowService(AuditLogService auditLogService) {
        this.auditLogService = auditLogService;
    }

    public ServiceNowIncident createIncident(String employeeId, String anomalyTier,
                                              double anomalyScore, double anomalyPercentile,
                                              String llmSummary) {
        String incidentNumber = "INC" + String.format("%07d",
                ThreadLocalRandom.current().nextInt(1_000_000, 10_000_000));

        String summary = llmSummary != null && llmSummary.length() > 300
                ? llmSummary.substring(0, 300) + "…"
                : llmSummary;

        ServiceNowIncident incident = new ServiceNowIncident(
                incidentNumber,
                "1 - Critical",
                "CISO Security Operations",
                "New",
                "4 hours",
                Instant.now(),
                employeeId,
                anomalyScore,
                anomalyTier,
                summary
        );

        auditLogService.updateIncidentNumber(employeeId, incidentNumber);

        log.info("DEMO MODE: ServiceNow incident {} created for {} — Priority 1 Critical — CISO Security Operations",
                incidentNumber, employeeId);

        return incident;
    }
}
