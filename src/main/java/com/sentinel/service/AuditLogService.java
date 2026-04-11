package com.sentinel.service;

import com.sentinel.model.InvestigationAuditEntry;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;

import java.time.Duration;
import java.time.Instant;
import java.util.*;
import java.util.concurrent.ConcurrentLinkedDeque;

/**
 * In-memory audit log for completed investigations. Thread-safe, bounded to 500 entries.
 */
@Service
public class AuditLogService {

    private static final Logger log = LoggerFactory.getLogger(AuditLogService.class);
    private static final int MAX_ENTRIES = 500;

    private final ConcurrentLinkedDeque<InvestigationAuditEntry> entries = new ConcurrentLinkedDeque<>();

    public void addEntry(InvestigationAuditEntry entry) {
        // Dedup guard — reject if same employee investigated within 10 seconds
        boolean isDuplicate = entries.stream()
                .anyMatch(e ->
                        e.getEmployeeId().equals(entry.getEmployeeId()) &&
                        Duration.between(e.getInvestigatedAt(), entry.getInvestigatedAt()).getSeconds() < 10
                );

        if (isDuplicate) {
            log.warn("Duplicate investigation rejected for {} — within 10 second window",
                    entry.getEmployeeId());
            return;
        }

        entries.addFirst(entry);
        while (entries.size() > MAX_ENTRIES) {
            entries.removeLast();
        }
    }

    /** Returns all entries sorted by investigatedAt descending (newest first). */
    public List<InvestigationAuditEntry> getAll() {
        return List.copyOf(entries);
    }

    public Map<String, Object> getStats() {
        List<InvestigationAuditEntry> snapshot = getAll();
        long highCount = snapshot.stream()
                .filter(e -> "HIGH".equalsIgnoreCase(e.getAnomalyTier()))
                .count();
        long escalationCount = snapshot.stream()
                .filter(e -> "ESCALATE_TO_CISO".equalsIgnoreCase(e.getLlmRecommendation()))
                .count();
        return Map.of(
                "total", snapshot.size(),
                "highCount", highCount,
                "escalationCount", escalationCount
        );
    }

    /**
     * Attaches a ServiceNow incident number to the most recent audit entry
     * for the given employee.
     */
    public void updateIncidentNumber(String employeeId, String incidentNumber) {
        for (InvestigationAuditEntry entry : entries) {
            if (entry.getEmployeeId().equals(employeeId)) {
                entry.setServiceNowIncidentNumber(incidentNumber);
                entry.setIncidentCreatedAt(Instant.now());
                return;
            }
        }
    }

    /** Returns true if any audit entry for this employee already has a ServiceNow incident. */
    public boolean hasIncident(String employeeId) {
        for (InvestigationAuditEntry entry : entries) {
            if (entry.getEmployeeId().equals(employeeId)
                    && entry.getServiceNowIncidentNumber() != null) {
                return true;
            }
        }
        return false;
    }
}
