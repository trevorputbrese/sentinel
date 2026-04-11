package com.sentinel.api;

import com.sentinel.model.InvestigationAuditEntry;
import com.sentinel.service.AuditLogService;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.List;
import java.util.Map;

/**
 * REST endpoints for the investigation audit log.
 */
@RestController
@RequestMapping("/api/audit")
public class AuditController {

    private static final DateTimeFormatter CSV_TS =
            DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss").withZone(ZoneOffset.UTC);

    private final AuditLogService auditLogService;

    public AuditController(AuditLogService auditLogService) {
        this.auditLogService = auditLogService;
    }

    @GetMapping("/investigations")
    public List<InvestigationAuditEntry> getInvestigations() {
        return auditLogService.getAll();
    }

    @GetMapping("/stats")
    public Map<String, Object> getStats() {
        return auditLogService.getStats();
    }

    @GetMapping("/export")
    public ResponseEntity<String> exportCsv() {
        List<InvestigationAuditEntry> entries = auditLogService.getAll();

        StringBuilder sb = new StringBuilder();
        sb.append("ID,Investigated At (UTC),Employee ID,Department,Position,Tier,Score,Percentile,")
          .append("Cross-Domain Count,Recommendation,Narrative Summary,Case ID,Pattern,")
          .append("Tool Call Sequence,ServiceNow Incident,Incident Created At\n");

        for (InvestigationAuditEntry e : entries) {
            sb.append(csvField(e.getId())).append(',');
            sb.append(csvField(CSV_TS.format(e.getInvestigatedAt()))).append(',');
            sb.append(csvField(e.getEmployeeId())).append(',');
            sb.append(csvField(e.getDepartment())).append(',');
            sb.append(csvField(e.getPosition())).append(',');
            sb.append(csvField(e.getAnomalyTier())).append(',');
            sb.append(e.getAnomalyScore()).append(',');
            sb.append(e.getAnomalyPercentile()).append(',');
            sb.append(e.getCrossDomainAnomalyCount()).append(',');
            sb.append(csvField(e.getLlmRecommendation())).append(',');
            sb.append(csvField(e.getLlmNarrativeSummary())).append(',');
            sb.append(csvField(e.getCaseId())).append(',');
            sb.append(csvField(e.getInvestigationPattern())).append(',');
            sb.append(csvField(String.join(" → ", e.getToolCallSequence()))).append(',');
            sb.append(csvField(e.getServiceNowIncidentNumber())).append(',');
            sb.append(e.getIncidentCreatedAt() != null ? csvField(CSV_TS.format(e.getIncidentCreatedAt())) : "")
              .append('\n');
        }

        return ResponseEntity.ok()
                .header(HttpHeaders.CONTENT_DISPOSITION, "attachment; filename=\"sentinel-audit-log.csv\"")
                .contentType(MediaType.parseMediaType("text/csv"))
                .body(sb.toString());
    }

    private static String csvField(String value) {
        if (value == null) return "";
        if (value.contains(",") || value.contains("\"") || value.contains("\n")) {
            return "\"" + value.replace("\"", "\"\"") + "\"";
        }
        return value;
    }
}
