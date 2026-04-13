package com.sentinel.api;

import com.sentinel.model.ServiceNowIncident;
import com.sentinel.service.AuditLogService;
import com.sentinel.service.ServiceNowService;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.util.Map;

/**
 * Mock ServiceNow incident creation endpoint for demo purposes.
 */
@RestController
@RequestMapping("/api/servicenow")
public class ServiceNowController {

    private static final Logger log = LoggerFactory.getLogger(ServiceNowController.class);

    private final ServiceNowService serviceNowService;
    private final AuditLogService auditLogService;

    public ServiceNowController(ServiceNowService serviceNowService, AuditLogService auditLogService) {
        this.serviceNowService = serviceNowService;
        this.auditLogService = auditLogService;
    }

    @GetMapping("/create")
    public ResponseEntity<?> createIncident(
            @RequestParam String employeeId,
            @RequestParam(required = false, defaultValue = "UNKNOWN") String anomalyTier,
            @RequestParam(required = false, defaultValue = "0") double anomalyScore,
            @RequestParam(required = false, defaultValue = "0") double anomalyPercentile,
            @RequestParam(required = false) String llmSummary) {

        if (employeeId == null || employeeId.isBlank()) {
            return ResponseEntity.badRequest().body(Map.of("error", "employeeId is required"));
        }

        if (auditLogService.hasIncident(employeeId)) {
            return ResponseEntity.status(HttpStatus.CONFLICT)
                    .body(Map.of("error", "Incident already exists for employee " + employeeId));
        }

        ServiceNowIncident incident = serviceNowService.createIncident(
                employeeId, anomalyTier, anomalyScore, anomalyPercentile, llmSummary);

        return ResponseEntity.status(HttpStatus.CREATED).body(incident);
    }
}
