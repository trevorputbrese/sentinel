package com.sentinel.agent;

import com.sentinel.model.AgentReport;
import com.sentinel.model.EmployeeRiskWindow;
import com.sentinel.model.InvestigationAuditEntry;
import com.sentinel.model.RiskScore;
import com.sentinel.model.SimilarEmployee;
import com.sentinel.service.AuditLogService;
import com.sentinel.service.EmployeeRiskWindowIngestionService;
import com.sentinel.service.RiskScoringService;
import com.sentinel.service.SimilaritySearchService;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.ai.chat.client.ChatClient;
import org.springframework.ai.tool.annotation.Tool;
import org.springframework.ai.tool.annotation.ToolParam;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;
import reactor.core.publisher.Mono;
import reactor.core.scheduler.Schedulers;

import java.io.IOException;
import java.time.Instant;
import java.util.*;
import java.util.function.Consumer;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Spring AI investigative agent for insider threat analysis.
 *
 * <p>Primary mode: <b>ToolCalling</b> — the LLM decides which signal tools to
 * call and in what order via Spring AI's native tool-calling loop. Each tool
 * invocation emits an SSE event immediately so the analyst sees evidence cards
 * appear live as the LLM selects them.
 *
 * <p>Fallback mode: <b>Collect Then Reason</b> — if ToolCalling fails (e.g. model
 * does not support function calling, or endpoint error), all 7 tools are called
 * sequentially in Java followed by a rule-based conclusion.
 */
@Service
public class InvestigativeAgent {

    private static final Logger log = LoggerFactory.getLogger(InvestigativeAgent.class);

    private static final String TOOL_CALLING_SYSTEM_PROMPT = """
            You are a federal insider threat investigator for a sovereign AI program \
            operating on VCF 9 Private AI infrastructure.

            Investigate the employee thoroughly using your tools. Start with the employee \
            profile to understand their anomaly tier, then investigate signal domains most \
            relevant to their risk profile. Always retrieve the anomaly score last.

            When you have sufficient evidence, conclude with:
            - Summary of key findings across signal domains
            - Cross-domain signal correlation (which signals reinforce each other)
            - Recommended action: MONITOR, REVIEW, or ESCALATE_TO_CISO
            - Justification for your recommendation

            Rules:
            - Reference actual values from tool results. Do not fabricate numbers.
            - Scores are statistical deviation from k-means cluster norms, not rule violations.
            - Be concise. Three to five paragraphs maximum.
            """;

    private static final String COLLECT_THEN_REASON_PROMPT_TEMPLATE = """
            You are a federal insider threat investigator for a sovereign AI program \
            operating on VCF 9 Private AI infrastructure.

            The following signal data has been collected across all investigation domains \
            for employee %s. Analyze the evidence and write an investigation assessment.

            COLLECTED EVIDENCE:
            %s

            Your assessment must include:
            - Summary of the most significant findings, referencing actual values from the evidence above
            - Cross-domain signal correlation (which signals reinforce each other)
            - Recommended action: MONITOR, REVIEW, or ESCALATE_TO_CISO
            - Justification for your recommendation

            Rules:
            - Reference actual values from the evidence. Do not fabricate numbers.
            - Scores are statistical deviation from k-means cluster norms, not rule violations.
            - Be concise. Three to five paragraphs maximum.
            """;

    private final ChatClient chatClient;   // null when GenAI endpoint is not configured
    private final EmployeeRiskWindowIngestionService ingestionService;
    private final RiskScoringService riskScoringService;
    private final AuditLogService auditLogService;
    private final SimilaritySearchService similaritySearchService;

    public InvestigativeAgent(
            @Autowired(required = false) ChatClient.Builder chatClientBuilder,
            EmployeeRiskWindowIngestionService ingestionService,
            RiskScoringService riskScoringService,
            AuditLogService auditLogService,
            SimilaritySearchService similaritySearchService,
            @Value("${spring.ai.openai.chat.options.model:gemma3-4b}") String chatModel) {
        this.chatClient = chatClientBuilder != null ? chatClientBuilder.build() : null;
        this.ingestionService = ingestionService;
        this.riskScoringService = riskScoringService;
        this.auditLogService = auditLogService;
        this.similaritySearchService = similaritySearchService;
        if (this.chatClient != null) {
            log.info("LLM MODE: ChatClient wired to {} (ToolCalling enabled)", chatModel);
        } else {
            log.info("RULE-BASED MODE: ChatClient not available — Collect Then Reason only");
        }
    }

    /**
     * Runs a full investigation. If a ChatClient is available, uses Spring AI
     * ToolCalling so the LLM decides which tools to invoke and in what order.
     * Falls back to Collect Then Reason if ToolCalling is unavailable or fails.
     */
    public Mono<AgentReport> investigate(String prompt, Consumer<String> stepCallback) {
        return Mono.fromCallable(() -> runInvestigation(prompt, stepCallback))
                   .subscribeOn(Schedulers.boundedElastic());
    }

    private AgentReport runInvestigation(String prompt, Consumer<String> stepCallback) {
        String userId = extractUserIdFallback(prompt);
        log.info("Starting investigation for userId={}", userId);

        List<String> steps = new ArrayList<>();
        InvestigativeTools tools = new InvestigativeTools(steps, stepCallback, ingestionService, riskScoringService);

        String conclusion;
        String pattern;

        if (chatClient != null) {
            try {
                log.info("ToolCalling mode — LLM will select tools for userId={}", userId);
                conclusion = chatClient.prompt()
                        .system(TOOL_CALLING_SYSTEM_PROMPT.formatted())
                        .user("Investigate employee " + userId)
                        .tools(tools)
                        .call()
                        .content();
                pattern = "AGENTIC";
                log.info("ToolCalling complete for userId={} — {} tool calls made", userId, steps.size());
            } catch (Exception ex) {
                log.warn("ToolCalling failed ({}) — activating Collect Then Reason", ex.getMessage());
                stepCallback.accept("[COLLECT_THEN_REASON] ToolCalling unavailable — running fixed signal collection");
                steps.clear();
                runCollectThenReason(userId, tools);
                conclusion = llmNarrativeFromEvidence(userId, steps, tools);
                pattern = "COLLECT_THEN_REASON";
            }
        } else {
            log.debug("No ChatClient — using Collect Then Reason");
            runCollectThenReason(userId, tools);
            conclusion = ruleBasedConclusion(tools);
            pattern = "FALLBACK";
        }

        String resolvedUserId = tools.investigatedUserId != null ? tools.investigatedUserId : userId;

        // If the LLM never called getAnomalyScore (e.g. partial tool use),
        // compute the score ourselves so the report always has a valid value.
        if (tools.calculatedRiskScore == 0.0 && "AGENTIC".equals(pattern)) {
            RiskScore fallbackScore = riskScoringService.computeScore(resolvedUserId);
            if (fallbackScore.score() > 0.0) {
                tools.calculatedRiskScore = fallbackScore.score();
                log.warn("LLM did not call getAnomalyScore — backfilling score={} for userId={}",
                        fallbackScore.score(), resolvedUserId);
                // Emit the missing RISK_SCORE step so the frontend renders it
                stepCallback.accept("[RISK_SCORE] " + fallbackScore);
                steps.add("[RISK_SCORE] " + fallbackScore);
            }
        }

        AgentReport report = new AgentReport(
                resolvedUserId,
                tools.calculatedRiskScore,
                Collections.unmodifiableList(steps),
                conclusion
        );

        // Audit trail
        try {
            auditLogService.addEntry(buildAuditEntry(resolvedUserId, tools, conclusion, pattern, steps));
        } catch (Exception ex) {
            log.warn("Failed to write audit entry: {}", ex.getMessage());
        }

        log.info("Investigation complete — userId={}, score={}", resolvedUserId, tools.calculatedRiskScore);
        return report;
    }

    private InvestigationAuditEntry buildAuditEntry(String userId, InvestigativeTools tools,
                                                     String conclusion, String pattern,
                                                     List<String> steps) {
        // Extract department and position from the PROFILE step
        String department = "";
        String position = "";
        String anomalyTier = "LOW";
        double percentile = 0.0;
        int crossDomain = 0;

        Optional<EmployeeRiskWindow> window = tools.find(userId);
        if (window.isPresent()) {
            EmployeeRiskWindow w = window.get();
            department = w.department();
            position = w.position();
            percentile = w.anomalyPercentile();
            crossDomain = w.crossDomainAnomalyCount();
        }

        // Derive tier from computed score (matches RiskScoringService logic)
        double score = tools.calculatedRiskScore;
        anomalyTier = score > 0.6 ? "HIGH" : score > 0.3 ? "MEDIUM" : "LOW";

        // Extract tool call sequence from step tags
        List<String> toolCallSequence = steps.stream()
                .map(s -> {
                    Matcher m = Pattern.compile("^\\[([A-Z_]+)]").matcher(s);
                    return m.find() ? m.group(1) : null;
                })
                .filter(Objects::nonNull)
                .toList();

        String recommendation = extractRecommendation(conclusion);

        String summary = conclusion.length() > 200
                ? conclusion.substring(0, 200) + "…"
                : conclusion;

        // Populate similar cases for the audit record
        List<String> similarIds = List.of();
        String similarityDataSource = null;
        try {
            List<SimilarEmployee> similar = similaritySearchService.findSimilar(userId, 5);
            similarIds = similar.stream().map(SimilarEmployee::employeeId).toList();
            similarityDataSource = similaritySearchService.getActiveMode();
        } catch (Exception ex) {
            log.warn("Similarity search skipped for audit entry ({}): {}", userId, ex.getMessage());
        }

        return new InvestigationAuditEntry(
                UUID.randomUUID().toString(),
                Instant.now(),
                userId,
                department,
                position,
                anomalyTier,
                tools.calculatedRiskScore,
                percentile,
                crossDomain,
                recommendation,
                summary,
                null,
                pattern,
                toolCallSequence,
                similarIds,
                similarityDataSource
        );
    }

    private static String extractRecommendation(String conclusion) {
        if (conclusion == null) return "MONITOR";
        String upper = conclusion.toUpperCase();
        if (upper.contains("ESCALATE_TO_CISO") || upper.contains("ESCALATE TO CISO"))
            return "ESCALATE_TO_CISO";
        if (upper.contains("REVIEW")) return "REVIEW";
        if (upper.contains("ESCALAT")) return "ESCALATE_TO_CISO";
        return "MONITOR";
    }

    /**
     * Collect Then Reason fallback — calls all 7 tools in fixed order.
     */
    private void runCollectThenReason(String userId, InvestigativeTools tools) {
        tools.getEmployeeProfile(userId);
        tools.getPhysicalAccessSignals(userId);
        tools.getNetworkSignals(userId);
        tools.getExfiltrationSignals(userId);
        tools.getCommunicationsSignals(userId);
        tools.getBehavioralSignals(userId);
        tools.getAnomalyScore(userId);
    }

    /**
     * Sends the collected evidence block to the LLM as a plain-text prompt (no tool calling).
     * Works with any chat model. Falls back to rule-based conclusion if the LLM call fails.
     */
    private String llmNarrativeFromEvidence(String userId, List<String> steps, InvestigativeTools tools) {
        String evidence = String.join("\n", steps);
        String prompt = COLLECT_THEN_REASON_PROMPT_TEMPLATE.formatted(userId, evidence);
        try {
            String narrative = chatClient.prompt()
                    .user(prompt)
                    .call()
                    .content();
            log.info("Collect Then Reason LLM narrative generated for userId={}", userId);
            return narrative;
        } catch (Exception ex) {
            log.warn("LLM narrative failed in Collect Then Reason ({}) — using rule-based conclusion", ex.getMessage());
            return ruleBasedConclusion(tools);
        }
    }

    private String ruleBasedConclusion(InvestigativeTools tools) {
        double score = tools.calculatedRiskScore;
        String tier  = score > 0.6 ? "HIGH" : score > 0.3 ? "MEDIUM" : "LOW";
        String action = score > 0.6
                ? "Escalate to CISO and open a formal insider threat case."
                : score > 0.3
                ? "Increase monitoring cadence and schedule a supervisory review within 5 business days."
                : "No immediate action required. Continue routine monitoring per policy.";

        return String.format(
                "Rule-based assessment (LLM endpoint not available).\n\n"
                + "Risk classification: %s  |  Anomaly score = %.0f / 100\n\n"
                + "Signal data collected across all seven investigation domains "
                + "(profile, physical access, network, exfiltration, communications, "
                + "behavioral, anomaly score).\n\n"
                + "Recommended action: %s",
                tier, score * 100, action
        );
    }

    private String extractUserIdFallback(String prompt) {
        Matcher m = Pattern.compile(
                "(?:user|employee)\\s+(\\S+)",
                Pattern.CASE_INSENSITIVE
        ).matcher(prompt);
        return m.find() ? m.group(1) : "unknown";
    }

    // ── Tool provider ─────────────────────────────────────────────────────────

    static class InvestigativeTools {

        private static final Logger log = LoggerFactory.getLogger(InvestigativeTools.class);

        private final List<String> steps;
        private final Consumer<String> stepCallback;
        private final EmployeeRiskWindowIngestionService ingestionService;
        private final RiskScoringService riskScoringService;

        private List<EmployeeRiskWindow> cachedWindows = null;

        String investigatedUserId = null;
        double calculatedRiskScore = 0.0;

        InvestigativeTools(List<String> steps,
                           Consumer<String> stepCallback,
                           EmployeeRiskWindowIngestionService ingestionService,
                           RiskScoringService riskScoringService) {
            this.steps = steps;
            this.stepCallback = stepCallback;
            this.ingestionService = ingestionService;
            this.riskScoringService = riskScoringService;
        }

        @Tool(description = "Get the employee profile including department, position, seniority, "
                + "contractor status, and anomaly tier")
        public String getEmployeeProfile(
                @ToolParam(description = "Employee ID") String employeeId) {
            trackUser(employeeId);
            Optional<EmployeeRiskWindow> w = find(employeeId);
            if (w.isEmpty()) return notFound("PROFILE", employeeId);

            EmployeeRiskWindow e = w.get();
            // Derive tier from computed score to match RiskHeatmap (CSV anomalyTier
            // is based on is_malicious flag only, which can disagree with the Rs formula)
            RiskScore rs = riskScoringService.computeScore(employeeId);
            String computedTier = rs.tier();
            return step(String.format(
                    "[PROFILE] Profile — id: %s | department: %s | position: %s "
                            + "| seniority_years: %.0f | contractor: %b "
                            + "| anomaly_tier: %s | cross_domain_anomaly_count: %d | window_end_date: %s",
                    e.employeeId(),
                    e.department().isEmpty() ? "N/A" : e.department(),
                    e.position().isEmpty()   ? "N/A" : e.position(),
                    e.seniorityYears(), e.contractor(),
                    computedTier, e.crossDomainAnomalyCount(), e.windowEndDate()));
        }

        @Tool(description = "Get physical access signals including badge swipe patterns, "
                + "after-hours PACS score, and impossible travel flag")
        public String getPhysicalAccessSignals(
                @ToolParam(description = "Employee ID") String employeeId) {
            trackUser(employeeId);
            Optional<EmployeeRiskWindow> w = find(employeeId);
            if (w.isEmpty()) return notFound("PHYSICAL_ACCESS", employeeId);

            EmployeeRiskWindow e = w.get();
            return step(String.format(
                    "[PHYSICAL_ACCESS] Physical Access — id: %s | badge_swipes_outlier: %.3f "
                            + "| after_hours_pacs_score: %.3f | impossible_travel_flag: %b",
                    e.employeeId(), e.badgeSwipesOutlier(),
                    e.afterHoursPacsScore(), e.impossibleTravelFlag()));
        }

        @Tool(description = "Get network anomaly signals including VPN anomaly score "
                + "and after-hours network score")
        public String getNetworkSignals(
                @ToolParam(description = "Employee ID") String employeeId) {
            trackUser(employeeId);
            Optional<EmployeeRiskWindow> w = find(employeeId);
            if (w.isEmpty()) return notFound("NETWORK", employeeId);

            EmployeeRiskWindow e = w.get();
            return step(String.format(
                    "[NETWORK] Network — id: %s | vpn_anomaly_score: %.3f "
                            + "| after_hours_network_score: %.3f",
                    e.employeeId(), e.vpnAnomalyScore(), e.afterHoursNetworkScore()));
        }

        @Tool(description = "Get data exfiltration indicators including USB exfiltration score, "
                + "file movement outlier, and cloud upload outlier")
        public String getExfiltrationSignals(
                @ToolParam(description = "Employee ID") String employeeId) {
            trackUser(employeeId);
            Optional<EmployeeRiskWindow> w = find(employeeId);
            if (w.isEmpty()) return notFound("EXFILTRATION", employeeId);

            EmployeeRiskWindow e = w.get();
            return step(String.format(
                    "[EXFILTRATION] Exfiltration — id: %s | usb_exfiltration_score: %.3f "
                            + "| file_movement_outlier: %.3f | cloud_upload_outlier: %.3f",
                    e.employeeId(), e.usbExfiltrationScore(),
                    e.fileMovementOutlier(), e.cloudUploadOutlier()));
        }

        @Tool(description = "Get communications anomalies including message volume delta "
                + "and external recipient ratio")
        public String getCommunicationsSignals(
                @ToolParam(description = "Employee ID") String employeeId) {
            trackUser(employeeId);
            Optional<EmployeeRiskWindow> w = find(employeeId);
            if (w.isEmpty()) return notFound("COMMUNICATIONS", employeeId);

            EmployeeRiskWindow e = w.get();
            return step(String.format(
                    "[COMMUNICATIONS] Communications — id: %s | comms_volume_delta: %.3f "
                            + "| external_comms_ratio: %.3f",
                    e.employeeId(), e.commsVolumeDelta(), e.externalCommsRatio()));
        }

        @Tool(description = "Get behavioral signals including sentiment trend "
                + "and clearance anomaly flag")
        public String getBehavioralSignals(
                @ToolParam(description = "Employee ID") String employeeId) {
            trackUser(employeeId);
            Optional<EmployeeRiskWindow> w = find(employeeId);
            if (w.isEmpty()) return notFound("BEHAVIORAL", employeeId);

            EmployeeRiskWindow e = w.get();
            return step(String.format(
                    "[BEHAVIORAL] Behavioral — id: %s | sentiment_trend: %.3f "
                            + "| clearance_anomaly_flag: %b",
                    e.employeeId(), e.sentimentTrend(), e.clearanceAnomalyFlag()));
        }

        @Tool(description = "Get the MADlib anomaly score, percentile rank, cluster assignment, "
                + "and cross-domain anomaly count")
        public String getAnomalyScore(
                @ToolParam(description = "Employee ID") String employeeId) {
            trackUser(employeeId);
            RiskScore score = riskScoringService.computeScore(employeeId);
            this.calculatedRiskScore = score.score();

            return step("[RISK_SCORE] " + score);
        }

        // ── Helpers ───────────────────────────────────────────────────────────

        private Optional<EmployeeRiskWindow> find(String userId) {
            if (cachedWindows == null) {
                try {
                    cachedWindows = ingestionService.load();
                    log.debug("Loaded {} EmployeeRiskWindow records for investigation", cachedWindows.size());
                } catch (IOException ex) {
                    log.error("Failed to load EmployeeRiskWindows: {}", ex.getMessage());
                    cachedWindows = Collections.emptyList();
                }
            }
            return cachedWindows.stream()
                    .filter(w -> w.employeeId().equals(userId))
                    .findFirst();
        }

        private void trackUser(String userId) {
            if (this.investigatedUserId == null) this.investigatedUserId = userId;
        }

        private String step(String message) {
            log.debug(message);
            steps.add(message);
            stepCallback.accept(message);
            return message;
        }

        private String notFound(String domain, String userId) {
            return step(String.format("[%s] No record found for employee ID: %s", domain, userId));
        }
    }
}
