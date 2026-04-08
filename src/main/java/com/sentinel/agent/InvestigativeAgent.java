package com.sentinel.agent;

import com.sentinel.model.AgentReport;
import com.sentinel.model.EmployeeRiskWindow;
import com.sentinel.model.RiskScore;
import com.sentinel.service.EmployeeRiskWindowIngestionService;
import com.sentinel.service.RiskScoringService;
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
import java.util.*;
import java.util.function.Consumer;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Spring AI investigative agent for insider threat analysis against the
 * Greenplum Gold layer ({@code insider_threat_gold.employee_risk_features}).
 *
 * <p>Uses a <b>two-phase pattern</b> compatible with models that do not support
 * the tool-calling API (e.g. {@code gemma3:4b} on Tanzu GenAI):
 * <ol>
 *   <li><b>Data collection phase</b> — all 7 signal tools are called in Java
 *       in protocol order, producing a structured evidence block.</li>
 *   <li><b>Reasoning phase</b> — the evidence block is sent to the LLM in a
 *       single plain-text prompt; the LLM produces a narrative conclusion.</li>
 * </ol>
 * When no {@link ChatClient} is available, the rule-based fallback synthesises
 * a conclusion from the anomaly score without an LLM call.
 *
 * <h3>Signal domains collected</h3>
 * <ol>
 *   <li>Employee profile — tier, cluster, cross-domain count, window date</li>
 *   <li>Physical access — badge swipes, after-hours PACS, impossible travel</li>
 *   <li>Network — VPN anomaly, after-hours network</li>
 *   <li>Exfiltration — USB, file movement, cloud upload</li>
 *   <li>Communications — volume delta, external comms ratio</li>
 *   <li>Behavioral — sentiment trend, clearance anomaly flag</li>
 *   <li>Anomaly score — MADlib k-means score, percentile, tier, model run ID</li>
 * </ol>
 */
@Service
public class InvestigativeAgent {

    private static final Logger log = LoggerFactory.getLogger(InvestigativeAgent.class);

    private static final String SYSTEM_PROMPT = """
            You are a security analyst for a federal Insider Threat Program operating on \
            sovereign AI infrastructure (VCF 9 Private AI). \
            You will be given pre-collected signal data from the Greenplum Gold layer \
            for a specific employee. Your task is to reason over this data and produce a \
            concise, evidence-based investigation conclusion.

            Your conclusion must state:
            (a) which signal domains show anomalous activity and why they are significant,
            (b) the final MADlib anomaly score and percentile rank,
            (c) a recommended next action: escalate to CISO, increase monitoring, or no action required.

            Rules:
            - Reference actual values from the data provided. Do not fabricate numbers.
            - Scores are statistical deviation from k-means cluster norms, not rule violations.
            - Be concise. Three to five paragraphs maximum.
            """;

    private final ChatClient chatClient;   // null when GenAI endpoint is not configured
    private final EmployeeRiskWindowIngestionService ingestionService;
    private final RiskScoringService riskScoringService;

    public InvestigativeAgent(
            @Autowired(required = false) ChatClient.Builder chatClientBuilder,
            EmployeeRiskWindowIngestionService ingestionService,
            RiskScoringService riskScoringService,
            @Value("${spring.ai.openai.chat.options.model:gemma3-4b}") String chatModel) {
        this.chatClient = chatClientBuilder != null ? chatClientBuilder.build() : null;
        this.ingestionService = ingestionService;
        this.riskScoringService = riskScoringService;
        if (this.chatClient != null) {
            log.info("LLM MODE: ChatClient wired to {}", chatModel);
        } else {
            log.info("RULE-BASED MODE: ChatClient not available");
        }
    }

    /**
     * Runs a full investigation, calling {@code stepCallback} immediately for each
     * tool result so the SSE stream can emit steps live rather than in one batch.
     *
     * @param prompt       e.g. {@code "Investigate user 42 for potential insider threat indicators."}
     * @param stepCallback called once per tool result as it is produced; receives the raw step string
     * @return a {@link Mono} emitting one {@link AgentReport} when the reasoning phase completes
     */
    public Mono<AgentReport> investigate(String prompt, Consumer<String> stepCallback) {
        return Mono.fromCallable(() -> runInvestigation(prompt, stepCallback))
                   .subscribeOn(Schedulers.boundedElastic());
    }

    private AgentReport runInvestigation(String prompt, Consumer<String> stepCallback) {
        log.info("Starting investigation — prompt: {}", prompt);

        List<String> steps = new ArrayList<>();
        InvestigativeTools tools = new InvestigativeTools(steps, stepCallback, ingestionService, riskScoringService);

        // Phase 1 — collect all signal data in Java (works with any model)
        String userId = extractUserIdFallback(prompt);
        tools.getEmployeeProfile(userId);
        tools.getPhysicalAccessSignals(userId);
        tools.getNetworkSignals(userId);
        tools.getExfiltrationSignals(userId);
        tools.getCommunicationsSignals(userId);
        tools.getBehavioralSignals(userId);
        tools.getAnomalyScore(userId);

        // Phase 2 — reasoning: LLM narrative or rule-based fallback
        String conclusion;
        if (chatClient == null) {
            log.debug("No ChatClient — using rule-based conclusion");
            conclusion = ruleBasedConclusion(tools);
        } else {
            String evidenceBlock = String.join("\n", steps);
            String userMessage = "Employee under investigation: " + userId + "\n\n"
                    + "Collected signal data:\n" + evidenceBlock + "\n\n"
                    + "Provide your investigation conclusion.";
            try {
                conclusion = chatClient.prompt()
                        .system(SYSTEM_PROMPT)
                        .user(userMessage)
                        .call()
                        .content();
                log.info("LLM reasoning complete for userId={}", userId);
            } catch (Exception ex) {
                log.warn("LLM reasoning failed ({}), using rule-based conclusion", ex.getMessage());
                conclusion = ruleBasedConclusion(tools);
            }
        }

        String resolvedUserId = tools.investigatedUserId != null ? tools.investigatedUserId : userId;

        AgentReport report = new AgentReport(
                resolvedUserId,
                tools.calculatedRiskScore,
                Collections.unmodifiableList(steps),
                conclusion
        );

        log.info("Investigation complete — userId={}, score={}", resolvedUserId, tools.calculatedRiskScore);
        return report;
    }

    /**
     * Rule-based conclusion used when no LLM is available. Signal data has already
     * been collected into {@code tools} by the phase-1 collection step.
     */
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
        // Match "user <id>" or "employee <id>" — not verbs like "investigate"
        // which would capture the next word ("user") rather than the actual ID.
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

        // Loaded once on first find() call — avoids 7 × Greenplum-timeout-then-CSV-fallback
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

        @Tool(description = "Retrieve the employee's risk profile: anomaly tier (HIGH/MEDIUM/LOW), "
                + "k-means cluster ID, number of signal domains with active anomalies, "
                + "and the window end date for this scoring period. Call this first.")
        public String getEmployeeProfile(
                @ToolParam(description = "Employee ID") String userId) {
            trackUser(userId);
            Optional<EmployeeRiskWindow> w = find(userId);
            if (w.isEmpty()) return notFound("PROFILE", userId);

            EmployeeRiskWindow e = w.get();
            return step(String.format(
                    "[PROFILE] Profile — id: %s | department: %s | position: %s "
                            + "| seniority_years: %.0f | contractor: %b "
                            + "| anomaly_tier: %s | cross_domain_anomaly_count: %d | window_end_date: %s",
                    e.employeeId(),
                    e.department().isEmpty() ? "N/A" : e.department(),
                    e.position().isEmpty()   ? "N/A" : e.position(),
                    e.seniorityYears(), e.contractor(),
                    e.anomalyTier(), e.crossDomainAnomalyCount(), e.windowEndDate()));
        }

        @Tool(description = "Retrieve physical access control signals: badge swipes outlier score, "
                + "after-hours PACS score, and whether impossible travel was detected. "
                + "High scores indicate anomalous physical presence patterns.")
        public String getPhysicalAccessSignals(
                @ToolParam(description = "Employee ID") String userId) {
            trackUser(userId);
            Optional<EmployeeRiskWindow> w = find(userId);
            if (w.isEmpty()) return notFound("PHYSICAL_ACCESS", userId);

            EmployeeRiskWindow e = w.get();
            return step(String.format(
                    "[PHYSICAL_ACCESS] Physical Access — id: %s | badge_swipes_outlier: %.3f "
                            + "| after_hours_pacs_score: %.3f | impossible_travel_flag: %b",
                    e.employeeId(), e.badgeSwipesOutlier(),
                    e.afterHoursPacsScore(), e.impossibleTravelFlag()));
        }

        @Tool(description = "Retrieve network anomaly signals: VPN anomaly score and after-hours "
                + "network activity score. High scores indicate unusual network usage patterns "
                + "outside normal working hours or from unexpected endpoints.")
        public String getNetworkSignals(
                @ToolParam(description = "Employee ID") String userId) {
            trackUser(userId);
            Optional<EmployeeRiskWindow> w = find(userId);
            if (w.isEmpty()) return notFound("NETWORK", userId);

            EmployeeRiskWindow e = w.get();
            return step(String.format(
                    "[NETWORK] Network — id: %s | vpn_anomaly_score: %.3f "
                            + "| after_hours_network_score: %.3f",
                    e.employeeId(), e.vpnAnomalyScore(), e.afterHoursNetworkScore()));
        }

        @Tool(description = "Retrieve data exfiltration signals: USB/removable media exfiltration "
                + "score, file movement outlier score, and cloud upload outlier score. "
                + "High scores indicate potential data staging or unauthorised data movement.")
        public String getExfiltrationSignals(
                @ToolParam(description = "Employee ID") String userId) {
            trackUser(userId);
            Optional<EmployeeRiskWindow> w = find(userId);
            if (w.isEmpty()) return notFound("EXFILTRATION", userId);

            EmployeeRiskWindow e = w.get();
            return step(String.format(
                    "[EXFILTRATION] Exfiltration — id: %s | usb_exfiltration_score: %.3f "
                            + "| file_movement_outlier: %.3f | cloud_upload_outlier: %.3f",
                    e.employeeId(), e.usbExfiltrationScore(),
                    e.fileMovementOutlier(), e.cloudUploadOutlier()));
        }

        @Tool(description = "Retrieve communications anomaly signals: volume delta (change in "
                + "communications volume vs baseline) and external comms ratio (proportion of "
                + "communications with external recipients). High ratios may indicate data leakage "
                + "or contact with unauthorised external parties.")
        public String getCommunicationsSignals(
                @ToolParam(description = "Employee ID") String userId) {
            trackUser(userId);
            Optional<EmployeeRiskWindow> w = find(userId);
            if (w.isEmpty()) return notFound("COMMUNICATIONS", userId);

            EmployeeRiskWindow e = w.get();
            return step(String.format(
                    "[COMMUNICATIONS] Communications — id: %s | comms_volume_delta: %.3f "
                            + "| external_comms_ratio: %.3f",
                    e.employeeId(), e.commsVolumeDelta(), e.externalCommsRatio()));
        }

        @Tool(description = "Retrieve behavioural and adjudication signals: sentiment trend "
                + "(negative = deteriorating) and clearance anomaly flag. These signals "
                + "combine psychological indicators with adjudication-relevant activity.")
        public String getBehavioralSignals(
                @ToolParam(description = "Employee ID") String userId) {
            trackUser(userId);
            Optional<EmployeeRiskWindow> w = find(userId);
            if (w.isEmpty()) return notFound("BEHAVIORAL", userId);

            EmployeeRiskWindow e = w.get();
            return step(String.format(
                    "[BEHAVIORAL] Behavioral — id: %s | sentiment_trend: %.3f "
                            + "| clearance_anomaly_flag: %b",
                    e.employeeId(), e.sentimentTrend(), e.clearanceAnomalyFlag()));
        }

        @Tool(description = "Retrieve the final MADlib k-means anomaly score, percentile rank "
                + "within the scoring window, anomaly tier, pipeline model run ID, and score "
                + "timestamp. Always call this last — it is the authoritative risk verdict "
                + "from the Gold layer pipeline.")
        public String getAnomalyScore(
                @ToolParam(description = "Employee ID") String userId) {
            trackUser(userId);
            RiskScore score = riskScoringService.computeScore(userId);
            this.calculatedRiskScore = score.score();

            // Emit in [RISK_SCORE] format so AgentReasoningFeed can parse score= and signals=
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
            stepCallback.accept(message);   // emit to SSE stream immediately
            return message;
        }

        private String notFound(String domain, String userId) {
            return step(String.format("[%s] No record found for employee ID: %s", domain, userId));
        }
    }
}
