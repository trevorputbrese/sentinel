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
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Spring AI investigative agent for insider threat analysis against the
 * Greenplum Gold layer ({@code insider_threat_gold.employee_risk_features}).
 *
 * <p>Uses the <b>ToolCalling pattern</b>: the LLM (VCF 9 Private AI, configured via
 * {@code spring.ai.ollama.*}) calls tools autonomously. Each tool reads from the
 * active {@link EmployeeRiskWindow} dataset (Gold or CSV fallback).
 *
 * <h3>Available tools</h3>
 * <ol>
 *   <li>{@code getEmployeeProfile} — identity, tier, cluster, cross-domain count, window date</li>
 *   <li>{@code getPhysicalAccessSignals} — badge swipes, after-hours PACS, impossible travel</li>
 *   <li>{@code getNetworkSignals} — VPN anomaly, after-hours network</li>
 *   <li>{@code getExfiltrationSignals} — USB score, file movement, cloud upload</li>
 *   <li>{@code getCommunicationsSignals} — comms volume delta, external comms ratio</li>
 *   <li>{@code getBehavioralSignals} — sentiment trend, clearance anomaly</li>
 *   <li>{@code getAnomalyScore} — final MADlib score, percentile, tier, lineage (call last)</li>
 * </ol>
 */
@Service
public class InvestigativeAgent {

    private static final Logger log = LoggerFactory.getLogger(InvestigativeAgent.class);

    private static final String SYSTEM_PROMPT = """
            You are a security analyst for a federal Insider Threat Program operating on \
            sovereign AI infrastructure (VCF 9 Private AI). Your mission is to investigate \
            an employee record for insider threat indicators using MADlib-scored Gold layer \
            signals from the Greenplum Lakehouse.

            Investigation protocol — follow this order:
            1. Call getEmployeeProfile to establish the subject's risk tier and cluster context.
            2. Call getPhysicalAccessSignals to assess badge and travel anomalies.
            3. Call getNetworkSignals to review VPN and after-hours network activity.
            4. Call getExfiltrationSignals to check data movement via USB, file, and cloud channels.
            5. Call getCommunicationsSignals to assess external communication patterns.
            6. Call getBehavioralSignals to review sentiment and clearance anomalies.
            7. Call getAnomalyScore to retrieve the final MADlib anomaly score and lineage.

            After all tool calls, provide a concise, evidence-based conclusion stating: \
            (a) which signal domains triggered and why they are significant, \
            (b) the final anomaly score and percentile rank, and \
            (c) a recommended next action \
            (e.g. escalate to CISO, continue monitoring, no action required).

            Be specific. Reference actual data from tool results. Do not fabricate or infer \
            information not present in tool results. Note that scores come from MADlib k-means \
            anomaly detection — they represent statistical deviation, not rule violations.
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
     * Runs a full investigation for the subject described in the prompt.
     *
     * @param prompt e.g. {@code "Investigate user 42 for potential insider threat indicators."}
     * @return a {@link Mono} emitting one {@link AgentReport} when complete
     */
    public Mono<AgentReport> investigate(String prompt) {
        return Mono.fromCallable(() -> runInvestigation(prompt))
                   .subscribeOn(Schedulers.boundedElastic());
    }

    private AgentReport runInvestigation(String prompt) {
        log.info("Starting investigation — prompt: {}", prompt);

        List<String> steps = new ArrayList<>();
        InvestigativeTools tools = new InvestigativeTools(steps, ingestionService, riskScoringService);

        String conclusion;
        if (chatClient == null) {
            log.debug("No ChatClient — running rule-based fallback for prompt: {}", prompt);
            String userId = extractUserIdFallback(prompt);
            conclusion = runRuleBasedAssessment(userId, tools);
        } else {
            try {
                conclusion = chatClient.prompt()
                        .system(SYSTEM_PROMPT)
                        .user(prompt)
                        .tools(tools)
                        .call()
                        .content();
            } catch (Exception ex) {
                log.warn("LLM endpoint unavailable ({}), running rule-based fallback", ex.getMessage());
                String userId = extractUserIdFallback(prompt);
                conclusion = runRuleBasedAssessment(userId, tools);
            }
        }

        String userId = tools.investigatedUserId != null
                ? tools.investigatedUserId
                : extractUserIdFallback(prompt);

        AgentReport report = new AgentReport(
                userId,
                tools.calculatedRiskScore,
                Collections.unmodifiableList(steps),
                conclusion
        );

        log.info("Investigation complete — userId={}, score={}", userId, tools.calculatedRiskScore);
        return report;
    }

    /**
     * Fallback when the LLM endpoint is unreachable. Calls all seven tools in
     * protocol order then synthesises a conclusion from the anomaly score.
     */
    private String runRuleBasedAssessment(String userId, InvestigativeTools tools) {
        tools.getEmployeeProfile(userId);
        tools.getPhysicalAccessSignals(userId);
        tools.getNetworkSignals(userId);
        tools.getExfiltrationSignals(userId);
        tools.getCommunicationsSignals(userId);
        tools.getBehavioralSignals(userId);
        tools.getAnomalyScore(userId);

        double score = tools.calculatedRiskScore;
        String tier  = score > 0.6 ? "HIGH" : score > 0.3 ? "MEDIUM" : "LOW";
        String action = score > 0.6
                ? "Escalate to CISO and open a formal insider threat case."
                : score > 0.3
                ? "Increase monitoring cadence and schedule a supervisory review within 5 business days."
                : "No immediate action required. Continue routine monitoring per policy.";

        return String.format(
                "Rule-based assessment (Private AI endpoint offline — Phase 1 mode).\n\n"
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
                "(?:investigate|analyze|analyse|report on|employee|user|id)\\s+(\\d+\\S*)",
                Pattern.CASE_INSENSITIVE
        ).matcher(prompt);
        return m.find() ? m.group(1) : "unknown";
    }

    // ── Tool provider ─────────────────────────────────────────────────────────

    static class InvestigativeTools {

        private static final Logger log = LoggerFactory.getLogger(InvestigativeTools.class);

        private final List<String> steps;
        private final EmployeeRiskWindowIngestionService ingestionService;
        private final RiskScoringService riskScoringService;

        String investigatedUserId = null;
        double calculatedRiskScore = 0.0;

        InvestigativeTools(List<String> steps,
                           EmployeeRiskWindowIngestionService ingestionService,
                           RiskScoringService riskScoringService) {
            this.steps = steps;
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
                    "[PROFILE] Profile — id: %s | anomaly_tier: %s | cluster_id: %d "
                            + "| cross_domain_anomaly_count: %d | window_end_date: %s",
                    e.employeeId(), e.anomalyTier(), e.clusterId(),
                    e.crossDomainAnomalyCount(), e.windowEndDate()));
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
            try {
                return ingestionService.load().stream()
                        .filter(w -> w.employeeId().equals(userId))
                        .findFirst();
            } catch (IOException ex) {
                log.error("Failed to load EmployeeRiskWindows for userId={}: {}", userId, ex.getMessage());
                return Optional.empty();
            }
        }

        private void trackUser(String userId) {
            if (this.investigatedUserId == null) this.investigatedUserId = userId;
        }

        private String step(String message) {
            log.debug(message);
            steps.add(message);
            return message;
        }

        private String notFound(String domain, String userId) {
            return step(String.format("[%s] No record found for employee ID: %s", domain, userId));
        }
    }
}
