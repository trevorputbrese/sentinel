package com.sentinel.agent;

import com.sentinel.model.AgentReport;
import com.sentinel.model.RiskScore;
import com.sentinel.model.ThreatObservation;
import com.sentinel.service.RiskScoringService;
import com.sentinel.service.ThreatObservationIngestionService;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.ai.chat.client.ChatClient;
import org.springframework.ai.tool.annotation.Tool;
import org.springframework.ai.tool.annotation.ToolParam;
import org.springframework.stereotype.Service;
import reactor.core.publisher.Mono;
import reactor.core.scheduler.Schedulers;

import java.io.IOException;
import java.util.*;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Spring AI investigative agent for insider threat analysis.
 *
 * <p>Uses the <b>ToolCalling pattern</b>: the LLM (VCF 9 Private AI, configured via
 * {@code spring.ai.ollama.*} in {@code application.yml}) autonomously decides which
 * tools to call and in what order. Each tool reads from the single pre-aggregated
 * {@link ThreatObservation} dataset and appends an observation to the reasoning log.
 *
 * <h3>Available tools</h3>
 * <ol>
 *   <li>{@code getEmployeeProfile} — employment attributes (dept, position, seniority, classification)</li>
 *   <li>{@code getExfiltrationIndicators} — files burned, off-hours printing</li>
 *   <li>{@code getAccessPatterns} — building entries, campus spread, after-hours flags</li>
 *   <li>{@code getTravelRisk} — abroad status, trip days, country hostility level</li>
 *   <li>{@code getPersonalRiskFactors} — criminal record, foreign citizenship, medical history</li>
 *   <li>{@code calculateRiskScore} — final weighted Rs score (always call last)</li>
 * </ol>
 *
 * <p>{@link #investigate(String)} returns a {@link Mono} subscribed on
 * {@code Schedulers.boundedElastic()} — the servlet thread is never blocked.
 */
@Service
public class InvestigativeAgent {

    private static final Logger log = LoggerFactory.getLogger(InvestigativeAgent.class);

    private static final String SYSTEM_PROMPT = """
            You are a security analyst for a federal Insider Threat Program operating on a \
            sovereign AI infrastructure. Your mission is to investigate an employee record \
            for insider threat indicators using the tools available to you.

            Investigation protocol — follow this order:
            1. Call getEmployeeProfile to establish the employment baseline.
            2. Call getExfiltrationIndicators to check for data movement via USB or printing.
            3. Call getAccessPatterns to identify after-hours or anomalous physical access.
            4. Call getTravelRisk to assess foreign travel exposure.
            5. Call getPersonalRiskFactors to review adjudication-relevant background factors.
            6. Call calculateRiskScore to compute the final weighted risk score.

            After all tool calls are complete, provide a concise, evidence-based conclusion \
            that states: (a) which signals were triggered and why they are significant, \
            (b) the final risk score and what it implies, and (c) a recommended next action \
            (e.g. escalate to CISO, continue monitoring, no action required).

            Be specific. Reference the actual data returned by the tools. Do not fabricate \
            or infer information that was not present in tool results.
            """;

    private final ChatClient chatClient;
    private final ThreatObservationIngestionService observationService;
    private final RiskScoringService riskScoringService;

    public InvestigativeAgent(
            ChatClient.Builder chatClientBuilder,
            ThreatObservationIngestionService observationService,
            RiskScoringService riskScoringService) {
        // ChatClient reads spring.ai.ollama.* from application.yml — no hardcoded values
        this.chatClient = chatClientBuilder.build();
        this.observationService = observationService;
        this.riskScoringService = riskScoringService;
    }

    /**
     * Runs a full investigation for the subject described in the natural language prompt.
     *
     * @param prompt e.g. {@code "Investigate employee 42 for potential insider threat"}
     * @return a {@link Mono} emitting one {@link AgentReport} when complete
     */
    public Mono<AgentReport> investigate(String prompt) {
        return Mono.fromCallable(() -> runInvestigation(prompt))
                   .subscribeOn(Schedulers.boundedElastic());
    }

    private AgentReport runInvestigation(String prompt) {
        log.info("Starting investigation — prompt: {}", prompt);

        List<String> steps = new ArrayList<>();
        InvestigativeTools tools = new InvestigativeTools(steps, observationService, riskScoringService);

        String conclusion;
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
     * Fallback when the LLM endpoint is unreachable. Calls every tool in protocol
     * order to populate the reasoning steps, then synthesises a conclusion from the
     * computed Rs score without requiring an LLM response.
     */
    private String runRuleBasedAssessment(String userId, InvestigativeTools tools) {
        tools.getEmployeeProfile(userId);
        tools.getExfiltrationIndicators(userId);
        tools.getAccessPatterns(userId);
        tools.getTravelRisk(userId);
        tools.getPersonalRiskFactors(userId);
        tools.calculateRiskScore(userId);

        double score = tools.calculatedRiskScore;
        String tier   = score > 0.6 ? "HIGH" : score > 0.3 ? "MEDIUM" : "LOW";
        String action = score > 0.6
                ? "Escalate to CISO and open a formal insider threat case."
                : score > 0.3
                ? "Increase monitoring cadence and schedule a supervisory review within 5 business days."
                : "No immediate action required. Continue routine monitoring per policy.";

        return String.format(
                "Rule-based assessment (Private AI endpoint offline — Phase 1 mode).\n\n"
                + "Risk classification: %s  |  Rs = %.0f / 100\n\n"
                + "Signal data has been collected across all six investigation categories "
                + "(profile, exfiltration, access, travel, personal risk, score). "
                + "Active signals contributed to the weighted Rs formula as configured "
                + "in application.yml.\n\n"
                + "Recommended action: %s",
                tier, score * 100, action
        );
    }

    private String extractUserIdFallback(String prompt) {
        // Require the captured token to start with a digit — prevents keywords like
        // "user" or "employee" from being captured when they follow another keyword
        // (e.g. "Investigate user 42" must yield "42", not "user").
        Matcher m = Pattern.compile(
                "(?:investigate|analyze|analyse|report on|employee|user|id)\\s+(\\d+\\S*)",
                Pattern.CASE_INSENSITIVE
        ).matcher(prompt);
        return m.find() ? m.group(1) : "unknown";
    }

    // ── Tool provider ─────────────────────────────────────────────────────────

    /**
     * Per-invocation tool container. Instantiated fresh for each {@link #investigate(String)}
     * call so reasoning steps and score are isolated across concurrent investigations.
     */
    static class InvestigativeTools {

        private static final Logger log = LoggerFactory.getLogger(InvestigativeTools.class);

        private final List<String> steps;
        private final ThreatObservationIngestionService observationService;
        private final RiskScoringService riskScoringService;

        String investigatedUserId = null;
        double calculatedRiskScore = 0.0;

        InvestigativeTools(List<String> steps,
                           ThreatObservationIngestionService observationService,
                           RiskScoringService riskScoringService) {
            this.steps = steps;
            this.observationService = observationService;
            this.riskScoringService = riskScoringService;
        }

        @Tool(description = "Retrieve employment profile for an employee: department, campus, "
                + "position, seniority years, contractor status, and security classification. "
                + "Call this first to establish the baseline context for the investigation.")
        public String getEmployeeProfile(
                @ToolParam(description = "Numeric employee ID") String userId) {
            trackUser(userId);
            Optional<ThreatObservation> obs = findObservation(userId);
            if (obs.isEmpty()) return notFound("PROFILE", userId);

            ThreatObservation o = obs.get();
            String result = String.format(
                    "Profile — id: %d | dept: %s | campus: %s | position: %s | "
                            + "seniority_years: %.1f | contractor: %b | classification: %s | origin: %s",
                    o.employeeId(), o.employeeDepartment(), o.employeeCampus(),
                    o.employeePosition(), o.employeeSeniorityYears(),
                    o.isContractor(), o.employeeClassification(), o.employeeOriginCountry());

            return step("[PROFILE] " + result);
        }

        @Tool(description = "Retrieve data exfiltration indicators: total files burned to "
                + "USB/optical media, files burned from external sources, total pages printed, "
                + "and pages printed outside business hours. High values signal data staging.")
        public String getExfiltrationIndicators(
                @ToolParam(description = "Numeric employee ID") String userId) {
            trackUser(userId);
            Optional<ThreatObservation> obs = findObservation(userId);
            if (obs.isEmpty()) return notFound("EXFILTRATION", userId);

            ThreatObservation o = obs.get();
            String result = String.format(
                    "Exfiltration — id: %d | total_files_burned: %d | burned_from_other: %d "
                            + "| total_printed_pages: %d | printed_off_hours: %d",
                    o.employeeId(), o.totalFilesBurned(), o.burnedFromOther(),
                    o.totalPrintedPages(), o.numPrintedPagesOffHours());

            return step("[EXFILTRATION] " + result);
        }

        @Tool(description = "Retrieve physical access patterns: total building entry swipes, "
                + "number of unique campuses visited, whether the employee exited late, "
                + "and whether any weekend building access was recorded.")
        public String getAccessPatterns(
                @ToolParam(description = "Numeric employee ID") String userId) {
            trackUser(userId);
            Optional<ThreatObservation> obs = findObservation(userId);
            if (obs.isEmpty()) return notFound("ACCESS", userId);

            ThreatObservation o = obs.get();
            String result = String.format(
                    "Access — id: %d | num_entries: %d | num_unique_campus: %d "
                            + "| late_exit_flag: %b | entry_during_weekend: %b",
                    o.employeeId(), o.numEntries(), o.numUniqueCampus(),
                    o.lateExitFlag(), o.entryDuringWeekend());

            return step("[ACCESS] " + result);
        }

        @Tool(description = "Retrieve foreign travel risk data: whether the employee is currently "
                + "abroad, how many days into the trip, and the hostility level of the destination "
                + "country (0 = benign, higher = more hostile). Travel to hostile countries is a "
                + "significant counterintelligence risk factor.")
        public String getTravelRisk(
                @ToolParam(description = "Numeric employee ID") String userId) {
            trackUser(userId);
            Optional<ThreatObservation> obs = findObservation(userId);
            if (obs.isEmpty()) return notFound("TRAVEL", userId);

            ThreatObservation o = obs.get();
            String result = String.format(
                    "Travel — id: %d | is_abroad: %b | trip_day_number: %d "
                            + "| hostility_country_level: %d",
                    o.employeeId(), o.isAbroad(), o.tripDayNumber(),
                    o.hostilityCountryLevel());

            return step("[TRAVEL] " + result);
        }

        @Tool(description = "Retrieve personal adjudication risk factors: foreign citizenship, "
                + "criminal record history, and medical history flag. These are static risk "
                + "factors (S_j) that elevate the baseline risk score independent of behaviour.")
        public String getPersonalRiskFactors(
                @ToolParam(description = "Numeric employee ID") String userId) {
            trackUser(userId);
            Optional<ThreatObservation> obs = findObservation(userId);
            if (obs.isEmpty()) return notFound("PERSONAL", userId);

            ThreatObservation o = obs.get();
            String result = String.format(
                    "Personal — id: %d | has_foreign_citizenship: %b "
                            + "| has_criminal_record: %b | has_medical_history: %b",
                    o.employeeId(), o.hasForeignCitizenship(),
                    o.hasCriminalRecord(), o.hasMedicalHistory());

            return step("[PERSONAL] " + result);
        }

        @Tool(description = "Calculate the overall weighted risk score (Rs) for an employee "
                + "using all four signals: files burned, after-hours access, travel risk, and "
                + "personal risk flags. Returns a score in [0.0, 1.0] with per-signal "
                + "contributions. Always call this last.")
        public String calculateRiskScore(
                @ToolParam(description = "Numeric employee ID") String userId) {
            trackUser(userId);
            RiskScore score = riskScoringService.computeScore(userId);
            this.calculatedRiskScore = score.score();
            return step("[RISK_SCORE] " + score);
        }

        // ── Helpers ───────────────────────────────────────────────────────────

        private Optional<ThreatObservation> findObservation(String userId) {
            try {
                return observationService.load().stream()
                        .filter(o -> String.valueOf(o.employeeId()).equals(userId))
                        .findFirst();
            } catch (IOException ex) {
                log.error("Failed to load observations for userId={}: {}", userId, ex.getMessage());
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

        private String notFound(String source, String userId) {
            String msg = String.format("[%s] No record found for employee ID: %s", source, userId);
            return step(msg);
        }
    }
}
