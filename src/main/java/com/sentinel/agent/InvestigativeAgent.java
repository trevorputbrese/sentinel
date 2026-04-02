package com.sentinel.agent;

import com.sentinel.model.*;
import com.sentinel.service.*;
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
 * tools to call and in what order. The agent's job is to provide the tools, track
 * the reasoning steps they produce, and assemble the final {@link AgentReport}.
 *
 * <h3>Tool-calling loop (managed by Spring AI's {@link ChatClient})</h3>
 * <ol>
 *   <li>User submits a natural language prompt (e.g. {@code "Investigate user jsmith"})</li>
 *   <li>LLM calls {@code getUserLdapStatus}, {@code getDeviceEvents}, etc. as needed</li>
 *   <li>Each tool appends an observation to {@code InvestigativeTools#steps}</li>
 *   <li>LLM calls {@code calculateRiskScore} last (instructed by system prompt)</li>
 *   <li>LLM produces a natural language conclusion</li>
 *   <li>Agent assembles all data into an {@link AgentReport}</li>
 * </ol>
 *
 * <p>{@link #investigate(String)} is non-blocking — it returns a {@link Mono} that
 * subscribes on {@code Schedulers.boundedElastic()} to avoid blocking the caller's
 * thread during synchronous ChatClient I/O.
 */
@Service
public class InvestigativeAgent {

    private static final Logger log = LoggerFactory.getLogger(InvestigativeAgent.class);

    private static final String SYSTEM_PROMPT = """
            You are a security analyst for a federal Insider Threat Program operating on a \
            sovereign AI infrastructure. Your mission is to investigate employees for \
            potential insider threat indicators using the tools available to you.

            Investigation protocol — follow this order:
            1. Call getUserLdapStatus to establish employment baseline and termination status.
            2. Call getDeviceEvents to check for USB removable media activity.
            3. Call getLogonEvents to identify after-hours or anomalous access patterns.
            4. Call getFileEvents to detect data staging or bulk file operations.
            5. Call getEmailEvents to assess external communication and attachment volume.
            6. Call calculateRiskScore to compute the final weighted risk score.

            After all tool calls are complete, provide a concise, evidence-based conclusion \
            that states: (a) which signals were triggered and why they are significant, \
            (b) the final risk score and what it implies, and (c) a recommended next action \
            (e.g. escalate to CISO, continue monitoring, no action required).

            Be specific. Reference the actual data returned by the tools. Do not fabricate \
            or infer information that was not present in tool results.
            """;

    private final ChatClient chatClient;
    private final LdapIngestionService ldapService;
    private final DeviceIngestionService deviceService;
    private final LogonIngestionService logonService;
    private final FileIngestionService fileService;
    private final EmailIngestionService emailService;
    private final RiskScoringService riskScoringService;

    public InvestigativeAgent(
            ChatClient.Builder chatClientBuilder,
            LdapIngestionService ldapService,
            DeviceIngestionService deviceService,
            LogonIngestionService logonService,
            FileIngestionService fileService,
            EmailIngestionService emailService,
            RiskScoringService riskScoringService) {
        // ChatClient is built from the auto-configured builder, which reads
        // spring.ai.ollama.* from application.yml — no model name or URL hardcoded here.
        this.chatClient = chatClientBuilder.build();
        this.ldapService = ldapService;
        this.deviceService = deviceService;
        this.logonService = logonService;
        this.fileService = fileService;
        this.emailService = emailService;
        this.riskScoringService = riskScoringService;
    }

    /**
     * Runs a full investigation for the subject described in the natural language prompt.
     *
     * <p>Executes on {@code Schedulers.boundedElastic()} to avoid blocking the event loop
     * while the ChatClient performs synchronous HTTP calls to the VCF 9 LLM endpoint.
     *
     * @param prompt natural language investigation request, e.g.
     *               {@code "Investigate user jsmith for potential data exfiltration"}
     * @return a {@link Mono} that emits a single {@link AgentReport} when the
     *         tool-calling loop and LLM conclusion are complete
     */
    public Mono<AgentReport> investigate(String prompt) {
        return Mono.fromCallable(() -> runInvestigation(prompt))
                   .subscribeOn(Schedulers.boundedElastic());
    }

    private AgentReport runInvestigation(String prompt) {
        log.info("Starting investigation for prompt: {}", prompt);

        List<String> steps = new ArrayList<>();
        InvestigativeTools tools = new InvestigativeTools(
                steps, ldapService, deviceService, logonService,
                fileService, emailService, riskScoringService);

        String conclusion = chatClient.prompt()
                .system(SYSTEM_PROMPT)
                .user(prompt)
                .tools(tools)
                .call()
                .content();

        String userId = tools.investigatedUserId != null
                ? tools.investigatedUserId
                : extractUserIdFallback(prompt);

        AgentReport report = new AgentReport(
                userId,
                tools.calculatedRiskScore,
                Collections.unmodifiableList(steps),
                conclusion
        );

        log.info("Investigation complete for user={}, score={}", userId, tools.calculatedRiskScore);
        return report;
    }

    /**
     * Fallback user ID extraction when no tool was called that set the user context.
     * Matches common prompt patterns: "investigate X", "analyze X", "report on X",
     * "user X".
     */
    private String extractUserIdFallback(String prompt) {
        Matcher m = Pattern.compile(
                "(?:investigate|analyze|analyse|report on|user)\\s+(\\S+)",
                Pattern.CASE_INSENSITIVE
        ).matcher(prompt);
        return m.find() ? m.group(1) : "unknown";
    }

    // ── Tool provider ─────────────────────────────────────────────────────────

    /**
     * Per-invocation tool container. Instantiated fresh for each call to
     * {@link #investigate(String)} so reasoning steps and score are isolated.
     *
     * <p>Mutable fields ({@code investigatedUserId}, {@code calculatedRiskScore})
     * are written by tool methods during the LLM's tool-calling loop and read by
     * {@link #runInvestigation(String)} after the loop completes.
     */
    static class InvestigativeTools {

        private static final Logger log = LoggerFactory.getLogger(InvestigativeTools.class);

        private final List<String> steps;
        private final LdapIngestionService ldapService;
        private final DeviceIngestionService deviceService;
        private final LogonIngestionService logonService;
        private final FileIngestionService fileService;
        private final EmailIngestionService emailService;
        private final RiskScoringService riskScoringService;

        /** Set by the first tool call that resolves a user; read by the agent after completion. */
        String investigatedUserId = null;

        /** Set by {@link #calculateRiskScore}; read by the agent to populate AgentReport. */
        double calculatedRiskScore = 0.0;

        InvestigativeTools(
                List<String> steps,
                LdapIngestionService ldapService,
                DeviceIngestionService deviceService,
                LogonIngestionService logonService,
                FileIngestionService fileService,
                EmailIngestionService emailService,
                RiskScoringService riskScoringService) {
            this.steps = steps;
            this.ldapService = ldapService;
            this.deviceService = deviceService;
            this.logonService = logonService;
            this.fileService = fileService;
            this.emailService = emailService;
            this.riskScoringService = riskScoringService;
        }

        @Tool(description = "Look up an employee's LDAP directory record. Returns their "
                + "department, role, employment start date, and end date. A non-null end date "
                + "means the employee is terminated or has a pending departure — a key static "
                + "risk factor. Use this first to establish the employment baseline.")
        public String getUserLdapStatus(
                @ToolParam(description = "The user ID or employee name to look up") String userId) {
            trackUser(userId);
            try {
                Optional<LdapEntry> entry = ldapService.load().stream()
                        .filter(e -> userId.equalsIgnoreCase(e.employeeName()))
                        .findFirst();

                if (entry.isEmpty()) {
                    String msg = "No LDAP record found for user: " + userId;
                    step("[LDAP] " + msg);
                    return msg;
                }

                LdapEntry e = entry.get();
                boolean terminated = e.endDate() != null;
                String result = String.format(
                        "LDAP record — user: %s | dept: %s | role: %s | start: %s | end: %s | terminated: %b",
                        userId, e.dept(), e.role(), e.startDate(), e.endDate(), terminated);

                step("[LDAP] " + result);
                return result;

            } catch (IOException ex) {
                return ioError("LDAP", ex);
            }
        }

        @Tool(description = "Retrieve USB removable device events for a user. Returns connect "
                + "and disconnect events. Any CONNECT event is an anomaly signal — especially "
                + "when correlated with file activity or a pending termination date.")
        public String getDeviceEvents(
                @ToolParam(description = "The user ID to retrieve device events for") String userId) {
            trackUser(userId);
            try {
                List<DeviceEvent> events = deviceService.load().stream()
                        .filter(e -> userId.equalsIgnoreCase(e.user()))
                        .toList();

                if (events.isEmpty()) {
                    String msg = "No device events found for user: " + userId;
                    step("[DEVICE] " + msg);
                    return msg;
                }

                long connects = events.stream()
                        .filter(e -> e.activity() == DeviceEvent.Activity.CONNECT).count();
                String result = String.format(
                        "Device events — user: %s | total: %d | USB_CONNECT: %d | USB_DISCONNECT: %d",
                        userId, events.size(), connects, events.size() - connects);

                step("[DEVICE] " + result);
                return result;

            } catch (IOException ex) {
                return ioError("Device", ex);
            }
        }

        @Tool(description = "Retrieve workstation logon and logoff events for a user. Look for "
                + "logons outside normal business hours (before 06:00 or after 18:00) as these "
                + "are after-hours anomaly signals.")
        public String getLogonEvents(
                @ToolParam(description = "The user ID to retrieve logon events for") String userId) {
            trackUser(userId);
            try {
                List<LogonEvent> events = logonService.load().stream()
                        .filter(e -> userId.equalsIgnoreCase(e.user()))
                        .toList();

                if (events.isEmpty()) {
                    String msg = "No logon events found for user: " + userId;
                    step("[LOGON] " + msg);
                    return msg;
                }

                long logons = events.stream()
                        .filter(e -> e.activity() == LogonEvent.Activity.LOGON).count();
                // Surface earliest and latest timestamps for the LLM to reason over
                Optional<LogonEvent> earliest = events.stream()
                        .min(Comparator.comparing(LogonEvent::timestamp));
                Optional<LogonEvent> latest = events.stream()
                        .max(Comparator.comparing(LogonEvent::timestamp));

                String result = String.format(
                        "Logon events — user: %s | total: %d | LOGONs: %d | "
                                + "earliest: %s | latest: %s",
                        userId, events.size(), logons,
                        earliest.map(e -> e.timestamp().toString()).orElse("N/A"),
                        latest.map(e -> e.timestamp().toString()).orElse("N/A"));

                step("[LOGON] " + result);
                return result;

            } catch (IOException ex) {
                return ioError("Logon", ex);
            }
        }

        @Tool(description = "Retrieve file operation events for a user. A high event count "
                + "indicates bulk file access or data staging. Events with a non-null URL "
                + "indicate cloud or web upload destinations.")
        public String getFileEvents(
                @ToolParam(description = "The user ID to retrieve file events for") String userId) {
            trackUser(userId);
            try {
                List<FileEvent> events = fileService.load().stream()
                        .filter(e -> userId.equalsIgnoreCase(e.user()))
                        .toList();

                if (events.isEmpty()) {
                    String msg = "No file events found for user: " + userId;
                    step("[FILE] " + msg);
                    return msg;
                }

                long withUrl = events.stream().filter(e -> e.url() != null).count();
                String result = String.format(
                        "File events — user: %s | total: %d | with_url (cloud/web): %d | local_only: %d",
                        userId, events.size(), withUrl, events.size() - withUrl);

                step("[FILE] " + result);
                return result;

            } catch (IOException ex) {
                return ioError("File", ex);
            }
        }

        @Tool(description = "Retrieve outbound email events for a user. High external recipient "
                + "ratios (recipients outside the org domain) combined with large email sizes "
                + "or attachment counts are communication-based exfiltration signals.")
        public String getEmailEvents(
                @ToolParam(description = "The user ID to retrieve email events for") String userId) {
            trackUser(userId);
            try {
                List<EmailEvent> events = emailService.load().stream()
                        .filter(e -> userId.equalsIgnoreCase(e.user()))
                        .toList();

                if (events.isEmpty()) {
                    String msg = "No email events found for user: " + userId;
                    step("[EMAIL] " + msg);
                    return msg;
                }

                double totalSizeMb = events.stream().mapToDouble(EmailEvent::sizeMb).sum();
                int totalAttachments = events.stream()
                        .mapToInt(e -> e.attachments().size()).sum();
                long withExternalRecipients = events.stream()
                        .filter(e -> !e.to().isEmpty() || !e.cc().isEmpty() || !e.bcc().isEmpty())
                        .count();

                String result = String.format(
                        "Email events — user: %s | total: %d | total_size_mb: %.2f | "
                                + "total_attachments: %d | events_with_recipients: %d",
                        userId, events.size(), totalSizeMb, totalAttachments, withExternalRecipients);

                step("[EMAIL] " + result);
                return result;

            } catch (IOException ex) {
                return ioError("Email", ex);
            }
        }

        @Tool(description = "Calculate the overall weighted risk score (Rs) for a user using "
                + "all available signals: USB activity, after-hours logons, file transfer volume, "
                + "external email ratio, and LDAP termination status. Returns a score in [0.0, 1.0] "
                + "with per-signal contributions. Always call this last.")
        public String calculateRiskScore(
                @ToolParam(description = "The user ID to compute the risk score for") String userId) {
            trackUser(userId);
            RiskScore score = riskScoringService.computeScore(userId);
            this.calculatedRiskScore = score.score();

            String result = score.toString();
            step("[RISK_SCORE] " + result);
            return result;
        }

        private void trackUser(String userId) {
            if (this.investigatedUserId == null) {
                this.investigatedUserId = userId;
            }
        }

        private void step(String message) {
            log.debug(message);
            steps.add(message);
        }

        private String ioError(String source, IOException ex) {
            String msg = String.format("[%s] ERROR loading data: %s", source.toUpperCase(), ex.getMessage());
            step(msg);
            log.error(msg, ex);
            return msg;
        }
    }
}
