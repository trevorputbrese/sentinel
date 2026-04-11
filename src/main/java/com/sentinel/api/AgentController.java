package com.sentinel.api;

import com.sentinel.agent.InvestigativeAgent;
import com.sentinel.model.AgentReport;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.servlet.mvc.method.annotation.SseEmitter;

import java.io.IOException;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Streams the live reasoning feed of an agent investigation to the React
 * {@code AgentReasoningFeed} component via Server-Sent Events (SSE).
 *
 * <p>Guards against duplicate investigations: only one investigation per userId
 * can be active at a time. Concurrent requests for the same userId receive 409.
 */
@RestController
@RequestMapping("/api/agent")
public class AgentController {

    private static final Logger log = LoggerFactory.getLogger(AgentController.class);

    private static final long SSE_TIMEOUT_MS = 300_000L;

    private final InvestigativeAgent investigativeAgent;
    private final Set<String> activeInvestigations = ConcurrentHashMap.newKeySet();

    public AgentController(InvestigativeAgent investigativeAgent) {
        this.investigativeAgent = investigativeAgent;
    }

    @GetMapping(value = "/reasoning-stream", produces = MediaType.TEXT_EVENT_STREAM_VALUE)
    public SseEmitter streamReasoning(@RequestParam String userId) {
        if (userId == null || userId.isBlank()) {
            SseEmitter emitter = new SseEmitter(0L);
            try {
                emitter.send(SseEmitter.event()
                        .name("error")
                        .data(Map.of("message", "userId parameter is required")));
            } catch (IOException ignored) {}
            emitter.complete();
            return emitter;
        }

        if (!activeInvestigations.add(userId)) {
            log.warn("Investigation already active for userId={}, returning 409", userId);
            SseEmitter emitter = new SseEmitter(0L);
            try {
                emitter.send(SseEmitter.event()
                        .name("error")
                        .data(Map.of("message", "Investigation already in progress for " + userId)));
            } catch (IOException ignored) {}
            emitter.complete();
            return emitter;
        }

        log.info("SSE stream requested for userId={}", userId);
        SseEmitter emitter = new SseEmitter(SSE_TIMEOUT_MS);

        investigativeAgent.investigate(
                "Investigate user " + userId + " for potential insider threat indicators.",
                step -> {
                    try {
                        emitter.send(SseEmitter.event().name("reasoning-step").data(step));
                    } catch (IOException ex) {
                        log.debug("Client disconnected during step emission for userId={}", userId);
                    }
                })
                .subscribe(
                        report -> handleSuccess(emitter, report, userId),
                        error  -> handleError(emitter, error, userId)
                );

        emitter.onTimeout(() -> {
            log.warn("SSE stream timed out for userId={}", userId);
            activeInvestigations.remove(userId);
        });

        emitter.onCompletion(() -> activeInvestigations.remove(userId));

        return emitter;
    }

    private void handleSuccess(SseEmitter emitter, AgentReport report, String userId) {
        try {
            emitter.send(SseEmitter.event()
                    .name("investigation-complete")
                    .data(Map.of(
                            "userId",     report.userId(),
                            "riskScore",  report.riskScore(),
                            "conclusion", report.conclusion()
                    )));

            emitter.complete();
            log.info("SSE stream completed for userId={}, score={}", report.userId(), report.riskScore());

        } catch (IOException ex) {
            log.warn("Client disconnected during SSE stream for userId={}", report.userId());
            emitter.completeWithError(ex);
        } finally {
            activeInvestigations.remove(userId);
        }
    }

    private void handleError(SseEmitter emitter, Throwable error, String userId) {
        log.error("Investigation failed during SSE stream", error);
        try {
            emitter.send(SseEmitter.event()
                    .name("error")
                    .data(Map.of("message", error.getMessage())));
        } catch (IOException ignored) {}
        emitter.completeWithError(error);
        activeInvestigations.remove(userId);
    }

    @ExceptionHandler(Exception.class)
    public ResponseEntity<Map<String, String>> handleUnexpected(Exception ex) {
        log.error("Unexpected error in AgentController", ex);
        return ResponseEntity.internalServerError()
                .body(Map.of("error", ex.getMessage()));
    }
}
