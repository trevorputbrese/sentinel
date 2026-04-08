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

/**
 * Streams the live reasoning feed of an agent investigation to the React
 * {@code AgentReasoningFeed} component via Server-Sent Events (SSE).
 *
 * <h3>SSE event types</h3>
 * <ul>
 *   <li>{@code reasoning-step} — one event per tool-call observation recorded during
 *       the investigation (e.g. {@code "[LDAP] dept=IT, terminated=true"})</li>
 *   <li>{@code investigation-complete} — final event containing the user ID, risk score,
 *       and the LLM's natural language conclusion</li>
 *   <li>{@code error} — emitted if the investigation fails; contains a message field</li>
 * </ul>
 *
 * <h3>Streaming model</h3>
 * The {@link InvestigativeAgent#investigate(String)} method returns a
 * {@link reactor.core.publisher.Mono} that resolves on {@code Schedulers.boundedElastic()}.
 * The {@link SseEmitter} is driven directly from the Mono's subscriber callback, so the
 * servlet thread is released immediately and no blocking occurs on the web layer.
 * Steps are emitted in sequence once the investigation completes; the feed is real data,
 * not a simulation.
 *
 * <p>Endpoint: {@code GET /api/agent/reasoning-stream?userId={userId}}
 */
@RestController
@RequestMapping("/api/agent")
public class AgentController {

    private static final Logger log = LoggerFactory.getLogger(AgentController.class);

    /** Maximum time to wait for an agent investigation before timing out the SSE connection. */
    private static final long SSE_TIMEOUT_MS = 300_000L; // 5 minutes

    private final InvestigativeAgent investigativeAgent;

    public AgentController(InvestigativeAgent investigativeAgent) {
        this.investigativeAgent = investigativeAgent;
    }

    /**
     * Opens an SSE stream that runs a full agent investigation for the given user
     * and emits each reasoning step as a separate event.
     *
     * @param userId the subject of the investigation; must be a non-blank string
     *               matching an {@code employeeName} in the LDAP dataset
     * @return an {@link SseEmitter} that will emit {@code reasoning-step} events
     *         followed by a single {@code investigation-complete} event
     */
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

        log.info("SSE stream requested for userId={}", userId);
        SseEmitter emitter = new SseEmitter(SSE_TIMEOUT_MS);

        // Steps are emitted immediately via the callback as each tool runs.
        // The Mono resolves only when the LLM reasoning phase completes, at which
        // point handleSuccess emits the investigation-complete event.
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
                        report -> handleSuccess(emitter, report),
                        error  -> handleError(emitter, error)
                );

        emitter.onTimeout(() -> log.warn("SSE stream timed out for userId={}", userId));

        return emitter;
    }

    private void handleSuccess(SseEmitter emitter, AgentReport report) {
        try {
            // reasoning-step events are already emitted live via the step callback;
            // only the final investigation-complete event is sent here.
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
        }
    }

    private void handleError(SseEmitter emitter, Throwable error) {
        log.error("Investigation failed during SSE stream", error);
        try {
            emitter.send(SseEmitter.event()
                    .name("error")
                    .data(Map.of("message", error.getMessage())));
        } catch (IOException ignored) {}
        emitter.completeWithError(error);
    }

    @ExceptionHandler(Exception.class)
    public ResponseEntity<Map<String, String>> handleUnexpected(Exception ex) {
        log.error("Unexpected error in AgentController", ex);
        return ResponseEntity.internalServerError()
                .body(Map.of("error", ex.getMessage()));
    }
}
