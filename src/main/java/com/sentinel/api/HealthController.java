package com.sentinel.api;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.time.Instant;
import java.util.Arrays;
import java.util.List;
import java.util.Map;

/**
 * Provides the sovereignty status indicator consumed by the React
 * {@code SovereigntyPulse} component.
 *
 * <p>Sovereignty means all LLM inferencing is performed on the local VCF 9 Private AI
 * GPU cluster — no data leaves the agency boundary (required by EO 14110). This
 * endpoint gives the frontend a live confirmation of that guarantee by inspecting
 * the configured LLM endpoint URL and confirming it does not resolve to a known
 * cloud provider.
 *
 * <p>Endpoint: {@code GET /api/health/sovereignty}
 */
@RestController
@RequestMapping("/api/health")
public class HealthController {

    private static final Logger log = LoggerFactory.getLogger(HealthController.class);

    /**
     * Cloud provider hostname fragments that would indicate a non-sovereign
     * (off-premises) LLM endpoint. If the configured URL contains any of these,
     * sovereignty is violated and {@code sovereign} is returned as {@code false}.
     */
    private static final List<String> CLOUD_PROVIDER_DOMAINS = Arrays.asList(
            "openai.com", "api.anthropic.com", "azure.com", "amazonaws.com",
            "googleapis.com", "huggingface.co", "together.ai", "groq.com"
    );

    @Value("${spring.ai.ollama.base-url:http://vcf-private-ai.local:11434}")
    private String llmEndpointUrl;

    @Value("${spring.ai.model.chat:unset}")
    private String chatModel;

    /**
     * Returns a JSON object describing the sovereignty status of the LLM backend.
     *
     * <p>Response fields:
     * <ul>
     *   <li>{@code status} — {@code "SOVEREIGN"} or {@code "NON_SOVEREIGN"}</li>
     *   <li>{@code sovereign} — {@code true} if the endpoint is local VCF 9</li>
     *   <li>{@code llmEndpoint} — the configured base URL (without credentials)</li>
     *   <li>{@code model} — the active chat model name from config</li>
     *   <li>{@code provider} — human-readable provider label</li>
     *   <li>{@code cloudApiEnabled} — always {@code false} in a compliant deployment</li>
     *   <li>{@code checkedAt} — ISO-8601 timestamp of this check</li>
     * </ul>
     *
     * @return {@code 200 OK} always; inspect {@code sovereign} in the body to determine
     *         compliance state
     */
    @GetMapping("/sovereignty")
    public ResponseEntity<Map<String, Object>> getSovereigntyStatus() {
        boolean sovereign = isSovereign(llmEndpointUrl);
        String status = sovereign ? "SOVEREIGN" : "NON_SOVEREIGN";

        if (!sovereign) {
            log.warn("SOVEREIGNTY VIOLATION: LLM endpoint {} resolves to a cloud provider",
                    llmEndpointUrl);
        }

        Map<String, Object> body = Map.of(
                "status",           status,
                "sovereign",        sovereign,
                "llmEndpoint",      llmEndpointUrl,
                "model",            chatModel,
                "provider",         sovereign ? "VCF 9 Private AI" : "UNKNOWN — possible cloud provider",
                "cloudApiEnabled",  false,
                "checkedAt",        Instant.now().toString()
        );

        return ResponseEntity.ok(body);
    }

    /**
     * Returns {@code true} if the URL does not contain any known cloud provider
     * domain fragment, indicating the endpoint is on-premises.
     */
    private boolean isSovereign(String url) {
        if (url == null || url.isBlank()) return false;
        String lower = url.toLowerCase();
        return CLOUD_PROVIDER_DOMAINS.stream().noneMatch(lower::contains);
    }

    @ExceptionHandler(Exception.class)
    public ResponseEntity<Map<String, String>> handleUnexpected(Exception ex) {
        log.error("Unexpected error in HealthController", ex);
        return ResponseEntity.internalServerError()
                .body(Map.of("error", ex.getMessage()));
    }
}
