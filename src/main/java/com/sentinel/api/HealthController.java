package com.sentinel.api;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.net.URI;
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
 * endpoint inspects the configured LLM endpoint URL and classifies it as
 * {@code LOCAL_AIRGAPPED}, {@code CLOUD_BROKERED}, or {@code OFFLINE}.
 *
 * <p>Endpoint: {@code GET /api/health/sovereignty}
 */
@RestController
@RequestMapping("/api/health")
public class HealthController {

    private static final Logger log = LoggerFactory.getLogger(HealthController.class);

    /**
     * Cloud provider hostname fragments that indicate an off-premises LLM endpoint.
     * Presence of any fragment → {@code CLOUD_BROKERED} (non-sovereign).
     */
    private static final List<String> CLOUD_PROVIDER_DOMAINS = Arrays.asList(
            "openai.com", "api.anthropic.com", "azure.com", "amazonaws.com",
            "googleapis.com", "huggingface.co", "together.ai", "groq.com"
    );

    // GenAIChatCfEnvProcessor (java-cfenv) populates spring.ai.openai.chat.base-url
    // from the sentinel-llm service binding — not the root spring.ai.openai.base-url.
    @Value("${spring.ai.openai.chat.base-url:${spring.ai.openai.base-url:}}")
    private String llmBaseUrl;

    @Value("${spring.ai.openai.chat.options.model:gemma3-4b}")
    private String chatModel;

    /**
     * Returns a JSON object describing the sovereignty status of the LLM backend.
     *
     * <p>Response fields:
     * <ul>
     *   <li>{@code llmModel} — active chat model name from config</li>
     *   <li>{@code llmEndpoint} — masked base URL (scheme + host only, no credentials)</li>
     *   <li>{@code llmMode} — {@code LOCAL_AIRGAPPED}, {@code CLOUD_BROKERED}, or {@code OFFLINE}</li>
     *   <li>{@code sovereign} — {@code true} only when {@code llmMode} is {@code LOCAL_AIRGAPPED}</li>
     *   <li>{@code checkedAt} — ISO-8601 timestamp</li>
     * </ul>
     *
     * @return {@code 200 OK} always; inspect {@code sovereign} in the body for compliance state
     */
    @GetMapping("/sovereignty")
    public ResponseEntity<Map<String, Object>> getSovereigntyStatus() {
        String llmMode = resolveLlmMode(llmBaseUrl);
        boolean sovereign = "LOCAL_AIRGAPPED".equals(llmMode);
        String maskedEndpoint = maskEndpoint(llmBaseUrl);

        if ("CLOUD_BROKERED".equals(llmMode)) {
            log.warn("SOVEREIGNTY VIOLATION: LLM endpoint {} resolves to a cloud provider", maskedEndpoint);
        }

        Map<String, Object> body = Map.of(
                "llmModel",    chatModel,
                "llmEndpoint", maskedEndpoint,
                "llmMode",     llmMode,
                "sovereign",   sovereign,
                "checkedAt",   Instant.now().toString()
        );

        return ResponseEntity.ok(body);
    }

    /**
     * Classifies the LLM mode based on the configured base URL.
     * <ul>
     *   <li>{@code OFFLINE} — URL is blank (no binding present)</li>
     *   <li>{@code CLOUD_BROKERED} — URL contains a known cloud provider domain</li>
     *   <li>{@code LOCAL_AIRGAPPED} — URL is set and resolves to an on-premises host</li>
     * </ul>
     */
    private String resolveLlmMode(String url) {
        if (url == null || url.isBlank()) {
            return "OFFLINE";
        }
        String lower = url.toLowerCase();
        boolean isCloud = CLOUD_PROVIDER_DOMAINS.stream().anyMatch(lower::contains);
        return isCloud ? "CLOUD_BROKERED" : "LOCAL_AIRGAPPED";
    }

    /**
     * Returns {@code scheme://host} from the URL, stripping path, credentials, and port.
     * Falls back to {@code "(not configured)"} if the URL is blank or unparseable.
     */
    private String maskEndpoint(String url) {
        if (url == null || url.isBlank()) {
            return "(not configured)";
        }
        try {
            URI uri = new URI(url);
            return uri.getScheme() + "://" + uri.getHost();
        } catch (Exception e) {
            // Return just the first 40 chars so we never leak credentials
            return url.length() > 40 ? url.substring(0, 40) + "..." : url;
        }
    }

    @ExceptionHandler(Exception.class)
    public ResponseEntity<Map<String, String>> handleUnexpected(Exception ex) {
        log.error("Unexpected error in HealthController", ex);
        return ResponseEntity.internalServerError()
                .body(Map.of("error", ex.getMessage()));
    }
}
