package com.sentinel.model;

import java.util.List;

/**
 * The complete output of a single agent investigation run.
 *
 * <p>{@code userId} is the subject of the investigation.
 *
 * <p>{@code riskScore} is the final Rs value in [0.0, 1.0] as calculated by
 * {@code RiskScoringService} during the agent's tool-calling loop.
 *
 * <p>{@code reasoningSteps} is the ordered list of observations the agent recorded
 * as it called each tool — this is the data source for the frontend
 * {@code AgentReasoningFeed} SSE stream.
 *
 * <p>{@code conclusion} is the natural language summary produced by the LLM after
 * all tool calls have completed.
 */
public record AgentReport(
        String userId,
        double riskScore,
        List<String> reasoningSteps,
        String conclusion
) {}
