# Project Sentinel — CLAUDE.md

## Current Status — Phase 4 Starting
- Phase 1 complete: CSV ingestion, rule-based scoring, React dashboard
- Phase 2 complete: cf push to Tanzu Platform, live URL
- Phase 3 complete: gemma3-4b wired via GenAI service broker, Collect Then Reason
  pattern, async SSE streaming live, LLM producing evidence-grounded narratives

## AI Pattern — Collect Then Reason (ACTIVE)
- Java orchestrates 7 data tool calls sequentially
- Each step emits immediately to SSE stream
- LLM (gemma3-4b, air-gapped, Tanzu GenAI) produces narrative after all signals collected
- 30 second LLM timeout with rule-based fallback
- No ToolCalling API used — works with any chat model

## Phase 4 Goal — Greenplum Gold Layer Integration
- Pending: colleague confirms insider_threat_gold.employee_risk_features is populated
- Action: cf set-env GP_* variables and cf restage
- Validation: anomalyScore, clusterId, anomalyPercentile show real MADlib values
  (not CSV fallback -1/0.0)
- Zero code changes expected — conditional routing already built

## Data Contract — Gold Layer (PENDING ACTIVATION)
- Source: insider_threat_gold.employee_risk_features
- Grain: employee_id + window_end_date (7-day rolling)
- Anomaly scoring: MADlib k-means — do not recompute in app
- Always query most recent window_end_date only
- CSV fallback active when GP_HOST not set

## What This Is
A Spring Boot 3.4+ / Spring AI demonstration app for an AI-Driven Insider Threat 
Program targeting federal agency use cases on VMware Tanzu / VCF 9.

## Hard Constraints
- DO NOT generate mock data. All data logic must reference the Kaggle Insider 
  Threat Dataset schema (LDAP, Logon, Device, File, Email tables).
- All LLM inferencing must point to VCF 9 Private AI (local). No OpenAI/Anthropic 
  cloud API calls in production paths.
- Deployment target is Tanzu Platform (Cloud Foundry runtime). Always provide 
  manifest.yml for any deployable component.

## Architecture
- Runtime: Spring Boot 3.4+, Spring AI (Collect Then Reason pattern — not ToolCalling API)
- Data Layer: Tanzu Data Intelligence / Greenplum Lakehouse
  - PXF for federated queries to MySQL (HR) and S3/Parquet (network logs)
  - pgvector (Greenplum) for behavioral similarity/vector search
- Frontend: React dashboard (NOT Thymeleaf, NOT Vaadin)
- Security: mTLS between services (Tanzu Platform handles this)
- LLM Backend: Tanzu GenAI service broker (gemma3-4b, air-gapped)
  - Bound as CF service: sentinel-llm
  - Credentials injected via java-cfenv / GenAIChatCfEnvProcessor
  - spring-ai-starter-model-openai (OpenAI-compatible endpoint)

## Primary Data Schema (Kaggle Insider Threat Dataset)
Reference tables — all ingestion and agent logic maps to these:
- LDAP: employee_name, dept, role, start_date, end_date (termination signal)
- Logon: user, pc, date, activity (logon/logoff)
- Device: user, pc, date, activity (connect/disconnect — USB exfiltration signal)
- File: user, pc, date, filename, url (exfiltration behavior)
- Email: user, pc, date, to, cc, bcc, size, attachments (volume/external ratio)

## Key Behavioral Signals to Detect
- USB activity (Device table) correlated with terminated/PIP status (LDAP)
- After-hours logons (Logon table, time analysis)
- File downloads >threshold correlated with resignation/termination flags
- High external email recipient ratio + large attachment volume

## Risk Score Formula
Rs = Σ(w_a · A_i) + (w_s · S_j)

Where:
- A_i = anomaly signals (USB, after-hours login, large file transfer)
- S_j = static risk factors (PIP status, termination pending, clearance level)
- w_a, w_s = configurable weights (externalize to application.yml, not hardcoded)

## Frontend Components (React)
1. RiskHeatmap — grid of user profiles, color-coded by Rs score
   - Data source: GET /api/users/risk-scores
   - Refresh: polling or SSE
2. AgentReasoningFeed — terminal-style log of agent thought steps
   - Data source: SSE stream from GET /api/agent/reasoning-stream
   - Must display incremental steps, not just final result
3. SovereigntyPulse — status indicator confirming LLM endpoint is local VCF 9
   - Data source: GET /api/health/sovereignty

## Explicit Anti-Patterns
- No Spring Data JPA entities mapped to H2 or PostgreSQL directly — use PXF/Greenplum
- No hardcoded model names (use application.yml: spring.ai.model.chat=...)
- No synchronous blocking calls in agent reasoning — use reactive/async patterns
- No cloud LLM endpoints in any configuration file

## Data Contract — Gold Layer (Phase 4 activation)
- Source: insider_threat_gold.employee_risk_features
- Grain: employee_id + window_end_date (7-day rolling window)
- Anomaly scoring: MADlib k-means — do not recompute in app
- Always query most recent window_end_date only for heatmap
- CSV fallback active when GP_HOST not set (modelRunId = "csv-fallback-v1")
- Do NOT query Bronze or Silver tables from the application