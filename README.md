# Project Sentinel — AI-Driven Insider Threat Command Center

**A sovereign AI platform for federal insider threat programs that streams live agentic investigations, behavioral risk scoring, and M-25-21-compliant audit trails — all running air-gapped on VMware Cloud Foundation with no constituent or personnel data ever leaving agency-controlled infrastructure.**
Built on the Tanzu Data Intelligence medallion architecture (Bronze → Silver → Gold), Sentinel ingests behavioral signals across eight enterprise domains, runs MADlib k-means anomaly scoring directly inside Greenplum, and surfaces a ranked risk heatmap to analysts in real time through a Spring AI investigative agent.

---

## Key Capabilities

- **Tanzu GenAI (gemma3-4b, air-gapped)** — The Spring AI `InvestigativeAgent` uses the Tanzu GenAI service broker to run LLM inference on-premise via an OpenAI-compatible endpoint. The `GenAIChatCfEnvProcessor` maps `VCAP_SERVICES` credentials to Spring AI properties at startup — zero code changes when the model is upgraded.
- **Tanzu Data Intelligence / Greenplum Gold Layer** — Risk scores are consumed directly from `insider_threat_gold.employee_risk_features`, the MADlib kmeanspp output table. The application never recomputes scores — Greenplum is the inference engine, and `RiskScoringService` routes to the Gold path automatically when `GP_HOST` is set.
- **Spring AI Collect Then Reason Pattern** — Java orchestrates seven sequential signal tool calls (Profile → Physical Access → Network → Exfiltration → Communications → Behavioral → Anomaly Score), emitting each result to an SSE stream immediately. The LLM then narrates a grounded investigation report from the collected evidence — compatible with any chat model, no ToolCalling API required.
- **nomic-embed-text Behavioral Similarity Search** — `SimilaritySearchService` generates embeddings of each employee's behavioral feature vector and runs cosine similarity search (Java fallback) or pgvector `<->` distance queries (Gold path) to surface behaviorally similar cases, wired via the `sentinel-embeddings` GenAI service binding.

---

## Screenshot

![Project Sentinel Dashboard](screenshot.png)

---

## Demo Narrative

### Step 1 — The Setup
An analyst opens the Sentinel Command Center. The Risk Heatmap is populated from the Greenplum Gold layer — `insider_threat_gold.employee_risk_features`, queried for the most recent 7-day rolling window. Each tile represents one employee, color-coded HIGH / MEDIUM / LOW by MADlib anomaly percentile (≥90th = HIGH, ≥50th = MEDIUM). The SovereigntyPulse indicator in the header confirms the LLM endpoint is local VCF infrastructure, not a commercial cloud API. The analyst clicks a HIGH-tier employee.

### Step 2 — The Action
`InvestigativeAgent` launches a full Collect Then Reason investigation, streaming seven evidence cards live to the right panel via SSE:

1. **Profile** — Employee ID, department, position, seniority, contractor status, and computed anomaly tier from the Gold layer
2. **Physical Access** — Badge swipe outlier score, after-hours PACS score, impossible travel flag
3. **Network** — VPN anomaly score, after-hours network activity score
4. **Exfiltration** — USB exfiltration score, file movement outlier, cloud upload outlier
5. **Communications** — Message volume delta, external recipient ratio
6. **Behavioral** — Sentiment trend, clearance anomaly flag
7. **Anomaly Score** — MADlib k-means centroid distance, percentile rank, cluster assignment, cross-domain anomaly count

Once all signals are collected, the `gemma3-4b` model (temperature 0.3, max 2048 tokens) generates a grounded narrative — referencing actual signal values, correlating cross-domain evidence, and concluding with a recommendation: `MONITOR`, `REVIEW`, or `ESCALATE_TO_CISO`. Simultaneously, `SimilaritySearchService` surfaces the top-5 behaviorally similar employees for comparative context.

### Step 3 — The Result
The completed investigation is logged to the in-memory audit trail per OMB M-25-21 high-impact AI audit requirements: employee ID, department, anomaly tier, score, percentile, LLM recommendation, investigation pattern (`COLLECT_THEN_REASON` / `AGENTIC` / `FALLBACK`), tool call sequence, similar employee IDs, and a 200-character LLM narrative summary. If the analyst escalates, a ServiceNow incident is created via `GET /api/servicenow/create` with all signal context attached. The Audit Log tab shows a full timestamped trail, exportable as CSV, with replay buttons that re-run any prior investigation on demand.

---

## Technical Architecture

> **Runtime:** Java 21, Spring Boot 3.4, Spring AI 1.0, React 18 (no build step — Babel standalone + UMD)
>
> **Data Architecture — Medallion (Sentinel-TDI):**
> The data pipeline ([siva-edaichamy/Sentinel-TDI](https://github.com/siva-edaichamy/Sentinel-TDI)) runs on Greenplum 7.x + MADlib 2.2, orchestrated by Apache Airflow 2.9:
> - **Bronze** — Raw events from 8 enterprise domains (badge, network, device, file, email, HR, OSINT sentiment, financial stress) stored in MinIO/S3, accessed via PXF 3.0 external tables
> - **Silver** — Identity resolution layer: translates `badge_id`, `machine_id`, and `email` to a canonical `employee_id` with daily granularity and full data lineage
> - **Gold** — `insider_threat_gold.employee_risk_features`: 7-day rolling cross-domain feature windows with MADlib kmeanspp anomaly scores (centroid distance = risk score), percentile ranks, and cluster assignments. **This is the authoritative source — the application never recomputes scores.**
>
> **AI Investigation Pattern:** `InvestigativeAgent` uses Spring AI's `ChatClient` in Collect Then Reason mode. All seven signal tools call `EmployeeRiskWindowIngestionService`, which queries the Gold layer when `GP_HOST` is set or falls back to a bundled Kaggle CSV (`csv-fallback-v1` model run ID). `RiskScoringService.scoreFromWindow()` routes to `scoreFromGoldWindow()` (reads MADlib output directly) or `scoreFromCsvWindow()` (applies the configurable `Rs = Σ(w_a · A_i)` formula from `application.yml` weights).
>
> **VCF Private AI Foundation:** `sentinel-llm` (gemma3-4b) and `sentinel-embeddings` (nomic-embed-text) are bound as CF marketplace services. `GenAIChatCfEnvProcessor` injects `spring.ai.openai.chat.base-url` and `api-key` from `VCAP_SERVICES`. If the LLM endpoint is unreachable, `InvestigativeAgent` automatically falls back to the rule-based `FALLBACK` pattern — no manual intervention required.
>
> **Similarity Search:** `SimilaritySearchService` operates in three modes: `CSV_SAMPLE` (local dev — top 500 by anomaly score, Java cosine similarity), `GOLD_JAVA` (CF without pgvector — all Gold employees, Java cosine), `GOLD_PGVECTOR` (CF with pgvector — `feature_vector <-> ?::vector` distance query in Greenplum).

**Tanzu Platform service bindings:**

| CF Service | Model | Purpose |
|---|---|---|
| `sentinel-llm` | gemma3-4b | Investigation narrative generation, evidence reasoning |
| `sentinel-embeddings` | nomic-embed-text | Behavioral feature vector embeddings for similarity search |
| `sentinel-greenplum` *(Phase 4)* | Greenplum 7 + MADlib | Gold layer risk features, pgvector similarity |

> **Risk scoring weights** (CSV fallback path, externalized to `application.yml` — not hardcoded):
> `files-burned: 0.30` · `after-hours-access: 0.25` · `travel-risk: 0.25` · `personal-risk-flag: 0.20`

---

## Local Development

**Prerequisites:** Docker, Java 21, Maven 3.9+

**1. Start Postgres (optional — for Gold layer local testing):**

```bash
docker run -d \
  --name sentinel-postgres \
  -e POSTGRES_DB=sentinel_tdi \
  -e POSTGRES_USER=gpadmin \
  -e POSTGRES_PASSWORD=changeme \
  -p 5432:5432 \
  pgvector/pgvector:pg16
```

> If `GP_HOST` is not set, the app falls back automatically to the bundled Kaggle CSV dataset (`classpath:data/insider_threat_clean_dataset.csv`). No database required for local demo mode.

**2. Run (CSV fallback mode — no external services needed):**

```bash
mvn spring-boot:run
```

Open `http://localhost:8080`. The Risk Heatmap will populate from the CSV dataset. LLM calls will fall back to rule-based assessment unless a local Ollama endpoint is configured:

```bash
# Optional: wire a local LLM via Ollama
export SPRING_AI_OPENAI_CHAT_BASE_URL=http://localhost:11434/v1
export SPRING_AI_OPENAI_CHAT_OPTIONS_MODEL=gemma3:4b
export SPRING_AI_OPENAI_API_KEY=ollama
mvn spring-boot:run
```

---

## Deployment

**1. Create required CF services:**

```bash
# Tanzu GenAI — LLM (gemma3-4b)
cf create-service genai-for-tanzu-platform gemma3-4b sentinel-llm

# Tanzu GenAI — Embeddings (nomic-embed-text)
cf create-service genai-for-tanzu-platform nomic-embed-text sentinel-embeddings
```

**2. Set Greenplum credentials (Phase 4 — when Gold layer is confirmed populated):**

```bash
cf set-env sentinel GP_HOST gp-cdw.trvcloud.com
cf set-env sentinel GP_PORT 5432
cf set-env sentinel GP_DB   sentinel_tdi
cf set-env sentinel GP_USER gpadmin
cf set-env sentinel GP_PASSWORD <password>
```

**3. Build and push:**

```bash
mvn -q package -DskipTests
cf push
```

The `manifest.yml` binds `sentinel-llm` and `sentinel-embeddings` automatically. `GenAIChatCfEnvProcessor` wires the GenAI credentials from `VCAP_SERVICES`. When `GP_HOST` is set, `EmployeeRiskWindowIngestionService` switches from CSV fallback to the Greenplum Gold layer — no code changes, no restage required beyond setting the env vars.

**To swap the LLM model:**

```bash
cf unbind-service sentinel sentinel-llm
cf delete-service sentinel-llm -f
cf create-service genai-for-tanzu-platform <new-model> sentinel-llm
cf bind-service sentinel sentinel-llm
cf restage sentinel
```
