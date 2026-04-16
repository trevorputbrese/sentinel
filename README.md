# Sentinel

An AI-driven Insider Threat Program built on VMware Tanzu / VCF 9. Spring Boot 3.4 + Spring AI + Greenplum Lakehouse + Tanzu GenAI — deployed to Cloud Foundry.

![Project Sentinel Dashboard](sentinel.png)

---

## Demo Narrative

> "Classical ML finds the signal. The data warehouse is the inference engine. Generative AI explains it to the analyst."

Sentinel demonstrates three capabilities working together:

- **Classical ML at the data layer** — MADlib k-means runs inside Greenplum. No external model server. Compute goes to the data. Each employee receives an anomaly score per 7-day rolling window based on distance from their k-means cluster centroid across 13 behavioral features.

- **Sovereign AI** — A locally-hosted `gemma3-4b` model on Tanzu GenAI produces the investigation narrative. Zero cloud API calls in the production path. The `SovereigntyPulse` indicator in the dashboard header confirms the LLM endpoint is local (EO 14110 compliant).

- **Analyst UX** — When an analyst clicks Investigate, a live SSE stream renders 7 evidence cards one by one, followed by an Assessment card with the LLM's evidence-grounded narrative and a recommended action (escalate, monitor, or no action).

---

## Architecture

```
┌──────────────────────────────────────────────────────────────────────┐
│           React Dashboard                                            │
│   RiskHeatmap (table)  ·  AgentReasoningFeed (SSE)  ·  SovereigntyPulse │
└────────────────────────────────┬─────────────────────────────────────┘
                                 │  REST + Server-Sent Events
┌────────────────────────────────┴─────────────────────────────────────┐
│           Spring Boot 3.4                                            │
│   RiskScoreController  ·  AgentController  ·  HealthController       │
│                                                                      │
│   InvestigativeAgent — "Collect Then Reason" (two-phase)            │
│     Phase 1: 7 signal tools called in Java → SSE events emitted live │
│     Phase 2: LLM receives full evidence block → narrative conclusion  │
│     Fallback: rule-based conclusion when LLM unavailable             │
└────────────────────────────────┬─────────────────────────────────────┘
                                 │  JDBC (conditional on GP_HOST)
┌────────────────────────────────┴─────────────────────────────────────┐
│           Data Layer                                                 │
│                                                                      │
│   Greenplum Gold + HRIS Enrichment (active when GP_HOST is set)      │
│     insider_threat_gold.employee_risk_features                       │
│     JOIN insider_threat_silver.sv_hris for department / role title   │
│     MADlib k-means output: anomaly_score · percentile · cluster_id  │
│     500 employees · 7-day rolling windows · 5 clusters              │
│                                                                      │
│   CSV Fallback  (when GP_HOST is absent)                             │
│     insider_threat_clean_dataset.csv — 118,614 rows                 │
│     Rs = Σ(weight · signal) formula applied per row                 │
└────────────────────────────────┬─────────────────────────────────────┘
                                 │  CF GenAI service binding
┌────────────────────────────────┴─────────────────────────────────────┐
│           Tanzu GenAI  (gemma3-4b · local · air-gapped)              │
└──────────────────────────────────────────────────────────────────────┘
```

---

## The "Collect Then Reason" AI Pattern

Sentinel uses a two-phase pattern designed to work with any chat model — including models that do not support tool-calling APIs (e.g., `gemma3-4b` on Tanzu GenAI).

**Phase 1 — Signal Collection (Java)**

All 7 signal domains are collected in Java, in sequence. Each result is emitted to the SSE stream immediately so the analyst sees evidence cards appear live:

1. **Profile** — anomaly tier, k-means cluster, cross-domain count, window date
2. **Physical Access** — badge swipes outlier, after-hours PACS score, impossible travel flag
3. **Network** — VPN anomaly score, after-hours network score
4. **Exfiltration** — USB score, file movement outlier, cloud upload outlier
5. **Communications** — volume delta, external comms ratio
6. **Behavioral** — sentiment trend, clearance anomaly flag
7. **Anomaly Score** — MADlib k-means score, percentile rank, tier, cluster assignment

**Phase 2 — Reasoning (LLM or fallback)**

The full evidence block is sent to the LLM as a plain-text prompt. The LLM produces a 3–5 paragraph narrative grounded in the actual collected values, ending with a recommended action. If the LLM is unavailable (endpoint not bound or timeout), a deterministic rule-based conclusion is produced instead.

This pattern works universally: the LLM receives data, it does not call tools.

---

## Frontend Components

**RiskHeatmap** fetches `/api/users/risk-scores` on load and renders a sortable, paginated table of all employees ranked by risk score. Each row shows the employee ID, department, score (0–100), risk tier badge (HIGH / MEDIUM / LOW), contributing signal tags, and an Investigate button. Clicking Investigate opens the investigation panel on the right.

**AgentReasoningFeed** opens an SSE stream to `/api/agent/reasoning-stream?userId=...` and renders each incoming step as a card. The Assessment card appears first at the top with a pulsing "gemma3-4b is reasoning…" placeholder while signals stream in below. When the LLM narrative arrives it replaces the placeholder in place. The Assessment card shows a MADlib stat line (score · percentile · CISO Escalation for HIGH), the narrative split into paragraphs, and a tier-coloured Recommended Action callout.

**SovereigntyPulse** polls `/api/health/sovereignty` every 30 seconds and renders a status pill in the header: green `SOVEREIGN` when the LLM endpoint is a local VCF 9 address, amber `NON-SOVEREIGN` if a cloud provider domain is detected, gray `Checking…` on startup.

---

## Data Layers (Medallion Architecture)

The Greenplum Gold layer is produced by an Airflow pipeline with a Bronze → Silver → Gold medallion architecture:

- **Bronze** — Raw synthetic events in source-native formats (PACS badge JSON, DLP file events, network logs, HR CSV, comms metadata, social sentiment). No identity resolution. No derived features.
- **Silver** — Identity resolution: all source-native identifiers (`badge_id`, `machine_id`, `email_address`) are mapped to a common `employee_id` spine. One Greenplum table per domain. Daily grain. Full lineage on every row.
- **Gold** — Cross-domain feature derivation and MADlib anomaly scoring. Grain: `employee_id + window_end_date` (7-day rolling window). 13 derived features per employee per window. MADlib k-means (k=5) trains on normalized feature vectors; distance from assigned centroid = anomaly score.

The app reads the Gold feature table for risk signals and joins the latest
`insider_threat_silver.sv_hris` row for analyst-facing profile fields such as
department and job title. This keeps the investigation panel and risk table
aligned with the TDI pipeline's authoritative HR metadata while leaving anomaly
scoring fully sourced from Gold.

**Tier derivation** (single formula in `RiskScoringService.tierFromPercentile()`):

| Percentile | Tier |
|---|---|
| ≥ 90 | HIGH |
| 50 – 89 | MEDIUM |
| < 50 | LOW |

**CSV fallback** (when `GP_HOST` is not set) applies the configurable Rs formula:

```
Rs = (0.30 × usb_exfil) + (0.25 × after_hours) + (0.25 × travel_risk) + (0.20 × personal_risk)
```

Weights are externalized to `application.yml` — nothing is hardcoded.

---

## Getting Started

### Local — CSV mode (no Greenplum required)

```bash
git clone https://github.com/jglow/sentinel.git
cd sentinel
mvn clean package -DskipTests
java -jar target/sentinel-0.0.1-SNAPSHOT.jar
```

Open http://localhost:8080. The risk table loads from the bundled CSV dataset. The Investigation panel runs in rule-based fallback mode (no LLM call). The SovereigntyPulse shows `OFFLINE`.

### Cloud Foundry deployment

```bash
mvn clean package -DskipTests
cf push sentinel -f manifest.yml
```

### Activating Greenplum Gold layer

```bash
cf set-env sentinel GP_HOST <greenplum-host>
cf set-env sentinel GP_PORT 5432
cf set-env sentinel GP_DB sentinel_dl
cf set-env sentinel GP_USER <user>
cf set-env sentinel GP_PASSWORD <password>
cf restage sentinel
```

The app detects `GP_HOST` at startup and switches from CSV to Greenplum automatically. No code change required.

### Activating Tanzu GenAI (LLM)

Bind the `sentinel-llm` CF service instance. The `GenAIChatCfEnvProcessor` (java-cfenv) injects the endpoint URL and API key automatically via `VCAP_SERVICES`. The LLM mode will switch from rule-based to live narrative and `SovereigntyPulse` will show `SOVEREIGN`.

---

## Configuration Reference

### Greenplum environment variables

| Variable | Default | Description |
|---|---|---|
| `GP_HOST` | *(absent)* | Greenplum host. If unset, CSV fallback is active. |
| `GP_PORT` | `5432` | Greenplum port |
| `GP_DB` | `sentinel_dl` | Database name |
| `GP_USER` | `sentinel_user` | Database user |
| `GP_PASSWORD` | — | Database password |

### LLM (injected by CF service binding)

| VCAP path | Description |
|---|---|
| `vcap.services.sentinel-llm.credentials.url` | OpenAI-compatible base URL |
| `vcap.services.sentinel-llm.credentials.api-key` | API key |
| `vcap.services.sentinel-llm.credentials.model` | Model name (default: `gemma3-4b`) |

### Risk scoring weights (`application.yml`)

| Signal | Weight | Source field |
|---|---|---|
| USB Exfiltration | 0.30 | `usb_exfiltration_score` |
| After-Hours Access | 0.25 | `after_hours_pacs_score` / `after_hours_network_score` |
| Travel Risk | 0.25 | `impossible_travel_flag` |
| Personal Risk Flag | 0.20 | `clearance_anomaly_flag` |

---

## Design Decisions

- **Two-phase AI, no tool-calling API** — Phase 1 collects all signals in Java; Phase 2 sends the evidence block as plain text to the LLM. Works with `gemma3-4b` and any chat model without function-calling support. No dependency on proprietary APIs.

- **Live SSE streaming** — Each of the 7 signal tools emits an SSE event the moment it completes, via a `Consumer<String> stepCallback` threaded from the HTTP layer into `InvestigativeTools.step()`. The analyst sees cards appear in sequence rather than waiting 30–60 seconds for a batch result.

- **Assessment card at top** — The LLM conclusion is the primary output; signal cards are supporting evidence. The panel scrolls to top on each new investigation so the analyst's eye lands on the Assessment placeholder first.

- **Conditional DataSource** — `DataSourceConfig` only creates a `DataSource` bean when `GP_HOST` is present. The app starts cleanly without Greenplum in Phase 1. Hikari `initializationFailTimeout=-1` allows lazy pool initialization.

- **5-minute cache** — `EmployeeRiskWindowIngestionService` caches the loaded dataset with a TTL to avoid 7 × Greenplum round-trips per investigation (one per signal tool call).

- **Gold + latest HRIS join for profile fields** — `employee_risk_features` does not contain department or title, so the app enriches each latest-window Gold row with the most recent `sv_hris` row per employee. `role_title` is mapped into the UI-facing `position` field. This is why the investigation `Profile` card and the risk table can display HR context without duplicating scoring logic.

- **Tier from percentile only** — `RiskScoringService.tierFromPercentile()` is the single authoritative formula. The frontend reads `tier` from the API response and the `[RISK_SCORE]` SSE step string; it never re-derives tier from score. This prevents the table and investigation panel from showing different values.

---

## Tech Stack

| Layer | Technology |
|---|---|
| Language | Java 21 |
| Backend framework | Spring Boot 3.4, Spring AI 1.0 |
| Frontend | React 18 (JSX, no build step required) |
| Database | Greenplum 7.x (PostgreSQL-compatible) |
| ML / anomaly scoring | MADlib k-means (unsupervised) |
| LLM | Tanzu GenAI — `gemma3-4b`, OpenAI-compatible endpoint |
| Deployment | Cloud Foundry / Tanzu Platform |
| Data pipeline | Apache Airflow (TaskFlow API), Python 3.11, Pandas, PyArrow |
| Reference dataset | Kaggle Insider Threat Dataset (22 columns, 118,614 rows) |

---

## Hard Constraints

- No mock data — all data logic references the Kaggle Insider Threat Dataset schema (LDAP, Logon, Device, File, Email tables).
- No cloud LLM endpoints — Tanzu GenAI only. `spring.ai.openai.*` is configured to point at the local VCF 9 endpoint.
- No Spring Data JPA mapped to H2 or PostgreSQL directly — Greenplum with PXF for federated queries.
- No hardcoded model names — model is read from `application.yml` via `vcap.services.sentinel-llm.credentials.model`.
- No synchronous blocking in agent reasoning — `InvestigativeAgent.investigate()` runs on `Schedulers.boundedElastic()`.
