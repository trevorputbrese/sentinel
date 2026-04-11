package com.sentinel.service;

import com.sentinel.model.EmployeeRiskWindow;
import com.sentinel.model.SimilarEmployee;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;

import java.io.IOException;
import java.util.*;
import java.util.concurrent.ConcurrentHashMap;
import java.util.stream.Collectors;

/**
 * Behavioral similarity search using nomic-embed-text embeddings.
 *
 * <p>Three modes based on environment:
 * <ul>
 *   <li><b>CSV_SAMPLE</b> — local dev: samples top N by anomaly score, Java cosine similarity</li>
 *   <li><b>GOLD_JAVA</b> — CF without pgvector: all Gold employees, Java cosine similarity</li>
 *   <li><b>GOLD_PGVECTOR</b> — CF with pgvector: vector distance query in Greenplum</li>
 * </ul>
 */
@Service
public class SimilaritySearchService {

    private static final Logger log = LoggerFactory.getLogger(SimilaritySearchService.class);

    private final EmbeddingService embeddingService;
    private final EmployeeRiskWindowIngestionService ingestionService;
    private final JdbcTemplate greenplumJdbcTemplate;

    @Value("${sentinel.similarity.use-pgvector:false}")
    private boolean usePgvector;

    @Value("${sentinel.similarity.csv-sample-size:500}")
    private int csvSampleSize;

    @Value("${sentinel.similarity.top-k-default:5}")
    private int topKDefault;

    private final ConcurrentHashMap<String, float[]> embeddingCache = new ConcurrentHashMap<>();
    private volatile List<EmployeeRiskWindow> sampledRecords = null;

    public SimilaritySearchService(
            EmbeddingService embeddingService,
            EmployeeRiskWindowIngestionService ingestionService,
            @Autowired(required = false) @Qualifier("greenplumJdbcTemplate") JdbcTemplate greenplumJdbcTemplate) {
        this.embeddingService = embeddingService;
        this.ingestionService = ingestionService;
        this.greenplumJdbcTemplate = greenplumJdbcTemplate;
    }

    public String getActiveMode() {
        if (greenplumJdbcTemplate != null && usePgvector) return "GOLD_PGVECTOR";
        if (greenplumJdbcTemplate != null) return "GOLD_JAVA";
        return "CSV_SAMPLE";
    }

    public List<SimilarEmployee> findSimilar(String employeeId, int topK) throws IOException {
        if (!embeddingService.isAvailable()) {
            throw new IllegalStateException("Embedding service not available");
        }

        String mode = getActiveMode();
        log.info("Similarity search for {} — mode={}, topK={}", employeeId, mode, topK);

        if ("GOLD_PGVECTOR".equals(mode)) {
            return findSimilarPgvector(employeeId, topK);
        }
        return findSimilarJava(employeeId, topK);
    }

    // ── Mode A: Java cosine similarity ────────────────────────────────────────

    private List<SimilarEmployee> findSimilarJava(String employeeId, int topK) throws IOException {
        List<EmployeeRiskWindow> records = getSampledRecords();

        // Find query employee
        EmployeeRiskWindow queryWindow = records.stream()
                .filter(w -> w.employeeId().equals(employeeId))
                .findFirst()
                .orElse(null);

        if (queryWindow == null) {
            // Query employee not in sample — load it directly
            List<EmployeeRiskWindow> all = ingestionService.load();
            queryWindow = all.stream()
                    .filter(w -> w.employeeId().equals(employeeId))
                    .findFirst()
                    .orElseThrow(() -> new NoSuchElementException("Employee not found: " + employeeId));
        }

        float[] queryEmbedding = getOrComputeEmbedding(employeeId, queryWindow);

        List<SimilarEmployee> results = new ArrayList<>();
        for (EmployeeRiskWindow candidate : records) {
            if (candidate.employeeId().equals(employeeId)) continue;

            float[] candidateEmbedding = getOrComputeEmbedding(candidate.employeeId(), candidate);
            double similarity = cosineSimilarity(queryEmbedding, candidateEmbedding);

            double score = candidate.anomalyScore();
            String tier = score > 0.6 ? "HIGH" : score > 0.3 ? "MEDIUM" : "LOW";

            results.add(new SimilarEmployee(
                    candidate.employeeId(),
                    tier,
                    score,
                    candidate.anomalyPercentile(),
                    similarity,
                    candidate.department(),
                    candidate.crossDomainAnomalyCount()
            ));
        }

        results.sort(Comparator.comparingDouble(SimilarEmployee::similarityScore).reversed());
        return results.stream().limit(topK).toList();
    }

    private List<EmployeeRiskWindow> getSampledRecords() throws IOException {
        if (sampledRecords != null) return sampledRecords;

        List<EmployeeRiskWindow> all = ingestionService.load();

        if (greenplumJdbcTemplate != null) {
            // Gold mode — use all records (typically 500 employees)
            log.info("Gold mode — using all {} employee records for similarity search", all.size());
            sampledRecords = all;
        } else {
            // CSV mode — sample top N by anomaly score
            log.warn("CSV mode — sampling top {} records by anomaly score for similarity search", csvSampleSize);
            sampledRecords = all.stream()
                    .sorted(Comparator.comparingDouble(EmployeeRiskWindow::anomalyScore).reversed())
                    .limit(csvSampleSize)
                    .collect(Collectors.toList());
        }
        return sampledRecords;
    }

    private float[] getOrComputeEmbedding(String employeeId, EmployeeRiskWindow window) {
        return embeddingCache.computeIfAbsent(employeeId, id -> {
            log.debug("Cache MISS — generating embedding for {}", id);
            return embeddingService.generateEmbedding(window);
        });
    }

    // ── Mode B: pgvector query ────────────────────────────────────────────────

    private List<SimilarEmployee> findSimilarPgvector(String employeeId, int topK) throws IOException {
        // Generate embedding for query employee
        List<EmployeeRiskWindow> all = ingestionService.load();
        EmployeeRiskWindow queryWindow = all.stream()
                .filter(w -> w.employeeId().equals(employeeId))
                .findFirst()
                .orElseThrow(() -> new NoSuchElementException("Employee not found: " + employeeId));

        float[] queryEmbedding = getOrComputeEmbedding(employeeId, queryWindow);

        // Format embedding as pgvector literal
        StringBuilder vecLiteral = new StringBuilder("[");
        for (int i = 0; i < queryEmbedding.length; i++) {
            if (i > 0) vecLiteral.append(',');
            vecLiteral.append(queryEmbedding[i]);
        }
        vecLiteral.append(']');

        String sql = """
                SELECT employee_id, anomaly_tier, anomaly_score, anomaly_percentile,
                       department, cross_domain_anomaly_count,
                       feature_vector <-> ?::vector AS distance
                FROM insider_threat_gold.employee_risk_features
                WHERE window_end_date = (
                    SELECT MAX(window_end_date) FROM insider_threat_gold.employee_risk_features
                )
                AND employee_id != ?
                ORDER BY distance ASC
                LIMIT ?
                """;

        return greenplumJdbcTemplate.query(sql, (rs, rowNum) -> {
            double distance = rs.getDouble("distance");
            double similarity = 1.0 / (1.0 + distance); // convert L2 distance to similarity
            return new SimilarEmployee(
                    rs.getString("employee_id"),
                    rs.getString("anomaly_tier"),
                    rs.getDouble("anomaly_score"),
                    rs.getDouble("anomaly_percentile"),
                    similarity,
                    rs.getString("department"),
                    rs.getInt("cross_domain_anomaly_count")
            );
        }, vecLiteral.toString(), employeeId, topK);
    }

    // ── Math ──────────────────────────────────────────────────────────────────

    private static double cosineSimilarity(float[] a, float[] b) {
        if (a.length != b.length) return 0.0;
        double dot = 0.0, magA = 0.0, magB = 0.0;
        for (int i = 0; i < a.length; i++) {
            dot  += a[i] * b[i];
            magA += a[i] * a[i];
            magB += b[i] * b[i];
        }
        double denom = Math.sqrt(magA) * Math.sqrt(magB);
        return denom == 0.0 ? 0.0 : dot / denom;
    }
}
