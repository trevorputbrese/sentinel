package com.sentinel.service;

import com.sentinel.model.EmployeeRiskWindow;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.ai.embedding.EmbeddingModel;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;

/**
 * Generates text embeddings from EmployeeRiskWindow behavioral signals
 * using the configured embedding model (nomic-embed-text via Ollama locally,
 * Tanzu GenAI embeddings on CF).
 */
@Service
public class EmbeddingService {

    private static final Logger log = LoggerFactory.getLogger(EmbeddingService.class);

    private final EmbeddingModel embeddingModel;

    public EmbeddingService(@Autowired(required = false) EmbeddingModel embeddingModel) {
        this.embeddingModel = embeddingModel;
        if (embeddingModel != null) {
            log.info("EMBEDDING MODE: EmbeddingModel available for similarity search");
        } else {
            log.info("EMBEDDING MODE: EmbeddingModel not available — similarity search disabled");
        }
    }

    public boolean isAvailable() {
        return embeddingModel != null;
    }

    /**
     * Generates an embedding vector from an EmployeeRiskWindow's behavioral signals.
     * Builds a descriptive text string from whichever fields are non-default,
     * then sends it to the embedding model.
     */
    public float[] generateEmbedding(EmployeeRiskWindow window) {
        if (embeddingModel == null) {
            throw new IllegalStateException("EmbeddingModel not configured");
        }
        String text = buildEmbeddingText(window);
        log.debug("Generating embedding for employee {} ({} chars)", window.employeeId(), text.length());
        return embeddingModel.embed(text);
    }

    private String buildEmbeddingText(EmployeeRiskWindow w) {
        StringBuilder sb = new StringBuilder("Insider threat behavioral profile: ");
        sb.append("usb_exfiltration_score=").append(w.usbExfiltrationScore()).append(", ");
        sb.append("after_hours_pacs_score=").append(w.afterHoursPacsScore()).append(", ");
        sb.append("after_hours_network_score=").append(w.afterHoursNetworkScore()).append(", ");
        sb.append("vpn_anomaly_score=").append(w.vpnAnomalyScore()).append(", ");
        sb.append("file_movement_outlier=").append(w.fileMovementOutlier()).append(", ");
        sb.append("cloud_upload_outlier=").append(w.cloudUploadOutlier()).append(", ");
        sb.append("comms_volume_delta=").append(w.commsVolumeDelta()).append(", ");
        sb.append("external_comms_ratio=").append(w.externalCommsRatio()).append(", ");
        sb.append("sentiment_trend=").append(w.sentimentTrend()).append(", ");
        sb.append("clearance_anomaly_flag=").append(w.clearanceAnomalyFlag()).append(", ");
        sb.append("cross_domain_anomaly_count=").append(w.crossDomainAnomalyCount()).append(", ");
        sb.append("anomaly_tier=").append(w.anomalyTier());

        // Include cluster_id only when it's a real value (not CSV fallback sentinel)
        if (w.clusterId() != -1) {
            sb.append(", cluster_id=").append(w.clusterId());
        }

        return sb.toString();
    }
}
