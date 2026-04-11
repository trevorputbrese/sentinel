package com.sentinel.api;

import com.sentinel.model.SimilarEmployee;
import com.sentinel.service.SimilaritySearchService;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.util.List;
import java.util.Map;
import java.util.NoSuchElementException;

/**
 * REST endpoint for behavioral similarity search using nomic-embed-text embeddings.
 */
@RestController
@RequestMapping("/api/similarity")
public class SimilarityController {

    private static final Logger log = LoggerFactory.getLogger(SimilarityController.class);

    private final SimilaritySearchService similaritySearchService;

    public SimilarityController(SimilaritySearchService similaritySearchService) {
        this.similaritySearchService = similaritySearchService;
    }

    @GetMapping("/{employeeId}")
    public ResponseEntity<?> findSimilar(
            @PathVariable String employeeId,
            @RequestParam(defaultValue = "5") int topK) {
        try {
            List<SimilarEmployee> results = similaritySearchService.findSimilar(employeeId, topK);
            return ResponseEntity.ok(Map.of(
                    "dataSource", similaritySearchService.getActiveMode(),
                    "queryEmployeeId", employeeId,
                    "results", results
            ));
        } catch (NoSuchElementException ex) {
            return ResponseEntity.status(404).body(Map.of("error", ex.getMessage()));
        } catch (IllegalStateException ex) {
            return ResponseEntity.status(503).body(Map.of("error", ex.getMessage()));
        } catch (Exception ex) {
            log.error("Similarity search failed for {}", employeeId, ex);
            return ResponseEntity.status(500).body(Map.of("error", "Similarity search failed: " + ex.getMessage()));
        }
    }
}
