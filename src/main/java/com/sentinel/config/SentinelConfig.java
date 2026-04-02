package com.sentinel.config;

import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Configuration;

/**
 * Root Spring configuration for Project Sentinel.
 * Activates {@link RiskWeightsProperties} binding from {@code application.yml}.
 */
@Configuration
@EnableConfigurationProperties(RiskWeightsProperties.class)
public class SentinelConfig {
}
