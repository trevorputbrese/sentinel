package com.sentinel.config;

import com.zaxxer.hikari.HikariDataSource;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.autoconfigure.condition.ConditionalOnExpression;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.annotation.Primary;
import org.springframework.jdbc.core.JdbcTemplate;

import javax.sql.DataSource;

/**
 * Wires the Greenplum DataSource and JdbcTemplate when {@code GP_HOST} is present
 * in the environment (Phase 2/3). When {@code GP_HOST} is absent the entire class
 * is skipped and {@link com.sentinel.service.ThreatObservationIngestionService}
 * falls back to CSV loading (Phase 1 mode).
 *
 * <p>Both {@code DataSourceAutoConfiguration} and {@code JdbcTemplateAutoConfiguration}
 * remain excluded in {@code application.yml}; this class owns those beans explicitly
 * so Phase 1 startup is never disrupted by a missing database.
 */
@Configuration
@ConditionalOnExpression("#{systemEnvironment['GP_HOST'] != null}")
public class DataSourceConfig {

    @Bean
    @Primary
    public DataSource greenplumDataSource(
            @Value("${spring.datasource.url}") String url,
            @Value("${spring.datasource.username}") String username,
            @Value("${spring.datasource.password}") String password,
            @Value("${spring.datasource.driver-class-name}") String driverClassName,
            @Value("${spring.datasource.hikari.maximum-pool-size:10}") int maxPoolSize,
            @Value("${spring.datasource.hikari.connection-timeout:30000}") long connectionTimeout) {

        HikariDataSource ds = new HikariDataSource();
        ds.setJdbcUrl(url);
        ds.setUsername(username);
        ds.setPassword(password);
        ds.setDriverClassName(driverClassName);
        ds.setMaximumPoolSize(maxPoolSize);
        ds.setConnectionTimeout(connectionTimeout);
        ds.setInitializationFailTimeout(-1); // don't crash at startup if Greenplum is unreachable
        ds.setPoolName("sentinel-greenplum-pool");
        return ds;
    }

    @Bean
    @Primary
    public JdbcTemplate greenplumJdbcTemplate(DataSource greenplumDataSource) {
        return new JdbcTemplate(greenplumDataSource);
    }
}
