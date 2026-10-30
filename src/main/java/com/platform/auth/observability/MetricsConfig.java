package com.platform.auth.observability;

import io.micrometer.core.instrument.MeterRegistry;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.actuate.autoconfigure.metrics.MeterRegistryCustomizer;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

/**
 * Applies application-wide common tags to every meter. Per-endpoint RED metrics come from
 * actuator's auto-configured http.server.requests instrumentation on the Prometheus registry.
 */
@Configuration
public class MetricsConfig {

    @Bean
    public MeterRegistryCustomizer<MeterRegistry> commonTags(
            @Value('${spring.application.name:auth-service}') String applicationName,
            @Value('${observability.environment:local}') String environment) {
        return registry -> registry.config()
                .commonTags(
                        'application', applicationName,
                        'environment', environment
                );
    }
}
