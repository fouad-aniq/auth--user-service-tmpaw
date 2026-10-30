package com.platform.auth.observability;

import io.opentelemetry.sdk.trace.samplers.Sampler;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

/**
 * Tracing configuration: parent-based sampler with a configurable ratio.
 * W3C trace-context propagation and OTLP export to Jaeger are wired through the
 * micrometer-tracing OpenTelemetry bridge and management.tracing properties.
 */
@Configuration
public class TracingConfig {

    @Bean
    public Sampler traceSampler(
            @Value("${management.tracing.sampling.probability:0.1}") double samplingRatio) {
        return Sampler.parentBased(Sampler.traceIdRatioBased(samplingRatio));
    }
}
