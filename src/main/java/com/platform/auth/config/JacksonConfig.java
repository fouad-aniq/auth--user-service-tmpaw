package com.platform.auth.config;

import com.fasterxml.jackson.databind.SerializationFeature;
import org.springframework.boot.autoconfigure.jackson.Jackson2ObjectMapperBuilderCustomizer;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

/**
 * Jackson customization for the platform JSON contract.
 *
 * <p>The JavaTimeModule is auto-registered by Spring Boot when the Jackson
 * datatype library is on the classpath; this customizer disables
 * WRITE_DATES_AS_TIMESTAMPS so every Instant (for example createdAt in the
 * registration response) is serialized as an ISO-8601 UTC string.</p>
 */
@Configuration
public class JacksonConfig {

    @Bean
    public Jackson2ObjectMapperBuilderCustomizer jsonCustomizer() {
        return builder -> builder
                .featuresToDisable(SerializationFeature.WRITE_DATES_AS_TIMESTAMPS);
    }
}
