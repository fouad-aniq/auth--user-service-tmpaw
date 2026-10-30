package com.platform.auth.common.util;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

import java.time.Clock;

/**
 * Provides the single {@link Clock} bean used across the service so that time-dependent
 * rules and {@code createdAt} timestamps are testable. All timestamps are UTC.
 */
@Configuration
public class ClockProvider {

    /**
     * Returns the system UTC clock.
     *
     * @return the system UTC clock
     */
    @Bean
    public Clock clock() {
        return Clock.systemUTC();
    }
}
