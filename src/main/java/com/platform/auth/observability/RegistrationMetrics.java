package com.platform.auth.observability;

import io.micrometer.core.instrument.Counter;
import io.micrometer.core.instrument.MeterRegistry;
import org.springframework.stereotype.Component;

/**
 * Registration metrics for the auth module.
 * Counters are created lazily and cached by the meter registry.
 */
@Component
public class RegistrationMetrics {

    private static final String REGISTRATION_ATTEMPTS = "auth.registration.attempts";
    private static final String REGISTRATION_OUTCOMES = "auth.registration.outcomes";
    private static final String OUTCOME_TAG = "outcome";

    private final MeterRegistry meterRegistry;

    public RegistrationMetrics(MeterRegistry meterRegistry) {
        this.meterRegistry = meterRegistry;
    }

    public void recordAttempt() {
        Counter.builder(REGISTRATION_ATTEMPTS)
                .description("Number of registration requests received")
                .register(meterRegistry)
                .increment();
    }

    public void recordSuccess() {
        outcomeCounter("success").increment();
    }

    public void recordDuplicate() {
        outcomeCounter("duplicate").increment();
    }

    public void recordInvalid() {
        outcomeCounter("invalid").increment();
    }

    public void recordError() {
        outcomeCounter("error").increment();
    }

    private Counter outcomeCounter(String outcome) {
        return Counter.builder(REGISTRATION_OUTCOMES)
                .description("Registration outcomes by category")
                .tag(OUTCOME_TAG, outcome)
                .register(meterRegistry);
    }
}
