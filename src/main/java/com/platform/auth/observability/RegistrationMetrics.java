package com.platform.auth.observability;

import io.micrometer.core.instrument.Counter;
import io.micrometer.core.instrument.MeterRegistry;
import org.springframework.stereotype.Component;

/**
 * Domain-specific registration metrics emitted to the shared MeterRegistry.
 * Counters carry no account-existence information in their tags.
 */
@Component
public class RegistrationMetrics {

    private static final String ATTEMPTS_COUNTER = 'auth.registration.attempts';
    private static final String OUTCOMES_COUNTER = 'auth.registration.outcomes';
    private static final String OUTCOME_TAG = 'outcome';

    private final MeterRegistry meterRegistry;

    public RegistrationMetrics(MeterRegistry meterRegistry) {
        this.meterRegistry = meterRegistry;
    }

    /**
     * Increments the auth.registration.attempts counter for every registration request received.
     */
    public void recordAttempt() {
        Counter.builder(ATTEMPTS_COUNTER)
                .description('Number of registration requests received')
                .register(meterRegistry)
                .increment();
    }

    /**
     * Increments auth.registration.outcomes with tag outcome=success after a persisted 201 Created registration.
     */
    public void recordSuccess() {
        outcomeCounter('success').increment();
    }

    /**
     * Increments auth.registration.outcomes with tag outcome=duplicate for unique-index rejections;
     * no account-existence information in tags.
     */
    public void recordDuplicate() {
        outcomeCounter('duplicate').increment();
    }

    /**
     * Increments auth.registration.outcomes with tag outcome=invalid for validation and password-policy rejections.
     */
    public void recordInvalid() {
        outcomeCounter('invalid').increment();
    }

    /**
     * Increments auth.registration.outcomes with tag outcome=error for unexpected failures rendered as generic 500 problems.
     */
    public void recordError() {
        outcomeCounter('error').increment();
    }

    private Counter outcomeCounter(String outcome) {
        return Counter.builder(OUTCOMES_COUNTER)
                .description('Registration outcomes by category')
                .tag(OUTCOME_TAG, outcome)
                .register(meterRegistry);
    }
}
