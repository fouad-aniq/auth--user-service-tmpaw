package com.platform.auth.observability;

import io.micrometer.core.instrument.Counter;
import io.micrometer.core.instrument.MeterRegistry;
import org.springframework.stereotype.Component;

/**
 * Authentication, token-issuance, and JWKS metrics. Counters are created once
 * at construction and cached by the meter registry, so recording is cheap on
 * the request path.
 */
@Component
public class AuthMetrics {

    private static final String LOGIN_OUTCOMES = "auth.login.outcomes";
    private static final String OUTCOME_TAG = "outcome";

    private final MeterRegistry meterRegistry;
    private final Counter loginSuccessCounter;
    private final Counter loginBadCredentialsCounter;
    private final Counter loginLockedCounter;
    private final Counter loginValidationErrorCounter;
    private final Counter accessTokenIssuedCounter;
    private final Counter refreshTokenIssuedCounter;
    private final Counter jwksRequestCounter;

    public AuthMetrics(MeterRegistry meterRegistry) {
        this.meterRegistry = meterRegistry;
        this.loginSuccessCounter = loginOutcome("success");
        this.loginBadCredentialsCounter = loginOutcome("bad_credentials");
        this.loginLockedCounter = loginOutcome("locked");
        this.loginValidationErrorCounter = loginOutcome("validation_error");
        this.accessTokenIssuedCounter = Counter.builder("auth.token.access.issued")
                .description("Number of access tokens issued")
                .register(meterRegistry);
        this.refreshTokenIssuedCounter = Counter.builder("auth.token.refresh.issued")
                .description("Number of refresh tokens issued")
                .register(meterRegistry);
        this.jwksRequestCounter = Counter.builder("auth.jwks.requests")
                .description("Number of JWKS requests served")
                .register(meterRegistry);
    }

    public void recordLoginSuccess() {
        loginSuccessCounter.increment();
    }

    public void recordLoginBadCredentials() {
        loginBadCredentialsCounter.increment();
    }

    public void recordLoginLocked() {
        loginLockedCounter.increment();
    }

    public void recordLoginValidationError() {
        loginValidationErrorCounter.increment();
    }

    public void recordAccessTokenIssued() {
        accessTokenIssuedCounter.increment();
    }

    public void recordRefreshTokenIssued() {
        refreshTokenIssuedCounter.increment();
    }

    public void recordJwksRequest() {
        jwksRequestCounter.increment();
    }

    private Counter loginOutcome(String outcome) {
        return Counter.builder(LOGIN_OUTCOMES)
                .description("Login outcomes by category")
                .tag(OUTCOME_TAG, outcome)
                .register(meterRegistry);
    }
}
