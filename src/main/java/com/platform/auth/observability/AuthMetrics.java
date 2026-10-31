package com.platform.auth.observability;

import io.micrometer.core.instrument.Counter;
import io.micrometer.core.instrument.MeterRegistry;
import org.springframework.stereotype.Component;

/**
 * Authentication, token-issuance, JWKS, JWT-validation, and internal-caller
 * metrics. Counters are created once at construction and cached by the meter
 * registry, so recording is cheap on the request path.
 */
@Component
public class AuthMetrics {

    private static final String LOGIN_OUTCOMES = "auth.login.outcomes";
    private static final String JWT_VALIDATION = "auth.jwt.validation";
    private static final String INTERNAL_CALLER = "auth.internal.caller";
    private static final String OUTCOME_TAG = "outcome";

    private final MeterRegistry meterRegistry;
    private final Counter loginSuccessCounter;
    private final Counter loginBadCredentialsCounter;
    private final Counter loginLockedCounter;
    private final Counter loginValidationErrorCounter;
    private final Counter accessTokenIssuedCounter;
    private final Counter refreshTokenIssuedCounter;
    private final Counter jwksRequestCounter;
    private final Counter jwtValidationSuccessCounter;
    private final Counter jwtValidationMissingTokenCounter;
    private final Counter jwtValidationInvalidSignatureCounter;
    private final Counter jwtValidationExpiredCounter;
    private final Counter internalCallerRejectedCounter;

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
        this.jwtValidationSuccessCounter = jwtValidation("success");
        this.jwtValidationMissingTokenCounter = jwtValidation("missing_token");
        this.jwtValidationInvalidSignatureCounter = jwtValidation("invalid_signature");
        this.jwtValidationExpiredCounter = jwtValidation("expired");
        this.internalCallerRejectedCounter = Counter.builder(INTERNAL_CALLER)
                .description("Internal caller outcomes by category")
                .tag(OUTCOME_TAG, "rejected")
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

    public void recordJwtValidationSuccess() {
        jwtValidationSuccessCounter.increment();
    }

    public void recordJwtValidationMissingToken() {
        jwtValidationMissingTokenCounter.increment();
    }

    public void recordJwtValidationInvalidSignature() {
        jwtValidationInvalidSignatureCounter.increment();
    }

    public void recordJwtValidationExpired() {
        jwtValidationExpiredCounter.increment();
    }

    public void recordInternalCallerRejected() {
        internalCallerRejectedCounter.increment();
    }

    private Counter loginOutcome(String outcome) {
        return Counter.builder(LOGIN_OUTCOMES)
                .description("Login outcomes by category")
                .tag(OUTCOME_TAG, outcome)
                .register(meterRegistry);
    }

    private Counter jwtValidation(String outcome) {
        return Counter.builder(JWT_VALIDATION)
                .description("JWT validation outcomes by category")
                .tag(OUTCOME_TAG, outcome)
                .register(meterRegistry);
    }
}
