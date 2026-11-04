package com.platform.auth.observability;

import io.micrometer.core.instrument.Counter;
import io.micrometer.core.instrument.MeterRegistry;
import org.springframework.stereotype.Component;

/**
 * Authentication, token-issuance, JWKS, JWT-validation, internal-caller,
 * refresh/logout, revocation-rejection, Redis-degradation, authorization-outcome,
 * role-change, password-reset, admin lifecycle, API-key lifecycle, and tier-change
 * metrics. Counters are created once at construction and cached by the meter
 * registry, so recording is cheap on the request path.
 */
@Component
public class AuthMetrics {

    private static final String LOGIN_OUTCOMES = "auth.login.outcomes";
    private static final String JWT_VALIDATION = "auth.jwt.validation";
    private static final String INTERNAL_CALLER = "auth.internal.caller";
    private static final String REFRESH_OUTCOMES = "auth.refresh.outcomes";
    private static final String LOGOUT_OUTCOMES = "auth.logout.outcomes";
    private static final String AUTHORIZATION_OUTCOMES = "auth.authorization.outcomes";
    private static final String ROLE_CHANGES = "auth.role.changes";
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
    private final Counter refreshSuccessCounter;
    private final Counter refreshExpiredCounter;
    private final Counter refreshReplayedCounter;
    private final Counter refreshRevokedCounter;
    private final Counter logoutSuccessCounter;
    private final Counter logoutAllSuccessCounter;
    private final Counter revocationRejectionCounter;
    private final Counter revocationStoreDegradationCounter;
    private final Counter authorizationAllowedCounter;
    private final Counter authorizationDeniedMissingPermissionCounter;
    private final Counter authorizationDeniedOwnershipCounter;
    private final Counter roleGrantedCounter;
    private final Counter roleRevokedCounter;
    private final Counter resetRequestedCounter;
    private final Counter resetTokenRejectedCounter;
    private final Counter resetConfirmedCounter;
    private final Counter resetSessionRevocationCounter;
    private final Counter adminReadCounter;
    private final Counter adminStatusChangeCounter;
    private final Counter statusTransitionRejectedCounter;
    private final Counter apiKeyCreatedCounter;
    private final Counter apiKeysListedCounter;
    private final Counter apiKeyRevokedCounter;
    private final Counter apiKeyCapRejectedCounter;
    private final Counter tierAssignedCounter;
    private final Counter tierChangeRejectedCounter;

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
        this.refreshSuccessCounter = refreshOutcome("success");
        this.refreshExpiredCounter = refreshOutcome("expired");
        this.refreshReplayedCounter = refreshOutcome("replayed");
        this.refreshRevokedCounter = refreshOutcome("revoked");
        this.logoutSuccessCounter = logoutOutcome("success");
        this.logoutAllSuccessCounter = logoutOutcome("all_success");
        this.revocationRejectionCounter = Counter.builder("auth.revocation.rejections")
                .description("Requests rejected due to a blacklist or session-marker hit")
                .register(meterRegistry);
        this.revocationStoreDegradationCounter = Counter.builder("auth.revocation.store.degradation")
                .description("Redis-unavailable degradation events on revocation-sensitive paths")
                .register(meterRegistry);
        this.authorizationAllowedCounter = authorizationOutcome("allowed");
        this.authorizationDeniedMissingPermissionCounter = authorizationOutcome("denied_missing_permission");
        this.authorizationDeniedOwnershipCounter = authorizationOutcome("denied_ownership");
        this.roleGrantedCounter = roleChange("granted");
        this.roleRevokedCounter = roleChange("revoked");
        this.resetRequestedCounter = Counter.builder("auth.password.reset.requested")
                .description("Password-reset requests; never distinguishes registered from unregistered emails")
                .register(meterRegistry);
        this.resetTokenRejectedCounter = Counter.builder("auth.password.reset.token.rejected")
                .description("Rejected reset tokens (unknown / expired / consumed are indistinguishable in the response)")
                .register(meterRegistry);
        this.resetConfirmedCounter = Counter.builder("auth.password.reset.confirmed")
                .description("Successful password reset confirmations")
                .register(meterRegistry);
        this.resetSessionRevocationCounter = Counter.builder("auth.password.reset.session.revocation")
                .description("Session revocations triggered by a password reset")
                .register(meterRegistry);
        this.adminReadCounter = Counter.builder("auth.admin.reads")
                .description("Admin list/inspect reads")
                .register(meterRegistry);
        this.adminStatusChangeCounter = Counter.builder("auth.admin.status.changes")
                .description("Successful admin status changes")
                .register(meterRegistry);
        this.statusTransitionRejectedCounter = Counter.builder("auth.admin.status.transition.rejected")
                .description("Rejected status transitions")
                .register(meterRegistry);
        this.apiKeyCreatedCounter = Counter.builder("auth.apikey.created")
                .description("API keys created")
                .register(meterRegistry);
        this.apiKeysListedCounter = Counter.builder("auth.apikey.listed")
                .description("API-key listing operations")
                .register(meterRegistry);
        this.apiKeyRevokedCounter = Counter.builder("auth.apikey.revoked")
                .description("API keys revoked (idempotent repeats still count)")
                .register(meterRegistry);
        this.apiKeyCapRejectedCounter = Counter.builder("auth.apikey.cap.rejected")
                .description("10-active-key cap rejections")
                .register(meterRegistry);
        this.tierAssignedCounter = Counter.builder("auth.tier.assigned")
                .description("Successful tier changes")
                .register(meterRegistry);
        this.tierChangeRejectedCounter = Counter.builder("auth.tier.change.rejected")
                .description("Rejected tier-change attempts (TIER_UNCHANGED, INVALID_TIER, CONCURRENT_MODIFICATION)")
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

    public void recordRefreshSuccess() {
        refreshSuccessCounter.increment();
    }

    public void recordRefreshExpired() {
        refreshExpiredCounter.increment();
    }

    public void recordRefreshReplayed() {
        refreshReplayedCounter.increment();
    }

    public void recordRefreshRevoked() {
        refreshRevokedCounter.increment();
    }

    public void recordLogoutSuccess() {
        logoutSuccessCounter.increment();
    }

    public void recordLogoutAllSuccess() {
        logoutAllSuccessCounter.increment();
    }

    public void recordRevocationRejection() {
        revocationRejectionCounter.increment();
    }

    public void recordRevocationStoreDegradation() {
        revocationStoreDegradationCounter.increment();
    }

    public void recordAuthorizationAllowed() {
        authorizationAllowedCounter.increment();
    }

    public void recordAuthorizationDeniedMissingPermission() {
        authorizationDeniedMissingPermissionCounter.increment();
    }

    public void recordAuthorizationDeniedOwnership() {
        authorizationDeniedOwnershipCounter.increment();
    }

    public void recordRoleGranted() {
        roleGrantedCounter.increment();
    }

    public void recordRoleRevoked() {
        roleRevokedCounter.increment();
    }

    public void recordResetRequested() {
        resetRequestedCounter.increment();
    }

    public void recordResetTokenRejected() {
        resetTokenRejectedCounter.increment();
    }

    public void recordResetConfirmed() {
        resetConfirmedCounter.increment();
    }

    public void recordResetSessionRevocation() {
        resetSessionRevocationCounter.increment();
    }

    public void recordAdminRead() {
        adminReadCounter.increment();
    }

    public void recordAdminStatusChange() {
        adminStatusChangeCounter.increment();
    }

    public void recordStatusTransitionRejected() {
        statusTransitionRejectedCounter.increment();
    }

    public void recordApiKeyCreated() {
        apiKeyCreatedCounter.increment();
    }

    public void recordApiKeysListed() {
        apiKeysListedCounter.increment();
    }

    public void recordApiKeyRevoked() {
        apiKeyRevokedCounter.increment();
    }

    public void recordApiKeyCapRejected() {
        apiKeyCapRejectedCounter.increment();
    }

    public void recordTierAssigned() {
        tierAssignedCounter.increment();
    }

    public void recordTierChangeRejected() {
        tierChangeRejectedCounter.increment();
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

    private Counter refreshOutcome(String outcome) {
        return Counter.builder(REFRESH_OUTCOMES)
                .description("Refresh outcomes by category")
                .tag(OUTCOME_TAG, outcome)
                .register(meterRegistry);
    }

    private Counter logoutOutcome(String outcome) {
        return Counter.builder(LOGOUT_OUTCOMES)
                .description("Logout outcomes by category")
                .tag(OUTCOME_TAG, outcome)
                .register(meterRegistry);
    }

    private Counter authorizationOutcome(String outcome) {
        return Counter.builder(AUTHORIZATION_OUTCOMES)
                .description("Authorization outcomes by category")
                .tag(OUTCOME_TAG, outcome)
                .register(meterRegistry);
    }

    private Counter roleChange(String outcome) {
        return Counter.builder(ROLE_CHANGES)
                .description("Role change outcomes by category")
                .tag(OUTCOME_TAG, outcome)
                .register(meterRegistry);
    }
}
