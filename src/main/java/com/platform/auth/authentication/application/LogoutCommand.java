package com.platform.auth.authentication.application;

import java.time.Instant;
import java.util.Objects;

/**
 * Input for the logout use case: the caller's access-token jti and expiry (for
 * the blacklist TTL) plus the supplied refresh token whose session family is
 * revoked. The refresh token is never logged.
 */
public final class LogoutCommand {

    private final String callerUserId;
    private final String jti;
    private final Instant tokenExpiresAt;
    private final String refreshToken;

    private LogoutCommand(String callerUserId, String jti, Instant tokenExpiresAt, String refreshToken) {
        this.callerUserId = Objects.requireNonNull(callerUserId, "callerUserId must not be null");
        this.jti = Objects.requireNonNull(jti, "jti must not be null");
        this.tokenExpiresAt = Objects.requireNonNull(tokenExpiresAt, "tokenExpiresAt must not be null");
        this.refreshToken = Objects.requireNonNull(refreshToken, "refreshToken must not be null");
    }

    public static LogoutCommand of(String callerUserId, String jti, Instant tokenExpiresAt, String refreshToken) {
        return new LogoutCommand(callerUserId, jti, tokenExpiresAt, refreshToken);
    }

    public String callerUserId() {
        return callerUserId;
    }

    public String jti() {
        return jti;
    }

    public Instant tokenExpiresAt() {
        return tokenExpiresAt;
    }

    public String refreshToken() {
        return refreshToken;
    }

    @Override
    public String toString() {
        return "LogoutCommand{callerUserId='" + callerUserId + "', jti='" + jti
                + "', tokenExpiresAt=" + tokenExpiresAt + ", refreshToken=[REDACTED]}";
    }
}
