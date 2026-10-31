package com.platform.auth.authentication.application;

import java.util.Objects;

/**
 * Input to the refresh use case: the opaque presented refresh token and the
 * authenticated caller's id (sub of the access token). The caller must own the
 * presented refresh token.
 *
 * <p>{@link #toString()} is redacted and never includes the refresh token.</p>
 */
public final class RefreshSessionCommand {

    private final String refreshToken;
    private final String callerUserId;

    private RefreshSessionCommand(String refreshToken, String callerUserId) {
        this.refreshToken = Objects.requireNonNull(refreshToken, "refreshToken must not be null");
        this.callerUserId = Objects.requireNonNull(callerUserId, "callerUserId must not be null");
    }

    public static RefreshSessionCommand of(String refreshToken, String callerUserId) {
        return new RefreshSessionCommand(refreshToken, callerUserId);
    }

    public String refreshToken() {
        return refreshToken;
    }

    public String callerUserId() {
        return callerUserId;
    }

    @Override
    public String toString() {
        return "RefreshSessionCommand{[REDACTED], callerUserId='" + callerUserId + "'}";
    }
}
