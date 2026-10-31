package com.platform.auth.authentication.application;

import java.util.Objects;

/**
 * Input for the logout-all use case: the authenticated caller's userId (sub of
 * the access token).
 */
public final class LogoutAllCommand {

    private final String callerUserId;

    private LogoutAllCommand(String callerUserId) {
        this.callerUserId = Objects.requireNonNull(callerUserId, "callerUserId must not be null");
    }

    public static LogoutAllCommand of(String callerUserId) {
        return new LogoutAllCommand(callerUserId);
    }

    public String callerUserId() {
        return callerUserId;
    }
}
