package com.platform.auth.apikey.application;

/**
 * Thrown when a user already holds the maximum number of active API keys.
 *
 * <p>Mapped by the global exception handler to a 409 {@code API_KEY_LIMIT_REACHED}
 * problem whose detail tells the user to revoke an existing key first. The
 * 11th active key is never silently evicted.</p>
 */
public class ApiKeyLimitReachedException extends RuntimeException {

    public static final String CODE = "API_KEY_LIMIT_REACHED";

    public ApiKeyLimitReachedException() {
        super("The maximum number of active API keys has been reached. Revoke an existing key before creating a new one.");
    }
}
