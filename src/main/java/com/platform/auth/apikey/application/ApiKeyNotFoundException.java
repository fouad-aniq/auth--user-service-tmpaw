package com.platform.auth.apikey.application;

/**
 * The single generic 404 for unknown, revoked, expired, and another user's
 * keys so the failure modes are indistinguishable (enumeration resistance).
 *
 * <p>Mapped by the global exception handler to a 404 {@code API_KEY_NOT_FOUND}
 * problem; the detail never reveals whether the key ever existed.</p>
 */
public class ApiKeyNotFoundException extends RuntimeException {

    public static final String CODE = "API_KEY_NOT_FOUND";

    public ApiKeyNotFoundException() {
        super("The API key could not be found.");
    }
}
