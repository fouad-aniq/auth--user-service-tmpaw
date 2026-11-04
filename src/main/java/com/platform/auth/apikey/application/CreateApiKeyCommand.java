package com.platform.auth.apikey.application;

import java.time.Instant;
import java.util.Objects;

/**
 * Input to the {@link CreateApiKey} use case.
 *
 * <p>{@code ownerUserId} is the {@code sub} of the authenticated access token;
 * {@code label} is optional; {@code expiresAt} is optional and already
 * validated as future at the API boundary.</p>
 */
public final class CreateApiKeyCommand {

    private final String ownerUserId;
    private final String label;
    private final Instant expiresAt;

    private CreateApiKeyCommand(String ownerUserId, String label, Instant expiresAt) {
        this.ownerUserId = Objects.requireNonNull(ownerUserId, "ownerUserId must not be null");
        this.label = label;
        this.expiresAt = expiresAt;
    }

    public static CreateApiKeyCommand of(String ownerUserId, String label, Instant expiresAt) {
        return new CreateApiKeyCommand(ownerUserId, label, expiresAt);
    }

    public String ownerUserId() {
        return ownerUserId;
    }

    public String label() {
        return label;
    }

    public Instant expiresAt() {
        return expiresAt;
    }
}
