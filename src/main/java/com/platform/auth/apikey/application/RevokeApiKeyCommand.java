package com.platform.auth.apikey.application;

import java.util.Objects;

/**
 * Input to the {@link RevokeApiKey} use case.
 *
 * <p>{@code apiKeyId} is the path variable; {@code callerUserId} is the
 * {@code sub} of the authenticated principal. Ownership is verified inside the
 * use case — holding {@code apikeys:write} is not ownership.</p>
 */
public final class RevokeApiKeyCommand {

    private final String apiKeyId;
    private final String callerUserId;

    private RevokeApiKeyCommand(String apiKeyId, String callerUserId) {
        this.apiKeyId = Objects.requireNonNull(apiKeyId, "apiKeyId must not be null");
        this.callerUserId = Objects.requireNonNull(callerUserId, "callerUserId must not be null");
    }

    public static RevokeApiKeyCommand of(String apiKeyId, String callerUserId) {
        return new RevokeApiKeyCommand(apiKeyId, callerUserId);
    }

    public String apiKeyId() {
        return apiKeyId;
    }

    public String callerUserId() {
        return callerUserId;
    }
}
