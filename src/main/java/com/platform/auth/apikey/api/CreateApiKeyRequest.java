package com.platform.auth.apikey.api;

import jakarta.validation.constraints.Future;
import jakarta.validation.constraints.Size;

import java.time.Instant;

/**
 * Request body for {@code POST /api/v1/api-keys}.
 *
 * <p>Both fields are optional. {@code label} is trimmed and limited to 100
 * characters; {@code expiresAt} is validated as future at the API boundary
 * (a past expiry is rejected with VALIDATION_ERROR). Unexpected fields are
 * rejected by the Jackson configuration.</p>
 */
public class CreateApiKeyRequest {

    @Size(max = 100)
    private String label;

    @Future
    private Instant expiresAt;

    public String getLabel() {
        return label;
    }

    public void setLabel(String label) {
        this.label = label;
    }

    public Instant getExpiresAt() {
        return expiresAt;
    }

    public void setExpiresAt(Instant expiresAt) {
        this.expiresAt = expiresAt;
    }
}
