package com.platform.auth.user.api;

import jakarta.validation.constraints.NotBlank;

/**
 * Inbound payload for {@code PATCH /api/v1/users/{userId}/status}.
 *
 * <p>Carries the target {@code AccountStatus} wire value (ACTIVE, SUSPENDED,
 * PENDING_DELETION, ...). No unexpected fields are accepted.</p>
 */
public class UserStatusChangeRequest {

    @NotBlank
    private String status;

    public UserStatusChangeRequest() {
    }

    public UserStatusChangeRequest(String status) {
        this.status = status;
    }

    public String getStatus() {
        return status;
    }

    public void setStatus(String status) {
        this.status = status;
    }
}
