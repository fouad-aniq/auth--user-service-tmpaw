package com.platform.auth.role.api;

import jakarta.validation.constraints.NotBlank;

/**
 * Request body for {@code POST /api/v1/users/{userId}/roles}.
 *
 * <p>{@code role} is the {@code RoleName} wire value ({@code USER},
 * {@code ADMIN}); unknown values are rejected with 400 {@code UNKNOWN_ROLE},
 * never silently ignored.</p>
 */
public class GrantRoleRequest {

    @NotBlank
    private String role;

    public GrantRoleRequest() {
    }

    public GrantRoleRequest(String role) {
        this.role = role;
    }

    public String getRole() {
        return role;
    }

    public void setRole(String role) {
        this.role = role;
    }
}
