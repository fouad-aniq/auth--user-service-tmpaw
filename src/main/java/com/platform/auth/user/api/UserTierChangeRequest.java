package com.platform.auth.user.api;

import jakarta.validation.constraints.NotBlank;

/**
 * Request body for the admin tier-assignment endpoint.
 *
 * <p>{@code tier} is the target commercial tier: FREE, PRO, or ENTERPRISE. An
 * unrecognized value is rejected with a 400 INVALID_TIER problem.</p>
 */
public class UserTierChangeRequest {

    @NotBlank
    private String tier;

    public String getTier() {
        return tier;
    }

    public void setTier(String tier) {
        this.tier = tier;
    }
}
