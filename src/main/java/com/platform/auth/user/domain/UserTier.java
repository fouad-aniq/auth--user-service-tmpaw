package com.platform.auth.user.domain;

/**
 * Commercial tier of a user account. Drives rate limits and quota caps
 * enforced by downstream services.
 */
public enum UserTier {

    FREE(10, 60),
    PRO(100, 300),
    ENTERPRISE(1000, 1200);

    private final int maxUrls;
    private final int rateLimitPerMinute;

    UserTier(int maxUrls, int rateLimitPerMinute) {
        this.maxUrls = maxUrls;
        this.rateLimitPerMinute = rateLimitPerMinute;
    }

    public int maxUrls() {
        return maxUrls;
    }

    public int rateLimitPerMinute() {
        return rateLimitPerMinute;
    }

    /**
     * @return {@code true} when this tier is at least as privileged as {@code other}.
     */
    public boolean isAtLeast(UserTier other) {
        if (other == null) {
            return false;
        }
        return this.ordinal() >= other.ordinal();
    }
}
