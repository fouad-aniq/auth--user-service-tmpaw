package com.platform.auth.user.domain;

import com.platform.auth.role.domain.RoleName;

import java.util.Locale;

/**
 * Paginated, sortable, filterable query for the admin account listing.
 *
 * <p>The page size is capped at 100 to bound the response and protect the
 * database. The sort field is restricted to a whitelist (email, createdAt,
 * lastLoginAt, status) so callers cannot inject arbitrary column names. All
 * filters are nullable; a null filter is not applied.</p>
 */
public final class UserSearchQuery {

    private static final int MAX_PAGE_SIZE = 100;

    private final int page;
    private final int size;
    private final String sortBy;
    private final String sortDirection;
    private final AccountStatus status;
    private final UserTier tier;
    private final RoleName role;
    private final String emailContains;

    private UserSearchQuery(int page, int size, String sortBy, String sortDirection,
                            AccountStatus status, UserTier tier, RoleName role, String emailContains) {
        this.page = page;
        this.size = size;
        this.sortBy = sortBy;
        this.sortDirection = sortDirection;
        this.status = status;
        this.tier = tier;
        this.role = role;
        this.emailContains = emailContains;
    }

    public static UserSearchQuery of(int page, int size, String sortBy, String sortDirection,
                                     AccountStatus status, UserTier tier, RoleName role,
                                     String emailContains) {
        int safePage = Math.max(page, 0);
        int safeSize = size <= 0 ? 20 : Math.min(size, MAX_PAGE_SIZE);
        String safeSortBy = normalizeSortBy(sortBy);
        String safeDirection = normalizeDirection(sortDirection);
        String safeEmail = emailContains == null || emailContains.isBlank()
                ? null : emailContains.trim();
        return new UserSearchQuery(safePage, safeSize, safeSortBy, safeDirection,
                status, tier, role, safeEmail);
    }

    private static String normalizeSortBy(String sortBy) {
        if (sortBy == null || sortBy.isBlank()) {
            return "createdAt";
        }
        String trimmed = sortBy.trim();
        return switch (trimmed) {
            case "email", "createdAt", "lastLoginAt", "status" -> trimmed;
            default -> "createdAt";
        };
    }

    private static String normalizeDirection(String direction) {
        if (direction == null || direction.isBlank()) {
            return "DESC";
        }
        String upper = direction.trim().toUpperCase(Locale.ROOT);
        return "ASC".equals(upper) ? "ASC" : "DESC";
    }

    public int page() {
        return page;
    }

    public int size() {
        return size;
    }

    public String sortBy() {
        return sortBy;
    }

    public String sortDirection() {
        return sortDirection;
    }

    public AccountStatus status() {
        return status;
    }

    public UserTier tier() {
        return tier;
    }

    public RoleName role() {
        return role;
    }

    public String emailContains() {
        return emailContains;
    }
}
