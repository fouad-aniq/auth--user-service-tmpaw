package com.platform.auth.user.application;

/**
 * Application-layer search criteria for the admin account listing.
 *
 * <p>Carries the page/size/sort and the optional status, tier, role, and email
 * filters. The size is capped at 100 by the domain query it is translated
 * into.</p>
 */
public final class UserAccountSearchCriteria {

    private final int page;
    private final int size;
    private final String sort;
    private final String status;
    private final String tier;
    private final String role;
    private final String email;

    private UserAccountSearchCriteria(int page, int size, String sort, String status,
                                      String tier, String role, String email) {
        this.page = page;
        this.size = size;
        this.sort = sort;
        this.status = status;
        this.tier = tier;
        this.role = role;
        this.email = email;
    }

    public static UserAccountSearchCriteria of(int page, int size, String sort, String status,
                                               String tier, String role, String email) {
        return new UserAccountSearchCriteria(page, size, sort, status, tier, role, email);
    }

    public int page() {
        return page;
    }

    public int size() {
        return size;
    }

    public String sort() {
        return sort;
    }

    public String status() {
        return status;
    }

    public String tier() {
        return tier;
    }

    public String role() {
        return role;
    }

    public String email() {
        return email;
    }
}
