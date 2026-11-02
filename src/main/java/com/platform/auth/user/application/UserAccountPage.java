package com.platform.auth.user.application;

import java.util.List;
import java.util.Objects;

/**
 * Paginated application-layer result of the admin account listing.
 *
 * <p>Carries the page content (a list of safe {@link UserAccountSummary}
 * projections), the page index, the page size, and the total number of matching
 * elements.</p>
 */
public final class UserAccountPage {

    private final List<UserAccountSummary> content;
    private final int page;
    private final int size;
    private final long totalElements;

    private UserAccountPage(List<UserAccountSummary> content, int page, int size, long totalElements) {
        this.content = List.copyOf(Objects.requireNonNull(content, "content must not be null"));
        this.page = page;
        this.size = size;
        this.totalElements = totalElements;
    }

    public static UserAccountPage of(List<UserAccountSummary> content, int page, int size, long totalElements) {
        return new UserAccountPage(content, page, size, totalElements);
    }

    public List<UserAccountSummary> content() {
        return content;
    }

    public int page() {
        return page;
    }

    public int size() {
        return size;
    }

    public long totalElements() {
        return totalElements;
    }
}
