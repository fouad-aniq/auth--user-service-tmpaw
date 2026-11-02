package com.platform.auth.user.domain;

import java.util.List;
import java.util.Objects;

/**
 * Paginated result of the admin account listing.
 *
 * <p>Carries the page content (a list of {@link User} aggregates), the page
 * index, the page size, and the total number of matching elements.</p>
 */
public final class UserSearchResult {

    private final List<User> content;
    private final int page;
    private final int size;
    private final long totalElements;

    private UserSearchResult(List<User> content, int page, int size, long totalElements) {
        this.content = List.copyOf(Objects.requireNonNull(content, "content must not be null"));
        this.page = page;
        this.size = size;
        this.totalElements = totalElements;
    }

    public static UserSearchResult of(List<User> content, int page, int size, long totalElements) {
        return new UserSearchResult(content, page, size, totalElements);
    }

    public List<User> content() {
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
