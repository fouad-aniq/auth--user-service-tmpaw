package com.platform.auth.user.api;

import com.platform.auth.user.application.UserAccountPage;

import java.util.List;

/**
 * Paginated HTTP contract for the admin account listing.
 *
 * <p>Maps the application-layer page into the
 * {@code {content, page, size, totalElements}} shape.</p>
 */
public class UserPageResponse {

    private final List<UserAccountResponse> content;
    private final int page;
    private final int size;
    private final long totalElements;

    private UserPageResponse(List<UserAccountResponse> content, int page, int size, long totalElements) {
        this.content = content;
        this.page = page;
        this.size = size;
        this.totalElements = totalElements;
    }

    /**
     * Maps the application-layer page into the HTTP contract.
     */
    public static UserPageResponse from(UserAccountPage pageResult) {
        List<UserAccountResponse> content = pageResult.content().stream()
                .map(UserAccountResponse::from)
                .toList();
        return new UserPageResponse(content, pageResult.page(), pageResult.size(), pageResult.totalElements());
    }

    public List<UserAccountResponse> getContent() {
        return content;
    }

    public int getPage() {
        return page;
    }

    public int getSize() {
        return size;
    }

    public long getTotalElements() {
        return totalElements;
    }
}
