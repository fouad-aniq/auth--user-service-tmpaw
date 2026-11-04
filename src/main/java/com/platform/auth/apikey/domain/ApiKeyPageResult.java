package com.platform.auth.apikey.domain;

import java.util.List;
import java.util.Objects;

/**
 * Paginated result of an owner-scoped API key listing.
 */
public final class ApiKeyPageResult {

    private final List<ApiKey> content;
    private final int page;
    private final int size;
    private final long totalElements;

    private ApiKeyPageResult(List<ApiKey> content, int page, int size, long totalElements) {
        this.content = List.copyOf(Objects.requireNonNull(content, "content must not be null"));
        this.page = page;
        this.size = size;
        this.totalElements = totalElements;
    }

    public static ApiKeyPageResult of(List<ApiKey> content, int page, int size, long totalElements) {
        return new ApiKeyPageResult(content, page, size, totalElements);
    }

    public List<ApiKey> content() {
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
