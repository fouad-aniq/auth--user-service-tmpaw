package com.platform.auth.apikey.application;

import java.util.List;
import java.util.Objects;

/**
 * Paginated application-layer output of the API key listing use case.
 */
public final class ApiKeyPage {

    private final List<ApiKeySummary> content;
    private final int page;
    private final int size;
    private final long totalElements;

    private ApiKeyPage(List<ApiKeySummary> content, int page, int size, long totalElements) {
        this.content = List.copyOf(Objects.requireNonNull(content, "content must not be null"));
        this.page = page;
        this.size = size;
        this.totalElements = totalElements;
    }

    public static ApiKeyPage of(List<ApiKeySummary> content, int page, int size, long totalElements) {
        return new ApiKeyPage(content, page, size, totalElements);
    }

    public List<ApiKeySummary> content() {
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
