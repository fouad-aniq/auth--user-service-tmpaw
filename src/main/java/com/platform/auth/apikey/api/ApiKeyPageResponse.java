package com.platform.auth.apikey.api;

import com.platform.auth.apikey.application.ApiKeyPage;

import java.util.List;

/**
 * Paginated HTTP contract for {@code GET /api/v1/api-keys}.
 *
 * <p>Never returns the secret or the key hash.</p>
 */
public record ApiKeyPageResponse(
        List<ApiKeyResponse> content,
        int page,
        int size,
        long totalElements) {

    public static ApiKeyPageResponse from(ApiKeyPage page) {
        List<ApiKeyResponse> content = page.content().stream()
                .map(ApiKeyResponse::from)
                .toList();
        return new ApiKeyPageResponse(content, page.page(), page.size(), page.totalElements());
    }
}
