package com.platform.auth.apikey.application;

import com.platform.auth.apikey.domain.ApiKeyPageResult;
import com.platform.auth.apikey.domain.ApiKeyRepository;
import com.platform.auth.observability.AuthMetrics;
import com.platform.auth.user.domain.UserId;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.List;
import java.util.Objects;

/**
 * List-API-keys use case.
 *
 * <p>Paginated query strictly scoped to the caller's own {@code user_id}
 * (ownership enforced here, not by permission alone); maps aggregates into safe
 * {@link ApiKeySummary} projections that exclude the key hash and any internal
 * bookkeeping.</p>
 */
@Service
public class ListApiKeys {

    private final ApiKeyRepository apiKeyRepository;
    private final AuthMetrics authMetrics;

    public ListApiKeys(ApiKeyRepository apiKeyRepository, AuthMetrics authMetrics) {
        this.apiKeyRepository = Objects.requireNonNull(apiKeyRepository, "apiKeyRepository must not be null");
        this.authMetrics = Objects.requireNonNull(authMetrics, "authMetrics must not be null");
    }

    @Transactional(readOnly = true)
    public ApiKeyPage execute(ListApiKeysQuery query) {
        Objects.requireNonNull(query, "query must not be null");
        UserId ownerUserId = UserId.fromString(query.ownerUserId());

        ApiKeyPageResult result = apiKeyRepository.findByUserId(ownerUserId, query.page(), query.size());
        List<ApiKeySummary> content = result.content().stream()
                .map(ApiKeySummary::from)
                .toList();

        authMetrics.recordApiKeysListed();
        return ApiKeyPage.of(content, result.page(), result.size(), result.totalElements());
    }
}
