package com.platform.auth.apikey.application;

import com.platform.auth.apikey.domain.ApiKey;
import com.platform.auth.apikey.domain.ApiKeyId;
import com.platform.auth.apikey.domain.ApiKeyRepository;
import com.platform.auth.observability.AuthMetrics;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Clock;
import java.util.Objects;

/**
 * Revoke-API-key use case.
 *
 * <p>Loads the key by id, verifies {@code userId == caller} (holding
 * apikeys:write is not ownership; a non-owned key surfaces the same generic
 * ApiKeyNotFoundException as an unknown one), calls ApiKey.revoke() on the
 * aggregate (idempotent — a no-op if already REVOKED so a second call still
 * returns 204), and persists. Terminal states never reverse.</p>
 */
@Service
public class RevokeApiKey {

    private final ApiKeyRepository apiKeyRepository;
    private final Clock clock;
    private final AuthMetrics authMetrics;

    public RevokeApiKey(ApiKeyRepository apiKeyRepository, Clock clock, AuthMetrics authMetrics) {
        this.apiKeyRepository = Objects.requireNonNull(apiKeyRepository, "apiKeyRepository must not be null");
        this.clock = Objects.requireNonNull(clock, "clock must not be null");
        this.authMetrics = Objects.requireNonNull(authMetrics, "authMetrics must not be null");
    }

    @Transactional
    public void revoke(RevokeApiKeyCommand command) {
        Objects.requireNonNull(command, "command must not be null");
        ApiKeyId apiKeyId = ApiKeyId.fromString(command.apiKeyId());

        ApiKey apiKey = apiKeyRepository.findById(apiKeyId)
                .orElseThrow(ApiKeyNotFoundException::new);

        if (!apiKey.userId().value().toString().equals(command.callerUserId())) {
            throw new ApiKeyNotFoundException();
        }

        apiKey.revoke();
        apiKeyRepository.save(apiKey);
        authMetrics.recordApiKeyRevoked();
    }
}
