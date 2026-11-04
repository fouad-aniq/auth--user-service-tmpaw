package com.platform.auth.apikey.application;

import com.platform.auth.apikey.domain.ApiKey;
import com.platform.auth.apikey.domain.ApiKeyId;
import com.platform.auth.apikey.domain.ApiKeyRepository;
import com.platform.auth.apikey.domain.ApiKeySecretGenerator;
import com.platform.auth.apikey.domain.GeneratedApiKeySecret;
import com.platform.auth.config.ApiKeyProperties;
import com.platform.auth.observability.AuthMetrics;
import com.platform.auth.user.domain.UserId;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Objects;

/**
 * Create-API-key use case.
 *
 * <p>Enforces the per-user cap of active keys (the 11th is rejected with
 * {@link ApiKeyLimitReachedException}, never silently evicting the oldest),
 * generates the high-entropy secret through the domain port, persists ONLY
 * hash + prefix + owner + label + status + timestamps via the
 * {@link ApiKey#create} aggregate factory, and returns the plaintext secret
 * exactly once. The transaction boundary lives in this use case.</p>
 */
@Service
public class CreateApiKey {

    private static final Duration DEFAULT_EXPIRY = Duration.ofDays(365);

    private final ApiKeyRepository apiKeyRepository;
    private final ApiKeySecretGenerator apiKeySecretGenerator;
    private final ApiKeyProperties apiKeyProperties;
    private final Clock clock;
    private final AuthMetrics authMetrics;

    public CreateApiKey(ApiKeyRepository apiKeyRepository,
                        ApiKeySecretGenerator apiKeySecretGenerator,
                        ApiKeyProperties apiKeyProperties,
                        Clock clock,
                        AuthMetrics authMetrics) {
        this.apiKeyRepository = Objects.requireNonNull(apiKeyRepository, "apiKeyRepository must not be null");
        this.apiKeySecretGenerator = Objects.requireNonNull(apiKeySecretGenerator, "apiKeySecretGenerator must not be null");
        this.apiKeyProperties = Objects.requireNonNull(apiKeyProperties, "apiKeyProperties must not be null");
        this.clock = Objects.requireNonNull(clock, "clock must not be null");
        this.authMetrics = Objects.requireNonNull(authMetrics, "authMetrics must not be null");
    }

    @Transactional
    public CreatedApiKeyResult create(CreateApiKeyCommand command) {
        Objects.requireNonNull(command, "command must not be null");
        UserId ownerUserId = UserId.fromString(command.ownerUserId());
        Instant now = clock.instant();

        long activeCount = apiKeyRepository.countActiveByUserId(ownerUserId, now);
        if (activeCount >= apiKeyProperties.getMaxActiveKeysPerUser()) {
            authMetrics.recordApiKeyCapRejected();
            throw new ApiKeyLimitReachedException();
        }

        Instant expiresAt = command.expiresAt() != null ? command.expiresAt() : now.plus(DEFAULT_EXPIRY);
        if (!expiresAt.isAfter(now)) {
            throw new IllegalArgumentException("expiresAt must be in the future");
        }

        GeneratedApiKeySecret generated = apiKeySecretGenerator.generate();

        ApiKey apiKey = ApiKey.create(
                ApiKeyId.generate(),
                ownerUserId,
                command.label(),
                generated.prefix(),
                generated.keyHash(),
                now,
                expiresAt);

        ApiKey saved = apiKeyRepository.save(apiKey);
        authMetrics.recordApiKeyCreated();

        return CreatedApiKeyResult.of(
                saved.id().value().toString(),
                saved.prefix().value(),
                generated.plaintext(),
                saved.label(),
                saved.status().name(),
                saved.createdAt(),
                saved.expiresAt());
    }
}
