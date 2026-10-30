package com.platform.auth.apikey.infrastructure;

import com.platform.auth.apikey.domain.ApiKey;
import com.platform.auth.apikey.domain.ApiKeyPrefix;
import com.platform.auth.apikey.domain.ApiKeyRepository;
import com.platform.auth.user.domain.UserId;
import org.springframework.stereotype.Repository;
import org.springframework.transaction.annotation.Transactional;

import java.util.List;
import java.util.Objects;
import java.util.Optional;

/**
 * Infrastructure adapter realizing the {@link ApiKeyRepository} domain port.
 *
 * <p>Delegates persistence to Spring Data JPA and maps between the aggregate
 * and its JPA entity representation.
 */
@Repository
public class ApiKeyRepositoryImpl implements ApiKeyRepository {

    private final JpaApiKeyRepository jpaApiKeyRepository;
    private final ApiKeyEntityMapper apiKeyEntityMapper;

    public ApiKeyRepositoryImpl(JpaApiKeyRepository jpaApiKeyRepository,
                                ApiKeyEntityMapper apiKeyEntityMapper) {
        this.jpaApiKeyRepository = Objects.requireNonNull(
                jpaApiKeyRepository, "jpaApiKeyRepository must not be null");
        this.apiKeyEntityMapper = Objects.requireNonNull(
                apiKeyEntityMapper, "apiKeyEntityMapper must not be null");
    }

    @Override
    @Transactional(readOnly = true)
    public Optional<ApiKey> findByPrefix(ApiKeyPrefix prefix) {
        Objects.requireNonNull(prefix, "prefix must not be null");
        return jpaApiKeyRepository.findByPrefix(prefix.value())
                .map(apiKeyEntityMapper::toDomain);
    }

    @Override
    @Transactional(readOnly = true)
    public List<ApiKey> findByUserId(UserId userId) {
        Objects.requireNonNull(userId, "userId must not be null");
        return jpaApiKeyRepository.findByUserId(userId.value()).stream()
                .map(apiKeyEntityMapper::toDomain)
                .toList();
    }

    @Override
    @Transactional
    public ApiKey save(ApiKey apiKey) {
        Objects.requireNonNull(apiKey, "apiKey must not be null");
        ApiKeyJpaEntity entity = apiKeyEntityMapper.toEntity(apiKey);
        ApiKeyJpaEntity persisted = jpaApiKeyRepository.save(entity);
        return apiKeyEntityMapper.toDomain(persisted);
    }
}
