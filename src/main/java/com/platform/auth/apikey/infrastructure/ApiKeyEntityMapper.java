package com.platform.auth.apikey.infrastructure;

import com.platform.auth.apikey.domain.ApiKey;
import com.platform.auth.apikey.domain.ApiKeyHash;
import com.platform.auth.apikey.domain.ApiKeyId;
import com.platform.auth.apikey.domain.ApiKeyPrefix;
import com.platform.auth.user.domain.UserId;
import org.mapstruct.Mapper;

import java.util.UUID;

/**
 * MapStruct mapper between the ApiKey aggregate and its JPA entity.
 *
 * <p>Value objects are unwrapped to their primitive columns on the way to
 * persistence and wrapped back on the way to the domain.
 */
@Mapper(componentModel = "spring")
public interface ApiKeyEntityMapper {

    ApiKeyJpaEntity toEntity(ApiKey apiKey);

    default ApiKey toDomain(ApiKeyJpaEntity entity) {
        if (entity == null) {
            return null;
        }
        return ApiKey.reconstitute(
                ApiKeyId.of(entity.getId()),
                UserId.of(entity.getUserId()),
                toPrefix(entity.getPrefix()),
                toKeyHash(entity.getKeyHash()),
                entity.getStatus(),
                entity.getCreatedAt(),
                entity.getExpiresAt());
    }

    default ApiKeyPrefix toPrefix(String value) {
        return value == null ? null : ApiKeyPrefix.fromString(value);
    }

    default ApiKeyHash toKeyHash(String value) {
        return value == null ? null : ApiKeyHash.fromEncoded(value);
    }

    default UUID map(ApiKeyId id) {
        return id == null ? null : id.value();
    }

    default UUID map(UserId userId) {
        return userId == null ? null : userId.value();
    }

    default String map(ApiKeyPrefix prefix) {
        return prefix == null ? null : prefix.value();
    }

    default String map(ApiKeyHash hash) {
        return hash == null ? null : hash.value();
    }
}
