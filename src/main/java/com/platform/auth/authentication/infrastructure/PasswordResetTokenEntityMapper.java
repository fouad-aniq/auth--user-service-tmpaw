package com.platform.auth.authentication.infrastructure;

import com.platform.auth.authentication.domain.PasswordResetToken;
import com.platform.auth.authentication.domain.ResetTokenId;
import com.platform.auth.user.domain.UserId;
import org.mapstruct.Mapper;
import org.mapstruct.Mapping;

/**
 * MapStruct mapper between the {@link PasswordResetToken} aggregate and the
 * {@link PasswordResetTokenJpaEntity} persistence model.
 *
 * <p>The aggregate has no setters and is reconstituted through its factory, so
 * the entity-to-aggregate direction is implemented as a default method. The
 * aggregate-to-entity direction uses explicit expression mappings to unwrap the
 * value objects.</p>
 */
@Mapper(componentModel = "spring")
public interface PasswordResetTokenEntityMapper {

    @Mapping(target = "id", expression = "java(token.id().value())")
    @Mapping(target = "userId", expression = "java(token.userId().value())")
    @Mapping(target = "tokenHash", expression = "java(token.tokenHash())")
    @Mapping(target = "expiresAt", expression = "java(token.expiresAt())")
    @Mapping(target = "consumed", expression = "java(token.consumed())")
    PasswordResetTokenJpaEntity toEntity(PasswordResetToken token);

    default PasswordResetToken toDomain(PasswordResetTokenJpaEntity entity) {
        if (entity == null) {
            return null;
        }
        return PasswordResetToken.reconstitute(
                ResetTokenId.of(entity.getId()),
                UserId.of(entity.getUserId()),
                entity.getTokenHash(),
                entity.getExpiresAt(),
                entity.isConsumed());
    }
}
