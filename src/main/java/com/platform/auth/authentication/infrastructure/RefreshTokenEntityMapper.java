package com.platform.auth.authentication.infrastructure;

import com.platform.auth.authentication.domain.RefreshToken;
import com.platform.auth.authentication.domain.RefreshTokenId;
import com.platform.auth.authentication.domain.TokenFamilyId;
import com.platform.auth.user.domain.UserId;
import org.springframework.stereotype.Component;

/**
 * Maps between the {@link RefreshToken} aggregate and its JPA entity,
 * unwrapping the id and family value objects and preserving the rotation
 * bookkeeping (usedAt, rotatedToId, version).
 */
@Component
public class RefreshTokenEntityMapper {

    public RefreshTokenJpaEntity toEntity(RefreshToken refreshToken) {
        return new RefreshTokenJpaEntity(
                refreshToken.id().value(),
                refreshToken.userId().value(),
                refreshToken.tokenHash(),
                refreshToken.familyId().value(),
                refreshToken.issuedAt(),
                refreshToken.expiresAt(),
                refreshToken.revoked(),
                refreshToken.usedAt(),
                refreshToken.rotatedToId() == null ? null : refreshToken.rotatedToId().value(),
                refreshToken.version());
    }

    public RefreshToken toDomain(RefreshTokenJpaEntity entity) {
        return RefreshToken.reconstitute(
                RefreshTokenId.of(entity.getId()),
                UserId.of(entity.getUserId()),
                entity.getTokenHash(),
                TokenFamilyId.fromString(entity.getFamilyId().toString()),
                entity.getIssuedAt(),
                entity.getExpiresAt(),
                entity.isRevoked(),
                entity.getUsedAt(),
                entity.getRotatedToId() == null ? null : RefreshTokenId.of(entity.getRotatedToId()),
                entity.getVersion());
    }
}
