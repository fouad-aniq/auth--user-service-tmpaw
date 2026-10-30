package com.platform.auth.authentication.infrastructure;

import com.platform.auth.authentication.domain.RefreshToken;
import com.platform.auth.authentication.domain.RefreshTokenId;
import com.platform.auth.authentication.domain.RefreshTokenRepository;
import com.platform.auth.user.domain.UserId;
import org.springframework.stereotype.Repository;

import java.util.List;
import java.util.Optional;

/**
 * Infrastructure adapter realizing the {@link RefreshTokenRepository} domain
 * port. Delegates to Spring Data JPA and maps between the aggregate and the
 * JPA entity.
 */
@Repository
public class RefreshTokenRepositoryImpl implements RefreshTokenRepository {

    private final JpaRefreshTokenRepository jpaRefreshTokenRepository;
    private final RefreshTokenEntityMapper refreshTokenEntityMapper;

    public RefreshTokenRepositoryImpl(JpaRefreshTokenRepository jpaRefreshTokenRepository,
                                      RefreshTokenEntityMapper refreshTokenEntityMapper) {
        this.jpaRefreshTokenRepository = jpaRefreshTokenRepository;
        this.refreshTokenEntityMapper = refreshTokenEntityMapper;
    }

    @Override
    public RefreshToken save(RefreshToken refreshToken) {
        RefreshTokenJpaEntity saved = jpaRefreshTokenRepository.save(refreshTokenEntityMapper.toEntity(refreshToken));
        return refreshTokenEntityMapper.toDomain(saved);
    }

    @Override
    public Optional<RefreshToken> findById(RefreshTokenId id) {
        return jpaRefreshTokenRepository.findById(id.value())
                .map(refreshTokenEntityMapper::toDomain);
    }

    @Override
    public Optional<RefreshToken> findByTokenHash(String tokenHash) {
        return jpaRefreshTokenRepository.findByTokenHash(tokenHash)
                .map(refreshTokenEntityMapper::toDomain);
    }

    @Override
    public List<RefreshToken> findByUserId(UserId userId) {
        return jpaRefreshTokenRepository.findByUserId(userId.value()).stream()
                .map(refreshTokenEntityMapper::toDomain)
                .toList();
    }
}
