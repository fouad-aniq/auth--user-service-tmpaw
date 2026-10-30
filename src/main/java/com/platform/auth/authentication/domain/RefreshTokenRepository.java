package com.platform.auth.authentication.domain;

import com.platform.auth.user.domain.UserId;

import java.util.List;
import java.util.Optional;

/**
 * Domain repository port for {@link RefreshToken} persistence.
 * Implemented by the infrastructure layer; framework-free by design.
 */
public interface RefreshTokenRepository {

    /**
     * Persists the refresh token (hash only), participating in the caller's
     * transaction.
     */
    RefreshToken save(RefreshToken refreshToken);

    Optional<RefreshToken> findById(RefreshTokenId id);

    Optional<RefreshToken> findByTokenHash(String tokenHash);

    List<RefreshToken> findByUserId(UserId userId);
}
