package com.platform.auth.authentication.application;

import com.platform.auth.authentication.domain.RefreshToken;
import com.platform.auth.authentication.domain.RefreshTokenHasher;
import com.platform.auth.authentication.domain.RefreshTokenRepository;
import com.platform.auth.observability.AuthMetrics;
import com.platform.auth.token.domain.RevocationStore;
import com.platform.auth.token.domain.TokenId;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Objects;
import java.util.Optional;

/**
 * Logout use case for the current session. Blacklists the caller's access-token
 * jti for its remaining lifetime and revokes the supplied refresh token's
 * session family in PostgreSQL and Redis.
 *
 * <p>Idempotent: unknown or already-revoked refresh tokens are ignored silently
 * so the outcome never leaks whether the token was already invalid. Repeated
 * logout returns success.</p>
 */
@Service
public class RevokeSession {

    private static final Duration REFRESH_STATE_TTL = Duration.ofDays(7);

    private final RefreshTokenRepository refreshTokenRepository;
    private final RefreshTokenHasher refreshTokenHasher;
    private final RevocationStore revocationStore;
    private final Clock clock;
    private final AuthMetrics authMetrics;

    public RevokeSession(RefreshTokenRepository refreshTokenRepository,
                         RefreshTokenHasher refreshTokenHasher,
                         RevocationStore revocationStore,
                         Clock clock,
                         AuthMetrics authMetrics) {
        this.refreshTokenRepository = Objects.requireNonNull(refreshTokenRepository, "refreshTokenRepository must not be null");
        this.refreshTokenHasher = Objects.requireNonNull(refreshTokenHasher, "refreshTokenHasher must not be null");
        this.revocationStore = Objects.requireNonNull(revocationStore, "revocationStore must not be null");
        this.clock = Objects.requireNonNull(clock, "clock must not be null");
        this.authMetrics = Objects.requireNonNull(authMetrics, "authMetrics must not be null");
    }

    /**
     * Revokes the current session. Idempotent — repeated calls are harmless.
     */
    @Transactional
    public void revoke(LogoutCommand command) {
        Objects.requireNonNull(command, "command must not be null");
        Instant now = clock.instant();

        // Blacklist the access token's jti for its remaining lifetime.
        Duration remaining = Duration.between(now, command.tokenExpiresAt());
        if (!remaining.isNegative() && !remaining.isZero()) {
            revocationStore.blacklist(TokenId.fromString(command.jti()), remaining);
        }

        // Revoke the supplied refresh token's session family. Unknown or
        // already-revoked tokens are ignored silently.
        String tokenHash = refreshTokenHasher.hash(command.refreshToken());
        Optional<RefreshToken> tokenOpt = refreshTokenRepository.findByTokenHash(tokenHash);
        if (tokenOpt.isPresent()) {
            RefreshToken refreshToken = tokenOpt.get();
            refreshTokenRepository.revokeByFamilyId(refreshToken.familyId(), now);
            revocationStore.revokeSessionFamily(refreshToken.familyId());
            revocationStore.markRefreshTokenRevoked(tokenHash, REFRESH_STATE_TTL);
        }

        authMetrics.recordLogoutSuccess();
    }
}
