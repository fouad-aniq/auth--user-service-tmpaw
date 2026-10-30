package com.platform.auth.token.application;

import com.platform.auth.authentication.domain.RefreshToken;
import com.platform.auth.authentication.domain.RefreshTokenHasher;
import com.platform.auth.authentication.domain.RefreshTokenRepository;
import com.platform.auth.authentication.domain.TokenFamilyId;
import com.platform.auth.config.TokenProperties;
import com.platform.auth.observability.AuthMetrics;
import com.platform.auth.user.domain.UserId;
import org.springframework.stereotype.Service;

import java.security.SecureRandom;
import java.time.Clock;
import java.time.Instant;
import java.util.Base64;
import java.util.Objects;

/**
 * Use case that mints an opaque refresh token. Generates random token material,
 * persists only its hash with a new token family, and returns the plaintext
 * exactly once to the caller. Rotation and revocation are deferred to the
 * token-lifecycle ticket.
 */
@Service
public class IssueRefreshToken {

    private static final int TOKEN_BYTES = 32;

    private final RefreshTokenRepository refreshTokenRepository;
    private final RefreshTokenHasher refreshTokenHasher;
    private final SecureRandom secureRandom;
    private final Clock clock;
    private final TokenProperties tokenProperties;
    private final AuthMetrics authMetrics;

    public IssueRefreshToken(RefreshTokenRepository refreshTokenRepository,
                             RefreshTokenHasher refreshTokenHasher,
                             SecureRandom secureRandom,
                             Clock clock,
                             TokenProperties tokenProperties,
                             AuthMetrics authMetrics) {
        this.refreshTokenRepository = Objects.requireNonNull(refreshTokenRepository, "refreshTokenRepository must not be null");
        this.refreshTokenHasher = Objects.requireNonNull(refreshTokenHasher, "refreshTokenHasher must not be null");
        this.secureRandom = Objects.requireNonNull(secureRandom, "secureRandom must not be null");
        this.clock = Objects.requireNonNull(clock, "clock must not be null");
        this.tokenProperties = Objects.requireNonNull(tokenProperties, "tokenProperties must not be null");
        this.authMetrics = Objects.requireNonNull(authMetrics, "authMetrics must not be null");
    }

    /**
     * Issues a new opaque refresh token for the given user.
     *
     * @param userId the owner user
     * @return the plaintext token (returned once) plus its expiry
     */
    public IssuedRefreshToken issue(UserId userId) {
        byte[] randomBytes = new byte[TOKEN_BYTES];
        secureRandom.nextBytes(randomBytes);
        String plaintext = Base64.getUrlEncoder().withoutPadding().encodeToString(randomBytes);

        String tokenHash = refreshTokenHasher.hash(plaintext);
        Instant issuedAt = clock.instant();
        Instant expiresAt = issuedAt.plus(tokenProperties.getRefreshTokenTtl());
        TokenFamilyId familyId = TokenFamilyId.generate();

        RefreshToken refreshToken = RefreshToken.issue(userId, tokenHash, familyId, issuedAt, expiresAt);
        refreshTokenRepository.save(refreshToken);

        authMetrics.recordRefreshTokenIssued();
        return new IssuedRefreshToken(plaintext, expiresAt);
    }
}
