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
 * persists only its hash, and returns the plaintext exactly once to the caller.
 *
 * <p>{@link #issue(UserId)} starts a NEW session family per login;
 * {@link #rotate(UserId, TokenFamilyId)} issues the successor token in the SAME
 * family (rotation chain). The calling use case marks the predecessor used.</p>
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
     * Issues a new opaque refresh token for the given user, starting a NEW
     * session family.
     *
     * @param userId the owner user
     * @return the plaintext token (returned once) plus its persisted identity
     */
    public IssuedRefreshToken issue(UserId userId) {
        return issueInternal(userId, TokenFamilyId.generate());
    }

    /**
     * Issues the successor refresh token in the SAME session family (rotation
     * chain). The plaintext is returned exactly once; the calling use case
     * marks the predecessor used.
     *
     * @param userId   the owner user
     * @param familyId the session family to continue
     * @return the plaintext token (returned once) plus its persisted identity
     */
    public IssuedRefreshToken rotate(UserId userId, TokenFamilyId familyId) {
        Objects.requireNonNull(familyId, "familyId must not be null");
        return issueInternal(userId, familyId);
    }

    private IssuedRefreshToken issueInternal(UserId userId, TokenFamilyId familyId) {
        byte[] randomBytes = new byte[TOKEN_BYTES];
        secureRandom.nextBytes(randomBytes);
        String plaintext = Base64.getUrlEncoder().withoutPadding().encodeToString(randomBytes);

        String tokenHash = refreshTokenHasher.hash(plaintext);
        Instant issuedAt = clock.instant();
        Instant expiresAt = issuedAt.plus(tokenProperties.getRefreshTokenTtl());

        RefreshToken refreshToken = RefreshToken.issue(userId, tokenHash, familyId, issuedAt, expiresAt);
        RefreshToken saved = refreshTokenRepository.save(refreshToken);

        authMetrics.recordRefreshTokenIssued();
        return IssuedRefreshToken.of(saved.id(), plaintext, tokenHash, familyId, expiresAt);
    }
}
