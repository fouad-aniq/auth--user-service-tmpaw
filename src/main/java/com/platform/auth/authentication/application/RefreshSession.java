package com.platform.auth.authentication.application;

import com.platform.auth.authentication.domain.RefreshToken;
import com.platform.auth.authentication.domain.RefreshTokenHasher;
import com.platform.auth.authentication.domain.RefreshTokenRepository;
import com.platform.auth.observability.AuthMetrics;
import com.platform.auth.token.application.IssueAccessToken;
import com.platform.auth.token.application.IssueRefreshToken;
import com.platform.auth.token.application.IssuedRefreshToken;
import com.platform.auth.token.domain.AccessToken;
import com.platform.auth.token.domain.RevocationStore;
import com.platform.auth.user.domain.User;
import com.platform.auth.user.domain.UserId;
import com.platform.auth.user.domain.UserRepository;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.stream.Collectors;

/**
 * Refresh use case implementing single-use rotation with replay detection.
 *
 * <p>Flow: hash the presented token, load the record by hash, check the Redis
 * refresh state for replay, verify the record is active (not revoked, not
 * expired, not used), verify ownership, re-check the owning account can still
 * authenticate, then issue a fresh access token with the user's CURRENT roles
 * and tier and a successor refresh token in the SAME family. The presented
 * token is marked used under optimistic lock — the concurrent loser is treated
 * as replay and the family revoked.</p>
 *
 * <p>Replay of an already-rotated token revokes the entire session family and
 * blacklists outstanding access tokens, then returns the same generic 401 as
 * any other invalid token — replay detection is silent.</p>
 */
@Service
public class RefreshSession {

    private static final Duration REFRESH_STATE_TTL = Duration.ofDays(7);

    private final UserRepository userRepository;
    private final RefreshTokenRepository refreshTokenRepository;
    private final RefreshTokenHasher refreshTokenHasher;
    private final IssueAccessToken issueAccessToken;
    private final IssueRefreshToken issueRefreshToken;
    private final RevocationStore revocationStore;
    private final Clock clock;
    private final AuthMetrics authMetrics;

    public RefreshSession(UserRepository userRepository,
                          RefreshTokenRepository refreshTokenRepository,
                          RefreshTokenHasher refreshTokenHasher,
                          IssueAccessToken issueAccessToken,
                          IssueRefreshToken issueRefreshToken,
                          RevocationStore revocationStore,
                          Clock clock,
                          AuthMetrics authMetrics) {
        this.userRepository = Objects.requireNonNull(userRepository, "userRepository must not be null");
        this.refreshTokenRepository = Objects.requireNonNull(refreshTokenRepository, "refreshTokenRepository must not be null");
        this.refreshTokenHasher = Objects.requireNonNull(refreshTokenHasher, "refreshTokenHasher must not be null");
        this.issueAccessToken = Objects.requireNonNull(issueAccessToken, "issueAccessToken must not be null");
        this.issueRefreshToken = Objects.requireNonNull(issueRefreshToken, "issueRefreshToken must not be null");
        this.revocationStore = Objects.requireNonNull(revocationStore, "revocationStore must not be null");
        this.clock = Objects.requireNonNull(clock, "clock must not be null");
        this.authMetrics = Objects.requireNonNull(authMetrics, "authMetrics must not be null");
    }

    /**
     * Rotates the presented refresh token into a new token pair.
     *
     * @param command the presented refresh token and the authenticated caller id
     * @return the rotated token pair plus current principal metadata
     * @throws InvalidRefreshTokenException for every failure condition, without
     *         disclosing which condition applied
     */
    @Transactional(noRollbackFor = InvalidRefreshTokenException.class)
    public RefreshSessionResult refresh(RefreshSessionCommand command) {
        Objects.requireNonNull(command, "command must not be null");
        Instant now = clock.instant();

        String tokenHash = refreshTokenHasher.hash(command.refreshToken());

        // Replay detection via Redis refresh state: a rotated token can never be
        // replayed. If the state is already used/revoked, treat as replay.
        if (revocationStore.isRefreshTokenBlocked(tokenHash)) {
            handleReplay(tokenHash);
            throw new InvalidRefreshTokenException();
        }

        Optional<RefreshToken> tokenOpt = refreshTokenRepository.findByTokenHash(tokenHash);
        if (tokenOpt.isEmpty()) {
            authMetrics.recordRefreshRevoked();
            throw new InvalidRefreshTokenException();
        }
        RefreshToken refreshToken = tokenOpt.get();

        // Ownership: the caller must own the presented refresh token.
        if (!refreshToken.userId().value().toString().equals(command.callerUserId())) {
            authMetrics.recordRefreshRevoked();
            throw new InvalidRefreshTokenException();
        }

        // Already used (rotated) -> replay path.
        if (refreshToken.isUsed()) {
            handleReplay(tokenHash);
            throw new InvalidRefreshTokenException();
        }

        if (refreshToken.revoked()) {
            authMetrics.recordRefreshRevoked();
            throw new InvalidRefreshTokenException();
        }

        if (!now.isBefore(refreshToken.expiresAt())) {
            authMetrics.recordRefreshExpired();
            throw new InvalidRefreshTokenException();
        }

        // Re-check the owning account on every refresh.
        Optional<User> userOpt = userRepository.findById(refreshToken.userId());
        if (userOpt.isEmpty()) {
            authMetrics.recordRefreshRevoked();
            throw new InvalidRefreshTokenException();
        }
        User user = userOpt.get();
        if (!user.canAuthenticate(now)) {
            authMetrics.recordRefreshRevoked();
            throw new InvalidRefreshTokenException();
        }

        // Issue the successor refresh token in the SAME family.
        IssuedRefreshToken successor = issueRefreshToken.rotate(user.id(), refreshToken.familyId());

        // Consume the presented token under optimistic lock: exactly one
        // concurrent rotation (or a racing logout) can win. The atomic
        // version-checked UPDATE returns 0 for the loser, which is treated as
        // replay. No exception crosses an inner transactional boundary, so
        // the family revocation below still commits.
        refreshToken.markUsed(now, successor.id());
        int rotated = refreshTokenRepository.markUsed(
                refreshToken.id(), refreshToken.version(), now, successor.id());
        if (rotated == 0) {
            handleReplay(tokenHash);
            throw new InvalidRefreshTokenException();
        }

        // Record the presented token as used in Redis so it can never be replayed.
        revocationStore.markRefreshTokenUsed(tokenHash, REFRESH_STATE_TTL);

        // Issue a fresh access token with the user's CURRENT roles and tier,
        // recorded against the session family for whole-family blacklisting.
        List<String> roles = user.roles().stream().map(Enum::name).toList();
        String tier = user.tier().name();
        AccessToken accessToken = issueAccessToken.issue(
                user.id().value().toString(), roles, tier, refreshToken.familyId());

        authMetrics.recordRefreshSuccess();

        Set<String> roleSet = user.roles().stream()
                .map(Enum::name)
                .collect(Collectors.toUnmodifiableSet());
        return new RefreshSessionResult(
                user.id().value().toString(),
                roleSet,
                tier,
                accessToken.value(),
                successor.plaintext(),
                accessToken.expiresAt(),
                successor.expiresAt());
    }

    /**
     * Silent replay handling: revoke the entire session family in PostgreSQL and
     * Redis, blacklisting outstanding access tokens. The caller then returns the
     * same generic 401 as any other invalid token.
     */
    private void handleReplay(String tokenHash) {
        authMetrics.recordRefreshReplayed();
        Optional<RefreshToken> tokenOpt = refreshTokenRepository.findByTokenHash(tokenHash);
        if (tokenOpt.isEmpty()) {
            return;
        }
        RefreshToken refreshToken = tokenOpt.get();
        Instant now = clock.instant();
        refreshTokenRepository.revokeByFamilyId(refreshToken.familyId(), now);
        revocationStore.revokeSessionFamily(refreshToken.familyId());
        revocationStore.markRefreshTokenRevoked(tokenHash, REFRESH_STATE_TTL);
    }
}
