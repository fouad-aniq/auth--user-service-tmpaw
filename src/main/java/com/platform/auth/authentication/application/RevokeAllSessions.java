package com.platform.auth.authentication.application;

import com.platform.auth.authentication.domain.RefreshTokenRepository;
import com.platform.auth.observability.AuthMetrics;
import com.platform.auth.token.domain.RevocationStore;
import com.platform.auth.user.domain.UserId;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Objects;

/**
 * Logout-all use case. Bulk-revokes every refresh token for the account in a
 * single UPDATE statement and writes the user-level
 * {@code session:revoked:{userId}} marker with TTL = max access-token lifetime
 * (15 minutes) so the validation filter rejects any access token issued before
 * that moment.
 *
 * <p>Idempotent — subsequent refreshes from any device fail until the user logs
 * in again.</p>
 */
@Service
public class RevokeAllSessions {

    private static final Duration SESSION_MARKER_TTL = Duration.ofMinutes(15);

    private final RefreshTokenRepository refreshTokenRepository;
    private final RevocationStore revocationStore;
    private final Clock clock;
    private final AuthMetrics authMetrics;

    public RevokeAllSessions(RefreshTokenRepository refreshTokenRepository,
                             RevocationStore revocationStore,
                             Clock clock,
                             AuthMetrics authMetrics) {
        this.refreshTokenRepository = Objects.requireNonNull(refreshTokenRepository, "refreshTokenRepository must not be null");
        this.revocationStore = Objects.requireNonNull(revocationStore, "revocationStore must not be null");
        this.clock = Objects.requireNonNull(clock, "clock must not be null");
        this.authMetrics = Objects.requireNonNull(authMetrics, "authMetrics must not be null");
    }

    /**
     * Revokes every session for the account. Idempotent.
     */
    @Transactional
    public void revokeAll(LogoutAllCommand command) {
        Objects.requireNonNull(command, "command must not be null");
        Instant now = clock.instant();
        UserId userId = UserId.fromString(command.callerUserId());

        // Bulk-revoke every refresh token for the account in a single UPDATE.
        refreshTokenRepository.revokeByUserId(userId, now);

        // Write the user-level marker so any access token issued before this
        // moment is treated as revoked by the validation filter.
        revocationStore.markUserSessionsRevoked(command.callerUserId(), SESSION_MARKER_TTL);

        authMetrics.recordLogoutAllSuccess();
    }
}
