package com.platform.auth.token.infrastructure;

import com.platform.auth.authentication.domain.TokenFamilyId;
import com.platform.auth.common.security.RevocationChecker;
import com.platform.auth.common.security.RevocationStoreUnavailableException;
import com.platform.auth.observability.AuthMetrics;
import com.platform.auth.token.domain.RevocationStore;
import com.platform.auth.token.domain.TokenId;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.dao.DataAccessException;
import org.springframework.data.redis.core.StringRedisTemplate;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Objects;
import java.util.Set;

/**
 * Redis-backed adapter realizing both the token module's {@link RevocationStore}
 * port and the common/security {@link RevocationChecker} extension point.
 *
 * <p>Keys:</p>
 * <ul>
 *   <li>{@code jwt:blacklist:{jti}} - revoked access tokens; TTL = remaining lifetime</li>
 *   <li>{@code session:revoked:{userId}} - user-level revocation marker; bounded TTL</li>
 *   <li>{@code refresh:state:{tokenHash}} - used/revoked status for replay detection</li>
 *   <li>{@code session:family:{familyId}:jtis} - set of jtis issued within a family</li>
 * </ul>
 *
 * <p>All writes are idempotent. On Redis unavailability (connection failure,
 * timeout, or pool exhaustion) the adapter records the degradation metric and
 * throws {@link RevocationStoreUnavailableException} so revocation-sensitive
 * callers fail closed.</p>
 */
public class RedisRevocationStore implements RevocationStore, RevocationChecker {

    private static final Logger log = LoggerFactory.getLogger(RedisRevocationStore.class);

    private static final String BLACKLIST_PREFIX = "jwt:blacklist:";
    private static final String SESSION_REVOKED_PREFIX = "session:revoked:";
    private static final String REFRESH_STATE_PREFIX = "refresh:state:";
    private static final String FAMILY_JTIS_PREFIX = "session:family:";
    private static final String FAMILY_JTIS_SUFFIX = ":jtis";
    private static final String STATE_USED = "used";
    private static final String STATE_REVOKED = "revoked";
    private static final Duration MAX_ACCESS_TOKEN_LIFETIME = Duration.ofMinutes(15);

    private final StringRedisTemplate redisTemplate;
    private final Clock clock;
    private final AuthMetrics authMetrics;

    public RedisRevocationStore(StringRedisTemplate redisTemplate, Clock clock, AuthMetrics authMetrics) {
        this.redisTemplate = Objects.requireNonNull(redisTemplate, "redisTemplate must not be null");
        this.clock = Objects.requireNonNull(clock, "clock must not be null");
        this.authMetrics = Objects.requireNonNull(authMetrics, "authMetrics must not be null");
    }

    @Override
    public void blacklist(TokenId jti, Duration remainingLifetime) {
        if (remainingLifetime == null || remainingLifetime.isNegative() || remainingLifetime.isZero()) {
            return;
        }
        try {
            redisTemplate.opsForValue().set(BLACKLIST_PREFIX + jti.value(), "1", remainingLifetime);
        } catch (DataAccessException ex) {
            failClosed(ex);
        }
    }

    @Override
    public boolean isBlacklisted(String jti) {
        if (jti == null || jti.isBlank()) {
            return false;
        }
        try {
            Boolean exists = redisTemplate.hasKey(BLACKLIST_PREFIX + jti);
            return Boolean.TRUE.equals(exists);
        } catch (DataAccessException ex) {
            failClosed(ex);
            return false;
        }
    }

    @Override
    public boolean isRevoked(String jti) {
        return isBlacklisted(jti);
    }

    @Override
    public void recordIssuedAccessToken(TokenId jti, TokenFamilyId familyId, Duration ttl) {
        if (ttl == null || ttl.isNegative() || ttl.isZero()) {
            return;
        }
        try {
            String familyKey = FAMILY_JTIS_PREFIX + familyId.value() + FAMILY_JTIS_SUFFIX;
            redisTemplate.opsForSet().add(familyKey, jti.value().toString());
            redisTemplate.expire(familyKey, ttl);
        } catch (DataAccessException ex) {
            failClosed(ex);
        }
    }

    @Override
    public void revokeSessionFamily(TokenFamilyId familyId) {
        try {
            String familyKey = FAMILY_JTIS_PREFIX + familyId.value() + FAMILY_JTIS_SUFFIX;
            Set<String> jtis = redisTemplate.opsForSet().members(familyKey);
            if (jtis != null) {
                for (String jti : jtis) {
                    redisTemplate.opsForValue().set(BLACKLIST_PREFIX + jti, "1", MAX_ACCESS_TOKEN_LIFETIME);
                }
            }
            redisTemplate.delete(familyKey);
        } catch (DataAccessException ex) {
            failClosed(ex);
        }
    }

    @Override
    public void markUserSessionsRevoked(String userId, Duration markerTtl) {
        if (userId == null || userId.isBlank()) {
            return;
        }
        try {
            redisTemplate.opsForValue().set(
                    SESSION_REVOKED_PREFIX + userId,
                    String.valueOf(clock.instant().toEpochMilli()),
                    markerTtl);
        } catch (DataAccessException ex) {
            failClosed(ex);
        }
    }

    @Override
    public boolean isSessionRevoked(String userId, Instant tokenIssuedAt) {
        if (userId == null || userId.isBlank() || tokenIssuedAt == null) {
            return false;
        }
        try {
            String raw = redisTemplate.opsForValue().get(SESSION_REVOKED_PREFIX + userId);
            if (raw == null) {
                return false;
            }
            long markerMillis;
            try {
                markerMillis = Long.parseLong(raw);
            } catch (NumberFormatException ex) {
                // The marker exists but its value is unreadable: fail closed,
                // the bounded TTL restores normal behaviour within minutes.
                return true;
            }
            Instant marker = Instant.ofEpochMilli(markerMillis);
            return tokenIssuedAt.isBefore(marker);
        } catch (DataAccessException ex) {
            failClosed(ex);
            return false;
        }
    }

    @Override
    public void markRefreshTokenUsed(String tokenHash, Duration ttl) {
        writeRefreshState(tokenHash, STATE_USED, ttl);
    }

    @Override
    public void markRefreshTokenRevoked(String tokenHash, Duration ttl) {
        writeRefreshState(tokenHash, STATE_REVOKED, ttl);
    }

    @Override
    public boolean isRefreshTokenBlocked(String tokenHash) {
        if (tokenHash == null || tokenHash.isBlank()) {
            return false;
        }
        try {
            Boolean exists = redisTemplate.hasKey(REFRESH_STATE_PREFIX + tokenHash);
            return Boolean.TRUE.equals(exists);
        } catch (DataAccessException ex) {
            failClosed(ex);
            return false;
        }
    }

    private void writeRefreshState(String tokenHash, String state, Duration ttl) {
        if (tokenHash == null || tokenHash.isBlank() || ttl == null
                || ttl.isNegative() || ttl.isZero()) {
            return;
        }
        try {
            redisTemplate.opsForValue().set(REFRESH_STATE_PREFIX + tokenHash, state, ttl);
        } catch (DataAccessException ex) {
            failClosed(ex);
        }
    }

    private void failClosed(DataAccessException ex) {
        authMetrics.recordRevocationStoreDegradation();
        log.warn("Revocation store unavailable; failing closed");
        throw new RevocationStoreUnavailableException(ex);
    }
}
