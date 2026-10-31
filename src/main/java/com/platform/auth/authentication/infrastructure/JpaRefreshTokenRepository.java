package com.platform.auth.authentication.infrastructure;

import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

/**
 * Spring Data JPA repository over {@code auth_schema.refresh_tokens}.
 *
 * <p>Bulk revocation queries update the whole family or the whole user in a
 * single statement so replay detection and logout-all stay O(1) in round trips.
 * {@link #markUsed} is an atomic version-checked UPDATE: exactly one
 * concurrent rotation wins; the loser gets a zero row count (no exception, so
 * the caller's transaction stays usable for whole-family revocation).</p>
 */
public interface JpaRefreshTokenRepository extends JpaRepository<RefreshTokenJpaEntity, UUID> {

    Optional<RefreshTokenJpaEntity> findByTokenHash(String tokenHash);

    List<RefreshTokenJpaEntity> findByUserId(UUID userId);

    List<RefreshTokenJpaEntity> findByFamilyId(UUID familyId);

    /**
     * Atomically consumes the token: succeeds only when the row still carries
     * {@code expectedVersion} and is neither revoked nor already used.
     *
     * @return 1 when this request won the rotation race, 0 otherwise
     */
    @Modifying
    @Query("UPDATE RefreshTokenJpaEntity t "
            + "SET t.usedAt = :usedAt, t.rotatedToId = :successorId, t.version = t.version + 1 "
            + "WHERE t.id = :id AND t.version = :expectedVersion "
            + "AND t.revoked = false AND t.usedAt IS NULL")
    int markUsed(@Param("id") UUID id,
                 @Param("expectedVersion") long expectedVersion,
                 @Param("usedAt") Instant usedAt,
                 @Param("successorId") UUID successorId);

    @Modifying
    @Query("UPDATE RefreshTokenJpaEntity t SET t.revoked = true, t.version = t.version + 1 "
            + "WHERE t.familyId = :familyId AND t.revoked = false")
    int revokeByFamilyId(@Param("familyId") UUID familyId);

    @Modifying
    @Query("UPDATE RefreshTokenJpaEntity t SET t.revoked = true, t.version = t.version + 1 "
            + "WHERE t.userId = :userId AND t.revoked = false")
    int revokeByUserId(@Param("userId") UUID userId);
}
