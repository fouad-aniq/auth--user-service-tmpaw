package com.platform.auth.authentication.infrastructure;

import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

import java.util.Optional;
import java.util.UUID;

/**
 * Spring Data JPA repository over {@link PasswordResetTokenJpaEntity}.
 *
 * <p>Delegated to by {@link PasswordResetTokenRepositoryImpl}; never used
 * directly by the application or domain layers. The conditional UPDATEs
 * ({@code consume}, {@code invalidateUnconsumedByUserId}) guarantee that
 * exactly one concurrent confirmation succeeds and that at most one live token
 * exists per user.</p>
 */
public interface JpaPasswordResetTokenRepository
        extends JpaRepository<PasswordResetTokenJpaEntity, UUID> {

    Optional<PasswordResetTokenJpaEntity> findByTokenHash(String tokenHash);

    @Modifying
    @Query("UPDATE PasswordResetTokenJpaEntity t SET t.consumed = true "
            + "WHERE t.id = :id AND t.consumed = false")
    int consume(@Param("id") UUID id);

    @Modifying
    @Query("UPDATE PasswordResetTokenJpaEntity t SET t.consumed = true "
            + "WHERE t.userId = :userId AND t.consumed = false")
    int invalidateUnconsumedByUserId(@Param("userId") UUID userId);
}
