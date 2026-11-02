package com.platform.auth.authentication.infrastructure;

import com.platform.auth.authentication.domain.PasswordResetToken;
import com.platform.auth.authentication.domain.PasswordResetTokenRepository;
import com.platform.auth.authentication.domain.ResetTokenId;
import com.platform.auth.user.domain.UserId;
import org.springframework.stereotype.Repository;

import java.time.Instant;
import java.util.Objects;
import java.util.Optional;

/**
 * Infrastructure adapter realizing the {@link PasswordResetTokenRepository}
 * domain port.
 *
 * <p>Delegates to Spring Data JPA and maps between the aggregate and the JPA
 * entity. The conditional UPDATEs guarantee that exactly one concurrent
 * confirmation succeeds and that at most one live token exists per user.</p>
 */
@Repository
public class PasswordResetTokenRepositoryImpl implements PasswordResetTokenRepository {

    private final JpaPasswordResetTokenRepository jpaPasswordResetTokenRepository;
    private final PasswordResetTokenEntityMapper passwordResetTokenEntityMapper;

    public PasswordResetTokenRepositoryImpl(
            JpaPasswordResetTokenRepository jpaPasswordResetTokenRepository,
            PasswordResetTokenEntityMapper passwordResetTokenEntityMapper) {
        this.jpaPasswordResetTokenRepository = Objects.requireNonNull(
                jpaPasswordResetTokenRepository, "jpaPasswordResetTokenRepository must not be null");
        this.passwordResetTokenEntityMapper = Objects.requireNonNull(
                passwordResetTokenEntityMapper, "passwordResetTokenEntityMapper must not be null");
    }

    @Override
    public PasswordResetToken save(PasswordResetToken token) {
        Objects.requireNonNull(token, "token must not be null");
        PasswordResetTokenJpaEntity entity = passwordResetTokenEntityMapper.toEntity(token);
        PasswordResetTokenJpaEntity saved = jpaPasswordResetTokenRepository.saveAndFlush(entity);
        return passwordResetTokenEntityMapper.toDomain(saved);
    }

    @Override
    public Optional<PasswordResetToken> findByTokenHash(String tokenHash) {
        Objects.requireNonNull(tokenHash, "tokenHash must not be null");
        return jpaPasswordResetTokenRepository.findByTokenHash(tokenHash)
                .map(passwordResetTokenEntityMapper::toDomain);
    }

    @Override
    public int invalidateUnconsumedForUser(UserId userId, Instant at) {
        Objects.requireNonNull(userId, "userId must not be null");
        Objects.requireNonNull(at, "at must not be null");
        return jpaPasswordResetTokenRepository.invalidateUnconsumedByUserId(userId.value());
    }

    @Override
    public int consume(ResetTokenId id, Instant at) {
        Objects.requireNonNull(id, "id must not be null");
        Objects.requireNonNull(at, "at must not be null");
        return jpaPasswordResetTokenRepository.consume(id.value());
    }
}
