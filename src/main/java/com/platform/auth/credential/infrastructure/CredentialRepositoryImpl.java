package com.platform.auth.credential.infrastructure;

import com.platform.auth.credential.domain.Credential;
import com.platform.auth.credential.domain.CredentialRepository;
import com.platform.auth.user.domain.UserId;
import org.springframework.stereotype.Repository;

import java.util.Objects;
import java.util.Optional;

/**
 * Infrastructure adapter realizing the {@link CredentialRepository} domain port.
 *
 * <p>Delegates to Spring Data JPA over {@code auth_schema.credentials} and uses
 * the {@link CredentialEntityMapper} to translate between the domain entity and
 * the JPA entity. Participates in the caller's application-layer transaction so
 * that the User aggregate and its Credential persist atomically.
 */
@Repository
public class CredentialRepositoryImpl implements CredentialRepository {

    private final JpaCredentialRepository jpaCredentialRepository;
    private final CredentialEntityMapper credentialEntityMapper;

    public CredentialRepositoryImpl(JpaCredentialRepository jpaCredentialRepository,
                                    CredentialEntityMapper credentialEntityMapper) {
        this.jpaCredentialRepository = Objects.requireNonNull(jpaCredentialRepository,
                "jpaCredentialRepository must not be null");
        this.credentialEntityMapper = Objects.requireNonNull(credentialEntityMapper,
                "credentialEntityMapper must not be null");
    }

    @Override
    public Credential save(Credential credential) {
        Objects.requireNonNull(credential, "credential must not be null");
        CredentialJpaEntity entity = credentialEntityMapper.toEntity(credential);
        CredentialJpaEntity saved = jpaCredentialRepository.save(entity);
        return credentialEntityMapper.toDomain(saved);
    }

    @Override
    public Optional<Credential> findByUserId(UserId userId) {
        Objects.requireNonNull(userId, "userId must not be null");
        return jpaCredentialRepository.findByUserId(userId.value())
                .map(credentialEntityMapper::toDomain);
    }
}
