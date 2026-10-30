package com.platform.auth.credential.infrastructure;

import com.platform.auth.credential.domain.Credential;
import com.platform.auth.credential.domain.CredentialId;
import com.platform.auth.credential.domain.HashAlgorithm;
import com.platform.auth.credential.domain.PasswordHash;
import com.platform.auth.user.domain.UserId;
import org.mapstruct.Mapper;

/**
 * Compile-time mapper between the domain {@link Credential} entity and the
 * {@link CredentialJpaEntity} persistence model.
 *
 * <p>Registered as a Spring bean via MapStruct's {@code spring} component model.
 * The domain entity is reconstructed through its {@code reconstitute} factory so
 * that invariants are preserved on load. The {@link PasswordHash} and
 * {@link UserId} value objects are unwrapped to their underlying columns.
 */
@Mapper(componentModel = "spring")
public interface CredentialEntityMapper {

    /**
     * Maps a domain credential to its JPA entity representation.
     *
     * @param credential the domain credential
     * @return the JPA entity
     */
    default CredentialJpaEntity toEntity(Credential credential) {
        if (credential == null) {
            return null;
        }
        return new CredentialJpaEntity(
                credential.id().value(),
                credential.userId().value(),
                credential.passwordHash().value(),
                credential.algorithm(),
                credential.updatedAt());
    }

    /**
     * Maps a JPA entity back to the domain credential.
     *
     * @param entity the JPA entity
     * @return the domain credential
     */
    default Credential toDomain(CredentialJpaEntity entity) {
        if (entity == null) {
            return null;
        }
        return Credential.reconstitute(
                new CredentialId(entity.getId()),
                UserId.of(entity.getUserId()),
                PasswordHash.fromHash(entity.getPasswordHash()),
                entity.getAlgorithm() != null ? entity.getAlgorithm() : HashAlgorithm.ARGON2ID,
                entity.getUpdatedAt());
    }
}
