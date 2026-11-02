package com.platform.auth.user.infrastructure;

import com.platform.auth.user.domain.Email;
import com.platform.auth.user.domain.User;
import com.platform.auth.user.domain.UserId;
import org.mapstruct.Mapper;
import org.mapstruct.Mapping;

import java.util.HashSet;

/**
 * MapStruct mapper between the {@link User} aggregate and the
 * {@link UserJpaEntity} persistence model.
 *
 * <p>The aggregate has no setters and is reconstituted through its factory, so
 * the entity-to-aggregate direction is implemented as a default method. The
 * aggregate-to-entity direction uses explicit expression mappings to unwrap the
 * value objects.</p>
 */
@Mapper(componentModel = "spring")
public interface UserEntityMapper {

    @Mapping(target = "id", expression = "java(user.id().value())")
    @Mapping(target = "email", expression = "java(user.email().value())")
    @Mapping(target = "displayName", expression = "java(user.displayName())")
    @Mapping(target = "status", expression = "java(user.status())")
    @Mapping(target = "tier", expression = "java(user.tier())")
    @Mapping(target = "roles", expression = "java(new java.util.HashSet<>(user.roles()))")
    @Mapping(target = "failedLoginAttempts", expression = "java(user.failedLoginAttempts())")
    @Mapping(target = "lockedUntil", expression = "java(user.lockedUntil())")
    @Mapping(target = "createdAt", expression = "java(user.createdAt())")
    @Mapping(target = "lastLoginAt", expression = "java(user.lastLoginAt())")
    @Mapping(target = "changedBy", expression = "java(user.changedBy())")
    @Mapping(target = "changedAt", expression = "java(user.changedAt())")
    @Mapping(target = "version", expression = "java(user.version())")
    UserJpaEntity toEntity(User user);

    default User toDomain(UserJpaEntity entity) {
        if (entity == null) {
            return null;
        }
        return User.reconstitute(
                UserId.of(entity.getId()),
                Email.normalized(entity.getEmail()),
                entity.getDisplayName(),
                entity.getStatus(),
                entity.getTier(),
                entity.getRoles() == null ? new HashSet<>() : new HashSet<>(entity.getRoles()),
                entity.getFailedLoginAttempts(),
                entity.getLockedUntil(),
                entity.getCreatedAt(),
                entity.getLastLoginAt(),
                entity.getChangedBy(),
                entity.getChangedAt(),
                entity.getVersion());
    }
}
