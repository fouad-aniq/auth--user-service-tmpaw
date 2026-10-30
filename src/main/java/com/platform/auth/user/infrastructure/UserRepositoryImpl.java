package com.platform.auth.user.infrastructure;

import com.platform.auth.user.domain.Email;
import com.platform.auth.user.domain.User;
import com.platform.auth.user.domain.UserId;
import com.platform.auth.user.domain.UserRepository;
import org.springframework.stereotype.Repository;

import java.util.Objects;
import java.util.Optional;

/**
 * Infrastructure adapter realizing the {@link UserRepository} domain port.
 *
 * <p>Delegates to Spring Data JPA and maps between the aggregate and the JPA
 * entity. Optimistic-lock conflicts surface as
 * {@link org.springframework.dao.OptimisticLockingFailureException} from the
 * underlying JPA provider.</p>
 */
@Repository
public class UserRepositoryImpl implements UserRepository {

    private final JpaUserRepository jpaUserRepository;
    private final UserEntityMapper userEntityMapper;

    public UserRepositoryImpl(JpaUserRepository jpaUserRepository,
                              UserEntityMapper userEntityMapper) {
        this.jpaUserRepository = Objects.requireNonNull(jpaUserRepository, "jpaUserRepository must not be null");
        this.userEntityMapper = Objects.requireNonNull(userEntityMapper, "userEntityMapper must not be null");
    }

    @Override
    public Optional<User> findByEmail(Email email) {
        Objects.requireNonNull(email, "email must not be null");
        return jpaUserRepository.findByEmail(email.value())
                .map(userEntityMapper::toDomain);
    }

    @Override
    public Optional<User> findById(UserId id) {
        Objects.requireNonNull(id, "id must not be null");
        return jpaUserRepository.findById(id.value())
                .map(userEntityMapper::toDomain);
    }

    @Override
    public User save(User user) {
        Objects.requireNonNull(user, "user must not be null");
        UserJpaEntity entity = userEntityMapper.toEntity(user);
        // saveAndFlush (not save): the INSERT must execute inside the caller's
        // transaction so unique-index violations on the normalized email surface
        // at this call site — where RegisterUser translates them into the
        // non-enumerating EmailAlreadyRegisteredException — instead of at
        // commit time, after the use case can no longer react.
        UserJpaEntity saved = jpaUserRepository.saveAndFlush(entity);
        return userEntityMapper.toDomain(saved);
    }
}
