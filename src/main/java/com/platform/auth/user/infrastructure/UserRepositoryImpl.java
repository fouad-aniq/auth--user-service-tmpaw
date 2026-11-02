package com.platform.auth.user.infrastructure;

import com.platform.auth.user.domain.Email;
import com.platform.auth.user.domain.User;
import com.platform.auth.user.domain.UserId;
import com.platform.auth.user.domain.UserRepository;
import com.platform.auth.user.domain.UserSearchQuery;
import com.platform.auth.user.domain.UserSearchResult;
import jakarta.persistence.criteria.Predicate;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.PageRequest;
import org.springframework.data.domain.Pageable;
import org.springframework.data.domain.Sort;
import org.springframework.data.jpa.domain.Specification;
import org.springframework.stereotype.Repository;

import java.util.ArrayList;
import java.util.List;
import java.util.Objects;
import java.util.Optional;

/**
 * Infrastructure adapter realizing the {@link UserRepository} domain port.
 *
 * <p>Delegates to Spring Data JPA and maps between the aggregate and the JPA
 * entity. Optimistic-lock conflicts surface as
 * {@link org.springframework.dao.OptimisticLockingFailureException} from the
 * underlying JPA provider.</p>
 *
 * <p>The admin search builds a JPA {@link Specification} from the domain query
 * (status, tier, role membership, case-insensitive email contains), applies the
 * whitelisted sort and capped pagination, and maps the page into the domain
 * result.</p>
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

    @Override
    public UserSearchResult search(UserSearchQuery query) {
        Objects.requireNonNull(query, "query must not be null");
        Specification<UserJpaEntity> specification = buildSpecification(query);
        Sort sort = Sort.by(
                "ASC".equals(query.sortDirection()) ? Sort.Direction.ASC : Sort.Direction.DESC,
                query.sortBy());
        Pageable pageable = PageRequest.of(query.page(), query.size(), sort);
        Page<UserJpaEntity> page = jpaUserRepository.findAll(specification, pageable);
        List<User> content = page.getContent().stream()
                .map(userEntityMapper::toDomain)
                .toList();
        return UserSearchResult.of(content, page.getNumber(), page.getSize(), page.getTotalElements());
    }

    private Specification<UserJpaEntity> buildSpecification(UserSearchQuery query) {
        return (root, criteriaQuery, criteriaBuilder) -> {
            List<Predicate> predicates = new ArrayList<>();
            if (query.status() != null) {
                predicates.add(criteriaBuilder.equal(root.get("status"), query.status()));
            }
            if (query.tier() != null) {
                predicates.add(criteriaBuilder.equal(root.get("tier"), query.tier()));
            }
            if (query.role() != null) {
                predicates.add(criteriaBuilder.isMember(query.role(), root.get("roles")));
            }
            if (query.emailContains() != null) {
                String pattern = "%" + query.emailContains().toLowerCase(java.util.Locale.ROOT) + "%";
                predicates.add(criteriaBuilder.like(criteriaBuilder.lower(root.get("email")), pattern));
            }
            return criteriaBuilder.and(predicates.toArray(new Predicate[0]));
        };
    }
}
