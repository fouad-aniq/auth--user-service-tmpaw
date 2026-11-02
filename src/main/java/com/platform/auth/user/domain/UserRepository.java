package com.platform.auth.user.domain;

import java.util.Optional;

/**
 * Domain repository port for the {@link User} aggregate.
 *
 * <p>Implemented by the infrastructure layer. The interface is deliberately
 * framework-free so the domain and application layers never depend on JPA.</p>
 */
public interface UserRepository {

    Optional<User> findByEmail(Email email);

    Optional<User> findById(UserId id);

    /**
     * Persists the aggregate and returns the saved instance with the updated
     * optimistic-lock version.
     *
     * @throws org.springframework.dao.OptimisticLockingFailureException when a
     *         concurrent modification is detected
     */
    User save(User user);

    /**
     * Paginated, sortable, filterable account listing for the admin surface.
     *
     * @param query the search query (whitelisted sort, capped pagination)
     * @return the paginated result
     */
    UserSearchResult search(UserSearchQuery query);
}
