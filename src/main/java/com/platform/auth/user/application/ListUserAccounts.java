package com.platform.auth.user.application;

import com.platform.auth.observability.AuthMetrics;
import com.platform.auth.role.domain.RoleName;
import com.platform.auth.user.domain.AccountStatus;
import com.platform.auth.user.domain.UserRepository;
import com.platform.auth.user.domain.UserSearchQuery;
import com.platform.auth.user.domain.UserSearchResult;
import com.platform.auth.user.domain.UserTier;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.List;
import java.util.Objects;

/**
 * Admin account listing use case.
 *
 * <p>Translates the application criteria into the domain search query
 * (whitelisted sort, capped size), executes the paginated, filterable search
 * through the user module's domain repository port, and maps the domain page of
 * aggregates into the application-layer page of safe summaries. Emits the
 * admin-read counter.</p>
 */
@Service
public class ListUserAccounts {

    private final UserRepository userRepository;
    private final AuthMetrics authMetrics;

    public ListUserAccounts(UserRepository userRepository, AuthMetrics authMetrics) {
        this.userRepository = Objects.requireNonNull(userRepository, "userRepository must not be null");
        this.authMetrics = Objects.requireNonNull(authMetrics, "authMetrics must not be null");
    }

    @Transactional(readOnly = true)
    public UserAccountPage execute(UserAccountSearchCriteria criteria) {
        Objects.requireNonNull(criteria, "criteria must not be null");

        UserSearchQuery query = UserSearchQuery.of(
                criteria.page(),
                criteria.size(),
                criteria.sort(),
                "DESC",
                parseStatus(criteria.status()),
                parseTier(criteria.tier()),
                parseRole(criteria.role()),
                criteria.email());

        UserSearchResult result = userRepository.search(query);

        List<UserAccountSummary> content = result.content().stream()
                .map(UserAccountSummary::from)
                .toList();

        authMetrics.recordAdminRead();
        return UserAccountPage.of(content, result.page(), result.size(), result.totalElements());
    }

    private AccountStatus parseStatus(String raw) {
        if (raw == null || raw.isBlank()) {
            return null;
        }
        try {
            return AccountStatus.valueOf(raw.trim().toUpperCase(java.util.Locale.ROOT));
        } catch (IllegalArgumentException ex) {
            return null;
        }
    }

    private UserTier parseTier(String raw) {
        if (raw == null || raw.isBlank()) {
            return null;
        }
        try {
            return UserTier.valueOf(raw.trim().toUpperCase(java.util.Locale.ROOT));
        } catch (IllegalArgumentException ex) {
            return null;
        }
    }

    private RoleName parseRole(String raw) {
        if (raw == null || raw.isBlank()) {
            return null;
        }
        try {
            return RoleName.fromString(raw);
        } catch (RuntimeException ex) {
            return null;
        }
    }
}
