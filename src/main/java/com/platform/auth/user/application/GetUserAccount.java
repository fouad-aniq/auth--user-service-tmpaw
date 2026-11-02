package com.platform.auth.user.application;

import com.platform.auth.observability.AuthMetrics;
import com.platform.auth.user.domain.User;
import com.platform.auth.user.domain.UserId;
import com.platform.auth.user.domain.UserRepository;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.Objects;

/**
 * Application use case: fetch a single account's safe representation for the
 * admin surface.
 *
 * <p>Single-row lookup returning the full safe representation (identity,
 * status, tier, roles, lifecycle timestamps). Throws
 * {@link UserNotFoundException} for unknown targets. Emits the admin-read
 * counter.</p>
 */
@Service
public class GetUserAccount {

    private final UserRepository userRepository;
    private final AuthMetrics authMetrics;

    public GetUserAccount(UserRepository userRepository, AuthMetrics authMetrics) {
        this.userRepository = Objects.requireNonNull(userRepository, "userRepository must not be null");
        this.authMetrics = Objects.requireNonNull(authMetrics, "authMetrics must not be null");
    }

    @Transactional(readOnly = true)
    public UserAccountSummary execute(String targetUserId) {
        Objects.requireNonNull(targetUserId, "targetUserId must not be null");
        UserId userId = UserId.fromString(targetUserId);
        User user = userRepository.findById(userId)
                .orElseThrow(UserNotFoundException::new);
        authMetrics.recordAdminRead();
        return UserAccountSummary.from(user);
    }
}
