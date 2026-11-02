package com.platform.auth.authentication.application;

import com.platform.auth.authentication.domain.PasswordResetNotifier;
import com.platform.auth.authentication.domain.PasswordResetToken;
import com.platform.auth.authentication.domain.PasswordResetTokenRepository;
import com.platform.auth.authentication.domain.RefreshTokenHasher;
import com.platform.auth.config.PasswordResetProperties;
import com.platform.auth.observability.AuthMetrics;
import com.platform.auth.user.domain.Email;
import com.platform.auth.user.domain.User;
import com.platform.auth.user.domain.UserRepository;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.security.SecureRandom;
import java.time.Clock;
import java.time.Instant;
import java.util.Base64;
import java.util.Objects;
import java.util.Optional;

/**
 * Application use case: start a password reset.
 *
 * <p>Normalizes the email and looks up the account; if the account exists and
 * is eligible (not deleted/suspended), generates a 32-byte Base64url single-use
 * token, stores only its SHA-256 hash with a 30-minute expiry, invalidates any
 * prior unconsumed token (at most one live token per user), and hands the
 * plaintext to the notification channel. Unregistered or ineligible emails
 * produce no token and no side effects; the caller renders the identical
 * non-enumerating 202 either way.</p>
 */
@Service
public class RequestPasswordReset {

    private final UserRepository userRepository;
    private final PasswordResetTokenRepository passwordResetTokenRepository;
    private final RefreshTokenHasher refreshTokenHasher;
    private final PasswordResetNotifier passwordResetNotifier;
    private final SecureRandom secureRandom;
    private final Clock clock;
    private final AuthMetrics authMetrics;
    private final PasswordResetProperties passwordResetProperties;

    public RequestPasswordReset(UserRepository userRepository,
                                PasswordResetTokenRepository passwordResetTokenRepository,
                                RefreshTokenHasher refreshTokenHasher,
                                PasswordResetNotifier passwordResetNotifier,
                                SecureRandom secureRandom,
                                Clock clock,
                                AuthMetrics authMetrics,
                                PasswordResetProperties passwordResetProperties) {
        this.userRepository = Objects.requireNonNull(userRepository, "userRepository must not be null");
        this.passwordResetTokenRepository = Objects.requireNonNull(passwordResetTokenRepository, "passwordResetTokenRepository must not be null");
        this.refreshTokenHasher = Objects.requireNonNull(refreshTokenHasher, "refreshTokenHasher must not be null");
        this.passwordResetNotifier = Objects.requireNonNull(passwordResetNotifier, "passwordResetNotifier must not be null");
        this.secureRandom = Objects.requireNonNull(secureRandom, "secureRandom must not be null");
        this.clock = Objects.requireNonNull(clock, "clock must not be null");
        this.authMetrics = Objects.requireNonNull(authMetrics, "authMetrics must not be null");
        this.passwordResetProperties = Objects.requireNonNull(passwordResetProperties, "passwordResetProperties must not be null");
    }

    @Transactional
    public void request(RequestPasswordResetCommand command) {
        Objects.requireNonNull(command, "command must not be null");
        authMetrics.recordResetRequested();

        Email email;
        try {
            email = Email.normalized(command.email());
        } catch (IllegalArgumentException ex) {
            // Malformed email: no side effects, identical non-enumerating response.
            return;
        }

        Optional<User> maybeUser = userRepository.findByEmail(email);
        if (maybeUser.isEmpty()) {
            return;
        }
        User user = maybeUser.get();
        if (user.status().isBlocking()) {
            return;
        }

        Instant now = clock.instant();
        Instant expiresAt = now.plus(passwordResetProperties.getTokenTtl());

        byte[] material = new byte[passwordResetProperties.getTokenByteLength()];
        secureRandom.nextBytes(material);
        String plaintextToken = Base64.getUrlEncoder().withoutPadding().encodeToString(material);
        String tokenHash = refreshTokenHasher.hash(plaintextToken);

        // Enforce at most one live token per user.
        passwordResetTokenRepository.invalidateUnconsumedForUser(user.id(), now);

        PasswordResetToken token = PasswordResetToken.issue(user.id(), tokenHash, now, expiresAt);
        passwordResetTokenRepository.save(token);

        passwordResetNotifier.sendResetLink(email, plaintextToken);
    }
}
