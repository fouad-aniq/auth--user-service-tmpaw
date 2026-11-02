package com.platform.auth.authentication.application;

import com.platform.auth.authentication.domain.PasswordResetToken;
import com.platform.auth.authentication.domain.PasswordResetTokenRepository;
import com.platform.auth.authentication.domain.RefreshTokenHasher;
import com.platform.auth.credential.domain.Credential;
import com.platform.auth.credential.domain.CredentialRepository;
import com.platform.auth.credential.domain.PasswordHasher;
import com.platform.auth.credential.domain.PasswordHash;
import com.platform.auth.credential.domain.PasswordPolicy;
import com.platform.auth.credential.domain.RawPassword;
import com.platform.auth.observability.AuthMetrics;
import com.platform.auth.user.domain.User;
import com.platform.auth.user.domain.UserRepository;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Clock;
import java.time.Instant;
import java.util.Objects;
import java.util.Optional;

/**
 * Application use case: confirm a password reset.
 *
 * <p>Looks the token up by hash; confirms unconsumed, unexpired, and owning
 * account not deleted/suspended; validates the new password against the policy
 * (weak → WEAK_PASSWORD, distinct from token errors); re-hashes with Argon2id
 * and updates the credential algorithm marker; clears lockout state and the
 * failed-attempt counter; marks the token consumed (single-use); revokes every
 * active session by delegating to {@link RevokeAllSessions}. Unknown / expired /
 * consumed / ineligible all throw the same generic
 * {@link InvalidResetTokenException}.</p>
 */
@Service
public class ConfirmPasswordReset {

    private final PasswordResetTokenRepository passwordResetTokenRepository;
    private final RefreshTokenHasher refreshTokenHasher;
    private final UserRepository userRepository;
    private final CredentialRepository credentialRepository;
    private final PasswordPolicy passwordPolicy;
    private final PasswordHasher passwordHasher;
    private final RevokeAllSessions revokeAllSessions;
    private final Clock clock;
    private final AuthMetrics authMetrics;

    public ConfirmPasswordReset(PasswordResetTokenRepository passwordResetTokenRepository,
                                RefreshTokenHasher refreshTokenHasher,
                                UserRepository userRepository,
                                CredentialRepository credentialRepository,
                                PasswordPolicy passwordPolicy,
                                PasswordHasher passwordHasher,
                                RevokeAllSessions revokeAllSessions,
                                Clock clock,
                                AuthMetrics authMetrics) {
        this.passwordResetTokenRepository = Objects.requireNonNull(passwordResetTokenRepository, "passwordResetTokenRepository must not be null");
        this.refreshTokenHasher = Objects.requireNonNull(refreshTokenHasher, "refreshTokenHasher must not be null");
        this.userRepository = Objects.requireNonNull(userRepository, "userRepository must not be null");
        this.credentialRepository = Objects.requireNonNull(credentialRepository, "credentialRepository must not be null");
        this.passwordPolicy = Objects.requireNonNull(passwordPolicy, "passwordPolicy must not be null");
        this.passwordHasher = Objects.requireNonNull(passwordHasher, "passwordHasher must not be null");
        this.revokeAllSessions = Objects.requireNonNull(revokeAllSessions, "revokeAllSessions must not be null");
        this.clock = Objects.requireNonNull(clock, "clock must not be null");
        this.authMetrics = Objects.requireNonNull(authMetrics, "authMetrics must not be null");
    }

    @Transactional
    public void confirm(ConfirmPasswordResetCommand command) {
        Objects.requireNonNull(command, "command must not be null");
        Instant now = clock.instant();

        String tokenHash = refreshTokenHasher.hash(command.token());
        Optional<PasswordResetToken> maybeToken = passwordResetTokenRepository.findByTokenHash(tokenHash);
        if (maybeToken.isEmpty()) {
            authMetrics.recordResetTokenRejected();
            throw new InvalidResetTokenException();
        }
        PasswordResetToken token = maybeToken.get();
        if (!token.isUsableAt(now)) {
            authMetrics.recordResetTokenRejected();
            throw new InvalidResetTokenException();
        }

        Optional<User> maybeUser = userRepository.findById(token.userId());
        if (maybeUser.isEmpty()) {
            authMetrics.recordResetTokenRejected();
            throw new InvalidResetTokenException();
        }
        User user = maybeUser.get();
        if (user.status().isBlocking()) {
            authMetrics.recordResetTokenRejected();
            throw new InvalidResetTokenException();
        }

        RawPassword rawPassword = RawPassword.of(command.newPassword());
        try {
            passwordPolicy.validate(rawPassword, user.email().value(), user.displayName());

            PasswordHash newHash = passwordHasher.hash(rawPassword);
            Credential credential = credentialRepository.findByUserId(user.id())
                    .orElseThrow(InvalidResetTokenException::new);
            credential.replaceWith(newHash, now);
            credentialRepository.save(credential);

            user.clearLockoutState();
            userRepository.save(user);

            int consumed = passwordResetTokenRepository.consume(token.id(), now);
            if (consumed == 0) {
                authMetrics.recordResetTokenRejected();
                throw new InvalidResetTokenException();
            }

            revokeAllSessions.revokeAll(LogoutAllCommand.of(user.id().value().toString()));
            authMetrics.recordResetSessionRevocation();
            authMetrics.recordResetConfirmed();
        } finally {
            rawPassword.clear();
            command.clearPassword();
        }
    }
}
