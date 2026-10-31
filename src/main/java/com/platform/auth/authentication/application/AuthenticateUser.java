package com.platform.auth.authentication.application;

import com.platform.auth.authentication.domain.LockoutPolicy;
import com.platform.auth.credential.domain.Credential;
import com.platform.auth.credential.domain.CredentialRepository;
import com.platform.auth.credential.domain.PasswordHasher;
import com.platform.auth.credential.domain.RawPassword;
import com.platform.auth.observability.AuthMetrics;
import com.platform.auth.token.application.IssueAccessToken;
import com.platform.auth.token.application.IssueRefreshToken;
import com.platform.auth.token.application.IssuedRefreshToken;
import com.platform.auth.token.domain.AccessToken;
import com.platform.auth.user.domain.AccountStatus;
import com.platform.auth.user.domain.Email;
import com.platform.auth.user.domain.User;
import com.platform.auth.user.domain.UserRepository;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Clock;
import java.time.Instant;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.stream.Collectors;

/**
 * Login use case. Orchestrates: normalize email, look up account, verify the
 * Argon2 hash, check {@code canAuthenticate()}, apply the lockout policy, record
 * the outcome, and issue the token pair. The transaction boundary lives here.
 *
 * <p>Non-enumeration: unknown email, wrong password, and suspended/pending
 * accounts all raise {@link InvalidCredentialsException}. {@link AccountLockedException}
 * is raised only after a correct password was supplied.</p>
 *
 * <p>The access token is minted with the session-aware overload so its jti is
 * recorded against the freshly created token family, enabling whole-family
 * access-token blacklisting when a rotated refresh token is replayed.</p>
 */
@Service
public class AuthenticateUser {

    private final UserRepository userRepository;
    private final CredentialRepository credentialRepository;
    private final PasswordHasher passwordHasher;
    private final LockoutPolicy lockoutPolicy;
    private final IssueAccessToken issueAccessToken;
    private final IssueRefreshToken issueRefreshToken;
    private final Clock clock;
    private final AuthMetrics authMetrics;

    public AuthenticateUser(UserRepository userRepository,
                            CredentialRepository credentialRepository,
                            PasswordHasher passwordHasher,
                            LockoutPolicy lockoutPolicy,
                            IssueAccessToken issueAccessToken,
                            IssueRefreshToken issueRefreshToken,
                            Clock clock,
                            AuthMetrics authMetrics) {
        this.userRepository = Objects.requireNonNull(userRepository, "userRepository must not be null");
        this.credentialRepository = Objects.requireNonNull(credentialRepository, "credentialRepository must not be null");
        this.passwordHasher = Objects.requireNonNull(passwordHasher, "passwordHasher must not be null");
        this.lockoutPolicy = Objects.requireNonNull(lockoutPolicy, "lockoutPolicy must not be null");
        this.issueAccessToken = Objects.requireNonNull(issueAccessToken, "issueAccessToken must not be null");
        this.issueRefreshToken = Objects.requireNonNull(issueRefreshToken, "issueRefreshToken must not be null");
        this.clock = Objects.requireNonNull(clock, "clock must not be null");
        this.authMetrics = Objects.requireNonNull(authMetrics, "authMetrics must not be null");
    }

    /**
     * Authenticates the user and issues a token pair.
     *
     * @param command the login input
     * @return the token pair plus principal metadata
     * @throws InvalidCredentialsException when the email is unknown, the password
     *         is wrong, or the account cannot authenticate
     * @throws AccountLockedException      when the password is correct but the
     *         account is currently locked
     */
    @Transactional(noRollbackFor = {InvalidCredentialsException.class, AccountLockedException.class})
    public AuthenticationResult authenticate(AuthenticateUserCommand command) {
        Objects.requireNonNull(command, "command must not be null");
        Instant now = clock.instant();
        RawPassword rawPassword = RawPassword.of(command.password());
        try {
            Email email = Email.normalized(command.email());
            Optional<User> userOpt = userRepository.findByEmail(email);
            if (userOpt.isEmpty()) {
                authMetrics.recordLoginBadCredentials();
                throw new InvalidCredentialsException();
            }
            User user = userOpt.get();

            Optional<Credential> credentialOpt = credentialRepository.findByUserId(user.id());
            if (credentialOpt.isEmpty()) {
                authMetrics.recordLoginBadCredentials();
                throw new InvalidCredentialsException();
            }
            Credential credential = credentialOpt.get();

            boolean passwordMatches = credential.verify(rawPassword, passwordHasher);
            if (!passwordMatches) {
                lockoutPolicy.onFailure(user, now);
                userRepository.save(user);
                authMetrics.recordLoginBadCredentials();
                throw new InvalidCredentialsException();
            }

            if (user.isLocked(now)) {
                authMetrics.recordLoginLocked();
                throw new AccountLockedException(user.lockedUntil());
            }

            if (user.status() == AccountStatus.LOCKED) {
                user.unlock();
            }

            if (!user.canAuthenticate(now)) {
                authMetrics.recordLoginBadCredentials();
                throw new InvalidCredentialsException();
            }

            if (credential.requiresRehash()) {
                credential.replaceWith(passwordHasher.hash(rawPassword), now);
                credentialRepository.save(credential);
            }

            lockoutPolicy.onSuccess(user, now);
            userRepository.save(user);

            List<String> roles = user.roles().stream().map(Enum::name).toList();
            String tier = user.tier().name();

            // Issue the refresh token first so its family id can be recorded
            // against the access token's jti for whole-family revocation.
            IssuedRefreshToken refreshToken = issueRefreshToken.issue(user.id());
            AccessToken accessToken = issueAccessToken.issue(
                    user.id().value().toString(), roles, tier, refreshToken.familyId());

            authMetrics.recordLoginSuccess();

            Set<String> roleSet = user.roles().stream()
                    .map(Enum::name)
                    .collect(Collectors.toUnmodifiableSet());
            return new AuthenticationResult(
                    user.id().value().toString(),
                    roleSet,
                    tier,
                    accessToken.value(),
                    refreshToken.plaintext(),
                    accessToken.expiresAt(),
                    refreshToken.expiresAt());
        } finally {
            rawPassword.clear();
            command.clearPassword();
        }
    }
}
