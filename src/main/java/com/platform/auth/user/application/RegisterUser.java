package com.platform.auth.user.application;

import com.platform.auth.credential.domain.Credential;
import com.platform.auth.credential.domain.CredentialRepository;
import com.platform.auth.credential.domain.PasswordHasher;
import com.platform.auth.credential.domain.PasswordHash;
import com.platform.auth.credential.domain.PasswordPolicy;
import com.platform.auth.credential.domain.RawPassword;
import com.platform.auth.observability.RegistrationMetrics;
import com.platform.auth.role.domain.RoleName;
import com.platform.auth.user.domain.Email;
import com.platform.auth.user.domain.User;
import com.platform.auth.user.domain.UserRepository;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Clock;
import java.time.Instant;
import java.util.Objects;
import java.util.Set;
import java.util.stream.Collectors;

/**
 * Application use case: register a new user account.
 *
 * <p>Orchestrates the registration flow inside a single transaction boundary:
 * enforces the password policy, normalizes the email, hashes the password,
 * builds the {@link User} aggregate via {@link User#register}, and persists the
 * user and its credential atomically. A unique-index violation on the
 * normalized email is translated into a non-enumerating
 * {@link EmailAlreadyRegisteredException}.</p>
 */
@Service
public class RegisterUser {

    private final UserRepository userRepository;
    private final PasswordPolicy passwordPolicy;
    private final PasswordHasher passwordHasher;
    private final CredentialRepository credentialRepository;
    private final Clock clock;
    private final RegistrationMetrics meterRegistry;

    public RegisterUser(UserRepository userRepository,
                        PasswordPolicy passwordPolicy,
                        PasswordHasher passwordHasher,
                        CredentialRepository credentialRepository,
                        Clock clock,
                        RegistrationMetrics meterRegistry) {
        this.userRepository = Objects.requireNonNull(userRepository, "userRepository must not be null");
        this.passwordPolicy = Objects.requireNonNull(passwordPolicy, "passwordPolicy must not be null");
        this.passwordHasher = Objects.requireNonNull(passwordHasher, "passwordHasher must not be null");
        this.credentialRepository = Objects.requireNonNull(credentialRepository, "credentialRepository must not be null");
        this.clock = Objects.requireNonNull(clock, "clock must not be null");
        this.meterRegistry = Objects.requireNonNull(meterRegistry, "meterRegistry must not be null");
    }

    /**
     * Registers a new user account.
     *
     * @param command the registration input
     * @return the safe registration result
     * @throws com.platform.auth.credential.domain.WeakPasswordException when the password violates the policy
     * @throws EmailAlreadyRegisteredException when the normalized email is already registered
     */
    @Transactional
    public RegisterUserResult register(RegisterUserCommand command) {
        Objects.requireNonNull(command, "command must not be null");
        meterRegistry.recordAttempt();

        Email email = Email.normalized(command.email());
        String displayName = command.displayName();

        RawPassword rawPassword = RawPassword.of(command.password());
        try {
            passwordPolicy.validate(rawPassword, email.value(), displayName);

            Instant now = clock.instant();
            PasswordHash passwordHash = passwordHasher.hash(rawPassword);

            User user = User.register(email, displayName, now);
            User savedUser = persistUser(user);

            Credential credential = Credential.forUser(savedUser.id(), passwordHash, now);
            credentialRepository.save(credential);

            meterRegistry.recordSuccess();
            return toResult(savedUser);
        } finally {
            rawPassword.clear();
            command.clearPassword();
        }
    }

    private User persistUser(User user) {
        try {
            return userRepository.save(user);
        } catch (DataIntegrityViolationException ex) {
            meterRegistry.recordDuplicate();
            throw new EmailAlreadyRegisteredException();
        }
    }

    private RegisterUserResult toResult(User user) {
        Set<String> roles = user.roles().stream()
                .map(RoleName::name)
                .collect(Collectors.toUnmodifiableSet());
        return new RegisterUserResult(
                user.id().value(),
                user.email().value(),
                user.displayName(),
                user.status().name(),
                user.tier().name(),
                roles,
                user.createdAt());
    }
}
