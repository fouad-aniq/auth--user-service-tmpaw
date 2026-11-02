package com.platform.auth.authentication.infrastructure;

import com.platform.auth.authentication.domain.PasswordResetNotifier;
import com.platform.auth.config.PasswordResetProperties;
import com.platform.auth.user.domain.Email;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;

import java.util.Objects;

/**
 * Stubbed notification channel that logs the reset link to a dev-only sink
 * guarded by configuration.
 *
 * <p>Real email delivery is out of scope. When
 * {@code auth.password-reset.dev-log-sink-enabled} is {@code false} (the
 * production default) the plaintext reset link is never written to any log
 * sink; only a non-sensitive notice is emitted. The plaintext token is never
 * logged in production.</p>
 */
@Component
public class LoggingPasswordResetNotifier implements PasswordResetNotifier {

    private static final Logger log = LoggerFactory.getLogger(LoggingPasswordResetNotifier.class);

    private final PasswordResetProperties passwordResetProperties;

    public LoggingPasswordResetNotifier(PasswordResetProperties passwordResetProperties) {
        this.passwordResetProperties = Objects.requireNonNull(
                passwordResetProperties, "passwordResetProperties must not be null");
    }

    @Override
    public void sendResetLink(Email email, String resetToken) {
        Objects.requireNonNull(email, "email must not be null");
        Objects.requireNonNull(resetToken, "resetToken must not be null");
        if (passwordResetProperties.isDevLogSinkEnabled()) {
            // Dev-only sink: the plaintext reset link is written here only when
            // the toggle is explicitly enabled. Never enabled in production.
            log.info("DEV password-reset link for {}: /reset-password?token={}",
                    email.value(), resetToken);
        } else {
            // Production default: no token material is ever logged.
            log.info("Password-reset link dispatched for {}", email.value());
        }
    }
}
