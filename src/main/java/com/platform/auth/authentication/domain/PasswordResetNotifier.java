package com.platform.auth.authentication.domain;

import com.platform.auth.user.domain.Email;

/**
 * Outbound notification port for password-reset links.
 *
 * <p>The plaintext token exists solely inside the (stubbed) reset link and is
 * never logged in production. Real email delivery is out of scope; the default
 * adapter logs the link to a dev-only sink guarded by configuration.</p>
 */
public interface PasswordResetNotifier {

    /**
     * Sends the reset link to the given email address.
     *
     * @param email      the recipient email
     * @param resetToken the plaintext reset token (never logged in production)
     */
    void sendResetLink(Email email, String resetToken);
}
