package com.platform.auth.credential.domain;

import java.util.Locale;

/**
 * Domain service enforcing the password policy.
 *
 * <p>Rules: minimum 12 characters, at least one letter, at least one digit, and
 * the password must not equal the user's email (case-insensitive) or display
 * name. The first violated rule throws a {@link WeakPasswordException} carrying
 * only a non-enumerating, password-free reason.
 *
 * <p>This class is framework-free by design; it is wired as a bean by the
 * configuration layer so the domain package keeps zero Spring dependencies.
 */
public class PasswordPolicy {

    private static final int MIN_LENGTH = 12;

    /**
     * Validates the submitted password against the policy.
     *
     * @param password    the raw password (never logged)
     * @param email       the normalized email the password must not equal
     * @param displayName the display name the password must not equal
     * @throws WeakPasswordException on the first violated rule
     */
    public void validate(RawPassword password, String email, String displayName) {
        if (password == null) {
            throw new WeakPasswordException("Password must not be null");
        }

        char[] chars = password.toCharArray();
        try {
            if (chars.length < MIN_LENGTH) {
                throw new WeakPasswordException(
                        "Password must be at least " + MIN_LENGTH + " characters long");
            }

            boolean hasLetter = false;
            boolean hasDigit = false;
            for (char c : chars) {
                if (Character.isLetter(c)) {
                    hasLetter = true;
                } else if (Character.isDigit(c)) {
                    hasDigit = true;
                }
            }

            if (!hasLetter) {
                throw new WeakPasswordException("Password must contain at least one letter");
            }
            if (!hasDigit) {
                throw new WeakPasswordException("Password must contain at least one digit");
            }

            String candidate = new String(chars);
            if (email != null && !email.isBlank()
                    && candidate.equalsIgnoreCase(email.trim())) {
                throw new WeakPasswordException("Password must not equal the email address");
            }
            if (displayName != null && !displayName.isBlank()
                    && candidate.toLowerCase(Locale.ROOT).equals(displayName.trim().toLowerCase(Locale.ROOT))) {
                throw new WeakPasswordException("Password must not equal the display name");
            }
        } finally {
            java.util.Arrays.fill(chars, '\u0000');
        }
    }
}
