package com.platform.auth.user.domain;

import java.util.Locale;
import java.util.Objects;
import java.util.regex.Pattern;

/**
 * Email address value object used as the user's login identifier.
 *
 * <p>The value is normalised to lower case and trimmed on construction, so
 * equality is effectively case-insensitive and the database unique index on
 * the stored column enforces global uniqueness. Validation is intentionally
 * conservative: a single {@code @}, a non-empty local part, a dotted domain
 * with a valid TLD, and a maximum length of 254 characters (RFC 5321).</p>
 */
public final class Email {

    private static final int MAX_LENGTH = 254;
    private static final Pattern EMAIL_PATTERN = Pattern.compile(
            "^[A-Za-z0-9!#$%&'*+/=?^_`{|}~-]+(?:\\.[A-Za-z0-9!#$%&'*+/=?^_`{|}~-]+)*@"
                    + "(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\\.)+[A-Za-z]{2,63}$");

    private final String value;

    private Email(String value) {
        this.value = value;
    }

    /**
     * Validates, trims and lower-cases the raw input.
     *
     * @throws IllegalArgumentException when the input is null, blank, too long or malformed
     */
    public static Email normalized(String raw) {
        if (raw == null) {
            throw new IllegalArgumentException("email must not be null");
        }
        String trimmed = raw.trim();
        if (trimmed.isEmpty()) {
            throw new IllegalArgumentException("email must not be blank");
        }
        if (trimmed.length() > MAX_LENGTH) {
            throw new IllegalArgumentException("email must not exceed " + MAX_LENGTH + " characters");
        }
        String normalized = trimmed.toLowerCase(Locale.ROOT);
        if (!EMAIL_PATTERN.matcher(normalized).matches()) {
            throw new IllegalArgumentException("email is not a valid address");
        }
        return new Email(normalized);
    }

    public String value() {
        return value;
    }

    public String domain() {
        int at = value.indexOf('@');
        return value.substring(at + 1);
    }

    @Override
    public boolean equals(Object other) {
        if (this == other) {
            return true;
        }
        if (!(other instanceof Email email)) {
            return false;
        }
        return value.equals(email.value);
    }

    @Override
    public int hashCode() {
        return Objects.hash(value);
    }

    @Override
    public String toString() {
        return value;
    }
}
