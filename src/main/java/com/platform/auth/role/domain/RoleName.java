package com.platform.auth.role.domain;

import java.util.Locale;

/**
 * Natural identity of a role in the RBAC catalogue.
 *
 * <p>Wire values are the uppercase enum constants ({@code USER} and {@code ADMIN}).
 * Parsing is case-insensitive, so values such as {@code user} or {@code Admin}
 * resolve to the same constant. Role names are public reference data and carry
 * no secrecy requirements.
 */
public enum RoleName {

    /** Default role granted to every account at registration; non-revocable. */
    USER,

    /** Privileged administrative role; grant and revoke require an ADMIN actor. */
    ADMIN;

    /**
     * Case-insensitive parse of the wire value.
     *
     * @param raw the raw wire value, for example {@code USER} or {@code user}
     * @return the matching role constant
     * @throws IllegalArgumentException if the input is null, blank, or unknown
     */
    public static RoleName fromString(String raw) {
        if (raw == null || raw.isBlank()) {
            throw new IllegalArgumentException("Role name must not be null or blank");
        }
        String normalized = raw.trim().toUpperCase(Locale.ROOT);
        for (RoleName candidate : values()) {
            if (candidate.name().equals(normalized)) {
                return candidate;
            }
        }
        throw new IllegalArgumentException("Unknown role name: " + raw);
    }

    /**
     * Indicates whether this role carries administrative privileges.
     *
     * @return true only for {@link #ADMIN}
     */
    public boolean isPrivileged() {
        return this == ADMIN;
    }
}
