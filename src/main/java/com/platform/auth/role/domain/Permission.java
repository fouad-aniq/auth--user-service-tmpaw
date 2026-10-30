package com.platform.auth.role.domain;

import java.util.Locale;

/**
 * Fine-grained capability in namespaced {@code resource:action} form, for
 * example {@code urls:write} or {@code analytics:read}.
 *
 * <p>Value object with value-based equality. Values are normalized to
 * lowercase and validated to contain exactly one colon separating a non-blank
 * resource from a non-blank action.
 */
public record Permission(String value) {

    public Permission {
        value = normalizeAndValidate(value);
    }

    /**
     * Parses and normalizes a raw permission string.
     *
     * @param raw the raw value in {@code resource:action} form
     * @return the normalized permission value object
     * @throws IllegalArgumentException if the value is null, blank, or malformed
     */
    public static Permission fromString(String raw) {
        return new Permission(raw);
    }

    /**
     * Returns the resource part of the permission, before the colon.
     *
     * @return the namespaced resource
     */
    public String resource() {
        return value.substring(0, value.indexOf(':'));
    }

    /**
     * Returns the action part of the permission, after the colon.
     *
     * @return the action granted on the resource
     */
    public String action() {
        return value.substring(value.indexOf(':') + 1);
    }

    private static String normalizeAndValidate(String raw) {
        if (raw == null || raw.isBlank()) {
            throw new IllegalArgumentException("Permission must not be null or blank");
        }
        String normalized = raw.trim().toLowerCase(Locale.ROOT);
        long colonCount = normalized.chars().filter(ch -> ch == ':').count();
        if (colonCount != 1) {
            throw new IllegalArgumentException("Permission must be in resource:action format with exactly one colon");
        }
        int separatorIndex = normalized.indexOf(':');
        String resource = normalized.substring(0, separatorIndex).trim();
        String action = normalized.substring(separatorIndex + 1).trim();
        if (resource.isEmpty() || action.isEmpty()) {
            throw new IllegalArgumentException("Permission resource and action must not be blank");
        }
        return resource + ":" + action;
    }
}
