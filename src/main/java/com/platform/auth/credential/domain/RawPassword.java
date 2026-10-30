package com.platform.auth.credential.domain;

import java.util.Arrays;

/**
 * Transient holder of a raw (plaintext) password.
 * Never persisted, never serialized, never logged. The backing array is
 * zeroed by {@link #clear()} after hashing so the plaintext does not linger
 * in memory.
 */
public final class RawPassword {

    private final char[] value;

    private RawPassword(char[] chars) {
        this.value = Arrays.copyOf(chars, chars.length);
    }

    /**
     * Creates a RawPassword by defensively copying the submitted characters.
     */
    public static RawPassword of(char[] chars) {
        if (chars == null) {
            throw new IllegalArgumentException("Raw password must not be null");
        }
        return new RawPassword(chars);
    }

    /**
     * Defensive copy for one-time use by the hashing port.
     */
    public char[] toCharArray() {
        return Arrays.copyOf(value, value.length);
    }

    /**
     * Zeroes the backing array. Called after hashing.
     */
    public void clear() {
        Arrays.fill(value, '\u0000');
    }

    public int length() {
        return value.length;
    }

    @Override
    public String toString() {
        return "[REDACTED]";
    }
}
