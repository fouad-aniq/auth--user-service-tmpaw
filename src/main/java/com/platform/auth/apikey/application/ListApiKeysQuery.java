package com.platform.auth.apikey.application;

import java.util.Objects;

/**
 * Input to the {@link ListApiKeys} use case.
 *
 * <p>{@code ownerUserId} is the {@code sub} of the authenticated access token;
 * ownership is enforced here, not by permission alone. {@code size} is bounded
 * 1–100 with a default of 20.</p>
 */
public final class ListApiKeysQuery {

    private static final int DEFAULT_SIZE = 20;
    private static final int MAX_SIZE = 100;

    private final String ownerUserId;
    private final int page;
    private final int size;

    private ListApiKeysQuery(String ownerUserId, int page, int size) {
        this.ownerUserId = Objects.requireNonNull(ownerUserId, "ownerUserId must not be null");
        this.page = Math.max(page, 0);
        this.size = normalizeSize(size);
    }

    public static ListApiKeysQuery of(String ownerUserId, int page, int size) {
        return new ListApiKeysQuery(ownerUserId, page, size);
    }

    private static int normalizeSize(int size) {
        if (size < 1) {
            return DEFAULT_SIZE;
        }
        return Math.min(size, MAX_SIZE);
    }

    public String ownerUserId() {
        return ownerUserId;
    }

    public int page() {
        return page;
    }

    public int size() {
        return size;
    }
}
