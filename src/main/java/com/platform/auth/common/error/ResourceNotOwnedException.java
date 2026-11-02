package com.platform.auth.common.error;

/**
 * Thrown when the caller holds the required permission but does not own the
 * resource. Ownership is separate from permission: holding {@code urls:write}
 * does not authorize mutating another user's URL.
 *
 * <p>Surfaced as 403 and tracked by a distinct denied-ownership metric counter,
 * separate from missing-permission denials.</p>
 */
public class ResourceNotOwnedException extends RuntimeException {

    public static final String CODE = "RESOURCE_NOT_OWNED";

    public ResourceNotOwnedException() {
        super("The caller does not own the requested resource.");
    }
}
