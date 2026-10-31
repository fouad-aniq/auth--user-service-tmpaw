package com.platform.auth.authentication.application;

/**
 * Byte-identical generic 401 covering unknown, expired, already-used, revoked,
 * replayed, and non-owned refresh tokens as well as accounts no longer allowed
 * to authenticate. Never discloses which condition applied.
 */
public class InvalidRefreshTokenException extends RuntimeException {

    public static final String CODE = "INVALID_REFRESH_TOKEN";

    public InvalidRefreshTokenException() {
        super("The refresh token is not valid.");
    }
}
