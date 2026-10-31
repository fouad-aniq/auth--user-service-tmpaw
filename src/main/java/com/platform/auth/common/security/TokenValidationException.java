package com.platform.auth.common.security;

/**
 * Carries a stable machine-readable code ({@link #CODE_INVALID} or
 * {@link #CODE_EXPIRED}) describing why a token failed verification. The
 * message itself stays generic and never discloses whether the token was
 * expired, tampered, or unknown — the code field carries the reason for
 * machine clients only.
 */
public class TokenValidationException extends RuntimeException {

    public static final String CODE_INVALID = "INVALID_TOKEN";
    public static final String CODE_EXPIRED = "TOKEN_EXPIRED";

    private final String code;

    public TokenValidationException(String code) {
        super("Token validation failed");
        this.code = code;
    }

    public String code() {
        return code;
    }
}
