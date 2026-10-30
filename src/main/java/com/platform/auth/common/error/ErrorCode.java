package com.platform.auth.common.error;

/**
 * Stable, machine-readable error codes used across the platform's error contract.
 * Each code maps to an HTTP status and a human-readable title for RFC 7807 problem responses.
 */
public enum ErrorCode {

    VALIDATION_ERROR("VALIDATION_ERROR", 400, "Validation Error"),
    WEAK_PASSWORD("WEAK_PASSWORD", 400, "Weak Password"),
    EMAIL_ALREADY_REGISTERED("EMAIL_ALREADY_REGISTERED", 409, "Email Already Registered"),
    INVALID_CREDENTIALS("INVALID_CREDENTIALS", 401, "Authentication failed"),
    ACCOUNT_LOCKED("ACCOUNT_LOCKED", 423, "Account Locked"),
    INTERNAL_ERROR("INTERNAL_ERROR", 500, "Internal Error");

    private final String code;
    private final int httpStatus;
    private final String title;

    ErrorCode(String code, int httpStatus, String title) {
        this.code = code;
        this.httpStatus = httpStatus;
        this.title = title;
    }

    /**
     * Returns the stable wire value of the code.
     *
     * @return the stable wire value of the code
     */
    public String code() {
        return code;
    }

    /**
     * Returns the HTTP status associated with this error code.
     *
     * @return the HTTP status
     */
    public int httpStatus() {
        return httpStatus;
    }

    /**
     * Returns the human-readable title for RFC 7807 problem responses.
     *
     * @return the title
     */
    public String title() {
        return title;
    }
}
