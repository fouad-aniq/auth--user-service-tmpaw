package com.platform.auth.common.error;

/**
 * Stable, machine-readable error codes used across the platform's error contract.
 * Each code maps to an HTTP status and a human-readable title for RFC 7807 problem responses.
 */
public enum ErrorCode {

    VALIDATION_ERROR("VALIDATION_ERROR", 400, "Validation Error"),
    WEAK_PASSWORD("WEAK_PASSWORD", 400, "Validation Error"),
    EMAIL_OWNED("EMAIL_ALREADY_REGISTERED", 409, "Email Already Registered"),
    INVALID_CREDENTIALS("INVALID_CREDENTIALS", 401, "Authentication failed"),
    ACCOUNT_LOCKED("ACCOUNT_LOCKED", 423, "Account Locked"),
    INTERNAL_ERROR("INTERNAL_ERROR", 500, "Internal Error"),
    INVALID_TOKEN("INVALID_TOKEN", 401, "Authentication failed"),
    TOKEN_EXPIRED("TOKEN_EXPIRED", 401, "Authentication failed"),
    INVALID_REFRESH_TOKEN("INVALID_REFRESH_TOKEN", 401, "Authentication failed"),
    FORBIDDEN("FORBIDDEN", 403, "Forbidden"),
    INSUFFICIENT_PERMISSION("INSUFFICIENT_PERMISSION", 403, "Forbidden"),
    RESOURCE_NOT_OWNED("RESOURCE_NOT_OWNED", 403, "Forbidden"),
    SELF_ASSIGNMENT_FORBIDDEN("SELF_ASSIGNMENT_FORBIDDEN", 403, "Forbidden"),
    USER_ROLE_NON_REVOCABLE("USER_ROLE_NON_REVOCABLE", 400, "Validation Error"),
    UNKNOWN_ROLE("UNKNOWN_ROLE", 400, "Validation Error"),
    CONCURRENT_MODIFICATION("CONCURRENT_MODIFICATION", 409, "Conflict"),
    USER_NOT_FOUND("USER_NOT_FOUND", 404, "Not Found"),
    INVALID_INTERNAL_CREDENTIAL("INVALID_INTERNAL_CREDENTIAL", 401, "Authentication failed"),
    UNSUPPORTED_API_VERSION("UNSUPPORTED_API_VERSION", 400, "Unsupported API Version"),
    REVOCATION_STORE_UNAVAILABLE("REVOCATION_STORE_UNAVAILABLE", 503, "Service Unavailable"),
    INVALID_RESET_TOKEN("INVALID_RESET_TOKEN", 400, "Validation Error"),
    INVALID_STATUS_TRANSITION("INVALID_STATUS_TRANSITION", 409, "Conflict"),
    RATE_LIMITED("RATE_LIMITED", 429, "Too Many Requests"),
    API_KEY_LIMIT_REACHED("API_KEY_LIMIT_REACHED", 409, "API Key Limit Reached"),
    API_KEY_NOT_FOUND("API_KEY_NOT_FOUND", 404, "Not Found"),
    TIER_UNCHANGED("TIER_UNCHANGED", 409, "Tier Unchanged"),
    INVALID_TIER("INVALID_TIER", 400, "Invalid Tier");

    private final String code;
    private final int httpStatus;
    private final String title;

    ErrorCode(String code, int httpStatus, String title) {
        this.code = code;
        this.httpStatus = httpStatus;
        this.title = title;
    }

    public String code() {
        return code;
    }

    public int httpStatus() {
        return httpStatus;
    }

    public String title() {
        return title;
    }

    public static ErrorCode fromCode(String code) {
        if (code == null) {
            return null;
        }
        for (ErrorCode candidate : values()) {
            if (candidate.code.equals(code)) {
                return candidate;
            }
        }
        return null;
    }
}
