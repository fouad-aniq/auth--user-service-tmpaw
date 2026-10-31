package com.platform.auth.common.error;

import com.fasterxml.jackson.annotation.JsonInclude;
import com.fasterxml.jackson.annotation.JsonProperty;

import java.net.URI;
import java.time.Instant;
import java.util.Objects;

/**
 * RFC 7807 problem detail representation used for every failure rendered by the service.
 * Carries a stable machine-readable {@code code} field that the Web UI and downstream
 * services depend on.
 *
 * <p>The optional {@code lockedUntil} field is present only in ACCOUNT_LOCKED problems:
 * it is exposed because the caller has already proven knowledge of the credential by
 * supplying the correct password.</p>
 */
@JsonInclude(JsonInclude.Include.NON_NULL)
public final class ApiProblem {

    private static final String DEFAULT_TYPE_PREFIX = "https://api.platform.com/problems/";

    @JsonProperty("type")
    private final URI type;

    @JsonProperty("title")
    private final String title;

    @JsonProperty("status")
    private final int status;

    @JsonProperty("detail")
    private final String detail;

    @JsonProperty("instance")
    private final String instance;

    @JsonProperty("code")
    private final String code;

    @JsonProperty("lockedUntil")
    private final Instant lockedUntil;

    private ApiProblem(URI type, String title, int status, String detail, String instance,
                       String code, Instant lockedUntil) {
        this.type = type;
        this.title = title;
        this.status = status;
        this.detail = detail;
        this.instance = instance;
        this.code = code;
        this.lockedUntil = lockedUntil;
    }

    /**
     * Builds a problem from a catalogued error code.
     *
     * @param errorCode the catalogued error code
     * @param detail    a safe, non-enumerating message
     * @param instance  the request instance (typically the request URI)
     * @return the problem detail
     */
    public static ApiProblem of(ErrorCode errorCode, String detail, String instance) {
        Objects.requireNonNull(errorCode, "errorCode must not be null");
        URI type = URI.create(DEFAULT_TYPE_PREFIX + errorCode.code().toLowerCase().replace('_', '-'));
        return new ApiProblem(type, errorCode.title(), errorCode.httpStatus(), detail, instance,
                errorCode.code(), null);
    }

    /**
     * Builds a problem from a raw stable code string. Unknown codes fall back to
     * the generic INTERNAL_ERROR problem so the response contract is never broken.
     *
     * @param code     the stable wire code
     * @param detail   a safe, non-enumerating message
     * @param instance the request instance
     * @return the problem detail
     */
    public static ApiProblem ofCode(String code, String detail, String instance) {
        ErrorCode resolved = ErrorCode.fromCode(code);
        if (resolved == null) {
            resolved = ErrorCode.INTERNAL_ERROR;
        }
        return of(resolved, detail, instance);
    }

    /**
     * Builds the 423 ACCOUNT_LOCKED problem carrying the {@code lockedUntil} timestamp.
     * Only reachable after a correct password was supplied.
     *
     * @param lockedUntil the instant at which the lockout window expires
     * @param instance    the request instance
     * @return the account-locked problem detail
     */
    public static ApiProblem locked(Instant lockedUntil, String instance) {
        URI type = URI.create(DEFAULT_TYPE_PREFIX
                + ErrorCode.ACCOUNT_LOCKED.code().toLowerCase().replace('_', '-'));
        return new ApiProblem(
                type,
                ErrorCode.ACCOUNT_LOCKED.title(),
                ErrorCode.ACCOUNT_LOCKED.httpStatus(),
                "The account is temporarily locked. Try again after the indicated time.",
                instance,
                ErrorCode.ACCOUNT_LOCKED.code(),
                lockedUntil);
    }

    /**
     * Builds a generic 500 problem with the INTERNAL_ERROR code and no internal detail.
     *
     * @param instance the request instance
     * @return the generic internal error problem
     */
    public static ApiProblem internal(String instance) {
        return of(ErrorCode.INTERNAL_ERROR, "An unexpected error occurred. Please try again later.", instance);
    }

    public URI getType() {
        return type;
    }

    public String getTitle() {
        return title;
    }

    public int getStatus() {
        return status;
    }

    public String getDetail() {
        return detail;
    }

    public String getInstance() {
        return instance;
    }

    public String getCode() {
        return code;
    }

    public Instant getLockedUntil() {
        return lockedUntil;
    }
}
