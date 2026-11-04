package com.platform.auth.common.error;

import com.platform.auth.apikey.application.ApiKeyLimitReachedException;
import com.platform.auth.apikey.application.ApiKeyNotFoundException;
import com.platform.auth.authentication.application.AccountLockedException;
import com.platform.auth.authentication.application.InvalidCredentialsException;
import com.platform.auth.authentication.application.InvalidRefreshTokenException;
import com.platform.auth.authentication.application.InvalidResetTokenException;
import com.platform.auth.common.security.RevocationStoreUnavailableException;
import com.platform.auth.common.security.TokenValidationException;
import com.platform.auth.credential.domain.WeakPasswordException;
import com.platform.auth.observability.AuthMetrics;
import com.platform.auth.role.application.ConcurrentRoleModificationException;
import com.platform.auth.role.application.SelfAssignmentForbiddenException;
import com.platform.auth.role.application.TargetUserNotFoundException;
import com.platform.auth.role.application.UnknownRoleException;
import com.platform.auth.role.application.UserRoleNonRevocableException;
import com.platform.auth.user.application.ConcurrentUserModificationException;
import com.platform.auth.user.application.EmailAlreadyRegisteredException;
import com.platform.auth.user.application.InvalidStatusTransitionException;
import com.platform.auth.user.application.InvalidTierException;
import com.platform.auth.user.application.UserNotFoundException;
import com.platform.auth.user.domain.TierUnchangedException;
import jakarta.servlet.http.HttpServletRequest;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.http.converter.HttpMessageNotReadableException;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.validation.FieldError;
import org.springframework.web.bind.MethodArgumentNotValidException;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RestControllerAdvice;

/**
 * Renders every failure as an RFC 7807 {@code application/problem+json} response with a
 * stable machine-readable {@code code} field. Internal details are never leaked to the
 * client; unexpected failures are logged server-side only.
 */
@RestControllerAdvice
public class GlobalExceptionHandler {

    private static final Logger log = LoggerFactory.getLogger(GlobalExceptionHandler.class);

    private static final String PASSWORD_FIELD = "password";
    private static final String LOGIN_ENDPOINT = "/api/v1/auth/login";
    private static final String REGISTRATION_ENDPOINT = "/api/v1/auth/register";

    private final AuthMetrics authMetrics;

    public GlobalExceptionHandler(AuthMetrics authMetrics) {
        this.authMetrics = authMetrics;
    }

    @ExceptionHandler(MethodArgumentNotValidException.class)
    public ResponseEntity<ApiProblem> onValidation(MethodArgumentNotValidException ex,
                                                   HttpServletRequest request) {
        String instance = request.getRequestURI();
        recordLoginValidationErrorIfNeeded(request);
        ErrorCode code = resolveValidationCode(ex, request);
        String detail = resolveValidationDetail(ex);
        ApiProblem problem = ApiProblem.of(code, detail, instance);
        return ResponseEntity.status(code.httpStatus())
                .contentType(MediaType.APPLICATION_PROBLEM_JSON)
                .body(problem);
    }

    @ExceptionHandler(HttpMessageNotReadableException.class)
    public ResponseEntity<ApiProblem> onUnreadable(HttpMessageNotReadableException ex,
                                                   HttpServletRequest request) {
        String instance = request.getRequestURI();
        recordLoginValidationErrorIfNeeded(request);
        ApiProblem problem = ApiProblem.of(ErrorCode.VALIDATION_ERROR,
                "The request payload is malformed or contains unexpected fields.", instance);
        return ResponseEntity.status(HttpStatus.BAD_REQUEST)
                .contentType(MediaType.APPLICATION_PROBLEM_JSON)
                .body(problem);
    }

    @ExceptionHandler(EmailAlreadyRegisteredException.class)
    public ResponseEntity<ApiProblem> onDuplicateEmail(EmailAlreadyRegisteredException ex,
                                                       HttpServletRequest request) {
        String instance = request.getRequestURI();
        ApiProblem problem = ApiProblem.of(
                ErrorCode.EMAIL_OWNED,
                "An account with the provided email could not be created.",
                instance);
        return ResponseEntity.status(HttpStatus.CONFLICT)
                .contentType(MediaType.APPLICATION_PROBLEM_JSON)
                .body(problem);
    }

    @ExceptionHandler(WeakPasswordException.class)
    public ResponseEntity<ApiProblem> onWeakPassword(WeakPasswordException ex,
                                                     HttpServletRequest request) {
        String instance = request.getRequestURI();
        String detail = ex.getMessage() != null && !ex.getMessage().isBlank()
                ? ex.getMessage()
                : "The provided password does not meet the password policy.";
        ApiProblem problem = ApiProblem.of(ErrorCode.WEAK_PASSWORD, detail, instance);
        return ResponseEntity.status(HttpStatus.BAD_REQUEST)
                .contentType(MediaType.APPLICATION_PROBLEM_JSON)
                .body(problem);
    }

    @ExceptionHandler(InvalidCredentialsException.class)
    public ResponseEntity<ApiProblem> onInvalidCredentials(InvalidCredentialsException ex,
                                                           HttpServletRequest request) {
        String instance = request.getRequestURI();
        ApiProblem problem = ApiProblem.of(
                ErrorCode.INVALID_CREDENTIALS,
                "Authentication failed. Check your credentials and try again.",
                instance);
        return ResponseEntity.status(HttpStatus.UNAUTHORIZED)
                .contentType(MediaType.APPLICATION_PROBLEM_JSON)
                .body(problem);
    }

    @ExceptionHandler(AccountLockedException.class)
    public ResponseEntity<ApiProblem> onAccountLocked(AccountLockedException ex,
                                                      HttpServletRequest request) {
        String instance = request.getRequestURI();
        ApiProblem problem = ApiProblem.locked(ex.lockedUntil(), instance);
        return ResponseEntity.status(HttpStatus.LOCKED)
                .contentType(MediaType.APPLICATION_PROBLEM_JSON)
                .body(problem);
    }

    @ExceptionHandler(InvalidRefreshTokenException.class)
    public ResponseEntity<ApiProblem> onInvalidRefreshToken(InvalidRefreshTokenException ex,
                                                            HttpServletRequest request) {
        String instance = request.getRequestURI();
        ApiProblem problem = ApiProblem.of(
                ErrorCode.INVALID_REFRESH_TOKEN,
                "The refresh token is not valid.",
                instance);
        return ResponseEntity.status(HttpStatus.UNAUTHORIZED)
                .contentType(MediaType.APPLICATION_PROBLEM_JSON)
                .body(problem);
    }

    @ExceptionHandler(InvalidResetTokenException.class)
    public ResponseEntity<ApiProblem> onInvalidResetToken(InvalidResetTokenException ex,
                                                          HttpServletRequest request) {
        String instance = request.getRequestURI();
        ApiProblem problem = ApiProblem.of(
                ErrorCode.INVALID_RESET_TOKEN,
                "The reset token is not valid.",
                instance);
        return ResponseEntity.status(HttpStatus.BAD_REQUEST)
                .contentType(MediaType.APPLICATION_PROBLEM_JSON)
                .body(problem);
    }

    @ExceptionHandler(RevocationStoreUnavailableException.class)
    public ResponseEntity<ApiProblem> onRevocationStoreUnavailable(RevocationStoreUnavailableException ex,
                                                                   HttpServletRequest request) {
        String instance = request.getRequestURI();
        ApiProblem problem = ApiProblem.of(
                ErrorCode.REVOCATION_STORE_UNAVAILABLE,
                "The service is temporarily unable to process the request. Please try again later.",
                instance);
        return ResponseEntity.status(HttpStatus.SERVICE_UNAVAILABLE)
                .contentType(MediaType.APPLICATION_PROBLEM_JSON)
                .body(problem);
    }

    @ExceptionHandler(TokenValidationException.class)
    public ResponseEntity<ApiProblem> onTokenValidation(TokenValidationException ex,
                                                        HttpServletRequest request) {
        String instance = request.getRequestURI();
        ErrorCode code = TokenValidationException.CODE_EXPIRED.equals(ex.code())
                ? ErrorCode.TOKEN_EXPIRED
                : ErrorCode.INVALID_TOKEN;
        ApiProblem problem = ApiProblem.of(code,
                "Authentication failed. The supplied token is not valid.", instance);
        return ResponseEntity.status(HttpStatus.UNAUTHORIZED)
                .contentType(MediaType.APPLICATION_PROBLEM_JSON)
                .body(problem);
    }

    @ExceptionHandler(SelfAssignmentForbiddenException.class)
    public ResponseEntity<ApiProblem> onSelfAssignmentForbidden(SelfAssignmentForbiddenException ex,
                                                                HttpServletRequest request) {
        String instance = request.getRequestURI();
        ApiProblem problem = ApiProblem.of(ErrorCode.SELF_ASSIGNMENT_FORBIDDEN,
                "A caller cannot grant or revoke a role for themselves.", instance);
        return ResponseEntity.status(HttpStatus.FORBIDDEN)
                .contentType(MediaType.APPLICATION_PROBLEM_JSON)
                .body(problem);
    }

    @ExceptionHandler(UserRoleNonRevocableException.class)
    public ResponseEntity<ApiProblem> onUserRoleNonRevocable(UserRoleNonRevocableException ex,
                                                             HttpServletRequest request) {
        String instance = request.getRequestURI();
        ApiProblem problem = ApiProblem.of(ErrorCode.USER_ROLE_NON_REVOCABLE,
                "The USER role can never be revoked.", instance);
        return ResponseEntity.status(HttpStatus.BAD_REQUEST)
                .contentType(MediaType.APPLICATION_PROBLEM_JSON)
                .body(problem);
    }

    @ExceptionHandler(UnknownRoleException.class)
    public ResponseEntity<ApiProblem> onUnknownRole(UnknownRoleException ex,
                                                    HttpServletRequest request) {
        String instance = request.getRequestURI();
        ApiProblem problem = ApiProblem.of(ErrorCode.UNKNOWN_ROLE,
                "The requested role is not recognized.", instance);
        return ResponseEntity.status(HttpStatus.BAD_REQUEST)
                .contentType(MediaType.APPLICATION_PROBLEM_JSON)
                .body(problem);
    }

    @ExceptionHandler(ConcurrentRoleModificationException.class)
    public ResponseEntity<ApiProblem> onConcurrentRoleModification(ConcurrentRoleModificationException ex,
                                                                   HttpServletRequest request) {
        String instance = request.getRequestURI();
        ApiProblem problem = ApiProblem.of(ErrorCode.CONCURRENT_MODIFICATION,
                "The user was modified concurrently. Please retry the operation.", instance);
        return ResponseEntity.status(HttpStatus.CONFLICT)
                .contentType(MediaType.APPLICATION_PROBLEM_JSON)
                .body(problem);
    }

    @ExceptionHandler(TargetUserNotFoundException.class)
    public ResponseEntity<ApiProblem> onTargetUserNotFound(TargetUserNotFoundException ex,
                                                           HttpServletRequest request) {
        String instance = request.getRequestURI();
        ApiProblem problem = ApiProblem.of(ErrorCode.USER_NOT_FOUND,
                "The target user does not exist.", instance);
        return ResponseEntity.status(HttpStatus.NOT_FOUND)
                .contentType(MediaType.APPLICATION_PROBLEM_JSON)
                .body(problem);
    }

    @ExceptionHandler(InvalidStatusTransitionException.class)
    public ResponseEntity<ApiProblem> onInvalidStatusTransition(InvalidStatusTransitionException ex,
                                                                HttpServletRequest request) {
        String instance = request.getRequestURI();
        ApiProblem problem = ApiProblem.of(ErrorCode.INVALID_STATUS_TRANSITION,
                "The requested account status transition is not permitted.", instance);
        return ResponseEntity.status(HttpStatus.CONFLICT)
                .contentType(MediaType.APPLICATION_PROBLEM_JSON)
                .body(problem);
    }

    @ExceptionHandler(ConcurrentUserModificationException.class)
    public ResponseEntity<ApiProblem> onConcurrentUserModification(ConcurrentUserModificationException ex,
                                                                   HttpServletRequest request) {
        String instance = request.getRequestURI();
        ApiProblem problem = ApiProblem.of(ErrorCode.CONCURRENT_MODIFICATION,
                "The user was modified concurrently. Please retry the operation.", instance);
        return ResponseEntity.status(HttpStatus.CONFLICT)
                .contentType(MediaType.APPLICATION_PROBLEM_JSON)
                .body(problem);
    }

    @ExceptionHandler(UserNotFoundException.class)
    public ResponseEntity<ApiProblem> onUserNotFound(UserNotFoundException ex,
                                                     HttpServletRequest request) {
        String instance = request.getRequestURI();
        ApiProblem problem = ApiProblem.of(ErrorCode.USER_NOT_FOUND,
                "The target user does not exist.", instance);
        return ResponseEntity.status(HttpStatus.NOT_FOUND)
                .contentType(MediaType.APPLICATION_PROBLEM_JSON)
                .body(problem);
    }

    @ExceptionHandler(ResourceNotOwnedException.class)
    public ResponseEntity<ApiProblem> onResourceNotOwned(ResourceNotOwnedException ex,
                                                         HttpServletRequest request) {
        String instance = request.getRequestURI();
        authMetrics.recordAuthorizationDeniedOwnership();
        ApiProblem problem = ApiProblem.of(ErrorCode.RESOURCE_NOT_OWNED,
                "The caller does not own the requested resource.", instance);
        return ResponseEntity.status(HttpStatus.FORBIDDEN)
                .contentType(MediaType.APPLICATION_PROBLEM_JSON)
                .body(problem);
    }

    /**
     * Maps the 10-active-key cap rejection to a 409 API_KEY_LIMIT_REACHED problem
     * whose detail tells the user to revoke an existing key first.
     */
    @ExceptionHandler(ApiKeyLimitReachedException.class)
    public ResponseEntity<ApiProblem> onApiKeyLimitReached(ApiKeyLimitReachedException ex,
                                                           HttpServletRequest request) {
        String instance = request.getRequestURI();
        ApiProblem problem = ApiProblem.of(ErrorCode.API_KEY_LIMIT_REACHED,
                "The maximum number of active API keys has been reached. Revoke an existing key before creating a new one.",
                instance);
        return ResponseEntity.status(HttpStatus.CONFLICT)
                .contentType(MediaType.APPLICATION_PROBLEM_JSON)
                .body(problem);
    }

    /**
     * Maps unknown, revoked, expired, and non-owned keys to a byte-identical 404
     * API_KEY_NOT_FOUND problem; never discloses which condition applied.
     */
    @ExceptionHandler(ApiKeyNotFoundException.class)
    public ResponseEntity<ApiProblem> onApiKeyNotFound(ApiKeyNotFoundException ex,
                                                       HttpServletRequest request) {
        String instance = request.getRequestURI();
        ApiProblem problem = ApiProblem.of(ErrorCode.API_KEY_NOT_FOUND,
                "The API key could not be found.", instance);
        return ResponseEntity.status(HttpStatus.NOT_FOUND)
                .contentType(MediaType.APPLICATION_PROBLEM_JSON)
                .body(problem);
    }

    /**
     * Maps a no-op tier change to a 409 TIER_UNCHANGED problem.
     */
    @ExceptionHandler(TierUnchangedException.class)
    public ResponseEntity<ApiProblem> onTierUnchanged(TierUnchangedException ex,
                                                      HttpServletRequest request) {
        String instance = request.getRequestURI();
        ApiProblem problem = ApiProblem.of(ErrorCode.TIER_UNCHANGED,
                "The requested tier is already the current tier.", instance);
        return ResponseEntity.status(HttpStatus.CONFLICT)
                .contentType(MediaType.APPLICATION_PROBLEM_JSON)
                .body(problem);
    }

    /**
     * Maps an unrecognized tier value to a 400 INVALID_TIER problem.
     */
    @ExceptionHandler(InvalidTierException.class)
    public ResponseEntity<ApiProblem> onInvalidTier(InvalidTierException ex,
                                                    HttpServletRequest request) {
        String instance = request.getRequestURI();
        ApiProblem problem = ApiProblem.of(ErrorCode.INVALID_TIER,
                "The submitted tier is not one of FREE, PRO, or ENTERPRISE.", instance);
        return ResponseEntity.status(HttpStatus.BAD_REQUEST)
                .contentType(MediaType.APPLICATION_PROBLEM_JSON)
                .body(problem);
    }

    @ExceptionHandler(AccessDeniedException.class)
    public ResponseEntity<ApiProblem> onAccessDenied(AccessDeniedException ex)
            throws AccessDeniedException {
        throw ex;
    }

    @ExceptionHandler(IllegalArgumentException.class)
    public ResponseEntity<ApiProblem> onInvalidArgument(IllegalArgumentException ex,
                                                        HttpServletRequest request) {
        String instance = request.getRequestURI();
        ApiProblem problem = ApiProblem.of(ErrorCode.VALIDATION_ERROR,
                "The request payload is invalid.", instance);
        return ResponseEntity.status(HttpStatus.BAD_REQUEST)
                .contentType(MediaType.APPLICATION_PROBLEM_JSON)
                .body(problem);
    }

    @ExceptionHandler(Exception.class)
    public ResponseEntity<ApiProblem> onUnexpected(Exception ex, HttpServletRequest request) {
        String instance = request.getRequestURI();
        log.error("Unexpected error while processing request {}", instance, ex);
        ApiProblem problem = ApiProblem.internal(instance);
        return ResponseEntity.status(HttpStatus.INTERNAL_SERVER_ERROR)
                .contentType(MediaType.APPLICATION_PROBLEM_JSON)
                .body(problem);
    }

    private void recordLoginValidationErrorIfNeeded(HttpServletRequest request) {
        if (LOGIN_ENDPOINT.equals(request.getRequestURI())) {
            authMetrics.recordLoginValidationError();
        }
    }

    private ErrorCode resolveValidationCode(MethodArgumentNotValidException ex,
                                            HttpServletRequest request) {
        if (!REGISTRATION_ENDPOINT.equals(request.getRequestURI())) {
            return ErrorCode.VALIDATION_ERROR;
        }
        for (FieldError fieldError : ex.getBindingResult().getFieldErrors()) {
            if (PASSWORD_FIELD.equals(fieldError.getField())) {
                return ErrorCode.WEAK_PASSWORD;
            }
        }
        return ErrorCode.VALIDATION_ERROR;
    }

    private String resolveValidationDetail(MethodArgumentNotValidException ex) {
        FieldError first = ex.getBindingResult().getFieldErrors().stream().findFirst().orElse(null);
        if (first == null) {
            return "The request payload is invalid.";
        }
        String message = first.getDefaultMessage();
        if (message == null || message.isBlank()) {
            message = "is invalid";
        }
        return "Field '" + first.getField() + "' " + message;
    }
}
