package com.platform.auth.common.error;

import com.platform.auth.authentication.application.AccountLockedException;
import com.platform.auth.authentication.application.InvalidCredentialsException;
import com.platform.auth.authentication.application.InvalidRefreshTokenException;
import com.platform.auth.common.security.RevocationStoreUnavailableException;
import com.platform.auth.common.security.TokenValidationException;
import com.platform.auth.credential.domain.WeakPasswordException;
import com.platform.auth.observability.AuthMetrics;
import com.platform.auth.user.application.EmailAlreadyRegisteredException;
import jakarta.servlet.http.HttpServletRequest;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.http.converter.HttpMessageNotReadableException;
import org.springframework.validation.FieldError;
import org.springframework.web.bind.MethodArgumentNotValidException;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RestControllerAdvice;

/**
 * Renders every failure as an RFC 7807 {@code application/problem+json} response with a
 * stable machine-readable {@code code} field. Internal details are never leaked to the
 * client; unexpected failures are logged server-side only.
 *
 * <p>Authentication failures are non-enumerating: unknown email, wrong password, and
 * suspended/pending accounts all produce a byte-identical 401 INVALID_CREDENTIALS body.
 * The only observable difference is ACCOUNT_LOCKED (423), which is returned only after a
 * correct password was supplied — proving the caller already knows the credential.</p>
 *
 * <p>Every refresh failure (unknown, expired, already-used, revoked, replayed, non-owned,
 * or account no longer allowed to authenticate) maps to a byte-identical 401
 * INVALID_REFRESH_TOKEN problem; the handler never discloses which condition applied.</p>
 */
@RestControllerAdvice
public class GlobalExceptionHandler {

    private static final Logger log = LoggerFactory.getLogger(GlobalExceptionHandler.class);

    private static final String PASSWORD_FIELD = "password";
    private static final String LOGIN_ENDPOINT = "/api/auth/login";
    private static final String REGISTRATION_ENDPOINT = "/api/auth/register";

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

    /**
     * Maps every refresh failure to a byte-identical 401 INVALID_REFRESH_TOKEN
     * problem; never discloses which condition applied.
     */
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

    /**
     * Fail-closed problem when Redis is unreachable on a revocation-sensitive
     * write path (refresh/logout). The degradation metric is already recorded by
     * the adapter and no token material is exposed.
     */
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
