package com.platform.auth.authentication.api;

import com.platform.auth.authentication.application.AuthenticateUser;
import com.platform.auth.authentication.application.AuthenticateUserCommand;
import com.platform.auth.authentication.application.AuthenticationResult;
import com.platform.auth.authentication.application.InvalidRefreshTokenException;
import com.platform.auth.authentication.application.LogoutAllCommand;
import com.platform.auth.authentication.application.LogoutCommand;
import com.platform.auth.authentication.application.RefreshSession;
import com.platform.auth.authentication.application.RefreshSessionCommand;
import com.platform.auth.authentication.application.RefreshSessionResult;
import com.platform.auth.authentication.application.RevokeAllSessions;
import com.platform.auth.authentication.application.RevokeSession;
import com.platform.auth.common.security.AuthenticatedPrincipal;
import jakarta.validation.Valid;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * HTTP adapter for the authentication surface. Validates payloads, delegates to
 * the application use cases, and returns the appropriate status codes. No
 * business logic lives in the controller.
 *
 * <p>All public auth endpoints are versioned under /api/v1 per the platform
 * blueprint:</p>
 *
 * <ul>
 *   <li>POST /api/v1/auth/login — 200 with the token pair</li>
 *   <li>POST /api/v1/auth/refresh — 200 with the rotated token pair</li>
 *   <li>POST /api/v1/auth/logout — 204 No Content (idempotent)</li>
 *   <li>POST /api/v1/auth/logout-all — 204 No Content (idempotent)</li>
 * </ul>
 */
@RestController
@RequestMapping("/api/v1/auth")
public class AuthController {

    private final AuthenticateUser authenticateUser;
    private final RefreshSession refreshSession;
    private final RevokeSession revokeSession;
    private final RevokeAllSessions revokeAllSessions;

    public AuthController(AuthenticateUser authenticateUser,
                          RefreshSession refreshSession,
                          RevokeSession revokeSession,
                          RevokeAllSessions revokeAllSessions) {
        this.authenticateUser = authenticateUser;
        this.refreshSession = refreshSession;
        this.revokeSession = revokeSession;
        this.revokeAllSessions = revokeAllSessions;
    }

    @PostMapping("/login")
    public ResponseEntity<LoginResponse> login(@Valid @RequestBody LoginRequest request) {
        AuthenticateUserCommand command = AuthenticateUserCommand.of(
                request.getEmail(),
                request.getPassword().toCharArray());
        AuthenticationResult result = authenticateUser.authenticate(command);
        return ResponseEntity.ok(LoginResponse.from(result));
    }

    @PostMapping("/refresh")
    public ResponseEntity<RefreshResponse> refresh(@Valid @RequestBody RefreshRequest request,
                                                   @AuthenticationPrincipal AuthenticatedPrincipal principal) {
        if (principal == null) {
            throw new InvalidRefreshTokenException();
        }
        RefreshSessionCommand command = RefreshSessionCommand.of(
                request.getRefreshToken(), principal.userId());
        RefreshSessionResult result = refreshSession.refresh(command);
        return ResponseEntity.ok(RefreshResponse.from(result));
    }

    @PostMapping("/logout")
    public ResponseEntity<Void> logout(@Valid @RequestBody LogoutRequest request,
                                       @AuthenticationPrincipal AuthenticatedPrincipal principal) {
        LogoutCommand command = LogoutCommand.of(
                principal.userId(),
                principal.jti(),
                principal.tokenExpiresAt(),
                request.getRefreshToken());
        revokeSession.revoke(command);
        return ResponseEntity.noContent().build();
    }

    @PostMapping("/logout-all")
    public ResponseEntity<Void> logoutAll(@AuthenticationPrincipal AuthenticatedPrincipal principal) {
        LogoutAllCommand command = LogoutAllCommand.of(principal.userId());
        revokeAllSessions.revokeAll(command);
        return ResponseEntity.noContent().build();
    }
}
