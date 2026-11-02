package com.platform.auth.authentication.api;

import com.platform.auth.authentication.application.ConfirmPasswordReset;
import com.platform.auth.authentication.application.ConfirmPasswordResetCommand;
import com.platform.auth.authentication.application.RequestPasswordReset;
import com.platform.auth.authentication.application.RequestPasswordResetCommand;
import jakarta.validation.Valid;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * Public password-reset endpoints.
 *
 * <ul>
 *   <li>POST /api/v1/auth/password-reset/request — always returns the identical
 *       202 body whether or not the email is registered (non-enumeration).</li>
 *   <li>POST /api/v1/auth/password-reset/confirm — 204 No Content on success;
 *       any token failure maps to a generic 400 INVALID_RESET_TOKEN.</li>
 * </ul>
 */
@RestController
@RequestMapping("/api/v1/auth/password-reset")
public class PasswordResetController {

    private final RequestPasswordReset requestPasswordReset;
    private final ConfirmPasswordReset confirmPasswordReset;

    public PasswordResetController(RequestPasswordReset requestPasswordReset,
                                   ConfirmPasswordReset confirmPasswordReset) {
        this.requestPasswordReset = requestPasswordReset;
        this.confirmPasswordReset = confirmPasswordReset;
    }

    @PostMapping("/request")
    public ResponseEntity<PasswordResetResponse> request(@Valid @RequestBody PasswordResetRequest request) {
        requestPasswordReset.request(RequestPasswordResetCommand.of(request.getEmail()));
        return ResponseEntity.accepted().body(PasswordResetResponse.accepted());
    }

    @PostMapping("/confirm")
    public ResponseEntity<Void> confirm(@Valid @RequestBody PasswordResetConfirmRequest request) {
        confirmPasswordReset.confirm(ConfirmPasswordResetCommand.of(
                request.getToken(), request.getNewPassword().toCharArray()));
        return ResponseEntity.noContent().build();
    }
}
