package com.platform.auth.authentication.api;

import com.platform.auth.authentication.application.AuthenticateUser;
import com.platform.auth.authentication.application.AuthenticateUserCommand;
import com.platform.auth.authentication.application.AuthenticationResult;
import jakarta.validation.Valid;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * HTTP adapter for POST /api/auth/login. Validates the payload, delegates to
 * the {@link AuthenticateUser} use case, and returns 200 with the token pair.
 * No business logic lives in the controller.
 */
@RestController
@RequestMapping("/api/auth")
public class AuthController {

    private final AuthenticateUser authenticateUser;

    public AuthController(AuthenticateUser authenticateUser) {
        this.authenticateUser = authenticateUser;
    }

    @PostMapping("/login")
    public ResponseEntity<LoginResponse> login(@Valid @RequestBody LoginRequest request) {
        AuthenticateUserCommand command = AuthenticateUserCommand.of(
                request.getEmail(),
                request.getPassword().toCharArray());
        AuthenticationResult result = authenticateUser.authenticate(command);
        return ResponseEntity.ok(LoginResponse.from(result));
    }
}
