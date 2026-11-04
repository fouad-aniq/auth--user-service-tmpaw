package com.platform.auth.user.api;

import com.platform.auth.user.application.RegisterUser;
import com.platform.auth.user.application.RegisterUserCommand;
import com.platform.auth.user.application.RegisterUserResult;
import io.swagger.v3.oas.annotations.Operation;
import jakarta.validation.Valid;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * Inbound HTTP adapter for user registration.
 *
 * <p>Contains no business logic: it binds and Bean-Validates the inbound
 * payload, converts it into the application-layer command, delegates to the
 * {@link RegisterUser} use case, and maps the result to the HTTP contract.</p>
 *
 * <p>The endpoint is versioned under /api/v1 per the platform blueprint:
 * POST /api/v1/auth/register.</p>
 */
@RestController
@RequestMapping("/api/v1/auth")
public class RegistrationController {

    private final RegisterUser registerUser;

    public RegistrationController(RegisterUser registerUser) {
        this.registerUser = registerUser;
    }

    @PostMapping("/register")
    @Operation(summary = "Register a new user account")
    public ResponseEntity<RegisterUserResponse> register(@Valid @RequestBody RegisterUserRequest request) {
        RegisterUserCommand command = new RegisterUserCommand(
                request.email(),
                request.displayName(),
                request.password().toCharArray());

        RegisterUserResult result = registerUser.register(command);
        return ResponseEntity.status(HttpStatus.CREATED).body(RegisterUserResponse.from(result));
    }
}
