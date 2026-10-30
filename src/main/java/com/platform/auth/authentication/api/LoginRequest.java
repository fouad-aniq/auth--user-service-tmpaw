package com.platform.auth.authentication.api;

import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotBlank;

/**
 * Inbound login payload. The password is present but never logged or echoed
 * back. Unknown fields are rejected by the Jackson deserializer configuration.
 */
public class LoginRequest {

    @NotBlank(message = "is required")
    @Email(message = "is not a valid email address")
    private String email;

    @NotBlank(message = "is required")
    private String password;

    public LoginRequest() {
    }

    public String getEmail() {
        return email;
    }

    public void setEmail(String email) {
        this.email = email;
    }

    public String getPassword() {
        return password;
    }

    public void setPassword(String password) {
        this.password = password;
    }
}
