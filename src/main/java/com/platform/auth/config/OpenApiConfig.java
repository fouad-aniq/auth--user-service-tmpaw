package com.platform.auth.config;

import io.swagger.v3.oas.models.OpenAPI;
import io.swagger.v3.oas.models.info.Contact;
import io.swagger.v3.oas.models.info.Info;
import io.swagger.v3.oas.models.info.License;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

/**
 * OpenAPI 3.1 metadata for the Auth &amp; User Service API surface.
 *
 * <p>The published specification (served by springdoc at /v3/api-docs) is the
 * source of truth for Pact contract verification and for the Web UI and
 * downstream services consuming the registration, login, refresh, logout,
 * logout-all, JWKS, internal validate, identity (/me, /permissions), role-admin,
 * password-reset, and admin account lifecycle contracts.</p>
 */
@Configuration
public class OpenApiConfig {

    @Bean
    public OpenAPI authServiceOpenApi() {
        return new OpenAPI()
                .info(new Info()
                        .title("Auth & User Service API")
                        .version("1.0.0")
                        .description("Platform authority for identity and access management. "
                                + "Exposes user registration, credential-based login that issues "
                                + "an RS256 access token and an opaque refresh token, session "
                                + "renewal via single-use rotating refresh tokens, current-session "
                                + "logout, logout-all, the public JWKS endpoint for local token "
                                + "verification, the credential-protected, "
                                + "X-API-Version-versioned GET /internal/auth/validate contract "
                                + "consumed as a fallback by URL Management and Analytics, the "
                                + "authenticated identity endpoints GET /api/v1/auth/me and "
                                + "GET /api/v1/auth/permissions exposing the caller's current "
                                + "account state and effective permissions, the admin-only "
                                + "role grant/revoke endpoints POST /api/v1/users/{userId}/roles "
                                + "and DELETE /api/v1/users/{userId}/roles/{role}, the public "
                                + "password-reset endpoints POST /api/v1/auth/password-reset/request "
                                + "and POST /api/v1/auth/password-reset/confirm, and the admin "
                                + "account lifecycle endpoints GET /api/v1/users, "
                                + "GET /api/v1/users/{userId}, and PATCH /api/v1/users/{userId}/status.")
                        .contact(new Contact()
                                .name("Platform Team")
                                .email("platform@example.com"))
                        .license(new License()
                                .name("Proprietary")));
    }
}
