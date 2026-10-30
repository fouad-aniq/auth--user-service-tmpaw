package com.platform.auth.config;

import io.swagger.v3.oas.models.OpenAPI;
import io.swagger.v3.oas.models.info.Contact;
import io.swagger.v3.oas.models.info.Info;
import io.swagger.v3.oas.models.info.License;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

/**
 * OpenAPI 3.1 metadata for the Auth & User Service API surface.
 *
 * <p>The published specification (served by springdoc at /v3/api-docs) is the
 * source of truth for Pact contract verification and for the Web UI and
 * downstream services consuming the registration, login, and JWKS contracts.</p>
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
                                + "an RS256 access token and an opaque refresh token, and the "
                                + "public JWKS endpoint for local token verification.")
                        .contact(new Contact()
                                .name("Platform Team")
                                .email("platform@example.com"))
                        .license(new License()
                                .name("Proprietary")));
    }
}
