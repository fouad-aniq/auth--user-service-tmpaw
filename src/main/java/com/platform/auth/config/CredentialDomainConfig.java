package com.platform.auth.config;

import com.platform.auth.authentication.domain.LockoutPolicy;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

/**
 * Wires the framework-free domain services used by the authentication and
 * credential modules as Spring beans, so the domain packages keep zero Spring
 * dependencies while application-layer use cases can inject them.
 *
 * <p>The {@link LockoutPolicy} is a pure domain service (5-failure/15-minute
 * lockout with self-heal); it is registered here rather than annotated with
 * {@code @Component} to preserve the domain's framework independence.</p>
 */
@Configuration
public class CredentialDomainConfig {

    @Bean
    public LockoutPolicy lockoutPolicy() {
        return new LockoutPolicy();
    }
}
