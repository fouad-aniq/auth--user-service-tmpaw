package com.platform.auth;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;

/**
 * Entry point of the Auth &amp; User Service.
 *
 * <p>Sits at the root of the service package tree so that component scanning
 * covers every feature module (user, credential, role, apikey), the shared
 * configuration, and the observability components.</p>
 */
@SpringBootApplication
public class AuthServiceApplication {

    public static void main(String[] args) {
        SpringApplication.run(AuthServiceApplication.class, args);
    }
}
