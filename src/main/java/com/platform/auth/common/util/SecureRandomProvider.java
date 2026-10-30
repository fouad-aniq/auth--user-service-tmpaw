package com.platform.auth.common.util;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

import java.security.SecureRandom;

/**
 * Exposes the single shared {@link SecureRandom} used to generate opaque
 * refresh-token material. A single cryptographically strong source is shared
 * across the service; it is never a source of logging.
 */
@Configuration
public class SecureRandomProvider {

    private final SecureRandom secureRandom = new SecureRandom();

    /**
     * Returns the shared {@link SecureRandom} bean.
     *
     * @return the shared secure random source
     */
    @Bean
    public SecureRandom secureRandom() {
        return secureRandom;
    }
}
