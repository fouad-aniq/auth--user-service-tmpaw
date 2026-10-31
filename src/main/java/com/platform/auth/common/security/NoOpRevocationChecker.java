package com.platform.auth.common.security;

import org.springframework.stereotype.Component;

/**
 * No-op {@link RevocationChecker} for this ticket: always returns
 * {@code false}. Replaced by the Redis blacklist check in the token-lifecycle
 * ticket.
 */
@Component
public class NoOpRevocationChecker implements RevocationChecker {

    @Override
    public boolean isRevoked(String jti) {
        return false;
    }
}
