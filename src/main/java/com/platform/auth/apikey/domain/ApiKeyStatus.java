package com.platform.auth.apikey.domain;

/**
 * Lifecycle status of an API key.
 *
 * <p>REVOKED and EXPIRED are terminal and irreversible.
 */
public enum ApiKeyStatus {

    /** Usable while not past expiresAt. */
    ACTIVE,

    /** Terminal, immediate and irreversible. */
    REVOKED,

    /** Terminal, reached when expiresAt passes. */
    EXPIRED;

    /**
 * True when the status can never change again.
 */
 public boolean isTerminal() {
        return this == REVOKED || this == EXPIRED;
    }
}
