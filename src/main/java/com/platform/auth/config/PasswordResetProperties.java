package com.platform.auth.config;

import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.stereotype.Component;

import java.time.Duration;

/**
 * Configuration properties for the password-reset flow, bound from
 * {@code auth.password-reset.*}.
 *
 * <p>The token TTL defaults to 30 minutes and the token material to 32 bytes
 * (Base64url-encoded for the emailed link). The dev-only log sink toggle must
 * remain {@code false} in production so the plaintext reset link never reaches
 * any log sink. The per-IP and per-email rate limits guard the two public reset
 * endpoints against abuse and email-bombing.</p>
 */
@Component
@ConfigurationProperties(prefix = "auth.password-reset")
public class PasswordResetProperties {

    /**
     * Single-use reset-token validity window; fixed at 30 minutes (PT30M).
     */
    private Duration tokenTtl = Duration.ofMinutes(30);

    /**
     * Cryptographically random token material size; 32 bytes, Base64url-encoded
     * for the emailed link.
     */
    private int tokenByteLength = 32;

    /**
     * Dev-only toggle guarding the stubbed notification channel; when false the
     * plaintext reset link is never written to any log sink (production default).
     */
    private boolean devLogSinkEnabled = false;

    /**
     * Per-IP rate limit for the reset endpoints (e.g. 5 req/min).
     */
    private int perIpRequestsPerMinute = 5;

    /**
     * Per-email rate limit on the request endpoint to prevent email-bombing.
     */
    private int perEmailRequestsPerMinute = 5;

    public Duration getTokenTtl() {
        return tokenTtl;
    }

    public void setTokenTtl(Duration tokenTtl) {
        this.tokenTtl = tokenTtl;
    }

    public int getTokenByteLength() {
        return tokenByteLength;
    }

    public void setTokenByteLength(int tokenByteLength) {
        this.tokenByteLength = tokenByteLength;
    }

    public boolean isDevLogSinkEnabled() {
        return devLogSinkEnabled;
    }

    public void setDevLogSinkEnabled(boolean devLogSinkEnabled) {
        this.devLogSinkEnabled = devLogSinkEnabled;
    }

    public int getPerIpRequestsPerMinute() {
        return perIpRequestsPerMinute;
    }

    public void setPerIpRequestsPerMinute(int perIpRequestsPerMinute) {
        this.perIpRequestsPerMinute = perIpRequestsPerMinute;
    }

    public int getPerEmailRequestsPerMinute() {
        return perEmailRequestsPerMinute;
    }

    public void setPerEmailRequestsPerMinute(int perEmailRequestsPerMinute) {
        this.perEmailRequestsPerMinute = perEmailRequestsPerMinute;
    }
}
