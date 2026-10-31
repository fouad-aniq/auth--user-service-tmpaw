package com.platform.auth.config;

import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.stereotype.Component;

import java.time.Duration;

/**
 * Binds the {@code auth.token.*} configuration values validated at startup.
 *
 * <p>Access tokens live exactly 15 minutes (PT15M) so {@code exp - iat = 900s};
 * refresh tokens live exactly 7 days (P7D) so {@code refreshExpiresIn = 604800s}.</p>
 */
@Component
@ConfigurationProperties(prefix = "auth.token")
public class TokenProperties {

    private Duration accessTokenTtl = Duration.ofMinutes(15);
    private Duration refreshTokenTtl = Duration.ofDays(7);
    private String keyId = "auth-key-1";
    private String vaultSigningKeyPath = "secret/data/auth/signing-key";
    private Duration jwksCacheMaxAge = Duration.ofHours(1);
    private String jwksUri = "http://localhost:8081/.well-known/jwks.json";

    public Duration getAccessTokenTtl() {
        return accessTokenTtl;
    }

    public void setAccessTokenTtl(Duration accessTokenTtl) {
        this.accessTokenTtl = accessTokenTtl;
    }

    public Duration getRefreshTokenTtl() {
        return refreshTokenTtl;
    }

    public void setRefreshTokenTtl(Duration refreshTokenTtl) {
        this.refreshTokenTtl = refreshTokenTtl;
    }

    public String getKeyId() {
        return keyId;
    }

    public void setKeyId(String keyId) {
        this.keyId = keyId;
    }

    public String getVaultSigningKeyPath() {
        return vaultSigningKeyPath;
    }

    public void setVaultSigningKeyPath(String vaultSigningKeyPath) {
        this.vaultSigningKeyPath = vaultSigningKeyPath;
    }

    public Duration getJwksCacheMaxAge() {
        return jwksCacheMaxAge;
    }

    public void setJwksCacheMaxAge(Duration jwksCacheMaxAge) {
        this.jwksCacheMaxAge = jwksCacheMaxAge;
    }

    public String getJwksUri() {
        return jwksUri;
    }

    public void setJwksUri(String jwksUri) {
        this.jwksUri = jwksUri;
    }
}
