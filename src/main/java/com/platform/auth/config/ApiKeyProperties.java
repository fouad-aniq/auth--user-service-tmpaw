package com.platform.auth.config;

import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.stereotype.Component;

/**
 * Configuration for API key generation and lifecycle.
 *
 * <p>Binds {@code auth.api-key.*} properties. The {@code environment} segment
 * is embedded in the public prefix ({@code ak_{env}_{8 chars}}); the secret
 * byte length defaults to 32 bytes of SecureRandom entropy; the per-user cap
 * of active keys defaults to 10.</p>
 */
@Component
@ConfigurationProperties(prefix = "auth.api-key")
public class ApiKeyProperties {

    private String environment = "live";
    private int secretByteLength = 32;
    private int maxActiveKeysPerUser = 10;

    public String getEnvironment() {
        return environment;
    }

    public void setEnvironment(String environment) {
        this.environment = environment;
    }

    public int getSecretByteLength() {
        return secretByteLength;
    }

    public void setSecretByteLength(int secretByteLength) {
        this.secretByteLength = secretByteLength;
    }

    public int getMaxActiveKeysPerUser() {
        return maxActiveKeysPerUser;
    }

    public void setMaxActiveKeysPerUser(int maxActiveKeysPerUser) {
        this.maxActiveKeysPerUser = maxActiveKeysPerUser;
    }
}
