package com.platform.auth.config;

import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.stereotype.Component;

import java.util.Set;

/**
 * Binds the {@code auth.internal.*} configuration values validated at startup.
 *
 * <p>The internal service key is resolved from Vault at startup and is never
 * committed, logged, or returned. Supported API versions gate the
 * {@code X-API-Version} header on {@code /internal/*}; older versions remain
 * supported for the agreed 90-day platform deprecation window.</p>
 */
@Component
@ConfigurationProperties(prefix = "auth.internal")
public class InternalProperties {

    private String internalKeyVaultPath = "secret/data/auth/internal-key";
    private Set<String> supportedApiVersions = Set.of("v1");

    public String getInternalKeyVaultPath() {
        return internalKeyVaultPath;
    }

    public void setInternalKeyVaultPath(String internalKeyVaultPath) {
        this.internalKeyVaultPath = internalKeyVaultPath;
    }

    public Set<String> getSupportedApiVersions() {
        return supportedApiVersions;
    }

    public void setSupportedApiVersions(Set<String> supportedApiVersions) {
        this.supportedApiVersions = supportedApiVersions;
    }

    /**
     * @param version the presented {@code X-API-Version} value
     * @return {@code true} when the version is in the supported set
     */
    public boolean isSupported(String version) {
        return version != null && supportedApiVersions.contains(version);
    }
}
