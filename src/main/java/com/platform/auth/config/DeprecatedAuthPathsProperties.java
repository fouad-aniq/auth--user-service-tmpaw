package com.platform.auth.config;

import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.stereotype.Component;

/**
 * Configuration for the temporary deprecation window of the legacy
 * unversioned /api/auth/* paths.
 *
 * <p>When {@code auth.deprecated-paths.enabled=true} the five legacy paths
 * (login, register, refresh, logout, logout-all) are additionally opened
 * permitAll in the security filter chain and the
 * {@code DeprecatedAuthPathsController} answers them with 308 Permanent
 * Redirect responses carrying Deprecation, Sunset, and Link
 * rel=successor-version headers. The window is intended to stay open for one
 * release cycle; flipping {@code enabled} to false retires the aliases so the
 * old paths return 404 under deny-by-default.</p>
 */
@Component
@ConfigurationProperties(prefix = "auth.deprecated-paths")
public class DeprecatedAuthPathsProperties {

    /**
     * Toggles the temporary /api/auth/* deprecation aliases and their permitAll
     * matchers; true for one release cycle, then flipped to false so the old
     * paths return 404.
     */
    private boolean enabled = false;

    /**
     * ISO-8601 date emitted in the Sunset header on every deprecation redirect,
     * announcing when the unversioned paths stop responding.
     */
    private String sunset = "";

    public boolean isEnabled() {
        return enabled;
    }

    public void setEnabled(boolean enabled) {
        this.enabled = enabled;
    }

    public String getSunset() {
        return sunset;
    }

    public void setSunset(String sunset) {
        this.sunset = sunset;
    }
}
