package com.platform.auth.common.security;

import com.platform.auth.config.InternalProperties;
import jakarta.annotation.PostConstruct;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.stereotype.Component;
import org.springframework.vault.core.VaultTemplate;
import org.springframework.vault.support.VaultResponse;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Map;

/**
 * Resolves the internal service API key from HashiCorp Vault at startup and
 * validates presented keys with a constant-time comparison. The key is never
 * committed, logged, or returned.
 *
 * <p>When Vault is disabled (local development and tests) the provider falls
 * back to a configured development key so the service remains runnable.</p>
 */
@Component
public class InternalKeyProvider {

    private static final Logger log = LoggerFactory.getLogger(InternalKeyProvider.class);

    private static final String KEY_FIELD = "internal-key";
    private static final String DEV_FALLBACK_KEY = "dev-internal-key";

    private final ObjectProvider<VaultTemplate> vaultTemplateProvider;
    private final InternalProperties internalProperties;
    private volatile String internalKey;

    public InternalKeyProvider(ObjectProvider<VaultTemplate> vaultTemplateProvider,
                               InternalProperties internalProperties) {
        this.vaultTemplateProvider = vaultTemplateProvider;
        this.internalProperties = internalProperties;
    }

    /**
     * Resolves the internal service key from Vault at startup. Fails fast if
     * Vault is reachable but the secret is missing; falls back to a development
     * key when Vault is not configured.
     */
    @PostConstruct
    public void initialize() {
        VaultTemplate vaultTemplate = vaultTemplateProvider.getIfAvailable();
        if (vaultTemplate == null) {
            log.warn("Vault is not configured; using development internal key fallback");
            this.internalKey = DEV_FALLBACK_KEY;
            return;
        }
        String path = internalProperties.getInternalKeyVaultPath();
        VaultResponse response = vaultTemplate.read(path);
        if (response == null || response.getData() == null) {
            throw new IllegalStateException("Internal service key not found in Vault at path " + path);
        }
        Map<String, Object> data = secretData(response);
        Object value = data.get(KEY_FIELD);
        if (value == null) {
            value = data.get("value");
        }
        if (value == null || value.toString().isBlank()) {
            throw new IllegalStateException("Internal service key is empty at Vault path " + path);
        }
        this.internalKey = value.toString();
        log.info("Internal service key resolved from Vault");
    }

    /**
     * Returns the secret payload of a Vault response. Reads of a KV version 2
     * data path through {@code VaultTemplate.read} return the versioned
     * envelope ({@code data: {data: {...}, metadata: {...}}}) — the actual
     * secret fields live in the nested data map, so the envelope is unwrapped
     * when both envelope markers are present. Flat (KV version 1) payloads
     * are returned unchanged.
     */
    @SuppressWarnings("unchecked")
    private static Map<String, Object> secretData(VaultResponse response) {
        Map<String, Object> data = response.getData();
        if (data.get("metadata") instanceof Map && data.get("data") instanceof Map) {
            return (Map<String, Object>) data.get("data");
        }
        return data;
    }

    /**
     * Constant-time comparison of the presented key against the resolved secret.
     *
     * @param presentedKey the value of the X-Internal-Key header
     * @return {@code true} when the presented key matches
     */
    public boolean matches(String presentedKey) {
        if (presentedKey == null || presentedKey.isBlank()) {
            return false;
        }
        String expected = internalKey;
        if (expected == null) {
            return false;
        }
        return MessageDigest.isEqual(
                presentedKey.getBytes(StandardCharsets.UTF_8),
                expected.getBytes(StandardCharsets.UTF_8));
    }
}
