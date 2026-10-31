package com.platform.auth.token.infrastructure;

import com.platform.auth.config.TokenProperties;
import com.platform.auth.token.domain.SigningKeyProvider;
import jakarta.annotation.PostConstruct;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.stereotype.Component;
import org.springframework.vault.core.VaultTemplate;
import org.springframework.vault.support.VaultResponse;

import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.interfaces.RSAPrivateKey;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;

/**
 * Resolves the RSA private signing key from HashiCorp Vault at startup and
 * exposes the active key plus the full publishable public key set.
 *
 * <p>When a {@link VaultTemplate} bean is present (Vault enabled), the key is
 * resolved from the configured Vault path and the application fails fast if
 * Vault is unreachable or the key is missing. When Vault is not configured
 * (local development and tests), an ephemeral RSA key pair is generated so the
 * service remains runnable; this key is never persisted and changes on restart.</p>
 *
 * <p>Rotation safety: Vault data may additionally carry a {@code nextPublicKey}
 * (with an optional {@code nextKeyId}). The pre-rotation key is published in
 * the JWKS document before it becomes active, so downstream services can
 * already cache it; the active key is always included in the set.</p>
 */
@Component
public class VaultSigningKeyProvider implements SigningKeyProvider {

    private static final Logger log = LoggerFactory.getLogger(VaultSigningKeyProvider.class);

    private static final String PRIVATE_KEY_FIELD = "privateKey";
    private static final String PUBLIC_KEY_FIELD = "publicKey";
    private static final String NEXT_PUBLIC_KEY_FIELD = "nextPublicKey";
    private static final String NEXT_KEY_ID_FIELD = "nextKeyId";
    private static final String NEXT_KID_SUFFIX = "-next";

    private final ObjectProvider<VaultTemplate> vaultTemplateProvider;
    private final TokenProperties tokenProperties;

    private RSAPrivateKey activePrivateKey;
    private String activeKid;
    private List<RSAPublicKey> publicKeySet;
    private final Map<String, String> kidsByMaterial = new HashMap<>();

    public VaultSigningKeyProvider(ObjectProvider<VaultTemplate> vaultTemplateProvider,
                                   TokenProperties tokenProperties) {
        this.vaultTemplateProvider = vaultTemplateProvider;
        this.tokenProperties = tokenProperties;
    }

    /**
     * Resolves the signing key material at startup. Fails fast when Vault is
     * enabled but unreachable or the key data is incomplete.
     */
    @PostConstruct
    public void initialize() {
        VaultTemplate vaultTemplate = vaultTemplateProvider.getIfAvailable();
        if (vaultTemplate != null) {
            try {
                resolveFromVault(vaultTemplate);
                return;
            } catch (Exception ex) {
                throw new IllegalStateException(
                        "Failed to resolve RSA signing key from Vault at path "
                                + tokenProperties.getVaultSigningKeyPath(), ex);
            }
        }
        generateEphemeralKey();
    }

    private void resolveFromVault(VaultTemplate vaultTemplate) throws Exception {
        VaultResponse response = vaultTemplate.read(tokenProperties.getVaultSigningKeyPath());
        if (response == null || response.getData() == null) {
            throw new IllegalStateException(
                    "No signing key found at Vault path " + tokenProperties.getVaultSigningKeyPath());
        }
        Map<String, Object> data = secretData(response);
        Object privateKeyValue = data.get(PRIVATE_KEY_FIELD);
        Object publicKeyValue = data.get(PUBLIC_KEY_FIELD);
        if (!(privateKeyValue instanceof String privateKeyPem)
                || !(publicKeyValue instanceof String publicKeyPem)) {
            throw new IllegalStateException(
                    "Vault signing key data must contain '" + PRIVATE_KEY_FIELD
                            + "' and '" + PUBLIC_KEY_FIELD + "' string fields");
        }
        this.activePrivateKey = parsePrivateKey(privateKeyPem);
        RSAPublicKey publicKey = parsePublicKey(publicKeyPem);
        this.activeKid = tokenProperties.getKeyId();
        this.publicKeySet = new ArrayList<>(2);
        this.publicKeySet.add(publicKey);
        this.kidsByMaterial.clear();
        this.kidsByMaterial.put(materialId(publicKey), activeKid);

        publishNextKeyIfPresent(data);

        this.publicKeySet = List.copyOf(publicKeySet);
        log.info("Resolved RSA signing key from Vault with kid={}", activeKid);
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
     * Publishes the pre-rotation key ({@code nextPublicKey}) in the public key
     * set before it becomes the active signing key.
     */
    private void publishNextKeyIfPresent(Map<String, Object> data) throws Exception {
        Object nextPublicValue = data.get(NEXT_PUBLIC_KEY_FIELD);
        if (!(nextPublicValue instanceof String nextPublicKeyPem) || nextPublicKeyPem.isBlank()) {
            return;
        }
        RSAPublicKey nextPublicKey = parsePublicKey(nextPublicKeyPem);
        String nextKid = activeKid + NEXT_KID_SUFFIX;
        if (data.get(NEXT_KEY_ID_FIELD) instanceof String configured && !configured.isBlank()) {
            nextKid = configured;
        }
        this.publicKeySet.add(nextPublicKey);
        this.kidsByMaterial.put(materialId(nextPublicKey), nextKid);
        log.info("Published pre-rotation RSA public key with kid={} alongside active kid={}",
                nextKid, activeKid);
    }

    private void generateEphemeralKey() {
        try {
            KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
            generator.initialize(2048);
            KeyPair keyPair = generator.generateKeyPair();
            RSAPublicKey publicKey = (RSAPublicKey) keyPair.getPublic();
            this.activePrivateKey = (RSAPrivateKey) keyPair.getPrivate();
            this.activeKid = tokenProperties.getKeyId();
            this.publicKeySet = List.of(publicKey);
            this.kidsByMaterial.clear();
            this.kidsByMaterial.put(materialId(publicKey), activeKid);
            log.warn("Vault is not configured; generated an ephemeral RSA signing key with kid={}. "
                    + "This key is not persisted and will change on restart. Do not use in production.",
                    activeKid);
        } catch (Exception ex) {
            throw new IllegalStateException("Failed to generate ephemeral RSA signing key", ex);
        }
    }

    private RSAPrivateKey parsePrivateKey(String pem) throws Exception {
        byte[] decoded = decodePem(pem);
        KeyFactory factory = KeyFactory.getInstance("RSA");
        return (RSAPrivateKey) factory.generatePrivate(new PKCS8EncodedKeySpec(decoded));
    }

    private RSAPublicKey parsePublicKey(String pem) throws Exception {
        byte[] decoded = decodePem(pem);
        KeyFactory factory = KeyFactory.getInstance("RSA");
        return (RSAPublicKey) factory.generatePublic(new X509EncodedKeySpec(decoded));
    }

    private byte[] decodePem(String pem) {
        String base64 = pem
                .replaceAll("-----BEGIN (.*)-----", "")
                .replaceAll("-----END (.*)-----", "")
                .replaceAll("\\s", "");
        return Base64.getDecoder().decode(base64);
    }

    private static String materialId(RSAPublicKey publicKey) {
        return publicKey.getModulus() + ":" + publicKey.getPublicExponent();
    }

    @Override
    public RSAPrivateKey activePrivateKey() {
        return activePrivateKey;
    }

    @Override
    public String activeKid() {
        return activeKid;
    }

    @Override
    public List<RSAPublicKey> publicKeySet() {
        return publicKeySet;
    }

    @Override
    public String kidFor(RSAPublicKey publicKey) {
        Objects.requireNonNull(publicKey, "publicKey must not be null");
        String kid = kidsByMaterial.get(materialId(publicKey));
        if (kid == null) {
            throw new IllegalArgumentException("Unknown public key in the signing key set");
        }
        return kid;
    }
}
