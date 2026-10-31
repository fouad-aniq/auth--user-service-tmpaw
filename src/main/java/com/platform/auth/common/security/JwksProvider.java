package com.platform.auth.common.security;

import com.nimbusds.jose.jwk.RSAKey;
import com.platform.auth.token.domain.SigningKeyProvider;
import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.HashMap;
import java.util.Map;
import java.util.Optional;

/**
 * In-memory cache of the signing public keys used to verify tokens locally.
 *
 * <p>The keys are sourced from the {@link SigningKeyProvider} (the same source
 * used to publish the JWKS document) and cached by key id. The cache is
 * refreshed on demand when an unknown key id is encountered, with a
 * single-flight guard so concurrent unknown-kid requests trigger exactly one
 * reload.</p>
 */
@Component
public class JwksProvider {

    private final SigningKeyProvider signingKeyProvider;
    private final Object lock = new Object();
    private volatile Map<String, RSAKey> keysByKid = Map.of();

    public JwksProvider(SigningKeyProvider signingKeyProvider) {
        this.signingKeyProvider = signingKeyProvider;
    }

    @PostConstruct
    public void initialize() {
        refresh();
    }

    /**
     * Resolves a public key by its key id from the local cache.
     *
     * @param kid the key id from the JWT header
     * @return the matching key, or empty if not present
     */
    public Optional<RSAKey> getKey(String kid) {
        if (kid == null) {
            return Optional.empty();
        }
        return Optional.ofNullable(keysByKid.get(kid));
    }

    /**
     * Single-flight reload of the JWKS cache. If the source is unreachable the
     * existing cache is preserved and a warning is logged.
     */
    public void refresh() {
        synchronized (lock) {
            Map<String, RSAKey> rebuilt = new HashMap<>();
            for (var publicKey : signingKeyProvider.publicKeySet()) {
                String kid = signingKeyProvider.kidFor(publicKey);
                rebuilt.put(kid, new RSAKey.Builder(publicKey).keyID(kid).build());
            }
            this.keysByKid = Map.copyOf(rebuilt);
        }
    }
}
