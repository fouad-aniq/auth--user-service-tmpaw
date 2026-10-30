package com.platform.auth.token.infrastructure;

import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.KeyUse;
import com.nimbusds.jose.jwk.RSAKey;
import com.platform.auth.token.domain.SigningKeyProvider;
import org.springframework.stereotype.Component;

import java.security.interfaces.RSAPublicKey;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Builds the JWKS document from the publishable public key set. Public material
 * only — no private key is ever exposed. The active signing key is always
 * included; during rotation both old and new keys are present.
 */
@Component
public class NimbusJwksSerializer {

    private final SigningKeyProvider signingKeyProvider;

    public NimbusJwksSerializer(SigningKeyProvider signingKeyProvider) {
        this.signingKeyProvider = signingKeyProvider;
    }

    /**
     * Serializes the public key set via Nimbus {@link JWKSet#toJSONObject()}.
     * Each key carries its own stable kid so the document remains valid during
     * a rotation rollover.
     *
     * @return the JWKS document as a JSON-ready map
     */
    public Map<String, Object> toJwksDocument() {
        List<com.nimbusds.jose.jwk.JWK> keys = signingKeyProvider.publicKeySet().stream()
                .map(this::toRsaKey)
                .map(key -> (com.nimbusds.jose.jwk.JWK) key)
                .toList();
        JWKSet jwkSet = new JWKSet(keys);
        Map<String, Object> document = new LinkedHashMap<>();
        document.put("keys", jwkSet.toJSONObject().get("keys"));
        return document;
    }

    private RSAKey toRsaKey(RSAPublicKey publicKey) {
        return new RSAKey.Builder(publicKey)
                .keyUse(KeyUse.SIGNATURE)
                .algorithm(JWSAlgorithm.RS256)
                .keyID(signingKeyProvider.kidFor(publicKey))
                .build();
    }
}
