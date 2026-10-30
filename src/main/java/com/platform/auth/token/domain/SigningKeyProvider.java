package com.platform.auth.token.domain;

import java.security.interfaces.RSAPrivateKey;
import java.security.interfaces.RSAPublicKey;
import java.util.List;

/**
 * Domain port exposing the active RSA signing key and the full publishable
 * public key set. The private key is resolved from Vault and never persisted
 * locally. During rotation both old and new public keys are present and the
 * active key is always included.
 */
public interface SigningKeyProvider {

    /**
     * @return the key currently used for signing
     */
    RSAPrivateKey activePrivateKey();

    /**
     * @return the stable key id embedded in the JWT header
     */
    String activeKid();

    /**
     * @return the full publishable public key set; always contains the active key
     */
    List<RSAPublicKey> publicKeySet();

    /**
     * Resolves the stable key id for a public key from
     * {@link #publicKeySet()}. The active signing key always maps to
     * {@link #activeKid()}; pre-published rotation keys map to their own
     * stable kid so the JWKS document remains valid across a key rollover.
     *
     * @param publicKey a public key from the publishable key set
     * @return the stable key id for the given public key
     */
    String kidFor(RSAPublicKey publicKey);
}
