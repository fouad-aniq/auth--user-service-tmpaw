package com.platform.auth.token.domain;

/**
 * Domain port for signing the access-token claim set. Implemented in the
 * infrastructure layer with Nimbus RSASSASigner over the Vault-resolved
 * private key, which never leaves the service.
 */
public interface TokenSigner {

    /**
     * RS256-signs the claim set with the active private key and sets the kid
     * header.
     *
     * @param claims the assembled claim set
     * @return the compact RS256 JWS value object
     */
    AccessToken sign(TokenClaims claims);
}
