package com.platform.auth.common.security;

/**
 * Shared local RS256 verification port. Parses the bearer token, selects the
 * public key by kid from the cached JWKS, verifies the RS256 signature, and
 * checks iat/exp. On unknown kid it refreshes the cache once and retries
 * before rejecting. Stateless and in-process — no per-request call to the Auth
 * Service or any other system.
 */
public interface JwtVerifier {

    /**
     * Verifies a compact JWS token.
     *
     * @param compactToken the compact JWS bearer token
     * @return the verified claim set
     * @throws TokenValidationException with a stable code on any failure
     */
    VerifiedTokenClaims verify(String compactToken);
}
