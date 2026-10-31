package com.platform.auth.internal.application;

import com.platform.auth.common.security.JwtVerifier;
import com.platform.auth.common.security.TokenValidationException;
import com.platform.auth.common.security.VerifiedTokenClaims;
import com.platform.auth.observability.AuthMetrics;
import org.springframework.stereotype.Service;

/**
 * Internal verification use case. Reuses the exact same local RS256
 * verification logic as the JWT filter (signature, kid with
 * refresh-on-unknown-kid, iat, exp, revocation extension point) and returns a
 * compact principal DTO.
 *
 * <p>Failures surface the same stable error codes ({@code INVALID_TOKEN},
 * {@code TOKEN_EXPIRED}) as the filter so 401 responses stay predictable and
 * machine-readable.</p>
 */
@Service
public class ValidateToken {

    private final JwtVerifier jwtVerifier;
    private final AuthMetrics authMetrics;

    public ValidateToken(JwtVerifier jwtVerifier, AuthMetrics authMetrics) {
        this.jwtVerifier = jwtVerifier;
        this.authMetrics = authMetrics;
    }

    /**
     * Verifies the token and returns the compact principal DTO.
     *
     * @param compactToken the compact JWS bearer token
     * @return the verified principal
     * @throws TokenValidationException with a stable code on any failure
     */
    public TokenValidationResult validate(String compactToken) {
        try {
            VerifiedTokenClaims claims = jwtVerifier.verify(compactToken);
            authMetrics.recordJwtValidationSuccess();
            return TokenValidationResult.of(
                    claims.sub(), claims.roles(), claims.tier(), claims.exp());
        } catch (TokenValidationException ex) {
            if (TokenValidationException.CODE_EXPIRED.equals(ex.code())) {
                authMetrics.recordJwtValidationExpired();
            } else {
                authMetrics.recordJwtValidationInvalidSignature();
            }
            throw ex;
        }
    }
}
