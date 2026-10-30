package com.platform.auth.token.infrastructure;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jwt.SignedJWT;
import com.platform.auth.token.domain.AccessToken;
import com.platform.auth.token.domain.SigningKeyProvider;
import com.platform.auth.token.domain.TokenClaims;
import com.platform.auth.token.domain.TokenSigner;
import org.springframework.stereotype.Component;

/**
 * Nimbus-backed {@link TokenSigner} implementation. Builds the JWS header with
 * {@code alg=RS256} and the {@code kid} of the active signing key, then signs
 * the claim set with the private key that never leaves the service.
 */
@Component
public class NimbusTokenSigner implements TokenSigner {

    private final SigningKeyProvider signingKeyProvider;

    public NimbusTokenSigner(SigningKeyProvider signingKeyProvider) {
        this.signingKeyProvider = signingKeyProvider;
    }

    @Override
    public AccessToken sign(TokenClaims claims) {
        try {
            JWSHeader header = new JWSHeader.Builder(JWSAlgorithm.RS256)
                    .keyID(signingKeyProvider.activeKid())
                    .build();
            SignedJWT jwt = new SignedJWT(header, claims.toJwtClaimsSet());
            jwt.sign(new RSASSASigner(signingKeyProvider.activePrivateKey()));
            return AccessToken.of(jwt.serialize(), claims.exp());
        } catch (JOSEException ex) {
            throw new IllegalStateException("Failed to sign access token", ex);
        }
    }
}
