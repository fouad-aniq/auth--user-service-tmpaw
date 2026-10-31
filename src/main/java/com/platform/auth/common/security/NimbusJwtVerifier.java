package com.platform.auth.common.security;

import com.nimbusds.jose.JWSVerifier;
import com.nimbusds.jose.crypto.RSASSAVerifier;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;

import java.time.Clock;
import java.time.Instant;
import java.util.Date;
import java.util.HashSet;
import java.util.List;
import java.util.Optional;
import java.util.Set;

/**
 * Local RS256 JWT verifier backed by Nimbus. Selects the public key by kid
 * from the cached JWKS, verifies the signature, and checks iat/exp. On an
 * unknown kid it refreshes the cache once and retries before rejecting.
 *
 * <p>Stateless and in-process: p99 &lt; 5 ms with zero network hops on the hot
 * path. Failures surface as {@link TokenValidationException} carrying a stable
 * code; the message never discloses why the token failed.</p>
 */
@Component
public class NimbusJwtVerifier implements JwtVerifier {

    private static final Logger log = LoggerFactory.getLogger(NimbusJwtVerifier.class);

    private static final String CLAIM_ROLES = "roles";
    private static final String CLAIM_TIER = "tier";
    private static final long CLOCK_SKEW_SECONDS = 60L;

    private final JwksProvider jwksProvider;
    private final Clock clock;
    private final RevocationChecker revocationChecker;

    public NimbusJwtVerifier(JwksProvider jwksProvider,
                             Clock clock,
                             RevocationChecker revocationChecker) {
        this.jwksProvider = jwksProvider;
        this.clock = clock;
        this.revocationChecker = revocationChecker;
    }

    @Override
    public VerifiedTokenClaims verify(String compactToken) {
        if (compactToken == null || compactToken.isBlank()) {
            throw new TokenValidationException(TokenValidationException.CODE_INVALID);
        }

        SignedJWT signedJwt;
        try {
            signedJwt = SignedJWT.parse(compactToken);
        } catch (Exception ex) {
            throw new TokenValidationException(TokenValidationException.CODE_INVALID);
        }

        String kid = signedJwt.getHeader().getKeyID();
        if (kid == null || kid.isBlank()) {
            throw new TokenValidationException(TokenValidationException.CODE_INVALID);
        }

        RSAKey rsaKey = resolveKey(kid);
        if (rsaKey == null) {
            throw new TokenValidationException(TokenValidationException.CODE_INVALID);
        }

        try {
            JWSVerifier verifier = new RSASSAVerifier(rsaKey.toRSAPublicKey());
            if (!signedJwt.verify(verifier)) {
                throw new TokenValidationException(TokenValidationException.CODE_INVALID);
            }
        } catch (TokenValidationException ex) {
            throw ex;
        } catch (Exception ex) {
            throw new TokenValidationException(TokenValidationException.CODE_INVALID);
        }

        JWTClaimsSet claims;
        try {
            claims = signedJwt.getJWTClaimsSet();
        } catch (Exception ex) {
            throw new TokenValidationException(TokenValidationException.CODE_INVALID);
        }

        Instant now = clock.instant();
        Date expiration = claims.getExpirationTime();
        if (expiration == null) {
            throw new TokenValidationException(TokenValidationException.CODE_INVALID);
        }
        if (expiration.toInstant().isBefore(now)) {
            throw new TokenValidationException(TokenValidationException.CODE_EXPIRED);
        }

        Date issuedAt = claims.getIssueTime();
        if (issuedAt != null && issuedAt.toInstant().isAfter(now.plusSeconds(CLOCK_SKEW_SECONDS))) {
            throw new TokenValidationException(TokenValidationException.CODE_INVALID);
        }

        String sub = claims.getSubject();
        if (sub == null || sub.isBlank()) {
            throw new TokenValidationException(TokenValidationException.CODE_INVALID);
        }

        String jti = claims.getJWTID();
        if (jti != null && revocationChecker.isRevoked(jti)) {
            throw new TokenValidationException(TokenValidationException.CODE_INVALID);
        }

        Set<String> roles = extractRoles(claims);
        String tier = extractTier(claims);

        return VerifiedTokenClaims.of(sub, roles, tier, expiration.toInstant(), jti, kid);
    }

    private RSAKey resolveKey(String kid) {
        Optional<RSAKey> cached = jwksProvider.getKey(kid);
        if (cached.isPresent()) {
            return cached.get();
        }
        jwksProvider.refresh();
        return jwksProvider.getKey(kid).orElse(null);
    }

    private Set<String> extractRoles(JWTClaimsSet claims) {
        Object raw = claims.getClaim(CLAIM_ROLES);
        if (raw instanceof List<?> list) {
            Set<String> roles = new HashSet<>(list.size());
            for (Object item : list) {
                if (item != null) {
                    roles.add(item.toString());
                }
            }
            return Set.copyOf(roles);
        }
        return Set.of();
    }

    private String extractTier(JWTClaimsSet claims) {
        Object raw = claims.getClaim(CLAIM_TIER);
        return raw == null ? null : raw.toString();
    }
}
