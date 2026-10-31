package com.platform.auth.token.application;

import com.platform.auth.authentication.domain.TokenFamilyId;
import com.platform.auth.config.TokenProperties;
import com.platform.auth.observability.AuthMetrics;
import com.platform.auth.token.domain.AccessToken;
import com.platform.auth.token.domain.RevocationStore;
import com.platform.auth.token.domain.TokenClaims;
import com.platform.auth.token.domain.TokenId;
import com.platform.auth.token.domain.TokenSigner;
import org.springframework.stereotype.Service;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Objects;

/**
 * Use case that mints an RS256 access token. Assembles the versioned claim set
 * (sub, roles, tier, iat, exp = iat + 15 min, jti) and signs it through the
 * {@link TokenSigner} port. The private key never leaves the service.
 *
 * <p>The session-aware overload additionally records the fresh jti against the
 * session family in the revocation store (TTL = access-token lifetime) so
 * whole-family revocation can blacklist outstanding access tokens. Used by
 * login and refresh.</p>
 */
@Service
public class IssueAccessToken {

    private final TokenSigner tokenSigner;
    private final RevocationStore revocationStore;
    private final Clock clock;
    private final TokenProperties tokenProperties;
    private final AuthMetrics authMetrics;

    public IssueAccessToken(TokenSigner tokenSigner,
                            RevocationStore revocationStore,
                            Clock clock,
                            TokenProperties tokenProperties,
                            AuthMetrics authMetrics) {
        this.tokenSigner = Objects.requireNonNull(tokenSigner, "tokenSigner must not be null");
        this.revocationStore = Objects.requireNonNull(revocationStore, "revocationStore must not be null");
        this.clock = Objects.requireNonNull(clock, "clock must not be null");
        this.tokenProperties = Objects.requireNonNull(tokenProperties, "tokenProperties must not be null");
        this.authMetrics = Objects.requireNonNull(authMetrics, "authMetrics must not be null");
    }

    /**
     * Issues a signed access token for the given principal.
     */
    public AccessToken issue(String userId, List<String> roles, String tier) {
        return issueInternal(userId, roles, tier, null);
    }

    /**
     * Session-aware issuance: additionally records the fresh jti against the
     * session family in the revocation store (TTL = access-token lifetime) so
     * whole-family revocation can blacklist outstanding access tokens.
     */
    public AccessToken issue(String userId, List<String> roles, String tier, TokenFamilyId familyId) {
        Objects.requireNonNull(familyId, "familyId must not be null");
        return issueInternal(userId, roles, tier, familyId);
    }

    private AccessToken issueInternal(String userId, List<String> roles, String tier, TokenFamilyId familyId) {
        Instant iat = clock.instant();
        Duration ttl = tokenProperties.getAccessTokenTtl();
        Instant exp = iat.plus(ttl);
        TokenId jti = TokenId.generate();
        TokenClaims claims = TokenClaims.of(userId, roles, tier, iat, exp, jti);
        AccessToken accessToken = tokenSigner.sign(claims);
        if (familyId != null) {
            revocationStore.recordIssuedAccessToken(jti, familyId, ttl);
        }
        authMetrics.recordAccessTokenIssued();
        return accessToken;
    }
}
