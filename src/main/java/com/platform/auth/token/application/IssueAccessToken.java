package com.platform.auth.token.application;

import com.platform.auth.config.TokenProperties;
import com.platform.auth.observability.AuthMetrics;
import com.platform.auth.token.domain.AccessToken;
import com.platform.auth.token.domain.TokenClaims;
import com.platform.auth.token.domain.TokenId;
import com.platform.auth.token.domain.TokenSigner;
import org.springframework.stereotype.Service;

import java.time.Clock;
import java.time.Instant;
import java.util.List;
import java.util.Objects;

/**
 * Use case that mints an RS256 access token. Assembles the versioned claim set
 * (sub, roles, tier, iat, exp = iat + 15 min, jti) and signs it through the
 * {@link TokenSigner} port. The private key never leaves the service.
 */
@Service
public class IssueAccessToken {

    private final TokenSigner tokenSigner;
    private final Clock clock;
    private final TokenProperties tokenProperties;
    private final AuthMetrics authMetrics;

    public IssueAccessToken(TokenSigner tokenSigner,
                            Clock clock,
                            TokenProperties tokenProperties,
                            AuthMetrics authMetrics) {
        this.tokenSigner = Objects.requireNonNull(tokenSigner, "tokenSigner must not be null");
        this.clock = Objects.requireNonNull(clock, "clock must not be null");
        this.tokenProperties = Objects.requireNonNull(tokenProperties, "tokenProperties must not be null");
        this.authMetrics = Objects.requireNonNull(authMetrics, "authMetrics must not be null");
    }

    /**
     * Issues a signed access token for the given principal.
     *
     * @param userId the user id (sub claim)
     * @param roles  the granted roles
     * @param tier   the commercial tier
     * @return the signed access token
     */
    public AccessToken issue(String userId, List<String> roles, String tier) {
        Instant iat = clock.instant();
        Instant exp = iat.plus(tokenProperties.getAccessTokenTtl());
        TokenClaims claims = TokenClaims.of(userId, roles, tier, iat, exp, TokenId.generate());
        AccessToken accessToken = tokenSigner.sign(claims);
        authMetrics.recordAccessTokenIssued();
        return accessToken;
    }
}
