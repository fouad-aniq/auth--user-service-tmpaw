package com.platform.auth.common.security;

import com.platform.auth.observability.AuthMetrics;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.web.AuthenticationEntryPoint;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.util.Set;
import java.util.stream.Collectors;

/**
 * Reads the {@code Authorization: Bearer} header, verifies the token locally via
 * the shared {@link JwtVerifier} (signature, expiry, blacklist, session marker),
 * and populates the security context with an authenticated
 * {@link AuthenticatedPrincipal} (userId, roles, tier, jti, tokenExpiresAt) for
 * the request duration.
 *
 * <p>On any failure the filter delegates to the {@link AuthenticationEntryPoint}
 * — it never throws raw exceptions. A request without a token stays
 * unauthenticated and deny-by-default rules decide the outcome.</p>
 *
 * <p>On {@link RevocationStoreUnavailableException} the filter fails closed —
 * rejects with 401 and never silently accepts a potentially revoked token.</p>
 *
 * <p>The filter is skipped on {@code /internal/*} paths: there the bearer token
 * (if any) is the subject of validation, not the caller's credential, and the
 * internal service-identity filter has already authenticated the caller.</p>
 */
public class JwtAuthenticationFilter extends OncePerRequestFilter {

    private static final Logger log = LoggerFactory.getLogger(JwtAuthenticationFilter.class);

    private static final String AUTHORIZATION_HEADER = "Authorization";
    private static final String BEARER_PREFIX = "Bearer ";
    private static final String INTERNAL_PATH_PREFIX = "/internal/";

    private final JwtVerifier jwtVerifier;
    private final AuthMetrics authMetrics;
    private final AuthenticationEntryPoint authenticationEntryPoint;

    public JwtAuthenticationFilter(JwtVerifier jwtVerifier,
                                   AuthMetrics authMetrics,
                                   AuthenticationEntryPoint authenticationEntryPoint) {
        this.jwtVerifier = jwtVerifier;
        this.authMetrics = authMetrics;
        this.authenticationEntryPoint = authenticationEntryPoint;
    }

    @Override
    protected boolean shouldNotFilter(HttpServletRequest request) {
        String path = request.getRequestURI();
        return path != null && path.startsWith(INTERNAL_PATH_PREFIX);
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response,
                                    FilterChain chain) throws ServletException, IOException {
        String header = request.getHeader(AUTHORIZATION_HEADER);
        if (header == null || header.isBlank()) {
            authMetrics.recordJwtValidationMissingToken();
            chain.doFilter(request, response);
            return;
        }

        if (!header.startsWith(BEARER_PREFIX)) {
            authMetrics.recordJwtValidationInvalidSignature();
            authenticationEntryPoint.commence(request, response,
                    new BadCredentialsException("Malformed authorization header"));
            return;
        }

        String token = header.substring(BEARER_PREFIX.length()).trim();
        if (token.isEmpty()) {
            authMetrics.recordJwtValidationInvalidSignature();
            authenticationEntryPoint.commence(request, response,
                    new BadCredentialsException("Empty bearer token"));
            return;
        }

        try {
            VerifiedTokenClaims claims = jwtVerifier.verify(token);
            AuthenticatedPrincipal principal = AuthenticatedPrincipal.of(
                    claims.sub(), claims.roles(), claims.tier(), claims.jti(), claims.exp());
            Set<SimpleGrantedAuthority> authorities = claims.roles().stream()
                    .map(SimpleGrantedAuthority::new)
                    .collect(Collectors.toUnmodifiableSet());
            UsernamePasswordAuthenticationToken authentication =
                    new UsernamePasswordAuthenticationToken(principal, null, authorities);
            SecurityContextHolder.getContext().setAuthentication(authentication);
            authMetrics.recordJwtValidationSuccess();
            log.debug("JWT validated for sub={} kid={}", claims.sub(), claims.kid());
            chain.doFilter(request, response);
        } catch (TokenValidationException ex) {
            if (TokenValidationException.CODE_EXPIRED.equals(ex.code())) {
                authMetrics.recordJwtValidationExpired();
            } else {
                authMetrics.recordJwtValidationInvalidSignature();
            }
            SecurityContextHolder.clearContext();
            authenticationEntryPoint.commence(request, response,
                    new BadCredentialsException(ex.getMessage(), ex));
        } catch (RevocationStoreUnavailableException ex) {
            // Fail closed: reject rather than silently accept a potentially
            // revoked token. The degradation metric is recorded by the adapter.
            log.warn("Revocation store unavailable; failing closed");
            SecurityContextHolder.clearContext();
            authenticationEntryPoint.commence(request, response,
                    new BadCredentialsException("Revocation store unavailable", ex));
        }
    }
}
