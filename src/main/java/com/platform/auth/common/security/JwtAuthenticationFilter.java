package com.platform.auth.common.security;

import com.platform.auth.observability.AuthMetrics;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Objects;

/**
 * JWT authentication filter: validates the bearer token locally (signature,
 * kid, iat, exp, and the Redis-backed revocation checks through the shared
 * {@link JwtVerifier}) and populates the security context for the request
 * duration.
 *
 * <p>After verification the caller's CURRENT roles and effective permissions
 * are resolved from the database through {@link PermissionResolver} — the token
 * claims are only a snapshot — and mapped into Spring Security authorities
 * ({@code ROLE_} per role plus one authority per {@code resource:action}
 * permission) so {@code @PreAuthorize(hasAuthority(...))} evaluates against
 * fresh account state. The principal placed into the context is an
 * {@link AuthenticatedPrincipal} so controllers read the caller without ever
 * re-parsing the token.</p>
 *
 * <p>A request without a bearer token stays unauthenticated and the
 * deny-by-default authorization rules decide the outcome. Verification
 * failures delegate to {@link RestAuthenticationEntryPoint}, which renders the
 * consistent 401 RFC 7807 problem; the filter never throws raw exceptions.
 * If the account no longer exists (permission resolution fails), the token is
 * treated as invalid and rejected with 401 — a suspended/deleted account
 * cannot act on stale token claims. Redis unavailability fails closed with the
 * same 401 so a potentially revoked token is never silently accepted. The
 * filter is skipped on {@code /internal/*} paths: there the bearer token (if
 * any) is the subject of validation, not the caller's credential, and the
 * internal service-identity filter has already authenticated the caller.</p>
 */
public class JwtAuthenticationFilter extends OncePerRequestFilter {

    private static final String AUTHORIZATION_HEADER = "Authorization";
    private static final String BEARER_PREFIX = "Bearer ";
    private static final String ROLE_AUTHORITY_PREFIX = "ROLE_";
    private static final String INTERNAL_PATH_PREFIX = "/internal/";

    private final JwtVerifier jwtVerifier;
    private final AuthMetrics authMetrics;
    private final RestAuthenticationEntryPoint restAuthenticationEntryPoint;
    private final PermissionResolver permissionResolver;

    public JwtAuthenticationFilter(JwtVerifier jwtVerifier,
                                   AuthMetrics authMetrics,
                                   RestAuthenticationEntryPoint restAuthenticationEntryPoint,
                                   PermissionResolver permissionResolver) {
        this.jwtVerifier = Objects.requireNonNull(jwtVerifier, "jwtVerifier must not be null");
        this.authMetrics = Objects.requireNonNull(authMetrics, "authMetrics must not be null");
        this.restAuthenticationEntryPoint = Objects.requireNonNull(
                restAuthenticationEntryPoint, "restAuthenticationEntryPoint must not be null");
        this.permissionResolver = Objects.requireNonNull(permissionResolver, "permissionResolver must not be null");
    }

    /**
     * The filter is skipped on {@code /internal/*} paths: there the bearer
     * token (if any) is the subject of validation, not the caller's
     * credential, and the internal service-identity filter has already
     * authenticated the caller.
     */
    @Override
    protected boolean shouldNotFilter(HttpServletRequest request) {
        String path = request.getRequestURI();
        return path != null && path.startsWith(INTERNAL_PATH_PREFIX);
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response,
                                    FilterChain chain) throws ServletException, IOException {
        String compactToken = extractBearerToken(request);
        if (compactToken == null) {
            authMetrics.recordJwtValidationMissingToken();
            // No token present: stay unauthenticated; the deny-by-default rules
            // decide the outcome.
            chain.doFilter(request, response);
            return;
        }

        VerifiedTokenClaims claims;
        try {
            claims = jwtVerifier.verify(compactToken);
        } catch (TokenValidationException ex) {
            if (TokenValidationException.CODE_EXPIRED.equals(ex.code())) {
                authMetrics.recordJwtValidationExpired();
            } else {
                authMetrics.recordJwtValidationInvalidSignature();
            }
            restAuthenticationEntryPoint.commence(request, response,
                    new BearerAuthenticationException(ex));
            return;
        } catch (RevocationStoreUnavailableException ex) {
            // Fail closed: the degradation metric is already recorded by the
            // Redis adapter; never accept a potentially revoked token.
            restAuthenticationEntryPoint.commence(request, response,
                    new BearerAuthenticationException(ex));
            return;
        }

        // Resolve the caller's CURRENT roles and effective permissions from
        // the database; token claims are only a snapshot.
        ResolvedPermissions resolved;
        try {
            resolved = permissionResolver.resolveFor(claims.sub());
        } catch (RuntimeException ex) {
            // Permission resolution failed (for example the account no longer
            // exists). Treat the token as invalid and fail closed with 401 so
            // a suspended/deleted account cannot act on stale token claims.
            authMetrics.recordJwtValidationInvalidSignature();
            restAuthenticationEntryPoint.commence(request, response,
                    new BearerAuthenticationException(ex));
            return;
        }

        AuthenticatedPrincipal principal = AuthenticatedPrincipal.of(
                claims.sub(),
                resolved.roles(),
                resolved.permissions(),
                claims.tier(),
                claims.jti(),
                claims.exp());

        UsernamePasswordAuthenticationToken authentication = new UsernamePasswordAuthenticationToken(
                principal, null, buildAuthorities(resolved));
        SecurityContextHolder.getContext().setAuthentication(authentication);

        authMetrics.recordJwtValidationSuccess();
        authMetrics.recordAuthorizationAllowed();
        chain.doFilter(request, response);
    }

    private String extractBearerToken(HttpServletRequest request) {
        String header = request.getHeader(AUTHORIZATION_HEADER);
        if (header == null) {
            return null;
        }
        String trimmed = header.trim();
        if (trimmed.length() <= BEARER_PREFIX.length()) {
            return null;
        }
        String prefix = trimmed.substring(0, BEARER_PREFIX.length());
        if (!BEARER_PREFIX.equalsIgnoreCase(prefix)) {
            return null;
        }
        String token = trimmed.substring(BEARER_PREFIX.length()).trim();
        return token.isEmpty() ? null : token;
    }

    private List<GrantedAuthority> buildAuthorities(ResolvedPermissions resolved) {
        List<GrantedAuthority> authorities = new ArrayList<>();
        for (String role : resolved.roles()) {
            authorities.add(new SimpleGrantedAuthority(
                    ROLE_AUTHORITY_PREFIX + role.toUpperCase(Locale.ROOT)));
        }
        for (String permission : resolved.permissions()) {
            authorities.add(new SimpleGrantedAuthority(permission));
        }
        return List.copyOf(authorities);
    }

    /**
     * Carries the underlying verification failure so
     * {@link RestAuthenticationEntryPoint} resolves the stable code (for
     * example TOKEN_EXPIRED) from the cause chain; the rendered detail text
     * stays generic and never discloses why the token failed.
     */
    private static final class BearerAuthenticationException extends AuthenticationException {

        private BearerAuthenticationException(Throwable cause) {
            super("Bearer token validation failed", cause);
        }
    }
}
