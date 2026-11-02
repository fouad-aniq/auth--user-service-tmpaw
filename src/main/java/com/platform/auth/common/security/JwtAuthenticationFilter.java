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
import java.util.LinkedHashSet;
import java.util.Set;

/**
 * Reads the {@code Authorization: Bearer} header, verifies the token locally via
 * the shared {@link JwtVerifier} (signature, expiry, blacklist, session marker),
 * then resolves the caller's CURRENT roles and effective permissions from the
 * database via {@link PermissionResolver} (token claims are only a snapshot) and
 * maps them into Spring Security authorities (a {@code ROLE_} prefix for each
 * role plus one authority per {@code resource:action} permission) so
 * {@code @PreAuthorize('hasAuthority(...)')} works uniformly across all
 * protected endpoints.
 *
 * <p>Revocation checks continue to run before permission evaluation. On any
 * failure the filter delegates to the {@link AuthenticationEntryPoint} — it
 * never throws raw exceptions. A request without a token stays unauthenticated
 * and deny-by-default rules decide the outcome.</p>
 *
 * <p>If the account no longer exists (permission resolution fails), the token is
 * treated as invalid and rejected with 401 — a suspended/deleted account cannot
 * act on stale token claims.</p>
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
    private static final String ROLE_PREFIX = "ROLE_";

    private final JwtVerifier jwtVerifier;
    private final AuthMetrics authMetrics;
    private final AuthenticationEntryPoint authenticationEntryPoint;
    private final PermissionResolver permissionResolver;

    public JwtAuthenticationFilter(JwtVerifier jwtVerifier,
                                   AuthMetrics authMetrics,
                                   AuthenticationEntryPoint authenticationEntryPoint,
                                   PermissionResolver permissionResolver) {
        this.jwtVerifier = jwtVerifier;
        this.authMetrics = authMetrics;
        this.authenticationEntryPoint = authenticationEntryPoint;
        this.permissionResolver = permissionResolver;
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
            ResolvedPermissions resolved = permissionResolver.resolveFor(claims.sub());
            AuthenticatedPrincipal principal = AuthenticatedPrincipal.of(
                    claims.sub(), resolved.roles(), resolved.permissions(),
                    claims.tier(), claims.jti(), claims.exp());
            Set<SimpleGrantedAuthority> authorities = buildAuthorities(resolved);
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
        } catch (RuntimeException ex) {
            // Permission resolution failed (for example the account no longer
            // exists). Treat the token as invalid and fail closed with 401 so a
            // suspended/deleted account cannot act on stale token claims.
            log.debug("Permission resolution failed; rejecting token");
            authMetrics.recordJwtValidationInvalidSignature();
            SecurityContextHolder.clearContext();
            authenticationEntryPoint.commence(request, response,
                    new BadCredentialsException("Token subject is not resolvable", ex));
        }
    }

    private Set<SimpleGrantedAuthority> buildAuthorities(ResolvedPermissions resolved) {
        Set<SimpleGrantedAuthority> authorities = new LinkedHashSet<>();
        for (String role : resolved.roles()) {
            authorities.add(new SimpleGrantedAuthority(ROLE_PREFIX + role));
        }
        for (String permission : resolved.permissions()) {
            authorities.add(new SimpleGrantedAuthority(permission));
        }
        return authorities;
    }
}
