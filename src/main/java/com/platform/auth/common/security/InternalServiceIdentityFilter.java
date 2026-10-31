package com.platform.auth.common.security;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.platform.auth.common.error.ApiProblem;
import com.platform.auth.common.error.ErrorCode;
import com.platform.auth.observability.AuthMetrics;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.util.List;

/**
 * Scoped to {@code /internal/*} and ordered before the JWT filter so
 * unauthenticated internal callers are rejected before any token parsing.
 *
 * <p>Accepts mTLS identity from the service mesh (preferred) or validates the
 * {@code X-Internal-Key} header against the Vault-resolved secret using a
 * constant-time comparison. On success it populates the security context with
 * a service principal so the deny-by-default {@code .authenticated()} rule for
 * {@code /internal/*} passes. On failure it rejects with a 401
 * INVALID_INTERNAL_CREDENTIAL problem response before any token processing.</p>
 */
@Component
public class InternalServiceIdentityFilter extends OncePerRequestFilter {

    private static final Logger log = LoggerFactory.getLogger(InternalServiceIdentityFilter.class);

    public static final String INTERNAL_KEY_HEADER = "X-Internal-Key";
    public static final String INTERNAL_PATH_PREFIX = "/internal/";
    private static final String MTLS_CLIENT_CERT_ATTRIBUTE = "javax.servlet.request.X509Certificate";
    private static final String SERVICE_PRINCIPAL = "internal-service";
    private static final String SERVICE_AUTHORITY = "ROLE_INTERNAL_SERVICE";

    private final InternalKeyProvider internalKeyProvider;
    private final AuthMetrics authMetrics;
    private final ObjectMapper objectMapper;

    public InternalServiceIdentityFilter(InternalKeyProvider internalKeyProvider,
                                         AuthMetrics authMetrics,
                                         ObjectMapper objectMapper) {
        this.internalKeyProvider = internalKeyProvider;
        this.authMetrics = authMetrics;
        this.objectMapper = objectMapper;
    }

    @Override
    protected boolean shouldNotFilter(HttpServletRequest request) {
        String path = request.getRequestURI();
        return path == null || !path.startsWith(INTERNAL_PATH_PREFIX);
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response,
                                    FilterChain chain) throws ServletException, IOException {
        if (hasMtlsIdentity(request) || internalKeyProvider.matches(request.getHeader(INTERNAL_KEY_HEADER))) {
            UsernamePasswordAuthenticationToken authentication = new UsernamePasswordAuthenticationToken(
                    SERVICE_PRINCIPAL, null, List.of(new SimpleGrantedAuthority(SERVICE_AUTHORITY)));
            SecurityContextHolder.getContext().setAuthentication(authentication);
            chain.doFilter(request, response);
            return;
        }

        authMetrics.recordInternalCallerRejected();
        log.warn("Rejected internal caller without valid service credential on {}", request.getRequestURI());
        writeProblem(request, response);
    }

    private boolean hasMtlsIdentity(HttpServletRequest request) {
        Object certs = request.getAttribute(MTLS_CLIENT_CERT_ATTRIBUTE);
        return certs instanceof java.security.cert.X509Certificate[] array && array.length > 0;
    }

    private void writeProblem(HttpServletRequest request, HttpServletResponse response) throws IOException {
        ApiProblem problem = ApiProblem.of(ErrorCode.INVALID_INTERNAL_CREDENTIAL,
                "The caller is not a trusted internal service.", request.getRequestURI());
        response.setStatus(HttpStatus.UNAUTHORIZED.value());
        response.setContentType(MediaType.APPLICATION_PROBLEM_JSON_VALUE);
        response.setCharacterEncoding("UTF-8");
        objectMapper.writeValue(response.getWriter(), problem);
    }
}
