package com.platform.auth.common.web;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.platform.auth.common.error.ApiProblem;
import com.platform.auth.common.error.ErrorCode;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.ServletRequest;
import jakarta.servlet.ServletResponse;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.GenericFilterBean;

import java.io.IOException;
import java.util.Set;

/**
 * Reads the {@code X-API-Version} header on internal paths, rejects unsupported versions
 * with a stable RFC 7807 problem response, and exposes the resolved version downstream
 * via a request attribute so internal controllers can branch on it if needed.
 */
@Component
public class ApiVersionFilter extends GenericFilterBean {

    public static final String API_VERSION_HEADER = "X-API-Version";
    public static final String RESOLVED_API_VERSION_ATTRIBUTE = "resolvedApiVersion";
    public static final String INTERNAL_PATH_PREFIX = "/internal/";

    private static final String DEFAULT_VERSION = "v1";
    private static final Set<String> SUPPORTED_VERSIONS = Set.of("v1");

    private final ObjectMapper objectMapper;

    public ApiVersionFilter(ObjectMapper objectMapper) {
        this.objectMapper = objectMapper;
    }

    @Override
    public void doFilter(ServletRequest request, ServletResponse response, FilterChain chain)
            throws IOException, ServletException {
        HttpServletRequest httpRequest = (HttpServletRequest) request;
        HttpServletResponse httpResponse = (HttpServletResponse) response;

        String path = httpRequest.getRequestURI();
        if (path != null && path.startsWith(INTERNAL_PATH_PREFIX)) {
            String requestedVersion = httpRequest.getHeader(API_VERSION_HEADER);
            String resolvedVersion = resolveVersion(requestedVersion);
            if (resolvedVersion == null) {
                rejectUnsupportedVersion(httpRequest, httpResponse, requestedVersion);
                return;
            }
            httpRequest.setAttribute(RESOLVED_API_VERSION_ATTRIBUTE, resolvedVersion);
        }

        chain.doFilter(request, response);
    }

    private String resolveVersion(String requestedVersion) {
        if (requestedVersion == null || requestedVersion.isBlank()) {
            return DEFAULT_VERSION;
        }
        String trimmed = requestedVersion.trim();
        return SUPPORTED_VERSIONS.contains(trimmed) ? trimmed : null;
    }

    private void rejectUnsupportedVersion(HttpServletRequest request,
                                          HttpServletResponse response,
                                          String requestedVersion) throws IOException {
        String instance = request.getRequestURI();
        String detail = "The requested API version is not supported.";
        ApiProblem problem = ApiProblem.of(ErrorCode.VALIDATION_ERROR, detail, instance);
        response.setStatus(HttpStatus.BAD_REQUEST.value());
        response.setContentType(MediaType.APPLICATION_PROBLEM_JSON_VALUE);
        response.setCharacterEncoding("UTF-8");
        objectMapper.writeValue(response.getWriter(), problem);
    }
}
