package com.platform.auth.common.web;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.platform.auth.common.error.ApiProblem;
import com.platform.auth.common.error.ErrorCode;
import com.platform.auth.config.InternalProperties;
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

/**
 * Reads the {@code X-API-Version} header on internal paths, rejects missing or
 * unsupported versions with a stable RFC 7807 problem response carrying the
 * {@code UNSUPPORTED_API_VERSION} code before any token processing, and exposes
 * the resolved version downstream via a request attribute.
 *
 * <p>Older versions remain supported for the agreed 90-day platform
 * deprecation window; the supported set is externalized through
 * {@code auth.internal.supported-api-versions}.</p>
 */
@Component
public class ApiVersionFilter extends GenericFilterBean {

    public static final String API_VERSION_HEADER = "X-API-Version";
    public static final String RESOLVED_API_VERSION_ATTRIBUTE = "resolvedApiVersion";
    public static final String INTERNAL_PATH_PREFIX = "/internal/";

    private final ObjectMapper objectMapper;
    private final InternalProperties internalProperties;

    public ApiVersionFilter(ObjectMapper objectMapper, InternalProperties internalProperties) {
        this.objectMapper = objectMapper;
        this.internalProperties = internalProperties;
    }

    @Override
    public void doFilter(ServletRequest request, ServletResponse response, FilterChain chain)
            throws IOException, ServletException {
        HttpServletRequest httpRequest = (HttpServletRequest) request;
        HttpServletResponse httpResponse = (HttpServletResponse) response;

        String path = httpRequest.getRequestURI();
        if (path != null && path.startsWith(INTERNAL_PATH_PREFIX)) {
            String requestedVersion = httpRequest.getHeader(API_VERSION_HEADER);
            if (!internalProperties.isSupported(requestedVersion)) {
                rejectUnsupportedVersion(httpRequest, httpResponse);
                return;
            }
            httpRequest.setAttribute(RESOLVED_API_VERSION_ATTRIBUTE, requestedVersion.trim());
        }

        chain.doFilter(request, response);
    }

    private void rejectUnsupportedVersion(HttpServletRequest request,
                                          HttpServletResponse response) throws IOException {
        String instance = request.getRequestURI();
        ApiProblem problem = ApiProblem.of(ErrorCode.UNSUPPORTED_API_VERSION,
                "The requested API version is not supported.", instance);
        response.setStatus(HttpStatus.BAD_REQUEST.value());
        response.setContentType(MediaType.APPLICATION_PROBLEM_JSON_VALUE);
        response.setCharacterEncoding("UTF-8");
        objectMapper.writeValue(response.getWriter(), problem);
    }
}
