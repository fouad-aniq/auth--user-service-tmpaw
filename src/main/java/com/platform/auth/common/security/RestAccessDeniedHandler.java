package com.platform.auth.common.security;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.platform.auth.common.error.ApiProblem;
import com.platform.auth.common.error.ErrorCode;
import com.platform.auth.observability.AuthMetrics;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.web.access.AccessDeniedHandler;
import org.springframework.stereotype.Component;

import java.io.IOException;

/**
 * Emits a 403 RFC 7807 {@code application/problem+json} response with the
 * stable {@code INSUFFICIENT_PERMISSION} code for authenticated callers lacking
 * the required authority, including {@code @PreAuthorize} method-security
 * denials. The detail text never hints at the required permission, role, or
 * that {@code roles:assign} exists. Increments the denied-missing-permission
 * metric counter.
 */
@Component
public class RestAccessDeniedHandler implements AccessDeniedHandler {

    private final ObjectMapper objectMapper;
    private final AuthMetrics authMetrics;

    public RestAccessDeniedHandler(ObjectMapper objectMapper, AuthMetrics authMetrics) {
        this.objectMapper = objectMapper;
        this.authMetrics = authMetrics;
    }

    @Override
    public void handle(HttpServletRequest request, HttpServletResponse response,
                       AccessDeniedException accessDeniedException) throws IOException {
        authMetrics.recordAuthorizationDeniedMissingPermission();
        ApiProblem problem = ApiProblem.of(ErrorCode.INSUFFICIENT_PERMISSION,
                "The caller is not permitted to perform this action.",
                request.getRequestURI());
        response.setStatus(HttpStatus.FORBIDDEN.value());
        response.setContentType(MediaType.APPLICATION_PROBLEM_JSON_VALUE);
        response.setCharacterEncoding("UTF-8");
        objectMapper.writeValue(response.getWriter(), problem);
    }
}
