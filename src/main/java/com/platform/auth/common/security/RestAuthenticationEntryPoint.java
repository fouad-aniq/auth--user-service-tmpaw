package com.platform.auth.common.security;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.platform.auth.common.error.ApiProblem;
import com.platform.auth.common.error.ErrorCode;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.web.AuthenticationEntryPoint;
import org.springframework.stereotype.Component;

import java.io.IOException;

/**
 * Emits a 401 RFC 7807 {@code application/problem+json} response with a stable
 * code ({@code TOKEN_EXPIRED} when the carried failure indicates expiry,
 * {@code INVALID_TOKEN} otherwise). Detail text stays generic and never
 * discloses whether the token was expired, tampered, or unknown.
 */
@Component
public class RestAuthenticationEntryPoint implements AuthenticationEntryPoint {

    private final ObjectMapper objectMapper;

    public RestAuthenticationEntryPoint(ObjectMapper objectMapper) {
        this.objectMapper = objectMapper;
    }

    @Override
    public void commence(HttpServletRequest request, HttpServletResponse response,
                         AuthenticationException authException) throws IOException {
        ErrorCode code = resolveCode(authException);
        ApiProblem problem = ApiProblem.of(code,
                "Authentication failed. The supplied token is not valid.",
                request.getRequestURI());
        response.setStatus(HttpStatus.UNAUTHORIZED.value());
        response.setContentType(MediaType.APPLICATION_PROBLEM_JSON_VALUE);
        response.setCharacterEncoding("UTF-8");
        objectMapper.writeValue(response.getWriter(), problem);
    }

    private ErrorCode resolveCode(AuthenticationException authException) {
        Throwable cause = authException.getCause();
        while (cause != null) {
            if (cause instanceof TokenValidationException tve
                    && TokenValidationException.CODE_EXPIRED.equals(tve.code())) {
                return ErrorCode.TOKEN_EXPIRED;
            }
            cause = cause.getCause();
        }
        return ErrorCode.INVALID_TOKEN;
    }
}
