package com.platform.auth.common.web;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.platform.auth.common.error.ApiProblem;
import com.platform.auth.common.error.ErrorCode;
import com.platform.auth.config.PasswordResetProperties;
import com.platform.auth.observability.AuthMetrics;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.http.MediaType;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.time.Duration;
import java.util.Objects;

/**
 * Per-IP and per-email fixed-window rate-limit filter guarding the two public
 * password-reset endpoints.
 *
 * <p>Applies only to {@code POST /api/v1/auth/password-reset/request} and
 * {@code POST /api/v1/auth/password-reset/confirm}. Enforces per-IP limits on
 * both paths and, on the request endpoint, a per-email limit to prevent abuse
 * and email-bombing. Over-limit calls are rejected with a 429 RFC 7807 problem
 * carrying the stable {@code RATE_LIMITED} code before any business logic runs.
 * The submitted email or token is never logged.</p>
 *
 * <p>Declared as a component so {@code SecurityConfig} can inject it into the
 * {@code FilterRegistrationBean} scoped to the two reset paths; the enabled
 * registration bean suppresses the default all-URL auto-registration.</p>
 */
@Component
public class PasswordResetRateLimitFilter extends OncePerRequestFilter {

    private static final String REQUEST_PATH = "/api/v1/auth/password-reset/request";
    private static final String CONFIRM_PATH = "/api/v1/auth/password-reset/confirm";
    private static final String IP_KEY_PREFIX = "ratelimit:reset:ip:";
    private static final String EMAIL_KEY_PREFIX = "ratelimit:reset:email:";
    private static final Duration WINDOW = Duration.ofMinutes(1);

    private final StringRedisTemplate stringRedisTemplate;
    private final ObjectMapper objectMapper;
    private final AuthMetrics authMetrics;
    private final PasswordResetProperties passwordResetProperties;

    public PasswordResetRateLimitFilter(StringRedisTemplate stringRedisTemplate,
                                        ObjectMapper objectMapper,
                                        AuthMetrics authMetrics,
                                        PasswordResetProperties passwordResetProperties) {
        this.stringRedisTemplate = Objects.requireNonNull(stringRedisTemplate, "stringRedisTemplate must not be null");
        this.objectMapper = Objects.requireNonNull(objectMapper, "objectMapper must not be null");
        this.authMetrics = Objects.requireNonNull(authMetrics, "authMetrics must not be null");
        this.passwordResetProperties = Objects.requireNonNull(passwordResetProperties, "passwordResetProperties must not be null");
    }

    @Override
    protected boolean shouldNotFilter(HttpServletRequest request) {
        String path = request.getRequestURI();
        return !(REQUEST_PATH.equals(path) || CONFIRM_PATH.equals(path));
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
            throws ServletException, IOException {
        String path = request.getRequestURI();
        String clientIp = resolveClientIp(request);

        // Per-IP limit applies to both reset paths.
        if (isOverLimit(IP_KEY_PREFIX + clientIp, passwordResetProperties.getPerIpRequestsPerMinute())) {
            reject(request, response);
            return;
        }

        // Per-email limit applies only to the request endpoint. The body is
        // read through the caching wrapper so the controller can still bind it.
        if (REQUEST_PATH.equals(path)) {
            CachedBodyHttpServletRequest wrapped = new CachedBodyHttpServletRequest(
                    request, request.getInputStream().readAllBytes());
            String email = extractEmail(wrapped);
            if (email != null && !email.isBlank()
                    && isOverLimit(EMAIL_KEY_PREFIX + email.trim().toLowerCase(java.util.Locale.ROOT),
                    passwordResetProperties.getPerEmailRequestsPerMinute())) {
                reject(request, response);
                return;
            }
            chain.doFilter(wrapped, response);
            return;
        }

        chain.doFilter(request, response);
    }

    private boolean isOverLimit(String key, int limit) {
        try {
            Long count = stringRedisTemplate.opsForValue().increment(key);
            if (count != null && count == 1L) {
                stringRedisTemplate.expire(key, WINDOW);
            }
            return count != null && count > limit;
        } catch (RuntimeException ex) {
            // Fail open on Redis unavailability: the reset flow must remain
            // available; the rate limit is a defence-in-depth control.
            return false;
        }
    }

    private void reject(HttpServletRequest request, HttpServletResponse response) throws IOException {
        ApiProblem problem = ApiProblem.of(ErrorCode.RATE_LIMITED,
                "Too many requests. Please try again later.", request.getRequestURI());
        response.setStatus(ErrorCode.RATE_LIMITED.httpStatus());
        response.setContentType(MediaType.APPLICATION_PROBLEM_JSON_VALUE);
        objectMapper.writeValue(response.getOutputStream(), problem);
    }

    private String resolveClientIp(HttpServletRequest request) {
        String forwarded = request.getHeader("X-Forwarded-For");
        if (forwarded != null && !forwarded.isBlank()) {
            int comma = forwarded.indexOf(',');
            return (comma > 0 ? forwarded.substring(0, comma) : forwarded).trim();
        }
        return request.getRemoteAddr();
    }

    private String extractEmail(HttpServletRequest request) {
        // The email is read from the cached body only for rate-limit keying;
        // it is never logged.
        try {
            byte[] body = request.getInputStream().readAllBytes();
            if (body.length == 0) {
                return null;
            }
            JsonNode node = objectMapper.readTree(body);
            JsonNode emailNode = node.get("email");
            return emailNode == null || emailNode.isNull() ? null : emailNode.asText();
        } catch (IOException ex) {
            return null;
        }
    }
}
