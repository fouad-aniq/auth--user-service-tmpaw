package com.platform.auth.internal.api;

import com.platform.auth.internal.application.TokenValidationResult;
import com.platform.auth.internal.application.ValidateToken;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

/**
 * Internal verification endpoint consumed as a fallback/diagnostic path by
 * downstream services (URL Management, Analytics). The caller must already be a
 * confirmed trusted internal service — the service-identity filter and
 * {@code X-API-Version} check run before any token processing.
 *
 * <p>Accepts the token via the {@code token} query parameter or the
 * {@code Authorization: Bearer} header. Returns 200 with
 * {@code {userId, roles, tier, expiresAt}} on success and the standard RFC 7807
 * problem response on failure. The response never includes the raw token, key
 * material, or internal failure reasons.</p>
 */
@RestController
public class InternalAuthController {

    private static final String AUTHORIZATION_HEADER = "Authorization";
    private static final String BEARER_PREFIX = "Bearer ";

    private final ValidateToken validateToken;

    public InternalAuthController(ValidateToken validateToken) {
        this.validateToken = validateToken;
    }

    @GetMapping(value = "/internal/auth/validate", produces = MediaType.APPLICATION_JSON_VALUE)
    public ResponseEntity<TokenValidationResponse> validate(
            HttpServletRequest request,
            @RequestParam(required = false) String token) {
        String compactToken = resolveToken(request, token);
        TokenValidationResult result = validateToken.validate(compactToken);
        return ResponseEntity.ok(TokenValidationResponse.from(result));
    }

    private String resolveToken(HttpServletRequest request, String queryToken) {
        if (queryToken != null && !queryToken.isBlank()) {
            return queryToken.trim();
        }
        String header = request.getHeader(AUTHORIZATION_HEADER);
        if (header != null && header.startsWith(BEARER_PREFIX)) {
            return header.substring(BEARER_PREFIX.length()).trim();
        }
        return null;
    }
}
