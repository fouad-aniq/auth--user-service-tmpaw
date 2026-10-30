package com.platform.auth.token.api;

import com.platform.auth.config.TokenProperties;
import com.platform.auth.observability.AuthMetrics;
import com.platform.auth.token.infrastructure.NimbusJwksSerializer;
import org.springframework.http.CacheControl;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

import java.time.Duration;
import java.util.Map;

/**
 * Public, unauthenticated, cacheable JWKS endpoint. Serves the public key set
 * from memory so downstream services can verify tokens locally without calling
 * Auth on the request path.
 */
@RestController
public class JwksController {

    private final NimbusJwksSerializer jwksSerializer;
    private final AuthMetrics authMetrics;
    private final TokenProperties tokenProperties;

    public JwksController(NimbusJwksSerializer jwksSerializer,
                          AuthMetrics authMetrics,
                          TokenProperties tokenProperties) {
        this.jwksSerializer = jwksSerializer;
        this.authMetrics = authMetrics;
        this.tokenProperties = tokenProperties;
    }

    /**
     * Returns the JWKS document with a public, cacheable Cache-Control header.
     */
    @GetMapping(value = "/.well-known/jwks.json", produces = MediaType.APPLICATION_JSON_VALUE)
    public ResponseEntity<Map<String, Object>> jwks() {
        authMetrics.recordJwksRequest();
        Duration maxAge = tokenProperties.getJwksCacheMaxAge();
        return ResponseEntity.ok()
                .cacheControl(CacheControl.maxAge(maxAge).cachePublic())
                .body(jwksSerializer.toJwksDocument());
    }
}
