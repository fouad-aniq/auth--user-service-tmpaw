package com.platform.auth;

import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.KeyUse;
import com.nimbusds.jose.jwk.RSAKey;
import com.platform.auth.token.domain.SigningKeyProvider;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.client.TestRestTemplate;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.testcontainers.containers.GenericContainer;
import org.testcontainers.containers.PostgreSQLContainer;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;

import java.util.Arrays;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Integration test for the public JWKS endpoint GET /.well-known/jwks.json
 * ({@code com.platform.auth.token.api.JwksController}).
 *
 * <p>Boots the complete application (web server, JPA, Flyway migrations,
 * security chain) against real PostgreSQL and Redis (Testcontainers) and
 * verifies over plain unauthenticated HTTP that the public key set is
 * served without authentication, is publicly cacheable
 * ({@code Cache-Control: public, max-age=3600}), is parseable by Nimbus as
 * a valid JWK set, always contains the active signing key with its stable
 * {@code kid} and {@code alg=RS256}, and exposes public material only —
 * no private JWK members ever leave the service.</p>
 */
@Testcontainers
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
class JwksControllerIntegrationTest {

    private static final String JWKS_ENDPOINT = "/.well-known/jwks.json";

    /**
     * Private RSA JWK members that must never appear in the published
     * document (private exponent, CRT parameters, multi-prime info).
     */
    private static final List<String> PRIVATE_JWK_MEMBERS =
            List.of("d", "p", "q", "dp", "dq", "qi", "oth");

    @Container
    private static final PostgreSQLContainer<?> POSTGRES =
            new PostgreSQLContainer<>("postgres:15-alpine")
                    .withDatabaseName("authdb")
                    .withUsername("auth")
                    .withPassword("auth");

    @Container
    private static final GenericContainer<?> REDIS =
            new GenericContainer<>("redis:7-alpine")
                    .withExposedPorts(6379);

    @DynamicPropertySource
    static void registerBackingServices(DynamicPropertyRegistry registry) {
        registry.add("spring.datasource.url", POSTGRES::getJdbcUrl);
        registry.add("spring.datasource.username", POSTGRES::getUsername);
        registry.add("spring.datasource.password", POSTGRES::getPassword);
        registry.add("spring.data.redis.host", REDIS::getHost);
        registry.add("spring.data.redis.port", () -> String.valueOf(REDIS.getMappedPort(6379)));
    }

    @Autowired
    private TestRestTemplate restTemplate;

    @Autowired
    private SigningKeyProvider signingKeyProvider;

    @Test
    void When_Jwks_Endpoint_Is_Called_Then_Active_Public_Key_Is_Returned_With_Kid_And_RS256_Alg()
            throws Exception {
        // ---- unauthenticated GET must be permitted and answered with 200 ----
        ResponseEntity<String> response = restTemplate.getForEntity(JWKS_ENDPOINT, String.class);

        assertThat(response.getStatusCode())
                .as("GET %s must be reachable without authentication", JWKS_ENDPOINT)
                .isEqualTo(HttpStatus.OK);
        assertThat(response.getHeaders().getContentType()).isNotNull();
        assertThat(response.getHeaders().getContentType().isCompatibleWith(MediaType.APPLICATION_JSON))
                .as("the JWKS document must be served as JSON")
                .isTrue();

        // ---- public, cacheable: Cache-Control carries 'public' and 'max-age=3600' ----
        List<String> cacheControlHeaders = response.getHeaders().get(HttpHeaders.CACHE_CONTROL);
        assertThat(cacheControlHeaders)
                .as("the JWKS endpoint must set a Cache-Control header")
                .isNotEmpty();
        List<String> directives = Arrays.stream(String.join(",", cacheControlHeaders).split(","))
                .map(String::trim)
                .map(String::toLowerCase)
                .filter(directive -> !directive.isEmpty())
                .toList();
        assertThat(directives)
                .as("the JWKS response must be publicly cacheable (Cache-Control: public, max-age=3600)")
                .contains("public", "max-age=3600");

        // ---- Nimbus-parseable JWKS document with at least one RSA key ----
        String body = response.getBody();
        assertThat(body)
                .as("the JWKS response must carry a document body")
                .isNotBlank();
        JWKSet jwkSet = JWKSet.parse(body);
        assertThat(jwkSet.getKeys())
                .as("the JWKS document must contain at least one key")
                .isNotEmpty();

        // ---- the active signing key is always published with its stable kid ----
        String activeKid = signingKeyProvider.activeKid();
        assertThat(activeKid)
                .as("the service must expose an active signing key id")
                .isNotBlank();
        JWK activeJwk = jwkSet.getKeys().stream()
                .filter(jwk -> activeKid.equals(jwk.getKeyID()))
                .findFirst()
                .orElseThrow(() -> new AssertionError(
                        "JWKS document does not contain the active signing key kid=" + activeKid
                                + "; published kids="
                                + jwkSet.getKeys().stream().map(JWK::getKeyID).toList()));

        assertThat(activeJwk)
                .as("the active signing key must be published as an RSA key (kty=RSA)")
                .isInstanceOf(RSAKey.class);
        assertThat(activeJwk.getAlgorithm())
                .as("the active signing key must declare alg=RS256")
                .isEqualTo(JWSAlgorithm.RS256);
        assertThat(activeJwk.getKeyUse())
                .as("the published key must be marked for signature use")
                .isEqualTo(KeyUse.SIGNATURE);

        // ---- the published key is the public half of the active signing key ----
        RSAKey activeRsaKey = (RSAKey) activeJwk;
        assertThat(activeRsaKey.toRSAPublicKey().getModulus())
                .as("the JWKS-published modulus must match the active signing key's modulus")
                .isEqualTo(signingKeyProvider.activePrivateKey().getModulus());

        // ---- public material only: no private JWK members may be exposed ----
        assertThat(activeRsaKey.isPrivate())
                .as("the published JWK must be public-only")
                .isFalse();
        String normalizedBody = body.replaceAll("\\s+", "");
        for (String member : PRIVATE_JWK_MEMBERS) {
            assertThat(normalizedBody)
                    .as("the JWKS document must not expose the private JWK member '%s'", member)
                    .doesNotContain("\"" + member + "\":");
        }
    }
}
