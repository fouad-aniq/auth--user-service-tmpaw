package com.platform.auth;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.JWKSet;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.client.TestRestTemplate;
import org.springframework.http.HttpEntity;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.http.client.JdkClientHttpRequestFactory;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.testcontainers.containers.GenericContainer;
import org.testcontainers.containers.PostgreSQLContainer;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;

import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Integration test for the stateless, deny-by-default Spring Security filter
 * chain ({@code com.platform.auth.config.SecurityConfig}) after the login and
 * JWKS endpoints were added to the public surface.
 *
 * <p>Boots the complete application (web server, JPA, Flyway migrations,
 * security chain) against real PostgreSQL and Redis (Testcontainers) and
 * verifies the security posture over plain unauthenticated HTTP:</p>
 * <ul>
 *   <li>the newly opened paths — POST /api/auth/login and GET
 *       /.well-known/jwks.json — are reachable without authentication;</li>
 *   <li>every other path stays deny-by-default and answers 401 or 403
 *       (for GET and for POST);</li>
 *   <li>no server-side session is ever created — no Set-Cookie/JSESSIONID is
 *       returned by any response (STATELESS policy).</li>
 * </ul>
 */
@Testcontainers
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
class SecurityConfigIntegrationTest {

    private static final String LOGIN_ENDPOINT = "/api/auth/login";
    private static final String JWKS_ENDPOINT = "/.well-known/jwks.json";

    /**
     * Representative non-public paths: the protected user surface, the
     * planned-but-unimplemented auth endpoints, an internal path, and the
     * actuator / docs surfaces that are not under /actuator/health/**.
     */
    private static final List<String> PROTECTED_GET_PATHS = List.of(
            "/api/users/me",
            "/api/auth/refresh",
            "/api/users",
            "/internal/auth/validate",
            "/actuator/env",
            "/actuator/prometheus",
            "/v3/api-docs");

    /**
     * Protected paths additionally probed with POST — the permitAll additions
     * for login/JWKS must not have opened any other path or method.
     */
    private static final List<String> PROTECTED_POST_PATHS = List.of(
            "/api/users/me",
            "/api/auth/refresh");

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
    private ObjectMapper objectMapper;

    /**
     * Replaces the default JDK {@code HttpURLConnection} request factory with
     * the {@code java.net.http}-based one. The legacy connection always runs in
     * streaming mode with spring-web 6.1 and refuses to deliver 401 responses
     * to body-carrying POSTs ("cannot retry due to server authentication, in
     * streaming mode"). The modern client hands any security-chain rejection
     * back to the test unchanged.
     */
    @BeforeEach
    void useNonStreamingHttpClient() {
        restTemplate.getRestTemplate().setRequestFactory(new JdkClientHttpRequestFactory());
    }

    @Test
    void When_Unauthenticated_Request_Hits_Login_Or_Jwks_Then_Access_Is_Permitted_Without_Session() {
        // ---- public: POST /api/auth/login must be permitted by the filter chain ----
        // An intentionally invalid payload must reach the MVC validation layer and be
        // answered with a 400 RFC 7807 problem reporting the login endpoint as its
        // instance — proof the security chain let the request through. A filter-chain
        // rejection can only answer 401/403 and never carries the endpoint's problem
        // body.
        HttpHeaders headers = new HttpHeaders();
        headers.setContentType(MediaType.APPLICATION_JSON);
        ResponseEntity<String> login = restTemplate.postForEntity(
                LOGIN_ENDPOINT, new HttpEntity<>("{}", headers), String.class);

        assertThat(login.getStatusCode())
                .as("unauthenticated POST %s must not be rejected by the filter chain with 401/403 (permitAll)",
                        LOGIN_ENDPOINT)
                .isNotIn(HttpStatus.UNAUTHORIZED, HttpStatus.FORBIDDEN);
        assertThat(login.getHeaders().getContentType()).isNotNull();
        assertThat(login.getHeaders().getContentType().isCompatibleWith(MediaType.APPLICATION_PROBLEM_JSON))
                .as("the reached endpoint must answer with an RFC 7807 problem body")
                .isTrue();
        JsonNode problem = readJson(login);
        assertThat(problem.get("status").asInt())
                .as("the problem body must report the validation failure status")
                .isEqualTo(400);
        assertThat(problem.get("instance").asText())
                .as("the problem instance proves the request was handled at the login endpoint, not blocked by security")
                .isEqualTo(LOGIN_ENDPOINT);
        assertNoSessionCookieIssued(login, "POST " + LOGIN_ENDPOINT);

        // ---- public: GET /.well-known/jwks.json must be permitted by the filter chain ----
        ResponseEntity<String> jwks = restTemplate.getForEntity(JWKS_ENDPOINT, String.class);

        assertThat(jwks.getStatusCode())
                .as("unauthenticated GET %s must not be rejected by the filter chain with 401/403 (permitAll)",
                        JWKS_ENDPOINT)
                .isNotIn(HttpStatus.UNAUTHORIZED, HttpStatus.FORBIDDEN);
        assertThat(jwks.getStatusCode())
                .as("unauthenticated GET %s must be answered with 200", JWKS_ENDPOINT)
                .isEqualTo(HttpStatus.OK);
        assertThat(jwks.getHeaders().getContentType()).isNotNull();
        assertThat(jwks.getHeaders().getContentType().isCompatibleWith(MediaType.APPLICATION_JSON))
                .as("the JWKS document must be served as JSON")
                .isTrue();

        // The served document is a real, parseable JWK set publishing the active
        // signing key — not just a bare 200 from an empty handler.
        JWKSet jwkSet = parseJwks(jwks);
        assertThat(jwkSet.getKeys())
                .as("the JWKS document must publish at least one key")
                .isNotEmpty();
        JWK activeKey = jwkSet.getKeys().get(0);
        assertThat(activeKey.getKeyID())
                .as("the published key must carry its kid")
                .isNotBlank();
        assertThat(activeKey.getAlgorithm())
                .as("the published key must declare alg=RS256")
                .isEqualTo(JWSAlgorithm.RS256);
        assertNoSessionCookieIssued(jwks, "GET " + JWKS_ENDPOINT);
    }

    @Test
    void When_Unauthenticated_Request_Hits_Any_Other_Path_Then_Access_Is_Denied() {
        // ---- deny-by-default: unauthenticated GET requests to non-public paths are rejected ----
        for (String path : PROTECTED_GET_PATHS) {
            ResponseEntity<String> response = restTemplate.getForEntity(path, String.class);
            assertThat(response.getStatusCode())
                    .as("unauthenticated GET %s must be rejected with 401 or 403 (deny-by-default)", path)
                    .isIn(HttpStatus.UNAUTHORIZED, HttpStatus.FORBIDDEN);
            assertNoSessionCookieIssued(response, "GET " + path);
        }

        // ---- deny-by-default holds for POST too: the login/JWKS permitAll additions
        // must not have opened any other path or method ----
        for (String path : PROTECTED_POST_PATHS) {
            ResponseEntity<String> response = restTemplate.postForEntity(path, null, String.class);
            assertThat(response.getStatusCode())
                    .as("unauthenticated POST %s must be rejected with 401 or 403 (deny-by-default)", path)
                    .isIn(HttpStatus.UNAUTHORIZED, HttpStatus.FORBIDDEN);
            assertNoSessionCookieIssued(response, "POST " + path);
        }
    }

    private JsonNode readJson(ResponseEntity<String> response) {
        try {
            return objectMapper.readTree(response.getBody());
        } catch (Exception ex) {
            throw new IllegalStateException("response body is not valid JSON: " + response.getBody(), ex);
        }
    }

    private JWKSet parseJwks(ResponseEntity<String> response) {
        try {
            return JWKSet.parse(response.getBody());
        } catch (Exception ex) {
            throw new IllegalStateException("response body is not a valid JWK set: " + response.getBody(), ex);
        }
    }

    /**
     * The STATELESS session creation policy means no server-side session may be
     * created for any request — public or protected — so no Set-Cookie header
     * (in particular no JSESSIONID) may ever be issued.
     */
    private void assertNoSessionCookieIssued(ResponseEntity<String> response, String request) {
        List<String> setCookies = response.getHeaders().get(HttpHeaders.SET_COOKIE);
        assertThat(setCookies)
                .as("the stateless filter chain must never issue a Set-Cookie/JSESSIONID header "
                        + "(no server-side session) for %s", request)
                .isNullOrEmpty();
    }
}
