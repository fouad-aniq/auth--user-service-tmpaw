package com.platform.auth;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.client.TestRestTemplate;
import org.springframework.http.HttpEntity;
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

import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Integration test for the stateless, deny-by-default Spring Security filter
 * chain ({@code com.platform.auth.config.SecurityConfig}).
 *
 * <p>Boots the complete application (web server, JPA, Flyway migrations,
 * security chain) against real PostgreSQL and Redis (Testcontainers) and
 * verifies the security posture over plain unauthenticated HTTP:</p>
 * <ul>
 *   <li>only POST /api/auth/register and the actuator health probes
 *       (liveness, readiness) are publicly reachable;</li>
 *   <li>every other path is denied by default and answers 401 or 403;</li>
 *   <li>no server-side session is ever created (no JSESSIONID cookie).</li>
 * </ul>
 */
@Testcontainers
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
class SecurityConfigIntegrationTest {

    private static final String REGISTER_ENDPOINT = "/api/auth/register";

    /**
     * Representative non-public paths: the planned-but-unimplemented auth
     * endpoints, another API resource, an internal path, and the actuator /
     * docs surfaces that are not under /actuator/health/**.
     */
    private static final List<String> PROTECTED_PATHS = List.of(
            "/api/auth/login",
            "/api/auth/refresh",
            "/api/users",
            "/internal/auth/validate",
            "/actuator/prometheus",
            "/v3/api-docs");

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

    @Test
    void When_Unauthenticated_Request_Hits_Non_Public_Endpoint_Then_401_Or_403_Is_Returned() {
        // ---- deny-by-default: unauthenticated requests to non-public paths are rejected ----
        for (String path : PROTECTED_PATHS) {
            ResponseEntity<String> response = restTemplate.getForEntity(path, String.class);
            assertThat(response.getStatusCode())
                    .as("unauthenticated GET %s must be rejected with 401 or 403 (deny-by-default)", path)
                    .isIn(HttpStatus.UNAUTHORIZED, HttpStatus.FORBIDDEN);
            assertNoSessionCookieIssued(response, "GET " + path);
        }

        // ---- public: POST /api/auth/register stays reachable without authentication ----
        // An intentionally invalid payload must reach the MVC validation layer and be
        // answered with a 400 RFC 7807 problem reporting the register endpoint as its
        // instance — proof the security chain permitted the request through.
        HttpHeaders headers = new HttpHeaders();
        headers.setContentType(MediaType.APPLICATION_JSON);
        ResponseEntity<String> register = restTemplate.postForEntity(
                REGISTER_ENDPOINT, new HttpEntity<>("{}", headers), String.class);

        assertThat(register.getStatusCode())
                .as("unauthenticated POST %s must reach the endpoint (validation error, not a security rejection)",
                        REGISTER_ENDPOINT)
                .isEqualTo(HttpStatus.BAD_REQUEST);
        assertThat(register.getHeaders().getContentType()).isNotNull();
        assertThat(register.getHeaders().getContentType().isCompatibleWith(MediaType.APPLICATION_PROBLEM_JSON))
                .as("the reached endpoint must answer with an RFC 7807 problem body")
                .isTrue();
        JsonNode problem = readJson(register);
        assertThat(problem.get("status").asInt())
                .as("the problem body must report the validation failure status")
                .isEqualTo(400);
        assertThat(problem.get("instance").asText())
                .as("the problem instance proves the request was handled at the register endpoint, not blocked by security")
                .isEqualTo(REGISTER_ENDPOINT);
        assertNoSessionCookieIssued(register, "POST " + REGISTER_ENDPOINT);

        // ---- public: actuator health probes stay reachable without authentication ----
        assertHealthProbeIsPublic("/actuator/health/liveness");
        assertHealthProbeIsPublic("/actuator/health/readiness");
    }

    /**
     * A public health probe must answer 200 with an UP status for an
     * unauthenticated caller.
     */
    private void assertHealthProbeIsPublic(String path) {
        ResponseEntity<String> response = restTemplate.getForEntity(path, String.class);
        assertThat(response.getStatusCode())
                .as("unauthenticated GET %s must be permitted by the security chain", path)
                .isEqualTo(HttpStatus.OK);
        assertThat(response.getHeaders().getContentType()).isNotNull();
        assertThat(response.getHeaders().getContentType().isCompatibleWith(MediaType.APPLICATION_JSON))
                .as("the health probe must answer with a JSON body")
                .isTrue();
        JsonNode body = readJson(response);
        assertThat(body.get("status").asText())
                .as("the %s probe must report status UP", path)
                .isEqualTo("UP");
        assertNoSessionCookieIssued(response, "GET " + path);
    }

    private JsonNode readJson(ResponseEntity<String> response) {
        try {
            return objectMapper.readTree(response.getBody());
        } catch (Exception ex) {
            throw new IllegalStateException("response body is not valid JSON: " + response.getBody(), ex);
        }
    }

    /**
     * The STATELESS session creation policy means no server-side session may be
     * created for any request — public or protected — so no JSESSIONID cookie
     * may ever be issued.
     */
    private void assertNoSessionCookieIssued(ResponseEntity<String> response, String request) {
        List<String> setCookies = response.getHeaders().get(HttpHeaders.SET_COOKIE);
        List<String> cookies = setCookies == null ? List.of() : setCookies;
        assertThat(cookies)
                .as("the stateless filter chain must not create a server-side session (no JSESSIONID cookie) for %s",
                        request)
                .noneMatch(cookie -> cookie.toUpperCase().contains("JSESSIONID"));
    }
}
