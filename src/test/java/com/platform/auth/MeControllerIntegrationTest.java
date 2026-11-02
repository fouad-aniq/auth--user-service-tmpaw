package com.platform.auth;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.nimbusds.jwt.SignedJWT;
import com.platform.auth.token.domain.AccessToken;
import com.platform.auth.token.domain.TokenClaims;
import com.platform.auth.token.domain.TokenId;
import com.platform.auth.token.domain.TokenSigner;
import io.micrometer.core.instrument.MeterRegistry;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.client.TestRestTemplate;
import org.springframework.http.HttpEntity;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpMethod;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.http.client.JdkClientHttpRequestFactory;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.testcontainers.containers.GenericContainer;
import org.testcontainers.containers.PostgreSQLContainer;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;

import java.sql.Timestamp;
import java.time.Duration;
import java.time.Instant;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * End-to-end integration test for the identity endpoints — GET /api/v1/auth/me
 * and GET /api/v1/auth/permissions — against real PostgreSQL and Redis
 * (Testcontainers).
 *
 * <p>Boots the complete application (web server, JPA, Flyway migrations,
 * security chain, Redis revocation store) and verifies real observable
 * behaviour over HTTP:</p>
 * <ul>
 *   <li>GET /api/v1/auth/me — an authenticated USER receives its CURRENT
 *       account state (identity, status, tier, roles) and the effective
 *       permission union resolved from the database, never the token
 *       snapshot: the account is mutated AFTER login and /me must reflect
 *       the mutation while the token claims still carry the state at
 *       issuance. The payload carries no password hash, no token, and no
 *       lockout counters.</li>
 *   <li>GET /api/v1/auth/permissions — returns exactly the same roles and
 *       permission set as /me (both share the same resolution path).</li>
 *   <li>Requests without a token or with an expired token are rejected with
 *       401 problem+json carrying the stable codes INVALID_TOKEN /
 *       TOKEN_EXPIRED, before any business logic executes — proven by the
 *       unchanged authorization-allowed counter and the absence of user data
 *       in the response.</li>
 * </ul>
 */
@Testcontainers
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
class MeControllerIntegrationTest {

    private static final String LOGIN_ENDPOINT = "/api/auth/login";
    private static final String ME_ENDPOINT = "/api/v1/auth/me";
    private static final String PERMISSIONS_ENDPOINT = "/api/v1/auth/permissions";

    /** The full USER permission set seeded by the Flyway role catalogue. */
    private static final Set<String> USER_PERMISSIONS = Set.of(
            "profile:read", "urls:read", "urls:write",
            "analytics:read", "apikeys:read", "apikeys:write");

    private static final String AUTHORIZATION_OUTCOMES_METER = "auth.authorization.outcomes";
    private static final String JWT_VALIDATION_METER = "auth.jwt.validation";
    private static final String OUTCOME_TAG = "outcome";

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
    private JdbcTemplate jdbcTemplate;

    @Autowired
    private ObjectMapper objectMapper;

    @Autowired
    private PasswordEncoder passwordEncoder;

    /**
     * The application's own signing pipeline — used to mint a correctly
     * signed access token whose expiry lies in the past, so the only reason
     * it can be rejected is the expiry check inside the validation filter.
     */
    @Autowired
    private TokenSigner tokenSigner;

    @Autowired
    private MeterRegistry meterRegistry;

    /**
     * Replaces the default JDK {@code HttpURLConnection} request factory with
     * the {@code java.net.http}-based one so any security-chain rejection is
     * handed back to the test unchanged (same rationale as the sibling
     * integration tests).
     */
    @BeforeEach
    void useNonStreamingHttpClient() {
        restTemplate.getRestTemplate().setRequestFactory(new JdkClientHttpRequestFactory());
    }

    @Test
    void When_Authenticated_User_Calls_Me_Then_Current_Account_State_And_Effective_Permissions_Are_Returned()
            throws Exception {
        String email = "margaret.hamilton@example.com";
        String rawPassword = "Ap0llo-Gu1dance!";
        UUID userId = seedActiveUser(email, rawPassword, "Seeded Display Name");

        // ---- authenticate the USER through the real login flow ----
        ResponseEntity<String> loginResponse = login(email, rawPassword);
        assertThat(loginResponse.getStatusCode())
                .as("the seeded user must authenticate successfully")
                .isEqualTo(HttpStatus.OK);
        JsonNode loginBody = objectMapper.readTree(loginResponse.getBody());
        String accessToken = loginBody.get("accessToken").asText();
        assertThat(accessToken).isNotBlank();

        // The token snapshot carries the account state at issuance: tier FREE.
        SignedJWT jwt = SignedJWT.parse(accessToken);
        assertThat(jwt.getJWTClaimsSet().getSubject())
                .isEqualTo(userId.toString());
        assertThat(jwt.getJWTClaimsSet().getStringClaim("tier"))
                .as("the token snapshot must carry the tier at issuance (pre-mutation)")
                .isEqualTo("FREE");

        // ---- the account changes AFTER the token was issued ----
        jdbcTemplate.update(
                "UPDATE auth_schema.users SET display_name = ?, tier = 'PRO', version = version + 1 "
                        + "WHERE id = ?",
                "Updated Display Name", userId);

        // ---- GET /api/v1/auth/me: 200 with the CURRENT account state ----
        ResponseEntity<String> meResponse = getWithBearer(ME_ENDPOINT, accessToken);

        assertThat(meResponse.getStatusCode())
                .as("an authenticated USER must be able to read its own identity")
                .isEqualTo(HttpStatus.OK);
        assertThat(meResponse.getHeaders().getContentType()).isNotNull();
        assertThat(meResponse.getHeaders().getContentType()
                .isCompatibleWith(MediaType.APPLICATION_JSON))
                .as("the /me response must be JSON")
                .isTrue();

        JsonNode me = objectMapper.readTree(meResponse.getBody());

        Set<String> fieldNames = new HashSet<>();
        me.fieldNames().forEachRemaining(fieldNames::add);
        assertThat(fieldNames)
                .as("the /me payload must carry exactly the current-user contract fields — "
                        + "no credentials, tokens, or internal bookkeeping")
                .containsExactlyInAnyOrder("userId", "email", "displayName", "status",
                        "tier", "roles", "permissions");

        assertThat(me.get("userId").asText()).isEqualTo(userId.toString());
        assertThat(me.get("email").asText()).isEqualTo(email);
        assertThat(me.get("displayName").asText())
                .as("/me must return the CURRENT display name, not a stale value")
                .isEqualTo("Updated Display Name");
        assertThat(me.get("status").asText())
                .as("the account status must be reported from the current row")
                .isEqualTo("ACTIVE");
        assertThat(me.get("tier").asText())
                .as("/me must return the CURRENT tier from the account, not the token "
                        + "snapshot (the token claim still says FREE)")
                .isEqualTo("PRO");

        Set<String> roles = stringSet(me.get("roles"));
        assertThat(roles)
                .as("the seeded user holds exactly the USER role")
                .containsExactly("USER");

        Set<String> permissions = stringSet(me.get("permissions"));
        assertThat(permissions)
                .as("the effective permission set must be the full USER permission union")
                .containsExactlyInAnyOrderElementsOf(USER_PERMISSIONS);

        // ---- no secrets or lockout counters in the payload ----
        String passwordHash = jdbcTemplate.queryForObject(
                "SELECT password_hash FROM auth_schema.credentials WHERE user_id = ?",
                String.class, userId);
        String meBody = meResponse.getBody();
        assertThat(meBody)
                .as("the password hash must never be exposed")
                .doesNotContain(passwordHash);
        assertThat(meBody)
                .as("the raw access token must never be echoed")
                .doesNotContain(accessToken);
        assertThat(meBody)
                .as("no lockout counters or internal bookkeeping may leak")
                .doesNotContain("password", "hash", "failedLoginAttempts", "failed_login_attempts",
                        "lockedUntil", "locked_until", "lockout", "token", "credential");

        // ---- GET /api/v1/auth/permissions: identical roles and permission set ----
        ResponseEntity<String> permissionsResponse = getWithBearer(PERMISSIONS_ENDPOINT, accessToken);

        assertThat(permissionsResponse.getStatusCode())
                .as("an authenticated USER must be able to read its effective permissions")
                .isEqualTo(HttpStatus.OK);
        assertThat(permissionsResponse.getHeaders().getContentType()).isNotNull();
        assertThat(permissionsResponse.getHeaders().getContentType()
                .isCompatibleWith(MediaType.APPLICATION_JSON))
                .as("the /permissions response must be JSON")
                .isTrue();

        JsonNode permissionsBody = objectMapper.readTree(permissionsResponse.getBody());

        Set<String> permissionsFieldNames = new HashSet<>();
        permissionsBody.fieldNames().forEachRemaining(permissionsFieldNames::add);
        assertThat(permissionsFieldNames)
                .as("the /permissions payload must carry only the lightweight contract fields")
                .containsExactlyInAnyOrder("userId", "roles", "permissions");

        assertThat(permissionsBody.get("userId").asText())
                .isEqualTo(userId.toString());
        assertThat(stringSet(permissionsBody.get("roles")))
                .as("the roles returned by /permissions must be identical to /me's")
                .isEqualTo(roles);
        assertThat(stringSet(permissionsBody.get("permissions")))
                .as("the permission set returned by /permissions must be identical to /me's "
                        + "(shared resolution path)")
                .isEqualTo(permissions);

        assertThat(permissionsResponse.getBody())
                .as("the lightweight endpoint must not leak identity data")
                .doesNotContain(email)
                .doesNotContain("Updated Display Name")
                .doesNotContain("Seeded Display Name");
    }

    @Test
    void When_Unauthenticated_Or_Expired_Token_Calls_Me_Then_401_With_Stable_Code_Is_Returned()
            throws Exception {
        String email = "edsger.dijkstra@example.com";
        String rawPassword = "Sh0rtest-Path!";
        UUID userId = seedActiveUser(email, rawPassword, "Seeded User");

        double authorizationAllowedBefore = counterCount(AUTHORIZATION_OUTCOMES_METER, "allowed");

        // ---- (a) no token at all: 401 INVALID_TOKEN problem+json ----
        ResponseEntity<String> noTokenResponse = restTemplate.getForEntity(ME_ENDPOINT, String.class);
        assertUnauthorizedProblem(noTokenResponse, "INVALID_TOKEN");

        assertThat(noTokenResponse.getBody())
                .as("the unauthenticated rejection must not leak any user data")
                .doesNotContain(email)
                .doesNotContain(userId.toString())
                .doesNotContain("Seeded User");
        assertThat(counterCount(AUTHORIZATION_OUTCOMES_METER, "allowed"))
                .as("no business logic may execute for an unauthenticated caller")
                .isEqualTo(authorizationAllowedBefore);

        // ---- (b) correctly signed token whose expiry lies in the past ----
        Instant now = Instant.now();
        TokenClaims expiredClaims = TokenClaims.of(
                userId.toString(), List.of("USER"), "FREE",
                now.minus(Duration.ofMinutes(30)), now.minus(Duration.ofMinutes(15)),
                TokenId.generate());
        AccessToken expiredToken = tokenSigner.sign(expiredClaims);

        double jwtValidationExpiredBefore = counterCount(JWT_VALIDATION_METER, "expired");

        ResponseEntity<String> expiredResponse = getWithBearer(ME_ENDPOINT, expiredToken.value());
        assertUnauthorizedProblem(expiredResponse, "TOKEN_EXPIRED");

        assertThat(expiredResponse.getBody())
                .as("the expired-token rejection must not leak any user data")
                .doesNotContain(email)
                .doesNotContain(userId.toString())
                .doesNotContain("Seeded User");
        assertThat(counterCount(AUTHORIZATION_OUTCOMES_METER, "allowed"))
                .as("the expired token must be rejected before the /me use case runs")
                .isEqualTo(authorizationAllowedBefore);
        assertThat(counterCount(JWT_VALIDATION_METER, "expired"))
                .as("the validation filter must have classified the rejection as an expiry")
                .isEqualTo(jwtValidationExpiredBefore + 1.0);
    }

    // ------------------------------------------------------------------
    // Helpers
    // ------------------------------------------------------------------

    /**
     * Seeds a directly-persisted ACTIVE user with an Argon2id credential and
     * the default USER role so the flow under test runs against real database
     * state without going through the registration endpoint.
     */
    private UUID seedActiveUser(String email, String rawPassword, String displayName) {
        UUID userId = UUID.randomUUID();
        Instant now = Instant.now();
        jdbcTemplate.update(
                "INSERT INTO auth_schema.users (id, email, display_name, status, tier, "
                        + "failed_login_attempts, locked_until, created_at, last_login_at, version) "
                        + "VALUES (?, ?, ?, 'ACTIVE', 'FREE', 0, NULL, ?, NULL, 0)",
                userId, email, displayName, Timestamp.from(now));
        jdbcTemplate.update(
                "INSERT INTO auth_schema.user_roles (user_id, role_name) VALUES (?, 'USER')",
                userId);
        jdbcTemplate.update(
                "INSERT INTO auth_schema.credentials (id, user_id, password_hash, algorithm, updated_at) "
                        + "VALUES (?, ?, ?, 'ARGON2ID', ?)",
                UUID.randomUUID(), userId, passwordEncoder.encode(rawPassword), Timestamp.from(now));
        return userId;
    }

    private ResponseEntity<String> login(String email, String password) {
        HttpHeaders headers = new HttpHeaders();
        headers.setContentType(MediaType.APPLICATION_JSON);
        String payload = "{\"email\": \"" + email + "\", \"password\": \"" + password + "\"}";
        return restTemplate.postForEntity(LOGIN_ENDPOINT, new HttpEntity<>(payload, headers), String.class);
    }

    /**
     * GET with an authenticated bearer token.
     */
    private ResponseEntity<String> getWithBearer(String path, String token) {
        HttpHeaders headers = new HttpHeaders();
        headers.setBearerAuth(token);
        return restTemplate.exchange(path, HttpMethod.GET, new HttpEntity<>(headers), String.class);
    }

    /**
     * Asserts a consistent 401 RFC 7807 problem response with the expected
     * stable code, pointing at the requested endpoint.
     */
    private void assertUnauthorizedProblem(ResponseEntity<String> response, String expectedCode) {
        assertThat(response.getStatusCode())
                .as("the request must be rejected with 401")
                .isEqualTo(HttpStatus.UNAUTHORIZED);
        assertThat(response.getHeaders().getContentType()).isNotNull();
        assertThat(response.getHeaders().getContentType()
                .isCompatibleWith(MediaType.APPLICATION_PROBLEM_JSON))
                .as("the rejection must render an RFC 7807 application/problem+json body")
                .isTrue();

        JsonNode problem = readTree(response);
        assertThat(problem.get("status").asInt()).isEqualTo(401);
        assertThat(problem.get("code").asText())
                .as("the 401 must carry the stable %s code", expectedCode)
                .isEqualTo(expectedCode);
        assertThat(problem.get("title").asText()).isNotBlank();
        assertThat(problem.get("instance").asText())
                .as("the problem instance must point at the rejected endpoint")
                .isEqualTo(ME_ENDPOINT);
        assertThat(problem.get("detail").asText())
                .as("the 401 detail must stay generic and non-empty")
                .isNotBlank();
    }

    private double counterCount(String meterName, String outcome) {
        return meterRegistry.get(meterName).tag(OUTCOME_TAG, outcome).counter().count();
    }

    private Set<String> stringSet(JsonNode arrayNode) {
        assertThat(arrayNode).isNotNull();
        assertThat(arrayNode.isArray()).isTrue();
        Set<String> values = new HashSet<>();
        arrayNode.forEach(node -> values.add(node.asText()));
        return values;
    }

    private JsonNode readTree(ResponseEntity<String> response) {
        try {
            return objectMapper.readTree(response.getBody());
        } catch (Exception ex) {
            throw new IllegalStateException("response body is not valid JSON: " + response.getBody(), ex);
        }
    }
}
