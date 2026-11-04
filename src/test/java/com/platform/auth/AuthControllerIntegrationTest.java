package com.platform.auth;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.client.TestRestTemplate;
import org.springframework.data.redis.core.StringRedisTemplate;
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

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.sql.Timestamp;
import java.time.Instant;
import java.util.HashSet;
import java.util.HexFormat;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.TimeUnit;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Integration test for the public authentication surface at its canonical
 * versioned base path after the /api/v1 path migration: login, refresh, and
 * logout are exercised end-to-end against real PostgreSQL and Redis
 * (Testcontainers).
 *
 * <p>Boots the complete application (web server, JPA, Flyway migrations,
 * security chain, Redis revocation store) and verifies the full token
 * lifecycle still works over HTTP on the versioned paths:</p>
 * <ul>
 *   <li>POST /api/v1/auth/login — valid credentials return 200 with the same
 *       LoginResponse token-pair contract (accessToken, tokenType, expiresIn,
 *       refreshToken, refreshExpiresIn, user) and persist the refresh token's
 *       SHA-256 hash in {@code auth_schema.refresh_tokens};</li>
 *   <li>POST /api/v1/auth/refresh — the login-issued refresh token is
 *       exchangeable for a rotated token pair in the SAME session family,
 *       the presented token is marked used in PostgreSQL and in
 *       {@code refresh:state:{hash}} in Redis;</li>
 *   <li>POST /api/v1/auth/logout — with a valid Bearer access token and the
 *       session's refresh token it returns 204 No Content, revokes the
 *       refresh token's session family in PostgreSQL, blacklists the caller's
 *       access-token jti in Redis ({@code jwt:blacklist:{jti}}), and a
 *       subsequent refresh with the revoked refresh token is rejected with
 *       the generic 401 INVALID_REFRESH_TOKEN problem.</li>
 * </ul>
 */
@Testcontainers
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
class AuthControllerIntegrationTest {

    private static final String LOGIN_ENDPOINT = "/api/v1/auth/login";
    private static final String REFRESH_ENDPOINT = "/api/v1/auth/refresh";
    private static final String LOGOUT_ENDPOINT = "/api/v1/auth/logout";

    /** Redis key prefix of the access-token blacklist consulted by the validation filter. */
    private static final String BLACKLIST_KEY_PREFIX = "jwt:blacklist:";

    /** Redis key prefix of the single-use refresh-token state written at rotation and revocation. */
    private static final String REFRESH_STATE_KEY_PREFIX = "refresh:state:";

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
     * Direct access to the same Redis instance the application's revocation
     * store writes to — used to observe the refresh-state and blacklist
     * entries and their TTLs.
     */
    @Autowired
    private StringRedisTemplate stringRedisTemplate;

    /**
     * Replaces the default JDK {@code HttpURLConnection} request factory with
     * the {@code java.net.http}-based one. The legacy connection always runs in
     * streaming mode with spring-web 6.1 and refuses to deliver 401 responses
     * to body-carrying POSTs ("cannot retry due to server authentication, in
     * streaming mode") — which the auth endpoints legitimately return for
     * rejected tokens. The modern client hands the 401 problem response back
     * to the test unchanged.
     */
    @BeforeEach
    void useNonStreamingHttpClient() {
        restTemplate.getRestTemplate().setRequestFactory(new JdkClientHttpRequestFactory());
    }

    @Test
    void When_User_Logs_In_On_V1_Path_Then_Token_Pair_Is_Returned_And_Refresh_Works_On_V1_Path()
            throws Exception {
        String email = "ada.lovelace@example.com";
        String rawPassword = "Ana1ytical-Eng1ne!";
        UUID userId = seedActiveUser(email, rawPassword);

        // ---- POST /api/v1/auth/login: 200 with the unchanged LoginResponse contract ----
        ResponseEntity<String> loginResponse = login(email, rawPassword);

        assertThat(loginResponse.getStatusCode())
                .as("login with valid credentials must answer 200 on the versioned path")
                .isEqualTo(HttpStatus.OK);
        assertThat(loginResponse.getHeaders().getContentType()).isNotNull();
        assertThat(loginResponse.getHeaders().getContentType().isCompatibleWith(MediaType.APPLICATION_JSON))
                .as("the login success response must be JSON")
                .isTrue();

        JsonNode loginBody = readTree(loginResponse);

        Set<String> loginFieldNames = new HashSet<>();
        loginBody.fieldNames().forEachRemaining(loginFieldNames::add);
        assertThat(loginFieldNames)
                .as("the login response must carry exactly the token-pair contract fields")
                .containsExactlyInAnyOrder("accessToken", "tokenType", "expiresIn",
                        "refreshToken", "refreshExpiresIn", "user");
        assertThat(loginResponse.getBody()).doesNotContain(rawPassword);

        assertThat(loginBody.get("tokenType").asText()).isEqualTo("Bearer");
        assertThat(loginBody.get("expiresIn").asLong())
                .as("the access token must expire in exactly 900 seconds (15 minutes)")
                .isEqualTo(900L);
        assertThat(loginBody.get("refreshExpiresIn").asLong())
                .as("the refresh token must expire in exactly 604800 seconds (7 days)")
                .isEqualTo(604800L);

        JsonNode principal = loginBody.get("user");
        assertThat(principal).isNotNull();
        Set<String> principalFieldNames = new HashSet<>();
        principal.fieldNames().forEachRemaining(principalFieldNames::add);
        assertThat(principalFieldNames)
                .as("the embedded principal must carry exactly the user contract fields")
                .containsExactlyInAnyOrder("userId", "roles", "tier");
        assertThat(principal.get("userId").asText()).isEqualTo(userId.toString());
        assertThat(principal.get("tier").asText()).isEqualTo("FREE");
        assertThat(principal.get("roles").isArray()).isTrue();
        Set<String> principalRoles = new HashSet<>();
        principal.get("roles").forEach(role -> principalRoles.add(role.asText()));
        assertThat(principalRoles).containsExactly("USER");

        String accessToken = loginBody.get("accessToken").asText();
        String refreshToken = loginBody.get("refreshToken").asText();

        assertThat(accessToken).isNotBlank();
        assertThat(refreshToken)
                .as("the refresh token must be opaque base64url material — not a JWT")
                .isNotBlank()
                .doesNotContain(".")
                .matches("[A-Za-z0-9_-]{43,}");

        // ---- the login-issued access token is a real RS256 JWT for the account ----
        SignedJWT loginJwt = SignedJWT.parse(accessToken);
        assertThat(loginJwt.getHeader().getAlgorithm())
                .as("the access token must be signed with RS256")
                .isEqualTo(JWSAlgorithm.RS256);
        assertThat(loginJwt.getJWTClaimsSet().getSubject())
                .as("the sub claim must be the authenticated user id")
                .isEqualTo(userId.toString());

        // ---- PostgreSQL: only the SHA-256 hash of the refresh token is persisted ----
        UUID loginFamilyId = jdbcTemplate.queryForObject(
                "SELECT family_id FROM auth_schema.refresh_tokens WHERE token_hash = ?",
                UUID.class, sha256Hex(refreshToken));
        assertThat(loginFamilyId)
                .as("the login must persist the refresh token with its session family")
                .isNotNull();
        var loginTokenRow = jdbcTemplate.queryForMap(
                "SELECT token_hash, revoked FROM auth_schema.refresh_tokens WHERE token_hash = ?",
                sha256Hex(refreshToken));
        assertThat(loginTokenRow.get("token_hash"))
                .as("only the SHA-256 hash of the refresh token may be persisted")
                .isEqualTo(sha256Hex(refreshToken))
                .isNotEqualTo(refreshToken);
        assertThat(loginTokenRow.get("revoked"))
                .as("a freshly issued refresh token must not be revoked")
                .isEqualTo(false);

        // ---- POST /api/v1/auth/refresh: the returned refresh token rotates into a new pair ----
        ResponseEntity<String> refreshResponse = refresh(accessToken, refreshToken);

        assertThat(refreshResponse.getStatusCode())
                .as("the login-issued refresh token must be exchangeable for a rotated pair with 200 "
                        + "on the versioned path")
                .isEqualTo(HttpStatus.OK);
        assertThat(refreshResponse.getHeaders().getContentType()).isNotNull();
        assertThat(refreshResponse.getHeaders().getContentType().isCompatibleWith(MediaType.APPLICATION_JSON))
                .as("the rotated-pair response must be JSON")
                .isTrue();

        JsonNode refreshBody = readTree(refreshResponse);

        Set<String> refreshFieldNames = new HashSet<>();
        refreshBody.fieldNames().forEachRemaining(refreshFieldNames::add);
        assertThat(refreshFieldNames)
                .as("the refresh response must carry exactly the rotated token-pair contract fields")
                .containsExactlyInAnyOrder("accessToken", "tokenType", "expiresIn",
                        "refreshToken", "refreshExpiresIn", "user");
        assertThat(refreshBody.get("tokenType").asText()).isEqualTo("Bearer");
        assertThat(refreshBody.get("expiresIn").asLong())
                .as("the rotated access token must expire in exactly 900 seconds (15 minutes)")
                .isEqualTo(900L);
        assertThat(refreshBody.get("refreshExpiresIn").asLong())
                .as("the rotated refresh token must expire in exactly 604800 seconds (7 days)")
                .isEqualTo(604800L);
        assertThat(refreshBody.get("user").get("userId").asText())
                .as("the rotated pair must identify the same account")
                .isEqualTo(userId.toString());

        String rotatedAccessToken = refreshBody.get("accessToken").asText();
        String rotatedRefreshToken = refreshBody.get("refreshToken").asText();

        assertThat(rotatedAccessToken)
                .as("the rotation must issue a fresh access token")
                .isNotBlank()
                .isNotEqualTo(accessToken);
        assertThat(rotatedRefreshToken)
                .as("the rotation must issue a fresh opaque base64url refresh token — not a JWT")
                .isNotBlank()
                .doesNotContain(".")
                .matches("[A-Za-z0-9_-]{43,}")
                .isNotEqualTo(refreshToken);

        SignedJWT rotatedJwt = SignedJWT.parse(rotatedAccessToken);
        assertThat(rotatedJwt.getHeader().getAlgorithm())
                .as("the rotated access token must be signed with RS256")
                .isEqualTo(JWSAlgorithm.RS256);
        assertThat(rotatedJwt.getJWTClaimsSet().getSubject())
                .as("the rotated access token must identify the same account")
                .isEqualTo(userId.toString());

        // ---- PostgreSQL: the presented token is consumed and the successor joins the SAME family ----
        var presentedRow = jdbcTemplate.queryForMap(
                "SELECT used_at, revoked, rotated_to_id FROM auth_schema.refresh_tokens WHERE token_hash = ?",
                sha256Hex(refreshToken));
        assertThat(presentedRow.get("used_at"))
                .as("the presented refresh token must be marked used in PostgreSQL (single-use)")
                .isNotNull();
        assertThat(presentedRow.get("revoked"))
                .as("a normally rotated token is consumed, not revoked")
                .isEqualTo(false);

        var successorRow = jdbcTemplate.queryForMap(
                "SELECT id, family_id, used_at, revoked FROM auth_schema.refresh_tokens WHERE token_hash = ?",
                sha256Hex(rotatedRefreshToken));
        assertThat(successorRow.get("family_id").toString())
                .as("the successor refresh token must be issued in the SAME session family")
                .isEqualTo(loginFamilyId.toString());
        assertThat(successorRow.get("used_at"))
                .as("the freshly issued successor token must not be used yet")
                .isNull();
        assertThat(successorRow.get("revoked"))
                .as("the freshly issued successor token must be active")
                .isEqualTo(false);
        assertThat(presentedRow.get("rotated_to_id").toString())
                .as("the presented token must record its successor (rotation-chain bookkeeping)")
                .isEqualTo(successorRow.get("id").toString());

        // ---- Redis: refresh:state:{hash} records the used state so the token can never be replayed ----
        String usedStateKey = REFRESH_STATE_KEY_PREFIX + sha256Hex(refreshToken);
        assertThat(stringRedisTemplate.opsForValue().get(usedStateKey))
                .as("rotation must write refresh:state:{hash} = used on the versioned path")
                .isEqualTo("used");
        Long usedStateTtl = stringRedisTemplate.getExpire(usedStateKey, TimeUnit.SECONDS);
        assertThat(usedStateTtl)
                .as("the refresh-state entry must carry a positive TTL bounded by the 7-day refresh lifetime")
                .isNotNull()
                .isPositive()
                .isLessThanOrEqualTo(604800L);
    }

    @Test
    void When_Authenticated_User_Logs_Out_On_V1_Path_Then_204_Is_Returned_And_Token_Is_Revoked()
            throws Exception {
        String email = "grace.hopper@example.com";
        String rawPassword = "Comp1ler-Grace!";
        UUID userId = seedActiveUser(email, rawPassword);

        // ---- a real login on the versioned path mints the session under test ----
        ResponseEntity<String> loginResponse = login(email, rawPassword);
        assertThat(loginResponse.getStatusCode())
                .as("the login preceding logout must answer 200 on the versioned path")
                .isEqualTo(HttpStatus.OK);
        JsonNode loginBody = readTree(loginResponse);
        String accessToken = loginBody.get("accessToken").asText();
        String refreshToken = loginBody.get("refreshToken").asText();

        String loginJti = SignedJWT.parse(accessToken).getJWTClaimsSet().getJWTID();
        assertThat(loginJti).as("the login access token must carry a jti").isNotBlank();
        String refreshTokenHash = sha256Hex(refreshToken);

        assertThat(stringRedisTemplate.hasKey(BLACKLIST_KEY_PREFIX + loginJti))
                .as("no access token may be blacklisted before logout")
                .isFalse();
        assertThat(stringRedisTemplate.hasKey(REFRESH_STATE_KEY_PREFIX + refreshTokenHash))
                .as("the refresh token must not be in the blocked state before logout")
                .isFalse();

        // ---- POST /api/v1/auth/logout with Bearer token + refresh token: 204 No Content ----
        ResponseEntity<String> logoutResponse = logout(accessToken, refreshToken);

        assertThat(logoutResponse.getStatusCode())
                .as("POST /api/v1/auth/logout with a valid access token must return 204 No Content")
                .isEqualTo(HttpStatus.NO_CONTENT);
        assertThat(logoutResponse.getBody())
                .as("the 204 logout response must not carry a body")
                .isNullOrEmpty();

        // ---- PostgreSQL: the refresh token's session family is revoked ----
        var revokedRow = jdbcTemplate.queryForMap(
                "SELECT revoked, used_at FROM auth_schema.refresh_tokens WHERE token_hash = ?",
                refreshTokenHash);
        assertThat(revokedRow.get("revoked"))
                .as("logout must revoke the presented refresh token in PostgreSQL")
                .isEqualTo(true);

        // ---- Redis: the refresh token is recorded as revoked with a bounded TTL ----
        assertThat(stringRedisTemplate.opsForValue().get(REFRESH_STATE_KEY_PREFIX + refreshTokenHash))
                .as("logout must write refresh:state:{hash} = revoked so the token can never be replayed")
                .isEqualTo("revoked");
        Long revokedStateTtl =
                stringRedisTemplate.getExpire(REFRESH_STATE_KEY_PREFIX + refreshTokenHash, TimeUnit.SECONDS);
        assertThat(revokedStateTtl)
                .as("the revoked refresh-state entry must carry a positive TTL bounded by the 7-day lifetime")
                .isNotNull()
                .isPositive()
                .isLessThanOrEqualTo(604800L);

        // ---- Redis: the caller's access-token jti is blacklisted for its remaining lifetime ----
        assertThat(stringRedisTemplate.hasKey(BLACKLIST_KEY_PREFIX + loginJti))
                .as("logout must blacklist the caller's access-token jti")
                .isTrue();
        Long blacklistTtl = stringRedisTemplate.getExpire(BLACKLIST_KEY_PREFIX + loginJti, TimeUnit.SECONDS);
        assertThat(blacklistTtl)
                .as("the blacklist entry must carry a positive TTL bounded by the access-token lifetime")
                .isNotNull()
                .isPositive()
                .isLessThanOrEqualTo(900L);

        // ---- revocation of the access token is enforced: the logged-out token is rejected ----
        ResponseEntity<String> refreshWithLoggedOutAccessToken = refresh(accessToken, refreshToken);
        assertUnauthorizedInvalidToken(refreshWithLoggedOutAccessToken);

        // ---- revocation of the refresh token is enforced: the generic 401 INVALID_REFRESH_TOKEN ----
        // A freshly issued access token passes the validation filter (new jti, new family),
        // so the 401 below can only come from the refresh use case rejecting the revoked
        // refresh token itself.
        ResponseEntity<String> secondLoginResponse = login(email, rawPassword);
        assertThat(secondLoginResponse.getStatusCode())
                .as("a second login on the versioned path must still answer 200")
                .isEqualTo(HttpStatus.OK);
        String freshAccessToken = readTree(secondLoginResponse).get("accessToken").asText();
        assertThat(freshAccessToken).isNotBlank();

        ResponseEntity<String> refreshResponse = refresh(freshAccessToken, refreshToken);
        assertInvalidRefreshTokenProblem(refreshResponse);
    }

    /**
     * Seeds a directly-persisted ACTIVE user with an Argon2id credential and
     * the default USER role so the login flow under test runs against real
     * database state without going through the registration endpoint.
     */
    private UUID seedActiveUser(String email, String rawPassword) {
        UUID userId = UUID.randomUUID();
        Instant now = Instant.now();
        jdbcTemplate.update(
                "INSERT INTO auth_schema.users (id, email, display_name, status, tier, "
                        + "failed_login_attempts, locked_until, created_at, last_login_at, version) "
                        + "VALUES (?, ?, ?, 'ACTIVE', 'FREE', 0, NULL, ?, NULL, 0)",
                userId, email, "Seeded User", Timestamp.from(now));
        jdbcTemplate.update(
                "INSERT INTO auth_schema.user_roles (user_id, role_name) VALUES (?, 'USER')",
                userId);
        jdbcTemplate.update(
                "INSERT INTO auth_schema.credentials (id, user_id, password_hash, algorithm, updated_at) "
                        + "VALUES (?, ?, ?, 'ARGON2ID', ?)",
                UUID.randomUUID(), userId, passwordEncoder.encode(rawPassword), Timestamp.from(now));
        return userId;
    }

    /** POST /api/v1/auth/login with the given credentials. */
    private ResponseEntity<String> login(String email, String password) {
        HttpHeaders headers = new HttpHeaders();
        headers.setContentType(MediaType.APPLICATION_JSON);
        String payload = "{\"email\": \"" + email + "\", \"password\": \"" + password + "\"}";
        return restTemplate.postForEntity(LOGIN_ENDPOINT, new HttpEntity<>(payload, headers), String.class);
    }

    /**
     * POST /api/v1/auth/refresh with an authenticated bearer token and the
     * presented opaque refresh token.
     */
    private ResponseEntity<String> refresh(String accessToken, String refreshToken) {
        HttpHeaders headers = new HttpHeaders();
        headers.setContentType(MediaType.APPLICATION_JSON);
        headers.setBearerAuth(accessToken);
        String payload = "{\"refreshToken\": \"" + refreshToken + "\"}";
        return restTemplate.exchange(REFRESH_ENDPOINT, HttpMethod.POST,
                new HttpEntity<>(payload, headers), String.class);
    }

    /**
     * POST /api/v1/auth/logout with an authenticated bearer token and the
     * session's refresh token.
     */
    private ResponseEntity<String> logout(String accessToken, String refreshToken) {
        HttpHeaders headers = new HttpHeaders();
        headers.setContentType(MediaType.APPLICATION_JSON);
        headers.setBearerAuth(accessToken);
        String payload = "{\"refreshToken\": \"" + refreshToken + "\"}";
        return restTemplate.exchange(LOGOUT_ENDPOINT, HttpMethod.POST,
                new HttpEntity<>(payload, headers), String.class);
    }

    /**
     * Asserts the generic 401 INVALID_REFRESH_TOKEN problem the refresh use
     * case renders: RFC 7807 body, stable code, the versioned refresh endpoint
     * as instance, and a detail that never discloses which condition applied
     * (unknown, expired, used, revoked, ...).
     */
    private void assertInvalidRefreshTokenProblem(ResponseEntity<String> response) {
        assertThat(response.getStatusCode())
                .as("the refresh request must be rejected with 401")
                .isEqualTo(HttpStatus.UNAUTHORIZED);
        assertThat(response.getHeaders().getContentType()).isNotNull();
        assertThat(response.getHeaders().getContentType()
                .isCompatibleWith(MediaType.APPLICATION_PROBLEM_JSON))
                .as("the refresh rejection must render an RFC 7807 application/problem+json body")
                .isTrue();

        JsonNode problem = readTree(response);
        assertThat(problem.get("status").asInt()).isEqualTo(401);
        assertThat(problem.get("code").asText())
                .as("every refresh failure must carry the stable generic INVALID_REFRESH_TOKEN code")
                .isEqualTo("INVALID_REFRESH_TOKEN");
        assertThat(problem.get("instance").asText())
                .as("the problem instance must point at the versioned refresh endpoint")
                .isEqualTo(REFRESH_ENDPOINT);
        String detail = problem.get("detail").asText();
        assertThat(detail).isNotBlank();
        assertThat(detail.toLowerCase())
                .as("the generic detail must never disclose the actual failure condition")
                .doesNotContain("replay")
                .doesNotContain("used")
                .doesNotContain("revok")
                .doesNotContain("expired")
                .doesNotContain("stolen");
    }

    /**
     * Asserts the 401 INVALID_TOKEN problem the validation filter renders for
     * a rejected access token (blacklisted jti).
     */
    private void assertUnauthorizedInvalidToken(ResponseEntity<String> response) {
        assertThat(response.getStatusCode())
                .as("the request with the logged-out access token must be denied with 401")
                .isEqualTo(HttpStatus.UNAUTHORIZED);
        assertThat(response.getHeaders().getContentType()).isNotNull();
        assertThat(response.getHeaders().getContentType()
                .isCompatibleWith(MediaType.APPLICATION_PROBLEM_JSON))
                .as("the rejection must render an RFC 7807 application/problem+json body")
                .isTrue();

        JsonNode problem = readTree(response);
        assertThat(problem.get("status").asInt()).isEqualTo(401);
        assertThat(problem.get("code").asText())
                .as("a revoked access token must be rejected with the stable INVALID_TOKEN code")
                .isEqualTo("INVALID_TOKEN");
        assertThat(problem.get("instance").asText())
                .as("the problem instance must point at the rejected endpoint")
                .isEqualTo(REFRESH_ENDPOINT);
        assertThat(problem.get("detail").asText())
                .as("the 401 detail must stay generic and non-empty")
                .isNotBlank();
    }

    private JsonNode readTree(ResponseEntity<String> response) {
        try {
            return objectMapper.readTree(response.getBody());
        } catch (Exception ex) {
            throw new IllegalStateException("response body is not valid JSON: " + response.getBody(), ex);
        }
    }

    private static String sha256Hex(String value) {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            return HexFormat.of().formatHex(digest.digest(value.getBytes(StandardCharsets.UTF_8)));
        } catch (NoSuchAlgorithmException ex) {
            throw new IllegalStateException("SHA-256 algorithm is not available", ex);
        }
    }
}
