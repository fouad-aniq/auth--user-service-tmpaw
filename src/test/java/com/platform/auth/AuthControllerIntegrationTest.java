package com.platform.auth;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.crypto.RSASSAVerifier;
import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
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
import java.security.interfaces.RSAPublicKey;
import java.sql.Timestamp;
import java.time.Duration;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.HashSet;
import java.util.HexFormat;
import java.util.Set;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatCode;
import static org.assertj.core.api.Assertions.within;

/**
 * End-to-end integration test for POST /api/auth/login against real
 * PostgreSQL (Testcontainers) — the full authentication journey.
 *
 * <p>Boots the complete application (web server, JPA, Flyway migrations,
 * security chain) and verifies real observable behaviour over HTTP and in the
 * database: Argon2id credential verification, RS256 access-token issuance with
 * the platform claim contract (sub, roles, tier, iat, exp, jti) verifiable
 * against the published JWKS, opaque refresh-token issuance with hash-only
 * persistence in {@code auth_schema.refresh_tokens}, and the failed-attempt
 * lockout policy (5 consecutive failures lock the account for 15 minutes and
 * the next correct-password login answers 423 ACCOUNT_LOCKED).</p>
 */
@Testcontainers
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
class AuthControllerIntegrationTest {

    private static final String LOGIN_ENDPOINT = "/api/auth/login";
    private static final String JWKS_ENDPOINT = "/.well-known/jwks.json";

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
     * Replaces the default JDK {@code HttpURLConnection} request factory with
     * the {@code java.net.http}-based one. The legacy connection always runs in
     * streaming mode with spring-web 6.1 and refuses to deliver 401 responses
     * to body-carrying POSTs ("cannot retry due to server authentication, in
     * streaming mode") — which the login endpoint legitimately returns for
     * wrong credentials. The modern client hands the 401 problem response back
     * to the test unchanged.
     */
    @BeforeEach
    void useNonStreamingHttpClient() {
        restTemplate.getRestTemplate().setRequestFactory(new JdkClientHttpRequestFactory());
    }

    @Test
    void When_Active_User_Logs_In_With_Valid_Credentials_Then_Token_Pair_Is_Issued_And_Refresh_Token_Hash_Is_Persisted()
            throws Exception {
        String email = "ada.lovelace@example.com";
        String rawPassword = "Ana1ytical-Eng1ne!";
        UUID userId = seedActiveUser(email, rawPassword);

        Instant requestStartedAt = Instant.now();
        ResponseEntity<String> response = login(email, rawPassword);
        Instant responseReceivedAt = Instant.now();

        // ---- HTTP contract: 200 with the token pair ----
        assertThat(response.getStatusCode()).isEqualTo(HttpStatus.OK);
        assertThat(response.getHeaders().getContentType()).isNotNull();
        assertThat(response.getHeaders().getContentType().isCompatibleWith(MediaType.APPLICATION_JSON))
                .as("the success response must be JSON")
                .isTrue();

        JsonNode body = objectMapper.readTree(response.getBody());

        Set<String> fieldNames = new HashSet<>();
        body.fieldNames().forEachRemaining(fieldNames::add);
        assertThat(fieldNames)
                .as("the login response must carry exactly the token-pair contract fields")
                .containsExactlyInAnyOrder("accessToken", "tokenType", "expiresIn",
                        "refreshToken", "refreshExpiresIn", "user");
        assertThat(response.getBody()).doesNotContain(rawPassword);

        assertThat(body.get("tokenType").asText()).isEqualTo("Bearer");
        assertThat(body.get("expiresIn").asLong())
                .as("the access token must expire in exactly 900 seconds (15 minutes)")
                .isEqualTo(900L);
        assertThat(body.get("refreshExpiresIn").asLong())
                .as("the refresh token must expire in exactly 604800 seconds (7 days)")
                .isEqualTo(604800L);

        JsonNode user = body.get("user");
        assertThat(user).isNotNull();
        assertThat(user.get("userId").asText()).isEqualTo(userId.toString());
        assertThat(user.get("tier").asText()).isEqualTo("FREE");
        JsonNode principalRolesNode = user.get("roles");
        assertThat(principalRolesNode).isNotNull();
        assertThat(principalRolesNode.isArray()).isTrue();
        Set<String> principalRoles = new HashSet<>();
        principalRolesNode.forEach(role -> principalRoles.add(role.asText()));
        assertThat(principalRoles).containsExactly("USER");

        String accessToken = body.get("accessToken").asText();
        String refreshToken = body.get("refreshToken").asText();

        assertThat(accessToken).isNotBlank();
        assertThat(refreshToken)
                .as("the refresh token must be opaque base64url material — not a JWT")
                .isNotBlank()
                .doesNotContain(".")
                .matches("[A-Za-z0-9_-]{43,}");

        // ---- access-token contract: RS256, exp - iat = 900s, claim set ----
        SignedJWT jwt = SignedJWT.parse(accessToken);
        assertThat(jwt.getHeader().getAlgorithm())
                .as("the access token must be signed with RS256")
                .isEqualTo(JWSAlgorithm.RS256);
        String kid = jwt.getHeader().getKeyID();
        assertThat(kid).as("the JWS header must carry the active signing key id").isNotBlank();

        JWTClaimsSet claims = jwt.getJWTClaimsSet();
        assertThat(claims.getSubject())
                .as("the sub claim must be the authenticated user id")
                .isEqualTo(userId.toString());
        assertThat(claims.getStringListClaim("roles"))
                .as("the roles claim must carry the granted roles")
                .isNotNull()
                .containsExactly("USER");
        assertThat(claims.getStringClaim("tier"))
                .as("the tier claim must carry the commercial tier")
                .isEqualTo("FREE");
        assertThat(claims.getIssueTime()).isNotNull();
        assertThat(claims.getExpirationTime()).isNotNull();
        long lifetimeSeconds = Duration.between(
                claims.getIssueTime().toInstant(),
                claims.getExpirationTime().toInstant()).toSeconds();
        assertThat(lifetimeSeconds)
                .as("exp - iat must be exactly 900 seconds")
                .isEqualTo(900L);
        String jti = claims.getJWTID();
        assertThat(jti).as("the jti claim must be present").isNotBlank();
        assertThatCode(() -> UUID.fromString(jti))
                .as("the jti claim must be a UUID")
                .doesNotThrowAnyException();

        // ---- real signature verification against the JWKS-published public key ----
        ResponseEntity<String> jwks = restTemplate.getForEntity(JWKS_ENDPOINT, String.class);
        assertThat(jwks.getStatusCode()).isEqualTo(HttpStatus.OK);
        JWKSet jwkSet = JWKSet.parse(jwks.getBody());
        JWK activeKey = jwkSet.getKeys().stream()
                .filter(key -> kid.equals(key.getKeyID()))
                .findFirst()
                .orElse(null);
        assertThat(activeKey)
                .as("the JWKS document must publish the active signing key (kid=%s)", kid)
                .isNotNull();
        RSAPublicKey publicKey = ((RSAKey) activeKey).toRSAPublicKey();
        assertThat(jwt.verify(new RSASSAVerifier(publicKey)))
                .as("the access-token signature must verify against the JWKS-published public key")
                .isTrue();

        // ---- refresh-token persistence: hash-only storage, revoked=false, 7-day expiry ----
        Integer refreshTokenRows = jdbcTemplate.queryForObject(
                "SELECT COUNT(*) FROM auth_schema.refresh_tokens WHERE user_id = ?",
                Integer.class, userId);
        assertThat(refreshTokenRows)
                .as("exactly one refresh token must be persisted for the login")
                .isEqualTo(1);

        var refreshRow = jdbcTemplate.queryForMap(
                "SELECT token_hash, family_id, revoked, issued_at, expires_at "
                        + "FROM auth_schema.refresh_tokens WHERE user_id = ?",
                userId);

        String expectedHash = sha256Hex(refreshToken);
        assertThat(refreshRow.get("token_hash"))
                .as("only the SHA-256 hash of the refresh token may be persisted")
                .isEqualTo(expectedHash)
                .isNotEqualTo(refreshToken);
        assertThat(refreshRow.get("revoked"))
                .as("a freshly issued refresh token must not be revoked")
                .isEqualTo(false);
        assertThat(refreshRow.get("family_id")).isNotNull();

        Instant issuedAt = ((Timestamp) refreshRow.get("issued_at")).toInstant();
        Instant expiresAt = ((Timestamp) refreshRow.get("expires_at")).toInstant();
        assertThat(Duration.between(issuedAt, expiresAt).toSeconds())
                .as("expiresAt must be exactly issuedAt + 7 days")
                .isEqualTo(604800L);
        assertThat(issuedAt)
                .as("the refresh token must be issued during the login request")
                .isAfter(requestStartedAt.minusSeconds(5))
                .isBefore(responseReceivedAt.plusSeconds(5));

        // ---- login bookkeeping on the users row ----
        var usersRow = jdbcTemplate.queryForMap(
                "SELECT status, failed_login_attempts, last_login_at FROM auth_schema.users WHERE id = ?",
                userId);
        assertThat(usersRow.get("status")).isEqualTo("ACTIVE");
        assertThat(usersRow.get("failed_login_attempts"))
                .as("a successful login must reset the consecutive-failure counter")
                .isEqualTo(0);
        assertThat(usersRow.get("last_login_at"))
                .as("a successful login must stamp lastLoginAt")
                .isNotNull();
        Instant lastLoginAt = ((Timestamp) usersRow.get("last_login_at")).toInstant();
        assertThat(lastLoginAt)
                .isAfter(requestStartedAt.minusSeconds(5))
                .isBefore(responseReceivedAt.plusSeconds(5));
    }

    @Test
    void When_User_Fails_Five_Consecutive_Logins_Then_Account_Is_Locked_And_Correct_Password_Returns_Account_Locked()
            throws Exception {
        String email = "grace.hopper@example.com";
        String correctPassword = "Comp1ler-Grace!";
        String wrongPassword = "Definit3ly-Wrong!";
        UUID userId = seedActiveUser(email, correctPassword);

        Instant fifthFailureStartedAt = null;
        Instant fifthFailureCompletedAt = null;

        for (int attempt = 1; attempt <= 5; attempt++) {
            if (attempt == 5) {
                fifthFailureStartedAt = Instant.now();
            }
            ResponseEntity<String> response = login(email, wrongPassword);
            if (attempt == 5) {
                fifthFailureCompletedAt = Instant.now();
            }

            // ---- every failed attempt answers 401 INVALID_CREDENTIALS (problem+json) ----
            assertThat(response.getStatusCode())
                    .as("failed attempt %d must be rejected with 401", attempt)
                    .isEqualTo(HttpStatus.UNAUTHORIZED);
            assertThat(response.getHeaders().getContentType()).isNotNull();
            assertThat(response.getHeaders().getContentType()
                    .isCompatibleWith(MediaType.APPLICATION_PROBLEM_JSON))
                    .as("each failure must render an RFC 7807 application/problem+json body")
                    .isTrue();

            JsonNode problem = objectMapper.readTree(response.getBody());
            assertThat(problem.get("code").asText()).isEqualTo("INVALID_CREDENTIALS");
            assertThat(problem.get("status").asInt()).isEqualTo(401);
            assertThat(problem.get("instance").asText()).isEqualTo(LOGIN_ENDPOINT);
            assertThat(problem.has("lockedUntil"))
                    .as("a wrong-password failure must never disclose lock state")
                    .isFalse();

            // ---- the counter increments after every failure ----
            Integer failedAttempts = jdbcTemplate.queryForObject(
                    "SELECT failed_login_attempts FROM auth_schema.users WHERE id = ?",
                    Integer.class, userId);
            assertThat(failedAttempts)
                    .as("failed attempt %d must increment the consecutive-failure counter", attempt)
                    .isEqualTo(attempt);
        }

        // ---- the 5th failure locked the account: correct password now answers 423 ----
        ResponseEntity<String> lockedResponse = login(email, correctPassword);
        Instant lockedResponseReceivedAt = Instant.now();

        assertThat(lockedResponse.getStatusCode())
                .as("the correct password on a locked account must answer 423 Locked")
                .isEqualTo(HttpStatus.LOCKED);
        assertThat(lockedResponse.getHeaders().getContentType()).isNotNull();
        assertThat(lockedResponse.getHeaders().getContentType()
                .isCompatibleWith(MediaType.APPLICATION_PROBLEM_JSON))
                .as("the locked response must render an RFC 7807 application/problem+json body")
                .isTrue();

        JsonNode lockedProblem = objectMapper.readTree(lockedResponse.getBody());
        assertThat(lockedProblem.get("code").asText()).isEqualTo("ACCOUNT_LOCKED");
        assertThat(lockedProblem.get("status").asInt()).isEqualTo(423);
        assertThat(lockedProblem.get("instance").asText()).isEqualTo(LOGIN_ENDPOINT);

        JsonNode lockedUntilNode = lockedProblem.get("lockedUntil");
        assertThat(lockedUntilNode)
                .as("the ACCOUNT_LOCKED problem must carry the lockedUntil timestamp")
                .isNotNull();
        Instant lockedUntilFromProblem = Instant.parse(lockedUntilNode.asText());

        Instant earliestExpectedLockExpiry = fifthFailureStartedAt
                .plus(Duration.ofMinutes(15)).minusSeconds(5);
        Instant latestExpectedLockExpiry = fifthFailureCompletedAt
                .plus(Duration.ofMinutes(15)).plusSeconds(5);
        assertThat(lockedUntilFromProblem)
                .as("lockedUntil must be the 5th failure time + 15 minutes")
                .isAfter(earliestExpectedLockExpiry)
                .isBefore(latestExpectedLockExpiry);
        assertThat(lockedResponseReceivedAt)
                .as("the lockedUntil instant must still be in the future")
                .isBefore(lockedUntilFromProblem);

        // ---- database state: LOCKED status and locked_until = failure time + 15 min ----
        var usersRow = jdbcTemplate.queryForMap(
                "SELECT status, locked_until, failed_login_attempts FROM auth_schema.users WHERE id = ?",
                userId);
        assertThat(usersRow.get("status"))
                .as("the account must be persisted as LOCKED after 5 consecutive failures")
                .isEqualTo("LOCKED");
        assertThat(usersRow.get("locked_until"))
                .as("locked_until must be set in the database")
                .isNotNull();
        Instant lockedUntilInDb = ((Timestamp) usersRow.get("locked_until")).toInstant();
        assertThat(lockedUntilInDb)
                .as("locked_until must be the 5th failure time + 15 minutes")
                .isAfter(earliestExpectedLockExpiry)
                .isBefore(latestExpectedLockExpiry);
        assertThat(lockedUntilFromProblem)
                .as("the problem lockedUntil must match the persisted locked_until")
                .isCloseTo(lockedUntilInDb, within(5, ChronoUnit.SECONDS));
        assertThat(usersRow.get("failed_login_attempts"))
                .as("the lock must be applied on the 5th consecutive failure")
                .isEqualTo(5);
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

    private ResponseEntity<String> login(String email, String password) {
        HttpHeaders headers = new HttpHeaders();
        headers.setContentType(MediaType.APPLICATION_JSON);
        String payload = "{\"email\": \"" + email + "\", \"password\": \"" + password + "\"}";
        return restTemplate.postForEntity(LOGIN_ENDPOINT, new HttpEntity<>(payload, headers), String.class);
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
