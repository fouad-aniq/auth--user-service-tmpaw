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
import com.platform.auth.token.application.IssueAccessToken;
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
import java.security.interfaces.RSAPublicKey;
import java.sql.Timestamp;
import java.time.Duration;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.HashSet;
import java.util.HexFormat;
import java.util.List;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.TimeUnit;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatCode;
import static org.assertj.core.api.Assertions.within;

/**
 * End-to-end integration test for the authentication surface — login and the
 * session-management endpoints — against real PostgreSQL and Redis
 * (Testcontainers).
 *
 * <p>Boots the complete application (web server, JPA, Flyway migrations,
 * security chain, Redis revocation store) and verifies real observable
 * behaviour over HTTP and in the backing stores:</p>
 * <ul>
 *   <li>POST /api/v1/auth/login — Argon2id credential verification, RS256
 *       access-token issuance with the platform claim contract (sub, roles,
 *       tier, iat, exp, jti) verifiable against the published JWKS, opaque
 *       refresh-token issuance with hash-only persistence in
 *       {@code auth_schema.refresh_tokens}, and the failed-attempt lockout
 *       policy (5 consecutive failures lock the account for 15 minutes and
 *       the next correct-password login answers 423 ACCOUNT_LOCKED);</li>
 *   <li>POST /api/v1/auth/refresh — single-use rotation: a valid refresh token
 *       is exchanged for a new token pair in the SAME session family, the
 *       presented token is marked used in PostgreSQL and in
 *       {@code refresh:state:{hash}} in Redis, and a subsequent refresh with
 *       the already-consumed token is rejected;</li>
 *   <li>replay of an already-rotated refresh token — the entire session
 *       family is revoked in PostgreSQL, the outstanding access tokens are
 *       blacklisted in Redis and rejected by the validation filter, and the
 *       response is the same generic 401 INVALID_REFRESH_TOKEN problem as any
 *       other invalid token (replay detection is silent);</li>
 *   <li>POST /api/v1/auth/logout-all — 204, bulk-revocation of every refresh
 *       token for the account in PostgreSQL, the
 *       {@code session:revoked:{userId}} marker in Redis with the 15-minute
 *       max access-token lifetime TTL, rejection of pre-logout access tokens
 *       by the validation filter, and 401s for subsequent refreshes from any
 *       device;</li>
 *   <li>tier propagation — after an admin PATCH /api/v1/users/{userId}/tier
 *       changes the account's tier, every newly issued access token (on
 *       refresh AND on login) carries the CURRENT tier claim; the token
 *       contract itself is unchanged (RS256, sub, roles, tier, iat, exp,
 *       jti), only the populated value reflects the current account
 *       state.</li>
 * </ul>
 */
@Testcontainers
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
class AuthControllerIntegrationTest {

    private static final String LOGIN_ENDPOINT = "/api/v1/auth/login";
    private static final String REFRESH_ENDPOINT = "/api/v1/auth/refresh";
    private static final String LOGOUT_ALL_ENDPOINT = "/api/v1/auth/logout-all";
    private static final String JWKS_ENDPOINT = "/.well-known/jwks.json";
    private static final String PROTECTED_WHOAMI_ENDPOINT = "/api/users/me";
    private static final String USERS_ENDPOINT = "/api/v1/users";

    /** Redis key prefix of the access-token blacklist consulted by the validation filter. */
    private static final String BLACKLIST_KEY_PREFIX = "jwt:blacklist:";

    /** Redis key prefix of the single-use refresh-token state written at rotation. */
    private static final String REFRESH_STATE_KEY_PREFIX = "refresh:state:";

    /** Redis key prefix of the user-level session-revocation marker written by logout-all. */
    private static final String SESSION_REVOKED_KEY_PREFIX = "session:revoked:";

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
     * store writes to — used to observe the refresh-state, blacklist, and
     * user-level revocation-marker entries and their TTLs.
     */
    @Autowired
    private StringRedisTemplate stringRedisTemplate;

    /**
     * The application's own token-issuance pipeline — used to mint RS256
     * tokens signed with the active signing key (so their kid is present in
     * the JWKS cache) exactly like a real login would.
     */
    @Autowired
    private IssueAccessToken issueAccessToken;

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

    @Test
    void When_Valid_Refresh_Token_Is_Exchanged_Then_New_Pair_Is_Returned_And_Old_Token_Is_Marked_Used()
            throws Exception {
        String email = "katherine.johnson@example.com";
        String rawPassword = "Orb1tal-Mechan1cs!";
        UUID userId = seedActiveUser(email, rawPassword);

        ResponseEntity<String> loginResponse = login(email, rawPassword);
        assertThat(loginResponse.getStatusCode()).isEqualTo(HttpStatus.OK);
        JsonNode loginBody = objectMapper.readTree(loginResponse.getBody());
        String loginAccessToken = loginBody.get("accessToken").asText();
        String originalRefreshToken = loginBody.get("refreshToken").asText();

        UUID originalFamilyId = jdbcTemplate.queryForObject(
                "SELECT family_id FROM auth_schema.refresh_tokens WHERE token_hash = ?",
                UUID.class, sha256Hex(originalRefreshToken));
        assertThat(originalFamilyId)
                .as("the login must have persisted the refresh token with its session family")
                .isNotNull();

        // ---- POST /api/v1/auth/refresh with the valid refresh token: 200 with the new pair ----
        ResponseEntity<String> refreshResponse = refresh(loginAccessToken, originalRefreshToken);

        assertThat(refreshResponse.getStatusCode())
                .as("a valid refresh token must be exchanged for a new token pair with 200")
                .isEqualTo(HttpStatus.OK);
        assertThat(refreshResponse.getHeaders().getContentType()).isNotNull();
        assertThat(refreshResponse.getHeaders().getContentType().isCompatibleWith(MediaType.APPLICATION_JSON))
                .as("the rotated-pair response must be JSON")
                .isTrue();

        JsonNode body = objectMapper.readTree(refreshResponse.getBody());

        Set<String> fieldNames = new HashSet<>();
        body.fieldNames().forEachRemaining(fieldNames::add);
        assertThat(fieldNames)
                .as("the refresh response must carry exactly the rotated token-pair contract fields")
                .containsExactlyInAnyOrder("accessToken", "tokenType", "expiresIn",
                        "refreshToken", "refreshExpiresIn", "user");
        assertThat(body.get("tokenType").asText()).isEqualTo("Bearer");
        assertThat(body.get("expiresIn").asLong())
                .as("the new access token must expire in exactly 900 seconds (15 minutes)")
                .isEqualTo(900L);
        assertThat(body.get("refreshExpiresIn").asLong())
                .as("the new refresh token must expire in exactly 604800 seconds (7 days)")
                .isEqualTo(604800L);

        JsonNode user = body.get("user");
        assertThat(user).isNotNull();
        assertThat(user.get("userId").asText()).isEqualTo(userId.toString());
        assertThat(user.get("tier").asText()).isEqualTo("FREE");
        Set<String> principalRoles = new HashSet<>();
        assertThat(user.get("roles").isArray()).isTrue();
        user.get("roles").forEach(role -> principalRoles.add(role.asText()));
        assertThat(principalRoles).containsExactly("USER");

        String newAccessToken = body.get("accessToken").asText();
        String newRefreshToken = body.get("refreshToken").asText();
        assertThat(newAccessToken)
                .as("the rotation must issue a fresh access token")
                .isNotBlank()
                .isNotEqualTo(loginAccessToken);
        assertThat(newRefreshToken)
                .as("the rotation must issue a fresh opaque base64url refresh token — not a JWT")
                .isNotBlank()
                .doesNotContain(".")
                .matches("[A-Za-z0-9_-]{43,}")
                .isNotEqualTo(originalRefreshToken);

        // ---- the new access token is a real RS256 JWT for the same account ----
        SignedJWT jwt = SignedJWT.parse(newAccessToken);
        assertThat(jwt.getHeader().getAlgorithm())
                .as("the rotated access token must be signed with RS256")
                .isEqualTo(JWSAlgorithm.RS256);
        assertThat(jwt.getJWTClaimsSet().getSubject())
                .as("the rotated access token must identify the same account")
                .isEqualTo(userId.toString());
        assertThat(jwt.getJWTClaimsSet().getJWTID())
                .as("the rotated access token must carry a jti")
                .isNotBlank();

        // ---- PostgreSQL: the presented token is marked used and its successor joins the SAME family ----
        var presentedRow = jdbcTemplate.queryForMap(
                "SELECT id, family_id, used_at, rotated_to_id, revoked "
                        + "FROM auth_schema.refresh_tokens WHERE token_hash = ?",
                sha256Hex(originalRefreshToken));
        assertThat(presentedRow.get("used_at"))
                .as("the presented refresh token must be marked used in PostgreSQL (single-use)")
                .isNotNull();
        assertThat(presentedRow.get("revoked"))
                .as("a normally rotated token is consumed, not revoked")
                .isEqualTo(false);

        var successorRow = jdbcTemplate.queryForMap(
                "SELECT id, family_id, used_at, revoked "
                        + "FROM auth_schema.refresh_tokens WHERE token_hash = ?",
                sha256Hex(newRefreshToken));
        assertThat(successorRow.get("family_id").toString())
                .as("the new refresh token must be issued in the SAME session family as the presented one")
                .isEqualTo(originalFamilyId.toString());
        assertThat(successorRow.get("used_at"))
                .as("the freshly issued successor token must not be used yet")
                .isNull();
        assertThat(successorRow.get("revoked"))
                .as("the freshly issued successor token must be active")
                .isEqualTo(false);
        assertThat(presentedRow.get("rotated_to_id").toString())
                .as("the presented token must record its successor (rotation-chain bookkeeping)")
                .isEqualTo(successorRow.get("id").toString());

        // ---- Redis: refresh:state:{hash} records the used state with a positive TTL ----
        String usedStateKey = REFRESH_STATE_KEY_PREFIX + sha256Hex(originalRefreshToken);
        assertThat(stringRedisTemplate.opsForValue().get(usedStateKey))
                .as("rotation must write refresh:state:{hash} so the presented token can never be replayed")
                .isEqualTo("used");
        Long usedStateTtl = stringRedisTemplate.getExpire(usedStateKey, TimeUnit.SECONDS);
        assertThat(usedStateTtl)
                .as("the refresh-state entry must carry a positive TTL bounded by the 7-day refresh lifetime")
                .isNotNull()
                .isPositive()
                .isLessThanOrEqualTo(604800L);

        // ---- a subsequent refresh with the already-consumed token is rejected ----
        ResponseEntity<String> replayResponse = refresh(newAccessToken, originalRefreshToken);
        assertInvalidRefreshTokenProblem(replayResponse);
    }

    @Test
    void When_Rotated_Refresh_Token_Is_Replayed_Then_Whole_Session_Family_Is_Revoked_And_Generic_401_Is_Returned()
            throws Exception {
        String email = "alan.turing@example.com";
        String rawPassword = "En1gma-Breaker!";
        UUID userId = seedActiveUser(email, rawPassword);

        ResponseEntity<String> loginResponse = login(email, rawPassword);
        assertThat(loginResponse.getStatusCode()).isEqualTo(HttpStatus.OK);
        JsonNode loginBody = objectMapper.readTree(loginResponse.getBody());
        String loginAccessToken = loginBody.get("accessToken").asText();
        String originalRefreshToken = loginBody.get("refreshToken").asText();
        String loginJti = SignedJWT.parse(loginAccessToken).getJWTClaimsSet().getJWTID();
        assertThat(loginJti).isNotBlank();

        UUID familyId = jdbcTemplate.queryForObject(
                "SELECT family_id FROM auth_schema.refresh_tokens WHERE token_hash = ?",
                UUID.class, sha256Hex(originalRefreshToken));
        assertThat(familyId).isNotNull();

        // ---- first rotation succeeds: the family now carries two refresh tokens ----
        ResponseEntity<String> firstRefresh = refresh(loginAccessToken, originalRefreshToken);
        assertThat(firstRefresh.getStatusCode())
                .as("the first exchange of the valid refresh token must succeed")
                .isEqualTo(HttpStatus.OK);
        JsonNode refreshedBody = objectMapper.readTree(firstRefresh.getBody());
        String rotatedAccessToken = refreshedBody.get("accessToken").asText();
        String successorRefreshToken = refreshedBody.get("refreshToken").asText();
        String rotatedJti = SignedJWT.parse(rotatedAccessToken).getJWTClaimsSet().getJWTID();
        assertThat(rotatedJti).isNotBlank();

        assertThat(stringRedisTemplate.hasKey(BLACKLIST_KEY_PREFIX + loginJti))
                .as("no access token of the active family may be blacklisted before a replay")
                .isFalse();
        assertThat(stringRedisTemplate.hasKey(BLACKLIST_KEY_PREFIX + rotatedJti))
                .isFalse();

        // ---- reference: a well-formed but unknown refresh token gets the generic 401 ----
        ResponseEntity<String> unknownTokenResponse =
                refresh(rotatedAccessToken, "unknown-opaque-refresh-token-material-abcdefghijklmnop");
        assertInvalidRefreshTokenProblem(unknownTokenResponse);
        Integer activeFamilyTokensAfterUnknown = jdbcTemplate.queryForObject(
                "SELECT COUNT(*) FROM auth_schema.refresh_tokens WHERE family_id = ? AND revoked = false",
                Integer.class, familyId);
        assertThat(activeFamilyTokensAfterUnknown)
                .as("an unknown token is just an invalid token — it must not revoke anything")
                .isEqualTo(2);

        // ---- replay: the already-rotated token is presented again ----
        ResponseEntity<String> replayResponse = refresh(rotatedAccessToken, originalRefreshToken);

        assertThat(replayResponse.getStatusCode())
                .as("replaying a rotated refresh token must be rejected with 401")
                .isEqualTo(HttpStatus.UNAUTHORIZED);
        assertInvalidRefreshTokenProblem(replayResponse);
        assertThat(replayResponse.getBody())
                .as("the replay 401 must be byte-identical to the 401 for any other invalid token "
                        + "(replay detection is silent)")
                .isEqualTo(unknownTokenResponse.getBody());

        // ---- PostgreSQL: the ENTIRE session family is revoked (rotated + successor) ----
        Integer activeFamilyTokens = jdbcTemplate.queryForObject(
                "SELECT COUNT(*) FROM auth_schema.refresh_tokens WHERE family_id = ? AND revoked = false",
                Integer.class, familyId);
        assertThat(activeFamilyTokens)
                .as("the replay must revoke the entire session family in PostgreSQL")
                .isZero();
        Integer revokedFamilyTokens = jdbcTemplate.queryForObject(
                "SELECT COUNT(*) FROM auth_schema.refresh_tokens WHERE family_id = ? AND revoked = true",
                Integer.class, familyId);
        assertThat(revokedFamilyTokens)
                .as("both the rotated and the successor refresh token must be revoked")
                .isEqualTo(2);

        // ---- Redis: the outstanding access tokens of the family are blacklisted ----
        assertThat(stringRedisTemplate.hasKey(BLACKLIST_KEY_PREFIX + loginJti))
                .as("the login-issued access token must be blacklisted by the family revocation")
                .isTrue();
        Long loginBlacklistTtl =
                stringRedisTemplate.getExpire(BLACKLIST_KEY_PREFIX + loginJti, TimeUnit.SECONDS);
        assertThat(loginBlacklistTtl)
                .as("the blacklist entry must carry a positive TTL bounded by the access-token lifetime")
                .isNotNull()
                .isPositive()
                .isLessThanOrEqualTo(900L);
        assertThat(stringRedisTemplate.hasKey(BLACKLIST_KEY_PREFIX + rotatedJti))
                .as("the refresh-issued access token must be blacklisted by the family revocation")
                .isTrue();

        // ---- and the validation filter rejects them on the next protected request ----
        // Signature and expiry of both tokens are still perfectly valid, so these 401s
        // can only come from the revocation check inside the validation filter.
        assertUnauthorizedInvalidToken(getWithBearer(PROTECTED_WHOAMI_ENDPOINT, rotatedAccessToken),
                PROTECTED_WHOAMI_ENDPOINT);
        assertUnauthorizedInvalidToken(getWithBearer(PROTECTED_WHOAMI_ENDPOINT, loginAccessToken),
                PROTECTED_WHOAMI_ENDPOINT);
    }

    @Test
    void When_Logout_All_Is_Called_Then_All_Refreshes_Fail_And_Pre_Logout_Access_Tokens_Are_Rejected()
            throws Exception {
        String email = "jean.bartik@example.com";
        String rawPassword = "EN1AC-Programm3r!";
        UUID userId = seedActiveUser(email, rawPassword);

        // ---- two independent device sessions: two logins -> two token families ----
        ResponseEntity<String> deviceOneLogin = login(email, rawPassword);
        assertThat(deviceOneLogin.getStatusCode()).isEqualTo(HttpStatus.OK);
        JsonNode deviceOneBody = objectMapper.readTree(deviceOneLogin.getBody());
        String deviceOneAccessToken = deviceOneBody.get("accessToken").asText();
        String deviceOneRefreshToken = deviceOneBody.get("refreshToken").asText();

        ResponseEntity<String> deviceTwoLogin = login(email, rawPassword);
        assertThat(deviceTwoLogin.getStatusCode()).isEqualTo(HttpStatus.OK);
        JsonNode deviceTwoBody = objectMapper.readTree(deviceTwoLogin.getBody());
        String deviceTwoAccessToken = deviceTwoBody.get("accessToken").asText();
        String deviceTwoRefreshToken = deviceTwoBody.get("refreshToken").asText();

        String markerKey = SESSION_REVOKED_KEY_PREFIX + userId;
        assertThat(stringRedisTemplate.hasKey(markerKey))
                .as("no user-level revocation marker may exist before logout-all")
                .isFalse();

        // ---- POST /api/v1/auth/logout-all with a valid access token returns 204 ----
        ResponseEntity<String> logoutAllResponse = logoutAll(deviceTwoAccessToken);
        assertThat(logoutAllResponse.getStatusCode())
                .as("POST /api/v1/auth/logout-all with a valid access token must return 204 No Content")
                .isEqualTo(HttpStatus.NO_CONTENT);
        assertThat(logoutAllResponse.getBody())
                .as("the 204 logout-all response must not carry a body")
                .isNullOrEmpty();

        // ---- PostgreSQL: every refresh token of the account is bulk-revoked ----
        Integer activeTokens = jdbcTemplate.queryForObject(
                "SELECT COUNT(*) FROM auth_schema.refresh_tokens WHERE user_id = ? AND revoked = false",
                Integer.class, userId);
        assertThat(activeTokens)
                .as("logout-all must bulk-revoke ALL refresh tokens for the user (both device sessions)")
                .isZero();
        Integer revokedTokens = jdbcTemplate.queryForObject(
                "SELECT COUNT(*) FROM auth_schema.refresh_tokens WHERE user_id = ? AND revoked = true",
                Integer.class, userId);
        assertThat(revokedTokens)
                .as("both device sessions' refresh tokens must be revoked")
                .isEqualTo(2);

        // ---- Redis: session:revoked:{userId} marker with the 15-minute TTL ----
        assertThat(stringRedisTemplate.hasKey(markerKey))
                .as("logout-all must write the user-level session:revoked:{userId} marker")
                .isTrue();
        Long markerTtl = stringRedisTemplate.getExpire(markerKey, TimeUnit.SECONDS);
        assertThat(markerTtl)
                .as("the marker must carry the 15-minute max access-token lifetime TTL")
                .isNotNull()
                .isPositive()
                .isLessThanOrEqualTo(900L);

        // ---- access tokens issued before the marker are rejected by the validation filter ----
        // Both devices' access tokens are still signature-valid and unexpired, so
        // these 401s can only come from the user-level marker check (iat < marker).
        assertUnauthorizedInvalidToken(getWithBearer(PROTECTED_WHOAMI_ENDPOINT, deviceOneAccessToken),
                PROTECTED_WHOAMI_ENDPOINT);
        assertUnauthorizedInvalidToken(getWithBearer(PROTECTED_WHOAMI_ENDPOINT, deviceTwoAccessToken),
                PROTECTED_WHOAMI_ENDPOINT);

        // The refresh endpoint itself is unreachable with a pre-logout access token:
        // the filter rejects the caller before the use case runs.
        assertUnauthorizedInvalidToken(refresh(deviceOneAccessToken, deviceOneRefreshToken),
                REFRESH_ENDPOINT);

        // ---- subsequent refreshes from any device fail with the generic 401 ----
        // A freshly issued post-marker access token passes the filter (its iat is
        // after the marker), so these 401s prove the refresh use case itself now
        // rejects every stored refresh token of the account.
        //
        // The JWT iat claim carries seconds granularity while the revocation
        // marker carries milliseconds, and the validation filter fails closed
        // for the whole boundary second (any token whose observable iat
        // precedes the marker is rejected). The token below is therefore
        // minted only once the wall clock has moved into a strictly later
        // epoch second, making it a genuinely post-logout token rather than
        // one falling into that fail-closed boundary second.
        waitForNextEpochSecond();
        String postLogoutAccessToken =
                issueAccessToken.issue(userId.toString(), List.of("USER"), "FREE").value();
        assertInvalidRefreshTokenProblem(refresh(postLogoutAccessToken, deviceOneRefreshToken));
        assertInvalidRefreshTokenProblem(refresh(postLogoutAccessToken, deviceTwoRefreshToken));
    }

    @Test
    void When_User_Tier_Is_Changed_Then_Next_Refresh_Returns_Access_Token_With_New_Tier_Claim()
            throws Exception {
        String targetEmail = "edsger.dijkstra@example.com";
        String rawPassword = "Short3st-Path!";
        UUID targetId = seedActiveUser(targetEmail, rawPassword, "FREE", "USER");
        UUID adminId = seedActiveUser("barbara.liskov@example.com", "Abstr4ction-Principle!",
                "FREE", "USER", "ADMIN");

        String adminAccessToken = issueAccessToken
                .issue(adminId.toString(), List.of("USER", "ADMIN"), "FREE").value();

        // ---- baseline: a login-issued access token carries the tier at
        // login time (FREE) ----
        ResponseEntity<String> loginResponse = login(targetEmail, rawPassword);
        assertThat(loginResponse.getStatusCode()).isEqualTo(HttpStatus.OK);
        JsonNode loginBody = readTree(loginResponse);
        String loginAccessToken = loginBody.get("accessToken").asText();
        String refreshToken = loginBody.get("refreshToken").asText();

        SignedJWT loginJwt = SignedJWT.parse(loginAccessToken);
        assertThat(loginJwt.getHeader().getAlgorithm()).isEqualTo(JWSAlgorithm.RS256);
        assertThat(loginJwt.getJWTClaimsSet().getSubject()).isEqualTo(targetId.toString());
        assertThat(loginJwt.getJWTClaimsSet().getStringClaim("tier"))
                .as("the login-issued access token must carry the tier at login time")
                .isEqualTo("FREE");

        // ---- an admin PATCHes the target's tier to PRO over the admin
        // endpoint (the tier change does NOT touch the session family) ----
        ResponseEntity<String> tierChange = patchTier(targetId, "PRO", adminAccessToken);
        assertThat(tierChange.getStatusCode())
                .as("the admin tier assignment must return 200 with the updated account")
                .isEqualTo(HttpStatus.OK);
        assertThat(readTree(tierChange).get("tier").asText()).isEqualTo("PRO");

        // ---- the NEXT refresh mints an access token whose decoded tier
        // claim equals the CURRENT account tier (PRO) ----
        ResponseEntity<String> refreshResponse = refresh(loginAccessToken, refreshToken);
        assertThat(refreshResponse.getStatusCode())
                .as("the still-valid refresh token must be exchangeable after the tier change")
                .isEqualTo(HttpStatus.OK);

        JsonNode refreshBody = readTree(refreshResponse);
        assertThat(refreshBody.get("tokenType").asText()).isEqualTo("Bearer");
        assertThat(refreshBody.get("user").get("tier").asText())
                .as("the refreshed principal metadata must report the current tier")
                .isEqualTo("PRO");

        String refreshedAccessToken = refreshBody.get("accessToken").asText();
        SignedJWT refreshedJwt = SignedJWT.parse(refreshedAccessToken);
        assertThat(refreshedJwt.getHeader().getAlgorithm())
                .as("the token contract is unchanged: still RS256")
                .isEqualTo(JWSAlgorithm.RS256);
        JWTClaimsSet refreshedClaims = refreshedJwt.getJWTClaimsSet();
        assertThat(refreshedClaims.getSubject())
                .as("the token contract is unchanged: still the same subject")
                .isEqualTo(targetId.toString());
        assertThat(refreshedClaims.getStringClaim("tier"))
                .as("the refreshed access token must carry the current tier claim")
                .isEqualTo("PRO");
        assertThat(refreshedClaims.getStringListClaim("roles"))
                .as("the token contract is unchanged: still the granted roles")
                .containsExactly("USER");
        assertThat(refreshedClaims.getJWTID()).isNotBlank();
        long lifetimeSeconds = Duration.between(
                refreshedClaims.getIssueTime().toInstant(),
                refreshedClaims.getExpirationTime().toInstant()).toSeconds();
        assertThat(lifetimeSeconds)
                .as("the token contract is unchanged: still the 900-second lifetime")
                .isEqualTo(900L);

        // ---- a fresh login also reflects the current account state ----
        ResponseEntity<String> secondLogin = login(targetEmail, rawPassword);
        assertThat(secondLogin.getStatusCode()).isEqualTo(HttpStatus.OK);
        JsonNode secondLoginBody = readTree(secondLogin);
        assertThat(secondLoginBody.get("user").get("tier").asText())
                .as("the login principal metadata must report the current tier")
                .isEqualTo("PRO");
        assertThat(SignedJWT.parse(secondLoginBody.get("accessToken").asText())
                .getJWTClaimsSet().getStringClaim("tier"))
                .as("the freshly logged-in access token must carry the current tier claim")
                .isEqualTo("PRO");
    }

    /**
     * Seeds a directly-persisted ACTIVE user with an Argon2id credential and
     * the default USER role so the login flow under test runs against real
     * database state without going through the registration endpoint.
     */
    private UUID seedActiveUser(String email, String rawPassword) {
        return seedActiveUser(email, rawPassword, "FREE", "USER");
    }

    /**
     * Seeds a directly-persisted ACTIVE user with an Argon2id credential,
     * the given commercial tier, and the given roles — used for callers that
     * need more than the default USER role (e.g. tier-assigning ADMINs).
     */
    private UUID seedActiveUser(String email, String rawPassword, String tier, String... roles) {
        UUID userId = UUID.randomUUID();
        Instant now = Instant.now();
        jdbcTemplate.update(
                "INSERT INTO auth_schema.users (id, email, display_name, status, tier, "
                        + "failed_login_attempts, locked_until, created_at, last_login_at, version) "
                        + "VALUES (?, ?, ?, 'ACTIVE', ?, 0, NULL, ?, NULL, 0)",
                userId, email, "Seeded User", tier, Timestamp.from(now));
        for (String role : roles) {
            jdbcTemplate.update(
                    "INSERT INTO auth_schema.user_roles (user_id, role_name) VALUES (?, ?)",
                    userId, role);
        }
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
     * POST /api/v1/auth/refresh with an authenticated bearer token and the
     * presented opaque refresh token — the shape used by every rotation,
     * replay, and post-logout call.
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
     * PATCH /api/v1/users/{userId}/tier with an authenticated bearer token and
     * the target tier payload — the admin tier-assignment endpoint whose
     * effect on newly issued tokens is under test.
     */
    private ResponseEntity<String> patchTier(UUID userId, String targetTier, String accessToken) {
        HttpHeaders headers = new HttpHeaders();
        headers.setContentType(MediaType.APPLICATION_JSON);
        headers.setBearerAuth(accessToken);
        String payload = "{\"tier\": \"" + targetTier + "\"}";
        return restTemplate.exchange(USERS_ENDPOINT + "/" + userId + "/tier",
                HttpMethod.PATCH, new HttpEntity<>(payload, headers), String.class);
    }

    /**
     * POST /api/v1/auth/logout-all with an authenticated bearer token (no body).
     */
    private ResponseEntity<String> logoutAll(String accessToken) {
        HttpHeaders headers = new HttpHeaders();
        headers.setBearerAuth(accessToken);
        return restTemplate.exchange(LOGOUT_ALL_ENDPOINT, HttpMethod.POST,
                new HttpEntity<Void>(headers), String.class);
    }

    /**
     * GET with an authenticated bearer token — used to prove the validation
     * filter's verdict on a protected path.
     */
    private ResponseEntity<String> getWithBearer(String path, String token) {
        HttpHeaders headers = new HttpHeaders();
        headers.setBearerAuth(token);
        return restTemplate.exchange(path, HttpMethod.GET, new HttpEntity<>(headers), String.class);
    }

    /**
     * Asserts the generic 401 INVALID_REFRESH_TOKEN problem: RFC 7807 body,
     * stable code, refresh endpoint as instance, and a detail that never
     * discloses which condition applied (unknown, expired, used, revoked,
     * replayed, ...).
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
                .as("the problem instance must point at the refresh endpoint")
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
     * a rejected access token (blacklisted jti or user-level session marker).
     */
    private void assertUnauthorizedInvalidToken(ResponseEntity<String> response, String expectedInstance) {
        assertThat(response.getStatusCode())
                .as("the request with the rejected access token must be denied with 401")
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
                .isEqualTo(expectedInstance);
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

    /**
     * Waits until the wall clock crosses into a strictly later epoch second
     * (plus a small margin) so that an access token minted afterwards carries
     * an observable iat (JWT iat has seconds granularity) strictly after any
     * revocation marker written earlier — the validation filter fails closed
     * for the boundary second by design.
     */
    private static void waitForNextEpochSecond() {
        long now = System.currentTimeMillis();
        long nextSecond = (now / 1000L + 1L) * 1000L;
        long sleepMillis = nextSecond - now + 60L;
        try {
            Thread.sleep(sleepMillis);
        } catch (InterruptedException ex) {
            Thread.currentThread().interrupt();
            throw new IllegalStateException("interrupted while waiting for the next epoch second", ex);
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
