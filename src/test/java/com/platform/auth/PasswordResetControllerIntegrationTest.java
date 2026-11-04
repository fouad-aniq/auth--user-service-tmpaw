package com.platform.auth;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.nimbusds.jwt.SignedJWT;
import com.platform.auth.authentication.domain.PasswordResetNotifier;
import com.platform.auth.token.application.IssueAccessToken;
import com.platform.auth.user.domain.Email;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.mock.mockito.MockBean;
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
import java.security.SecureRandom;
import java.sql.Timestamp;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.TimeUnit;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.doAnswer;

/**
 * End-to-end integration test for the public password-reset surface —
 * POST /api/v1/auth/password-reset/request and /confirm — against real
 * PostgreSQL and Redis (Testcontainers).
 *
 * <p>Boots the complete application (web server, JPA, Flyway migrations,
 * security chain, Redis revocation store) and verifies real observable
 * behaviour over HTTP and in the backing stores:</p>
 * <ul>
 *   <li>POST /request — non-enumeration: a registered and an unregistered
 *       email both receive the byte-identical 202 body; only the registered
 *       case persists a reset token (hash-only storage, 30-minute expiry)
 *       and a repeated request invalidates the prior unconsumed token so at
 *       most one live token exists per user;</li>
 *   <li>POST /confirm with a valid unexpired token — 204 No Content, the
 *       Argon2id credential hash is replaced, the token is marked consumed
 *       (single-use), lockout state is cleared, every refresh token of the
 *       account is bulk-revoked in PostgreSQL and the
 *       {@code session:revoked:{userId}} marker is written in Redis so
 *       previously issued access/refresh tokens are rejected while a fresh
 *       login with the new password succeeds;</li>
 *   <li>POST /confirm with an expired, already-consumed, or unknown token
 *       (and for a suspended or deleted account) — the same byte-identical
 *       400 problem with the stable code INVALID_RESET_TOKEN, never
 *       disclosing which condition applied and never modifying the
 *       credential.</li>
 * </ul>
 *
 * <p>The stubbed notification channel (the external email interface) is the
 * only mocked collaborator: the test captures the plaintext reset token the
 * service hands to the notifier so the confirm flow can be driven exactly
 * like a user clicking an emailed link. Everything else — password hashing,
 * token persistence, session revocation, the security filter chain — runs
 * for real.</p>
 */
@Testcontainers
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
class PasswordResetControllerIntegrationTest {

    private static final String RESET_REQUEST_ENDPOINT = "/api/v1/auth/password-reset/request";
    private static final String RESET_CONFIRM_ENDPOINT = "/api/v1/auth/password-reset/confirm";
    private static final String LOGIN_ENDPOINT = "/api/v1/auth/login";
    private static final String REFRESH_ENDPOINT = "/api/v1/auth/refresh";

    /** A real JWT-protected endpoint used to prove the filter's verdict on an access token. */
    private static final String PROTECTED_ME_ENDPOINT = "/api/v1/auth/me";

    /** Redis key prefix of the user-level session-revocation marker written by reset-confirm. */
    private static final String SESSION_REVOKED_KEY_PREFIX = "session:revoked:";

    private static final String NON_ENUMERATING_MESSAGE =
            "If the email is registered, a reset link has been sent.";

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
        // The per-IP/per-email limits guard the public endpoints against
        // abuse and email-bombing in production; the relaxed test-only values
        // keep this suite's many calls inside the window while the
        // non-enumeration and token contracts are verified.
        registry.add("auth.password-reset.per-ip-requests-per-minute", () -> "1000");
        registry.add("auth.password-reset.per-email-requests-per-minute", () -> "1000");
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
     * store writes to — used to observe the user-level session-revocation
     * marker and its TTL.
     */
    @Autowired
    private StringRedisTemplate stringRedisTemplate;

    /**
     * The application's own token-issuance pipeline — used to mint an RS256
     * token signed with the active signing key after the revocation marker,
     * exactly like a post-reset login would.
     */
    @Autowired
    private IssueAccessToken issueAccessToken;

    /**
     * The stubbed external email channel — the only mocked collaborator.
     * Captures the plaintext reset token the service hands over, keyed by
     * recipient email, so the test can present it to the confirm endpoint
     * exactly like a user following an emailed link.
     */
    @MockBean
    private PasswordResetNotifier passwordResetNotifier;

    private final Map<String, List<String>> capturedResetTokens = new ConcurrentHashMap<>();

    private final SecureRandom secureRandom = new SecureRandom();

    /**
     * Replaces the default JDK {@code HttpURLConnection} request factory with
     * the {@code java.net.http}-based one. The legacy connection always runs in
     * streaming mode with spring-web 6.1 and refuses to deliver 401/400
     * responses to body-carrying POSTs ("cannot retry due to server
     * authentication, in streaming mode") — which the login and confirm
     * endpoints legitimately return. The modern client hands the problem
     * response back to the test unchanged.
     */
    @BeforeEach
    void useNonStreamingHttpClientAndCaptureResetLinks() {
        restTemplate.getRestTemplate().setRequestFactory(new JdkClientHttpRequestFactory());
        capturedResetTokens.clear();
        doAnswer(invocation -> {
            String email = ((Email) invocation.getArgument(0)).value();
            String resetToken = invocation.getArgument(1);
            capturedResetTokens
                    .computeIfAbsent(email, key -> new CopyOnWriteArrayList<>())
                    .add(resetToken);
            return null;
        }).when(passwordResetNotifier).sendResetLink(any(Email.class), anyString());
    }

    @Test
    void When_Reset_Requested_For_Registered_And_Unregistered_Email_Then_Identical_202_Response_Is_Returned()
            throws Exception {
        String registeredEmail = "hedy.lamarr@example.com";
        String rawPassword = "Frequency-H0pper!";
        UUID userId = seedUser(registeredEmail, rawPassword, "ACTIVE");
        String unregisteredEmail = "stranger.unregistered@example.com";

        Instant requestStartedAt = Instant.now();
        ResponseEntity<String> registeredResponse = requestReset(registeredEmail);
        Instant registeredResponseReceivedAt = Instant.now();
        Integer tokenRowsBeforeUnregisteredRequest = jdbcTemplate.queryForObject(
                "SELECT COUNT(*) FROM auth_schema.password_reset_tokens", Integer.class);
        ResponseEntity<String> unregisteredResponse = requestReset(unregisteredEmail);
        Integer tokenRowsAfterUnregisteredRequest = jdbcTemplate.queryForObject(
                "SELECT COUNT(*) FROM auth_schema.password_reset_tokens", Integer.class);

        // ---- HTTP contract: identical non-enumerating 202 body either way ----
        assertThat(registeredResponse.getStatusCode())
                .as("a reset request for a registered email must return 202 Accepted")
                .isEqualTo(HttpStatus.ACCEPTED);
        assertThat(unregisteredResponse.getStatusCode())
                .as("a reset request for an unregistered email must return the same 202")
                .isEqualTo(HttpStatus.ACCEPTED);
        assertThat(registeredResponse.getHeaders().getContentType()).isNotNull();
        assertThat(registeredResponse.getHeaders().getContentType()
                .isCompatibleWith(MediaType.APPLICATION_JSON))
                .as("the accepted response must be JSON")
                .isTrue();
        assertThat(unregisteredResponse.getHeaders().getContentType()
                .isCompatibleWith(MediaType.APPLICATION_JSON))
                .isTrue();
        assertThat(unregisteredResponse.getBody())
                .as("the unregistered-email 202 must be byte-identical to the registered-email 202")
                .isEqualTo(registeredResponse.getBody());

        JsonNode body = objectMapper.readTree(registeredResponse.getBody());
        Set<String> fieldNames = new HashSet<>();
        body.fieldNames().forEachRemaining(fieldNames::add);
        assertThat(fieldNames)
                .as("the accepted response must carry exactly the message field")
                .containsExactly("message");
        assertThat(body.get("message").asText()).isEqualTo(NON_ENUMERATING_MESSAGE);

        // ---- notification channel: only the registered case produced a link ----
        List<String> tokensForRegisteredEmail = tokensFor(registeredEmail);
        assertThat(tokensForRegisteredEmail)
                .as("exactly one reset link must be dispatched for the registered email")
                .hasSize(1);
        String plaintextToken = tokensForRegisteredEmail.get(0);
        assertThat(plaintextToken)
                .as("the reset token must be 32 bytes of Base64url material")
                .matches("[A-Za-z0-9_-]{43}");
        assertThat(tokensFor(unregisteredEmail))
                .as("an unregistered email must never produce a reset link")
                .isEmpty();

        // ---- persistence: hash-only storage, 30-minute expiry, unconsumed ----
        var tokenRow = jdbcTemplate.queryForMap(
                "SELECT token_hash, expires_at, consumed "
                        + "FROM auth_schema.password_reset_tokens WHERE user_id = ?",
                userId);
        assertThat(tokenRow.get("token_hash"))
                .as("only the SHA-256 hash of the reset token may be persisted")
                .isEqualTo(sha256Hex(plaintextToken))
                .isNotEqualTo(plaintextToken);
        assertThat(tokenRow.get("consumed"))
                .as("a freshly issued reset token must not be consumed")
                .isEqualTo(false);
        Instant expiresAt = ((Timestamp) tokenRow.get("expires_at")).toInstant();
        assertThat(expiresAt)
                .as("the reset token must expire exactly 30 minutes after issuance")
                .isAfter(requestStartedAt.plus(Duration.ofMinutes(29)))
                .isBefore(registeredResponseReceivedAt.plus(Duration.ofMinutes(31)));

        assertThat(tokenRowsAfterUnregisteredRequest)
                .as("the unregistered request must not persist any token (no side effects)")
                .isEqualTo(tokenRowsBeforeUnregisteredRequest);

        // ---- a second request invalidates the prior unconsumed token ----
        ResponseEntity<String> secondResponse = requestReset(registeredEmail);
        assertThat(secondResponse.getStatusCode()).isEqualTo(HttpStatus.ACCEPTED);
        assertThat(secondResponse.getBody())
                .as("repeated requests must render the same non-enumerating body")
                .isEqualTo(registeredResponse.getBody());

        List<String> tokensAfterSecondRequest = tokensFor(registeredEmail);
        assertThat(tokensAfterSecondRequest).hasSize(2);
        String secondPlaintextToken = tokensAfterSecondRequest.get(1);
        assertThat(secondPlaintextToken)
                .as("each request must issue fresh token material")
                .isNotEqualTo(plaintextToken);

        Integer unconsumedRows = jdbcTemplate.queryForObject(
                "SELECT COUNT(*) FROM auth_schema.password_reset_tokens "
                        + "WHERE user_id = ? AND consumed = false",
                Integer.class, userId);
        assertThat(unconsumedRows)
                .as("at most one live (unconsumed) token may exist per user")
                .isEqualTo(1);
        Integer consumedRows = jdbcTemplate.queryForObject(
                "SELECT COUNT(*) FROM auth_schema.password_reset_tokens "
                        + "WHERE user_id = ? AND consumed = true",
                Integer.class, userId);
        assertThat(consumedRows)
                .as("the prior unconsumed token must be invalidated by the new request")
                .isEqualTo(1);

        String liveTokenHash = jdbcTemplate.queryForObject(
                "SELECT token_hash FROM auth_schema.password_reset_tokens "
                        + "WHERE user_id = ? AND consumed = false",
                String.class, userId);
        assertThat(liveTokenHash)
                .as("the live token must be the newly issued one")
                .isEqualTo(sha256Hex(secondPlaintextToken));
    }

    @Test
    void When_Valid_Reset_Token_Confirmed_Then_Password_Is_Replaced_And_All_Sessions_Are_Revoked()
            throws Exception {
        String email = "katherine.johnson@example.com";
        String oldPassword = "Orb1tal-Mechan1cs!";
        String newPassword = "Reentry-Ca1c-2026!";
        UUID userId = seedUser(email, oldPassword, "ACTIVE");

        // ---- two independent device sessions exist before the reset ----
        ResponseEntity<String> deviceOneLogin = login(email, oldPassword);
        assertThat(deviceOneLogin.getStatusCode()).isEqualTo(HttpStatus.OK);
        JsonNode deviceOneBody = objectMapper.readTree(deviceOneLogin.getBody());
        String deviceOneAccessToken = deviceOneBody.get("accessToken").asText();
        String deviceOneRefreshToken = deviceOneBody.get("refreshToken").asText();

        ResponseEntity<String> deviceTwoLogin = login(email, oldPassword);
        assertThat(deviceTwoLogin.getStatusCode()).isEqualTo(HttpStatus.OK);
        JsonNode deviceTwoBody = objectMapper.readTree(deviceTwoLogin.getBody());
        String deviceTwoAccessToken = deviceTwoBody.get("accessToken").asText();
        String deviceTwoRefreshToken = deviceTwoBody.get("refreshToken").asText();

        // Sanity: both access tokens are accepted on a protected endpoint right now.
        assertThat(getWithBearer(PROTECTED_ME_ENDPOINT, deviceOneAccessToken).getStatusCode())
                .as("the pre-reset access token must be accepted before the reset")
                .isEqualTo(HttpStatus.OK);
        assertThat(getWithBearer(PROTECTED_ME_ENDPOINT, deviceTwoAccessToken).getStatusCode())
                .isEqualTo(HttpStatus.OK);
        Instant loginIssuedAt = SignedJWT.parse(deviceOneAccessToken)
                .getJWTClaimsSet().getIssueTime().toInstant();

        // ---- the account is locked when the reset is requested ----
        jdbcTemplate.update(
                "UPDATE auth_schema.users SET status = 'LOCKED', failed_login_attempts = 3, "
                        + "locked_until = ? WHERE id = ?",
                Timestamp.from(Instant.now().plus(Duration.ofMinutes(15))), userId);
        String oldPasswordHash = credentialHashFor(userId);
        Timestamp oldCredentialUpdatedAt = credentialUpdatedAtFor(userId);

        ResponseEntity<String> requestResponse = requestReset(email);
        assertThat(requestResponse.getStatusCode()).isEqualTo(HttpStatus.ACCEPTED);
        List<String> tokens = tokensFor(email);
        assertThat(tokens).hasSize(1);
        String resetToken = tokens.get(0);

        // ---- POST /confirm with the valid unexpired token: 204 No Content ----
        ResponseEntity<String> confirmResponse = confirm(resetToken, newPassword);
        assertThat(confirmResponse.getStatusCode())
                .as("a valid unexpired token must confirm the reset with 204 No Content")
                .isEqualTo(HttpStatus.NO_CONTENT);
        assertThat(confirmResponse.getBody())
                .as("the 204 confirm response must not carry a body")
                .isNullOrEmpty();

        // ---- the credential hash was replaced with the new password ----
        String newPasswordHash = credentialHashFor(userId);
        assertThat(newPasswordHash)
                .as("the confirm flow must replace the stored credential hash")
                .isNotEqualTo(oldPasswordHash);
        assertThat(passwordEncoder.matches(newPassword, newPasswordHash))
                .as("the stored hash must verify the NEW password")
                .isTrue();
        assertThat(passwordEncoder.matches(oldPassword, newPasswordHash))
                .as("the stored hash must no longer verify the old password")
                .isFalse();
        var credentialRow = jdbcTemplate.queryForMap(
                "SELECT algorithm, updated_at FROM auth_schema.credentials WHERE user_id = ?", userId);
        assertThat(credentialRow.get("algorithm"))
                .as("the credential algorithm marker must stay on the current algorithm")
                .isEqualTo("ARGON2ID");
        assertThat(((Timestamp) credentialRow.get("updated_at")).toInstant())
                .as("the credential change must stamp updated_at")
                .isAfter(oldCredentialUpdatedAt.toInstant());

        // ---- the token is consumed: single-use ----
        Boolean tokenConsumed = jdbcTemplate.queryForObject(
                "SELECT consumed FROM auth_schema.password_reset_tokens WHERE token_hash = ?",
                Boolean.class, sha256Hex(resetToken));
        assertThat(tokenConsumed)
                .as("a confirmed reset token must be marked consumed")
                .isTrue();

        // ---- lockout state is cleared ----
        var usersRow = jdbcTemplate.queryForMap(
                "SELECT status, failed_login_attempts, locked_until "
                        + "FROM auth_schema.users WHERE id = ?",
                userId);
        assertThat(usersRow.get("status"))
                .as("the confirm flow must return a locked account to ACTIVE")
                .isEqualTo("ACTIVE");
        assertThat(usersRow.get("failed_login_attempts"))
                .as("the confirm flow must clear the failed-attempt counter")
                .isEqualTo(0);
        assertThat(usersRow.get("locked_until"))
                .as("the confirm flow must clear the lockout deadline")
                .isNull();

        // ---- every refresh token of the account is bulk-revoked ----
        Integer activeTokens = jdbcTemplate.queryForObject(
                "SELECT COUNT(*) FROM auth_schema.refresh_tokens WHERE user_id = ? AND revoked = false",
                Integer.class, userId);
        assertThat(activeTokens)
                .as("confirm must bulk-revoke ALL refresh tokens (both device sessions)")
                .isZero();
        Integer revokedTokens = jdbcTemplate.queryForObject(
                "SELECT COUNT(*) FROM auth_schema.refresh_tokens WHERE user_id = ? AND revoked = true",
                Integer.class, userId);
        assertThat(revokedTokens)
                .as("both device sessions' refresh tokens must be revoked")
                .isEqualTo(2);

        // ---- Redis: session:revoked:{userId} marker bounded by the access-token lifetime ----
        String markerKey = SESSION_REVOKED_KEY_PREFIX + userId;
        assertThat(stringRedisTemplate.hasKey(markerKey))
                .as("confirm must write the user-level session:revoked marker")
                .isTrue();
        Long markerTtl = stringRedisTemplate.getExpire(markerKey, TimeUnit.SECONDS);
        assertThat(markerTtl)
                .as("the marker must carry a TTL bounded by the 15-minute max access-token lifetime")
                .isNotNull()
                .isPositive()
                .isLessThanOrEqualTo(900L);
        long markerMillis = Long.parseLong(stringRedisTemplate.opsForValue().get(markerKey));
        assertThat(markerMillis)
                .as("the marker must postdate the pre-reset access tokens")
                .isGreaterThan(loginIssuedAt.toEpochMilli());

        // ---- the pre-reset access tokens are rejected by the validation filter ----
        // Their signatures and lifetimes are still perfectly valid, so these
        // 401s can only come from the user-level revocation marker.
        assertUnauthorizedInvalidToken(
                getWithBearer(PROTECTED_ME_ENDPOINT, deviceOneAccessToken), PROTECTED_ME_ENDPOINT);
        assertUnauthorizedInvalidToken(
                getWithBearer(PROTECTED_ME_ENDPOINT, deviceTwoAccessToken), PROTECTED_ME_ENDPOINT);

        // ---- the pre-reset refresh tokens are rejected by the refresh use case ----
        // A freshly minted post-marker access token passes the filter (its iat
        // is after the marker), so these 401s prove the refresh use case
        // itself now rejects every stored refresh token of the account.
        waitForNextEpochSecond();
        String postMarkerAccessToken =
                issueAccessToken.issue(userId.toString(), List.of("USER"), "FREE").value();
        assertInvalidRefreshTokenProblem(refresh(postMarkerAccessToken, deviceOneRefreshToken));
        assertInvalidRefreshTokenProblem(refresh(postMarkerAccessToken, deviceTwoRefreshToken));

        // ---- the old password no longer authenticates; the new one does ----
        ResponseEntity<String> oldPasswordLogin = login(email, oldPassword);
        assertThat(oldPasswordLogin.getStatusCode())
                .as("the old password must be rejected after the reset")
                .isEqualTo(HttpStatus.UNAUTHORIZED);
        assertThat(objectMapper.readTree(oldPasswordLogin.getBody()).get("code").asText())
                .isEqualTo("INVALID_CREDENTIALS");

        ResponseEntity<String> freshLogin = login(email, newPassword);
        assertThat(freshLogin.getStatusCode())
                .as("a fresh login with the new password must succeed")
                .isEqualTo(HttpStatus.OK);
        JsonNode freshLoginBody = objectMapper.readTree(freshLogin.getBody());
        String freshAccessToken = freshLoginBody.get("accessToken").asText();
        assertThat(freshAccessToken).isNotBlank();
        assertThat(getWithBearer(PROTECTED_ME_ENDPOINT, freshAccessToken).getStatusCode())
                .as("the freshly issued access token must be accepted on a protected endpoint")
                .isEqualTo(HttpStatus.OK);
    }

    @Test
    void When_Reset_Token_Is_Expired_Consumed_Or_Unknown_Then_Generic_400_INVALID_RESET_TOKEN_Is_Returned()
            throws Exception {
        String policyCompliantPassword = "P0licy-Comp1iant-2026!";
        UUID expiredTokenUserId =
                seedUser("expired.token@example.com", policyCompliantPassword, "ACTIVE");
        UUID consumedTokenUserId =
                seedUser("consumed.token@example.com", policyCompliantPassword, "ACTIVE");
        UUID suspendedUserId =
                seedUser("suspended.token@example.com", policyCompliantPassword, "SUSPENDED");
        UUID deletedUserId =
                seedUser("deleted.token@example.com", policyCompliantPassword, "DELETED");

        String expiredToken = seedResetToken(
                expiredTokenUserId, Instant.now().minus(Duration.ofMinutes(5)), false);
        String consumedToken = seedResetToken(
                consumedTokenUserId, Instant.now().plus(Duration.ofMinutes(30)), true);
        String suspendedAccountToken = seedResetToken(
                suspendedUserId, Instant.now().plus(Duration.ofMinutes(30)), false);
        String deletedAccountToken = seedResetToken(
                deletedUserId, Instant.now().plus(Duration.ofMinutes(30)), false);

        String expiredUserOriginalHash = credentialHashFor(expiredTokenUserId);
        String consumedUserOriginalHash = credentialHashFor(consumedTokenUserId);
        String suspendedUserOriginalHash = credentialHashFor(suspendedUserId);
        String deletedUserOriginalHash = credentialHashFor(deletedUserId);

        ResponseEntity<String> unknownTokenResponse = confirm(
                "unknown-reset-token-material-1234567890-abcdef", policyCompliantPassword);
        ResponseEntity<String> expiredTokenResponse = confirm(expiredToken, policyCompliantPassword);
        ResponseEntity<String> consumedTokenResponse = confirm(consumedToken, policyCompliantPassword);
        ResponseEntity<String> suspendedAccountResponse =
                confirm(suspendedAccountToken, policyCompliantPassword);
        ResponseEntity<String> deletedAccountResponse =
                confirm(deletedAccountToken, policyCompliantPassword);

        List<ResponseEntity<String>> rejections = List.of(
                unknownTokenResponse,
                expiredTokenResponse,
                consumedTokenResponse,
                suspendedAccountResponse,
                deletedAccountResponse);

        // ---- every failure renders the same generic 400 INVALID_RESET_TOKEN problem ----
        for (ResponseEntity<String> rejection : rejections) {
            assertThat(rejection.getStatusCode())
                    .as("every confirm failure must be rejected with 400")
                    .isEqualTo(HttpStatus.BAD_REQUEST);
            assertThat(rejection.getHeaders().getContentType()).isNotNull();
            assertThat(rejection.getHeaders().getContentType()
                    .isCompatibleWith(MediaType.APPLICATION_PROBLEM_JSON))
                    .as("the rejection must render an RFC 7807 application/problem+json body")
                    .isTrue();

            JsonNode problem = objectMapper.readTree(rejection.getBody());
            assertThat(problem.get("status").asInt()).isEqualTo(400);
            assertThat(problem.get("code").asText())
                    .as("every confirm failure must carry the stable generic INVALID_RESET_TOKEN code")
                    .isEqualTo("INVALID_RESET_TOKEN");
            assertThat(problem.get("instance").asText())
                    .as("the problem instance must point at the confirm endpoint")
                    .isEqualTo(RESET_CONFIRM_ENDPOINT);
            String detail = problem.get("detail").asText();
            assertThat(detail).isNotBlank();
            assertThat(detail.toLowerCase())
                    .as("the generic detail must never disclose which condition applied")
                    .doesNotContain("expired")
                    .doesNotContain("consumed")
                    .doesNotContain("used")
                    .doesNotContain("unknown")
                    .doesNotContain("suspend")
                    .doesNotContain("delet")
                    .doesNotContain("account");
        }

        // ---- and the rejections are byte-identical to each other ----
        assertThat(expiredTokenResponse.getBody())
                .as("the expired-token 400 must be byte-identical to the unknown-token 400")
                .isEqualTo(unknownTokenResponse.getBody());
        assertThat(consumedTokenResponse.getBody())
                .as("the consumed-token 400 must be byte-identical to the unknown-token 400")
                .isEqualTo(unknownTokenResponse.getBody());
        assertThat(suspendedAccountResponse.getBody())
                .as("the suspended-account 400 must be byte-identical to the unknown-token 400")
                .isEqualTo(unknownTokenResponse.getBody());
        assertThat(deletedAccountResponse.getBody())
                .as("the deleted-account 400 must be byte-identical to the unknown-token 400")
                .isEqualTo(unknownTokenResponse.getBody());

        // ---- no credential was modified by any rejected confirmation ----
        assertThat(credentialHashFor(expiredTokenUserId))
                .as("an expired token must never change the credential")
                .isEqualTo(expiredUserOriginalHash);
        assertThat(credentialHashFor(consumedTokenUserId))
                .as("a consumed token must never change the credential")
                .isEqualTo(consumedUserOriginalHash);
        assertThat(credentialHashFor(suspendedUserId))
                .as("a suspended account must never have its credential changed")
                .isEqualTo(suspendedUserOriginalHash);
        assertThat(credentialHashFor(deletedUserId))
                .as("a deleted account must never have its credential changed")
                .isEqualTo(deletedUserOriginalHash);

        // ---- no token state and no account status was modified either ----
        assertThat(jdbcTemplate.queryForObject(
                "SELECT consumed FROM auth_schema.password_reset_tokens WHERE token_hash = ?",
                Boolean.class, sha256Hex(expiredToken)))
                .as("a rejected expired token must stay unconsumed")
                .isFalse();
        assertThat(jdbcTemplate.queryForObject(
                "SELECT consumed FROM auth_schema.password_reset_tokens WHERE token_hash = ?",
                Boolean.class, sha256Hex(suspendedAccountToken)))
                .as("a token for a suspended account must stay unconsumed")
                .isFalse();
        assertThat(jdbcTemplate.queryForObject(
                "SELECT consumed FROM auth_schema.password_reset_tokens WHERE token_hash = ?",
                Boolean.class, sha256Hex(deletedAccountToken)))
                .as("a token for a deleted account must stay unconsumed")
                .isFalse();
        assertThat(jdbcTemplate.queryForObject(
                "SELECT status FROM auth_schema.users WHERE id = ?", String.class, suspendedUserId))
                .isEqualTo("SUSPENDED");
        assertThat(jdbcTemplate.queryForObject(
                "SELECT status FROM auth_schema.users WHERE id = ?", String.class, deletedUserId))
                .isEqualTo("DELETED");
    }

    // ------------------------------------------------------------------
    // Seeding helpers (directly persisted rows, real database state)
    // ------------------------------------------------------------------

    /**
     * Seeds a directly-persisted user with an Argon2id credential and the
     * default USER role so the reset flow under test runs against real
     * database state without going through the registration endpoint.
     */
    private UUID seedUser(String email, String rawPassword, String status) {
        UUID userId = UUID.randomUUID();
        Instant now = Instant.now();
        jdbcTemplate.update(
                "INSERT INTO auth_schema.users (id, email, display_name, status, tier, "
                        + "failed_login_attempts, locked_until, created_at, last_login_at, version) "
                        + "VALUES (?, ?, ?, ?, 'FREE', 0, NULL, ?, NULL, 0)",
                userId, email, "Seeded User", status, Timestamp.from(now));
        jdbcTemplate.update(
                "INSERT INTO auth_schema.user_roles (user_id, role_name) VALUES (?, 'USER')",
                userId);
        jdbcTemplate.update(
                "INSERT INTO auth_schema.credentials (id, user_id, password_hash, algorithm, updated_at) "
                        + "VALUES (?, ?, ?, 'ARGON2ID', ?)",
                UUID.randomUUID(), userId, passwordEncoder.encode(rawPassword), Timestamp.from(now));
        return userId;
    }

    /**
     * Seeds a reset-token row directly in {@code auth_schema.password_reset_tokens}
     * with a freshly generated plaintext token, storing only its SHA-256 hash
     * exactly like the request flow does. Returns the plaintext token so the
     * test can present it to the confirm endpoint.
     */
    private String seedResetToken(UUID userId, Instant expiresAt, boolean consumed) {
        byte[] material = new byte[32];
        secureRandom.nextBytes(material);
        String plaintextToken = Base64.getUrlEncoder().withoutPadding().encodeToString(material);
        jdbcTemplate.update(
                "INSERT INTO auth_schema.password_reset_tokens "
                        + "(id, user_id, token_hash, expires_at, consumed) VALUES (?, ?, ?, ?, ?)",
                UUID.randomUUID(), userId, sha256Hex(plaintextToken),
                Timestamp.from(expiresAt), consumed);
        return plaintextToken;
    }

    private String credentialHashFor(UUID userId) {
        return jdbcTemplate.queryForObject(
                "SELECT password_hash FROM auth_schema.credentials WHERE user_id = ?",
                String.class, userId);
    }

    private Timestamp credentialUpdatedAtFor(UUID userId) {
        return jdbcTemplate.queryForObject(
                "SELECT updated_at FROM auth_schema.credentials WHERE user_id = ?",
                Timestamp.class, userId);
    }

    private List<String> tokensFor(String email) {
        return capturedResetTokens.getOrDefault(email, List.of());
    }

    // ------------------------------------------------------------------
    // HTTP helpers
    // ------------------------------------------------------------------

    /** POST /api/v1/auth/password-reset/request with the given email. */
    private ResponseEntity<String> requestReset(String email) {
        HttpHeaders headers = new HttpHeaders();
        headers.setContentType(MediaType.APPLICATION_JSON);
        String payload = "{\"email\": \"" + email + "\"}";
        return restTemplate.postForEntity(
                RESET_REQUEST_ENDPOINT, new HttpEntity<>(payload, headers), String.class);
    }

    /** POST /api/v1/auth/password-reset/confirm with a token and the new password. */
    private ResponseEntity<String> confirm(String token, String newPassword) {
        HttpHeaders headers = new HttpHeaders();
        headers.setContentType(MediaType.APPLICATION_JSON);
        String payload = "{\"token\": \"" + token + "\", \"newPassword\": \"" + newPassword + "\"}";
        return restTemplate.postForEntity(
                RESET_CONFIRM_ENDPOINT, new HttpEntity<>(payload, headers), String.class);
    }

    private ResponseEntity<String> login(String email, String password) {
        HttpHeaders headers = new HttpHeaders();
        headers.setContentType(MediaType.APPLICATION_JSON);
        String payload = "{\"email\": \"" + email + "\", \"password\": \"" + password + "\"}";
        return restTemplate.postForEntity(
                LOGIN_ENDPOINT, new HttpEntity<>(payload, headers), String.class);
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
        return restTemplate.exchange(
                REFRESH_ENDPOINT, HttpMethod.POST, new HttpEntity<>(payload, headers), String.class);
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

    // ------------------------------------------------------------------
    // Problem-body assertions
    // ------------------------------------------------------------------

    /**
     * Asserts the generic 401 INVALID_REFRESH_TOKEN problem: RFC 7807 body,
     * stable code, refresh endpoint as instance, and a detail that never
     * discloses which condition applied.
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
     * a rejected access token (user-level session marker).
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

    // ------------------------------------------------------------------
    // Misc helpers
    // ------------------------------------------------------------------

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
            return HexFormatHolder.FORMAT.formatHex(
                    digest.digest(value.getBytes(StandardCharsets.UTF_8)));
        } catch (NoSuchAlgorithmException ex) {
            throw new IllegalStateException("SHA-256 algorithm is not available", ex);
        }
    }

    private static final class HexFormatHolder {
        private static final java.util.HexFormat FORMAT = java.util.HexFormat.of();
    }
}
