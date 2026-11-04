package com.platform.auth;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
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

import javax.sql.DataSource;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Timestamp;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * End-to-end integration test for the admin account-lifecycle endpoints —
 * GET /api/v1/users, GET /api/v1/users/{userId},
 * PATCH /api/v1/users/{userId}/status, and
 * PATCH /api/v1/users/{userId}/tier — against real PostgreSQL and Redis
 * (Testcontainers).
 *
 * <p>Boots the complete application (web server, JPA, Flyway migrations,
 * security chain with database-resolved roles and permissions, Redis
 * revocation store) and verifies real observable behaviour over HTTP and in
 * the backing stores:</p>
 * <ul>
 *   <li>RBAC enforcement — a caller holding {@code users:read} lists and
 *       inspects accounts with filters (status, tier, role, email) and
 *       pagination; a caller lacking the permission receives the consistent
 *       403 INSUFFICIENT_PERMISSION problem and an unauthenticated caller the
 *       consistent 401 INVALID_TOKEN problem;</li>
 *   <li>safe DTO shape — every representation carries exactly the safe
 *       account contract (identity, status, tier, roles, lifecycle
 *       timestamps) and never the password, its Argon2 hash, tokens, or
 *       lockout fields, all of which genuinely exist in the backing stores
 *       for the seeded accounts;</li>
 *   <li>status transitions — ACTIVE → SUSPENDED through
 *       PATCH .../status with {@code users:manage} returns the updated safe
 *       representation, persists the new status with the acting principal
 *       (changedBy) and timestamp (changedAt), and revokes every session:
 *       all refresh tokens are bulk-revoked in PostgreSQL, the
 *       {@code session:revoked:{userId}} marker is written in Redis with the
 *       15-minute max access-token lifetime TTL, and outstanding access
 *       tokens are rejected by the validation filter;</li>
 *   <li>illegal transitions — DELETED → ACTIVE is rejected with the stable
 *       409 INVALID_STATUS_TRANSITION problem and leaves the account
 *       untouched (terminal states stay terminal);</li>
 *   <li>concurrent edits — a status change racing a concurrent aggregate
 *       modification is rejected with 409 CONCURRENT_MODIFICATION under the
 *       optimistic-lock {@code version} column (deterministically reproduced
 *       by holding the row lock of a competing editor until the PATCH is
 *       mid-flight, then committing the competing edit);</li>
 *   <li>tier assignment — PATCH .../tier with {@code tiers:assign} returns
 *       the updated safe representation, persists the new tier with the
 *       acting principal (changedBy) and timestamp (changedAt), and a tier
 *       change racing a concurrent aggregate modification is rejected with
 *       409 CONCURRENT_MODIFICATION under the optimistic-lock
 *       {@code version} column;</li>
 *   <li>tier rejections — a no-op tier change (same tier) is rejected with
 *       the stable 409 TIER_UNCHANGED problem and never writes, and an
 *       unrecognized tier value is rejected with the stable 400 INVALID_TIER
 *       problem; both render the RFC 7807 contract.</li>
 * </ul>
 */
@Testcontainers
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
class UserAccountControllerIntegrationTest {

    private static final String USERS_ENDPOINT = "/api/v1/users";
    private static final String LOGIN_ENDPOINT = "/api/v1/auth/login";
    private static final String REFRESH_ENDPOINT = "/api/v1/auth/refresh";
    private static final String WHOAMI_ENDPOINT = "/api/v1/auth/me";

    /** Redis key prefix of the user-level session-revocation marker. */
    private static final String SESSION_REVOKED_KEY_PREFIX = "session:revoked:";

    /**
     * The exact safe account contract every admin representation must carry —
     * identity, status, tier, roles, and lifecycle timestamps, and nothing
     * else.
     */
    private static final Set<String> SAFE_ACCOUNT_FIELDS = Set.of(
            "userId", "email", "displayName", "status", "tier", "roles",
            "createdAt", "lastLoginAt");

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
     * store writes to — used to observe the session-revocation marker and its
     * TTL.
     */
    @Autowired
    private StringRedisTemplate stringRedisTemplate;

    /**
     * The application's own token-issuance pipeline — used to mint RS256
     * tokens signed with the active signing key exactly like a real login
     * would.
     */
    @Autowired
    private IssueAccessToken issueAccessToken;

    /**
     * Raw JDBC access to the backing PostgreSQL — used to hold the row lock
     * of a simulated concurrent editor (deterministic optimistic-lock
     * conflict) and to observe blocked sessions through pg_stat_activity.
     */
    @Autowired
    private DataSource dataSource;

    /**
     * Replaces the default JDK {@code HttpURLConnection} request factory with
     * the {@code java.net.http}-based one so problem responses on
     * body-carrying methods (PATCH/POST) are handed back to the test
     * unchanged.
     */
    @BeforeEach
    void useNonStreamingHttpClient() {
        restTemplate.getRestTemplate().setRequestFactory(new JdkClientHttpRequestFactory());
    }

    @Test
    void When_Admin_With_Users_Read_Lists_And_Inspects_Users_Then_Safe_Paginated_Representation_Is_Returned()
            throws Exception {
        String marker = "ualist-" + UUID.randomUUID().toString().substring(0, 8);
        String targetPassword = "L1st-Target-Password!";

        // ---- callers: an ADMIN (users:read + users:manage via the seeded
        // role catalogue) and a plain USER lacking both permissions. Their
        // emails carry a distinct caller marker so they never appear in the
        // email=<marker> filtered listings of the listed accounts below. ----
        String callerMarker = "uaadmin-" + UUID.randomUUID().toString().substring(0, 8);
        UUID adminId = seedUser("admin." + callerMarker + "@example.com", "Root Admin",
                "Adm1n-Caller-Secret!", "ACTIVE", "FREE", Instant.now(), "USER", "ADMIN");
        UUID plainUserId = seedUser("plain." + callerMarker + "@example.com", "Plain Caller",
                targetPassword, "ACTIVE", "FREE", Instant.now(), "USER");

        // ---- listed accounts, distinguishable through every filter ----
        Instant baseTime = Instant.now().truncatedTo(ChronoUnit.MILLIS);
        UUID alphaId = seedUser("alpha." + marker + "@example.com", "Alpha Listson",
                targetPassword, "ACTIVE", "FREE", baseTime.minusSeconds(40), "USER");
        UUID betaId = seedUser("beta." + marker + "@example.com", "Beta Listsdottir",
                targetPassword, "SUSPENDED", "PRO", baseTime.minusSeconds(30), "USER");
        UUID gammaId = seedUser("gamma." + marker + "@example.com", "Gamma Listsov",
                targetPassword, "ACTIVE", "ENTERPRISE", baseTime.minusSeconds(20), "USER", "ADMIN");

        Instant alphaLastLoginAt = baseTime.minusSeconds(10);
        jdbcTemplate.update("UPDATE auth_schema.users SET last_login_at = ? WHERE id = ?",
                Timestamp.from(alphaLastLoginAt), alphaId);

        String adminAccessToken = issueAccessToken
                .issue(adminId.toString(), List.of("USER", "ADMIN"), "FREE").value();
        String plainUserAccessToken = issueAccessToken
                .issue(plainUserId.toString(), List.of("USER"), "FREE").value();

        // ---- combined filters (status + tier + role + email): only alpha ----
        ResponseEntity<String> filtered = getWithBearer(
                USERS_ENDPOINT + "?email=" + marker + "&status=ACTIVE&tier=FREE&role=USER",
                adminAccessToken);
        assertThat(filtered.getStatusCode())
                .as("an admin with users:read must list accounts with 200")
                .isEqualTo(HttpStatus.OK);
        assertThat(filtered.getHeaders().getContentType()).isNotNull();
        assertThat(filtered.getHeaders().getContentType().isCompatibleWith(MediaType.APPLICATION_JSON))
                .as("the listing response must be JSON")
                .isTrue();

        JsonNode filteredPage = readTree(filtered);
        assertThat(filteredPage.get("page").asInt()).isZero();
        assertThat(filteredPage.get("size").asInt()).isEqualTo(20);
        assertThat(filteredPage.get("totalElements").asLong())
                .as("status=ACTIVE + tier=FREE + role=USER must narrow the marker set to alpha")
                .isEqualTo(1L);
        assertThat(filteredPage.get("content")).hasSize(1);

        JsonNode alphaFromList = filteredPage.get("content").get(0);
        assertSafeAccountShape(alphaFromList, filtered.getBody());
        assertThat(alphaFromList.get("userId").asText()).isEqualTo(alphaId.toString());
        assertThat(alphaFromList.get("email").asText()).isEqualTo("alpha." + marker + "@example.com");
        assertThat(alphaFromList.get("displayName").asText()).isEqualTo("Alpha Listson");
        assertThat(alphaFromList.get("status").asText()).isEqualTo("ACTIVE");
        assertThat(alphaFromList.get("tier").asText()).isEqualTo("FREE");
        assertThat(elementsOf(alphaFromList.get("roles"))).containsExactly("USER");
        assertThat(Instant.parse(alphaFromList.get("createdAt").asText()))
                .isEqualTo(baseTime.minusSeconds(40));
        assertThat(Instant.parse(alphaFromList.get("lastLoginAt").asText()))
                .isEqualTo(alphaLastLoginAt);

        // ---- every listed account really has a credential hash and lockout
        // state in the database; the representation must never leak them ----
        String alphaCredentialHash = jdbcTemplate.queryForObject(
                "SELECT password_hash FROM auth_schema.credentials WHERE user_id = ?",
                String.class, alphaId);
        assertThat(alphaCredentialHash).isNotBlank();
        assertThat(filtered.getBody())
                .as("the listing must never leak the stored password hash")
                .doesNotContain(alphaCredentialHash)
                .doesNotContain(targetPassword);

        // ---- email filter only: the full marker set, three accounts ----
        ResponseEntity<String> full = getWithBearer(
                USERS_ENDPOINT + "?email=" + marker, adminAccessToken);
        assertThat(full.getStatusCode()).isEqualTo(HttpStatus.OK);
        JsonNode fullPage = readTree(full);
        assertThat(fullPage.get("totalElements").asLong())
                .as("the email filter alone must match all three seeded accounts")
                .isEqualTo(3L);
        assertThat(fullPage.get("content")).hasSize(3);
        Set<String> envelopeFields = new HashSet<>();
        fullPage.fieldNames().forEachRemaining(envelopeFields::add);
        assertThat(envelopeFields)
                .as("the page envelope must carry exactly the paginated contract fields")
                .containsExactlyInAnyOrder("content", "page", "size", "totalElements");
        for (JsonNode entry : fullPage.get("content")) {
            assertSafeAccountShape(entry, full.getBody());
        }

        // ---- standalone filters ----
        ResponseEntity<String> suspendedOnly = getWithBearer(
                USERS_ENDPOINT + "?email=" + marker + "&status=SUSPENDED", adminAccessToken);
        assertThat(suspendedOnly.getStatusCode()).isEqualTo(HttpStatus.OK);
        JsonNode suspendedPage = readTree(suspendedOnly);
        assertThat(suspendedPage.get("totalElements").asLong())
                .as("status=SUSPENDED must narrow the marker set to beta")
                .isEqualTo(1L);
        assertThat(suspendedPage.get("content").get(0).get("userId").asText())
                .isEqualTo(betaId.toString());

        ResponseEntity<String> adminRoleOnly = getWithBearer(
                USERS_ENDPOINT + "?email=" + marker + "&role=ADMIN", adminAccessToken);
        assertThat(adminRoleOnly.getStatusCode()).isEqualTo(HttpStatus.OK);
        JsonNode adminRolePage = readTree(adminRoleOnly);
        assertThat(adminRolePage.get("totalElements").asLong())
                .as("role=ADMIN must narrow the marker set to gamma")
                .isEqualTo(1L);
        assertThat(adminRolePage.get("content").get(0).get("userId").asText())
                .isEqualTo(gammaId.toString());
        assertThat(elementsOf(adminRolePage.get("content").get(0).get("roles")))
                .containsExactlyInAnyOrder("USER", "ADMIN");

        // ---- sortable listing (whitelisted sort field, newest-first) ----
        ResponseEntity<String> byEmailDesc = getWithBearer(
                USERS_ENDPOINT + "?email=" + marker + "&sort=email", adminAccessToken);
        assertThat(byEmailDesc.getStatusCode()).isEqualTo(HttpStatus.OK);
        List<String> emailsDesc = new ArrayList<>();
        readTree(byEmailDesc).get("content")
                .forEach(entry -> emailsDesc.add(entry.get("email").asText()));
        assertThat(emailsDesc)
                .as("sort=email must order the listing by email (descending)")
                .containsExactly(
                        "gamma." + marker + "@example.com",
                        "beta." + marker + "@example.com",
                        "alpha." + marker + "@example.com");

        // ---- pagination: capped page slices over the same result set ----
        ResponseEntity<String> firstPage = getWithBearer(
                USERS_ENDPOINT + "?email=" + marker + "&size=2&page=0", adminAccessToken);
        assertThat(firstPage.getStatusCode()).isEqualTo(HttpStatus.OK);
        JsonNode firstPageNode = readTree(firstPage);
        assertThat(firstPageNode.get("page").asInt()).isZero();
        assertThat(firstPageNode.get("size").asInt()).isEqualTo(2);
        assertThat(firstPageNode.get("totalElements").asLong()).isEqualTo(3L);
        assertThat(firstPageNode.get("content")).hasSize(2);

        ResponseEntity<String> secondPage = getWithBearer(
                USERS_ENDPOINT + "?email=" + marker + "&size=2&page=1", adminAccessToken);
        assertThat(secondPage.getStatusCode()).isEqualTo(HttpStatus.OK);
        JsonNode secondPageNode = readTree(secondPage);
        assertThat(secondPageNode.get("page").asInt()).isEqualTo(1);
        assertThat(secondPageNode.get("totalElements").asLong()).isEqualTo(3L);
        assertThat(secondPageNode.get("content")).hasSize(1);
        assertThat(secondPageNode.get("content").get(0).get("userId").asText())
                .as("the second page must carry the oldest account of the set")
                .isEqualTo(alphaId.toString());

        // ---- inspect: safe representation of a single account ----
        ResponseEntity<String> inspect = getWithBearer(
                USERS_ENDPOINT + "/" + alphaId, adminAccessToken);
        assertThat(inspect.getStatusCode())
                .as("an admin with users:read must inspect an account with 200")
                .isEqualTo(HttpStatus.OK);
        assertThat(inspect.getHeaders().getContentType()).isNotNull();
        assertThat(inspect.getHeaders().getContentType().isCompatibleWith(MediaType.APPLICATION_JSON))
                .as("the inspect response must be JSON")
                .isTrue();

        JsonNode inspected = readTree(inspect);
        assertSafeAccountShape(inspected, inspect.getBody());
        assertThat(inspected.get("userId").asText()).isEqualTo(alphaId.toString());
        assertThat(inspected.get("email").asText()).isEqualTo("alpha." + marker + "@example.com");
        assertThat(inspected.get("displayName").asText()).isEqualTo("Alpha Listson");
        assertThat(inspected.get("status").asText()).isEqualTo("ACTIVE");
        assertThat(inspected.get("tier").asText()).isEqualTo("FREE");
        assertThat(elementsOf(inspected.get("roles"))).containsExactly("USER");
        assertThat(Instant.parse(inspected.get("createdAt").asText()))
                .isEqualTo(baseTime.minusSeconds(40));
        assertThat(Instant.parse(inspected.get("lastLoginAt").asText()))
                .isEqualTo(alphaLastLoginAt);
        assertThat(inspect.getBody())
                .as("the safe representation must never leak the stored password hash")
                .doesNotContain(alphaCredentialHash)
                .doesNotContain(targetPassword);

        // ---- RBAC: an authenticated caller without users:read gets 403 ----
        ResponseEntity<String> plainList = getWithBearer(USERS_ENDPOINT, plainUserAccessToken);
        assertProblem(plainList, HttpStatus.FORBIDDEN, "INSUFFICIENT_PERMISSION", USERS_ENDPOINT);
        assertThat(readTree(plainList).get("detail").asText().toLowerCase(Locale.ROOT))
                .as("the 403 detail must never hint at the required permission")
                .doesNotContain("users:read")
                .doesNotContain("users:manage");

        ResponseEntity<String> plainInspect =
                getWithBearer(USERS_ENDPOINT + "/" + alphaId, plainUserAccessToken);
        assertProblem(plainInspect, HttpStatus.FORBIDDEN, "INSUFFICIENT_PERMISSION",
                USERS_ENDPOINT + "/" + alphaId);

        // ---- RBAC: an unauthenticated caller gets the consistent 401 ----
        ResponseEntity<String> anonymousList = restTemplate.getForEntity(USERS_ENDPOINT, String.class);
        assertProblem(anonymousList, HttpStatus.UNAUTHORIZED, "INVALID_TOKEN", USERS_ENDPOINT);

        ResponseEntity<String> anonymousInspect =
                restTemplate.getForEntity(USERS_ENDPOINT + "/" + alphaId, String.class);
        assertProblem(anonymousInspect, HttpStatus.UNAUTHORIZED, "INVALID_TOKEN",
                USERS_ENDPOINT + "/" + alphaId);
    }

    @Test
    void When_Admin_Changes_Status_To_Blocking_State_Then_Transition_Is_Applied_And_All_Sessions_Are_Revoked()
            throws Exception {
        String marker = "uastat-" + UUID.randomUUID().toString().substring(0, 8);
        String targetPassword = "Susp3nd-Target-Password!";
        Instant createdAt = Instant.now().truncatedTo(ChronoUnit.MILLIS);

        UUID adminId = seedUser("admin." + marker + "@example.com", "Root Admin",
                "Adm1n-Caller-Secret!", "ACTIVE", "FREE", createdAt, "USER", "ADMIN");
        UUID targetId = seedUser("target." + marker + "@example.com", "Target Victim",
                targetPassword, "ACTIVE", "FREE", createdAt, "USER");
        UUID deletedId = seedUser("deleted." + marker + "@example.com", "Deleted Ghost",
                targetPassword, "DELETED", "FREE", createdAt, "USER");
        UUID concurrentId = seedUser("concurrent." + marker + "@example.com", "Concurrent Casey",
                targetPassword, "ACTIVE", "FREE", createdAt, "USER");

        String adminAccessToken = issueAccessToken
                .issue(adminId.toString(), List.of("USER", "ADMIN"), "FREE").value();
        String targetSelfToken = issueAccessToken
                .issue(targetId.toString(), List.of("USER"), "FREE").value();

        String statusEndpoint = USERS_ENDPOINT + "/" + targetId + "/status";

        // ---- RBAC on the status endpoint: the target itself lacks
        // users:manage and must not be able to suspend anyone (or itself) ----
        ResponseEntity<String> targetSelfPatch =
                patchStatus(targetId, "SUSPENDED", targetSelfToken);
        assertProblem(targetSelfPatch, HttpStatus.FORBIDDEN, "INSUFFICIENT_PERMISSION",
                statusEndpoint);
        assertThat(readTree(targetSelfPatch).get("detail").asText().toLowerCase(Locale.ROOT))
                .as("the 403 detail must never hint at the required permission")
                .doesNotContain("users:read")
                .doesNotContain("users:manage");
        assertThat(jdbcTemplate.queryForObject(
                "SELECT status FROM auth_schema.users WHERE id = ?", String.class, targetId))
                .as("a denied caller must not change any state")
                .isEqualTo("ACTIVE");

        // ---- unauthenticated callers never reach the use case ----
        HttpHeaders anonymousHeaders = new HttpHeaders();
        anonymousHeaders.setContentType(MediaType.APPLICATION_JSON);
        ResponseEntity<String> anonymousPatch = restTemplate.exchange(
                statusEndpoint, HttpMethod.PATCH,
                new HttpEntity<>("{\"status\": \"SUSPENDED\"}", anonymousHeaders), String.class);
        assertProblem(anonymousPatch, HttpStatus.UNAUTHORIZED, "INVALID_TOKEN", statusEndpoint);

        // ---- two real device sessions for the target: two logins -> two
        // refresh-token families in PostgreSQL ----
        ResponseEntity<String> deviceOneLogin = login("target." + marker + "@example.com", targetPassword);
        assertThat(deviceOneLogin.getStatusCode()).isEqualTo(HttpStatus.OK);
        JsonNode deviceOneBody = readTree(deviceOneLogin);
        String deviceOneAccessToken = deviceOneBody.get("accessToken").asText();
        String deviceOneRefreshToken = deviceOneBody.get("refreshToken").asText();

        ResponseEntity<String> deviceTwoLogin = login("target." + marker + "@example.com", targetPassword);
        assertThat(deviceTwoLogin.getStatusCode()).isEqualTo(HttpStatus.OK);
        JsonNode deviceTwoBody = readTree(deviceTwoLogin);
        String deviceTwoAccessToken = deviceTwoBody.get("accessToken").asText();
        String deviceTwoRefreshToken = deviceTwoBody.get("refreshToken").asText();

        Integer activeRefreshTokensBefore = jdbcTemplate.queryForObject(
                "SELECT COUNT(*) FROM auth_schema.refresh_tokens WHERE user_id = ? AND revoked = false",
                Integer.class, targetId);
        assertThat(activeRefreshTokensBefore)
                .as("both device sessions must hold active refresh tokens before the suspension")
                .isEqualTo(2);

        // reference: the pre-suspension access token is accepted right now
        assertThat(getWithBearer(WHOAMI_ENDPOINT, deviceOneAccessToken).getStatusCode())
                .as("the target's access token must work before the suspension")
                .isEqualTo(HttpStatus.OK);

        String markerKey = SESSION_REVOKED_KEY_PREFIX + targetId;
        assertThat(stringRedisTemplate.hasKey(markerKey))
                .as("no user-level revocation marker may exist before the suspension")
                .isFalse();

        // ---- PATCH ACTIVE -> SUSPENDED by the admin: 200 with the updated
        // safe representation ----
        Instant requestStartedAt = Instant.now();
        ResponseEntity<String> suspended = patchStatus(targetId, "SUSPENDED", adminAccessToken);
        Instant responseReceivedAt = Instant.now();

        assertThat(suspended.getStatusCode())
                .as("a legal blocking transition applied by an admin must return 200")
                .isEqualTo(HttpStatus.OK);
        assertThat(suspended.getHeaders().getContentType()).isNotNull();
        assertThat(suspended.getHeaders().getContentType().isCompatibleWith(MediaType.APPLICATION_JSON))
                .as("the status-change response must be JSON")
                .isTrue();

        JsonNode suspendedBody = readTree(suspended);
        assertSafeAccountShape(suspendedBody, suspended.getBody());
        assertThat(suspendedBody.get("userId").asText()).isEqualTo(targetId.toString());
        assertThat(suspendedBody.get("email").asText()).isEqualTo("target." + marker + "@example.com");
        assertThat(suspendedBody.get("displayName").asText()).isEqualTo("Target Victim");
        assertThat(suspendedBody.get("status").asText())
                .as("the response must carry the updated status")
                .isEqualTo("SUSPENDED");
        assertThat(suspendedBody.get("tier").asText()).isEqualTo("FREE");
        assertThat(elementsOf(suspendedBody.get("roles"))).containsExactly("USER");
        assertThat(Instant.parse(suspendedBody.get("createdAt").asText())).isEqualTo(createdAt);
        assertThat(suspendedBody.get("lastLoginAt").asText())
                .as("lastLoginAt reflects the real logins that created the revoked sessions")
                .isNotBlank();

        // ---- database: the transition persisted with the audit trail ----
        var usersRow = jdbcTemplate.queryForMap(
                "SELECT status, changed_by, changed_at FROM auth_schema.users WHERE id = ?", targetId);
        assertThat(usersRow.get("status"))
                .as("the suspension must be persisted")
                .isEqualTo("SUSPENDED");
        assertThat(usersRow.get("changed_by"))
                .as("the acting admin principal must be recorded for the audit trail")
                .isEqualTo(adminId.toString());
        Instant changedAt = ((Timestamp) usersRow.get("changed_at")).toInstant();
        assertThat(changedAt)
                .as("the transition timestamp must be recorded within the request window")
                .isAfter(requestStartedAt.minusSeconds(5))
                .isBefore(responseReceivedAt.plusSeconds(5));

        // ---- the persisted state is visible through the inspect endpoint ----
        ResponseEntity<String> inspected = getWithBearer(
                USERS_ENDPOINT + "/" + targetId, adminAccessToken);
        assertThat(inspected.getStatusCode()).isEqualTo(HttpStatus.OK);
        assertThat(readTree(inspected).get("status").asText()).isEqualTo("SUSPENDED");

        // ---- PostgreSQL: every refresh token of the account is revoked ----
        Integer activeRefreshTokensAfter = jdbcTemplate.queryForObject(
                "SELECT COUNT(*) FROM auth_schema.refresh_tokens WHERE user_id = ? AND revoked = false",
                Integer.class, targetId);
        assertThat(activeRefreshTokensAfter)
                .as("the blocking transition must bulk-revoke ALL refresh tokens of the account")
                .isZero();
        Integer revokedRefreshTokens = jdbcTemplate.queryForObject(
                "SELECT COUNT(*) FROM auth_schema.refresh_tokens WHERE user_id = ? AND revoked = true",
                Integer.class, targetId);
        assertThat(revokedRefreshTokens)
                .as("both device sessions' refresh tokens must be revoked")
                .isEqualTo(2);

        // ---- Redis: the session:revoked:{userId} marker with the
        // 15-minute max access-token lifetime TTL ----
        assertThat(stringRedisTemplate.hasKey(markerKey))
                .as("the blocking transition must write the user-level session:revoked marker")
                .isTrue();
        Long markerTtl = stringRedisTemplate.getExpire(markerKey, TimeUnit.SECONDS);
        assertThat(markerTtl)
                .as("the marker must carry a positive TTL bounded by the access-token lifetime")
                .isNotNull()
                .isPositive()
                .isLessThanOrEqualTo(900L);

        // ---- outstanding access tokens are rejected by the validation filter
        // (signature and expiry are still valid; only the marker explains the 401s) ----
        assertUnauthorizedInvalidToken(
                getWithBearer(WHOAMI_ENDPOINT, deviceOneAccessToken), WHOAMI_ENDPOINT);
        assertUnauthorizedInvalidToken(
                getWithBearer(WHOAMI_ENDPOINT, deviceTwoAccessToken), WHOAMI_ENDPOINT);

        // ---- the revoked refresh tokens are dead even for a freshly minted
        // post-marker access token ----
        waitForNextEpochSecond();
        String postMarkerAccessToken = issueAccessToken
                .issue(targetId.toString(), List.of("USER"), "FREE").value();
        assertInvalidRefreshTokenProblem(
                refresh(postMarkerAccessToken, deviceOneRefreshToken));
        assertInvalidRefreshTokenProblem(
                refresh(postMarkerAccessToken, deviceTwoRefreshToken));

        // ---- illegal transition: DELETED is terminal ----
        ResponseEntity<String> resurrect = patchStatus(deletedId, "ACTIVE", adminAccessToken);
        assertProblem(resurrect, HttpStatus.CONFLICT, "INVALID_STATUS_TRANSITION",
                USERS_ENDPOINT + "/" + deletedId + "/status");

        var deletedRow = jdbcTemplate.queryForMap(
                "SELECT status, changed_by, changed_at FROM auth_schema.users WHERE id = ?", deletedId);
        assertThat(deletedRow.get("status"))
                .as("a terminal state must stay terminal")
                .isEqualTo("DELETED");
        assertThat(deletedRow.get("changed_by"))
                .as("a rejected transition must not record an audit trail")
                .isNull();
        assertThat(deletedRow.get("changed_at")).isNull();

        // ---- concurrent modification: a competing editor commits a new
        // aggregate version while the PATCH is in flight ----
        String concurrentStatusEndpoint = USERS_ENDPOINT + "/" + concurrentId + "/status";
        ExecutorService executor = Executors.newSingleThreadExecutor();
        try (Connection competingEditor = dataSource.getConnection()) {
            competingEditor.setAutoCommit(false);
            try (PreparedStatement competingUpdate = competingEditor.prepareStatement(
                    "UPDATE auth_schema.users SET display_name = ?, version = version + 1 "
                            + "WHERE id = ?")) {
                competingUpdate.setString(1, "Concurrent Editor");
                competingUpdate.setObject(2, concurrentId);
                assertThat(competingUpdate.executeUpdate())
                        .as("the competing editor must hold the row lock of an uncommitted write")
                        .isEqualTo(1);
            }

            // The PATCH loads the still-committed version, applies the
            // transition in memory, and then blocks on the row lock at flush.
            Future<ResponseEntity<String>> racingPatch = executor.submit(
                    () -> patchStatus(concurrentId, "SUSPENDED", adminAccessToken));

            awaitRowLockWaiter();

            // The competing edit commits and releases the lock; the in-flight
            // PATCH now flushes its UPDATE against a bumped version.
            competingEditor.commit();

            ResponseEntity<String> conflict = racingPatch.get(30, TimeUnit.SECONDS);
            assertProblem(conflict, HttpStatus.CONFLICT, "CONCURRENT_MODIFICATION",
                    concurrentStatusEndpoint);
        } finally {
            executor.shutdownNow();
        }

        var concurrentRow = jdbcTemplate.queryForMap(
                "SELECT status, display_name, version, changed_by, changed_at "
                        + "FROM auth_schema.users WHERE id = ?", concurrentId);
        assertThat(concurrentRow.get("status"))
                .as("the losing PATCH must not apply its transition")
                .isEqualTo("ACTIVE");
        assertThat(concurrentRow.get("display_name"))
                .as("the competing editor's write must survive")
                .isEqualTo("Concurrent Editor");
        assertThat(((Number) concurrentRow.get("version")).longValue())
                .as("the optimistic-lock version must reflect exactly the competing edit")
                .isEqualTo(1L);
        assertThat(concurrentRow.get("changed_by"))
                .as("the rejected PATCH must not record an audit trail")
                .isNull();
        assertThat(concurrentRow.get("changed_at")).isNull();
    }

    @Test
    void When_Admin_Assigns_New_Tier_Then_Account_Is_Updated_And_Safe_Representation_Is_Returned()
            throws Exception {
        String marker = "uatier-" + UUID.randomUUID().toString().substring(0, 8);
        String targetPassword = "T1er-Target-Password!";
        Instant createdAt = Instant.now().truncatedTo(ChronoUnit.MILLIS);

        UUID adminId = seedUser("admin." + marker + "@example.com", "Root Admin",
                "Adm1n-Caller-Secret!", "ACTIVE", "FREE", createdAt, "USER", "ADMIN");
        UUID targetId = seedUser("target." + marker + "@example.com", "Target Client",
                targetPassword, "ACTIVE", "FREE", createdAt, "USER");
        UUID concurrentId = seedUser("concurrent." + marker + "@example.com", "Concurrent Casey",
                targetPassword, "ACTIVE", "FREE", createdAt, "USER");

        String adminAccessToken = issueAccessToken
                .issue(adminId.toString(), List.of("USER", "ADMIN"), "FREE").value();
        String targetSelfToken = issueAccessToken
                .issue(targetId.toString(), List.of("USER"), "FREE").value();

        String tierEndpoint = USERS_ENDPOINT + "/" + targetId + "/tier";

        // ---- RBAC on the tier endpoint: the target itself lacks
        // tiers:assign and must not be able to change anyone's tier ----
        ResponseEntity<String> targetSelfPatch = patchTier(targetId, "PRO", targetSelfToken);
        assertProblem(targetSelfPatch, HttpStatus.FORBIDDEN, "INSUFFICIENT_PERMISSION",
                tierEndpoint);
        assertThat(readTree(targetSelfPatch).get("detail").asText().toLowerCase(Locale.ROOT))
                .as("the 403 detail must never hint at the required permission")
                .doesNotContain("tiers:assign");
        assertThat(jdbcTemplate.queryForObject(
                "SELECT tier FROM auth_schema.users WHERE id = ?", String.class, targetId))
                .as("a denied caller must not change any state")
                .isEqualTo("FREE");

        // ---- unauthenticated callers never reach the use case ----
        HttpHeaders anonymousHeaders = new HttpHeaders();
        anonymousHeaders.setContentType(MediaType.APPLICATION_JSON);
        ResponseEntity<String> anonymousPatch = restTemplate.exchange(
                tierEndpoint, HttpMethod.PATCH,
                new HttpEntity<>("{\"tier\": \"PRO\"}", anonymousHeaders), String.class);
        assertProblem(anonymousPatch, HttpStatus.UNAUTHORIZED, "INVALID_TOKEN", tierEndpoint);

        // ---- PATCH FREE -> PRO by the admin: 200 with the updated safe
        // representation ----
        Instant requestStartedAt = Instant.now();
        ResponseEntity<String> assigned = patchTier(targetId, "PRO", adminAccessToken);
        Instant responseReceivedAt = Instant.now();

        assertThat(assigned.getStatusCode())
                .as("a tier assignment applied by an admin with tiers:assign must return 200")
                .isEqualTo(HttpStatus.OK);
        assertThat(assigned.getHeaders().getContentType()).isNotNull();
        assertThat(assigned.getHeaders().getContentType().isCompatibleWith(MediaType.APPLICATION_JSON))
                .as("the tier-change response must be JSON")
                .isTrue();

        JsonNode assignedBody = readTree(assigned);
        assertSafeAccountShape(assignedBody, assigned.getBody());
        assertThat(assignedBody.get("userId").asText()).isEqualTo(targetId.toString());
        assertThat(assignedBody.get("email").asText()).isEqualTo("target." + marker + "@example.com");
        assertThat(assignedBody.get("displayName").asText()).isEqualTo("Target Client");
        assertThat(assignedBody.get("status").asText()).isEqualTo("ACTIVE");
        assertThat(assignedBody.get("tier").asText())
                .as("the response must carry the updated tier")
                .isEqualTo("PRO");
        assertThat(elementsOf(assignedBody.get("roles"))).containsExactly("USER");
        assertThat(Instant.parse(assignedBody.get("createdAt").asText())).isEqualTo(createdAt);
        assertThat(assignedBody.get("lastLoginAt").isNull())
                .as("the never-logged-in target must carry a null lastLoginAt")
                .isTrue();

        // ---- the representation must never leak the stored credential ----
        String targetCredentialHash = jdbcTemplate.queryForObject(
                "SELECT password_hash FROM auth_schema.credentials WHERE user_id = ?",
                String.class, targetId);
        assertThat(targetCredentialHash).isNotBlank();
        assertThat(assigned.getBody())
                .as("the tier-change response must never leak the stored password hash")
                .doesNotContain(targetCredentialHash)
                .doesNotContain(targetPassword);

        // ---- database: the new tier persisted with the audit trail ----
        var usersRow = jdbcTemplate.queryForMap(
                "SELECT tier, changed_by, changed_at FROM auth_schema.users WHERE id = ?", targetId);
        assertThat(usersRow.get("tier"))
                .as("the tier assignment must be persisted")
                .isEqualTo("PRO");
        assertThat(usersRow.get("changed_by"))
                .as("the acting admin principal must be recorded for the audit trail")
                .isEqualTo(adminId.toString());
        Instant changedAt = ((Timestamp) usersRow.get("changed_at")).toInstant();
        assertThat(changedAt)
                .as("the tier-change timestamp must be recorded within the request window")
                .isAfter(requestStartedAt.minusSeconds(5))
                .isBefore(responseReceivedAt.plusSeconds(5));

        // ---- the persisted state is visible through the inspect endpoint ----
        ResponseEntity<String> inspected = getWithBearer(
                USERS_ENDPOINT + "/" + targetId, adminAccessToken);
        assertThat(inspected.getStatusCode()).isEqualTo(HttpStatus.OK);
        assertThat(readTree(inspected).get("tier").asText()).isEqualTo("PRO");

        // ---- concurrent modification: a competing editor commits a new
        // aggregate version while the tier PATCH is in flight ----
        String concurrentTierEndpoint = USERS_ENDPOINT + "/" + concurrentId + "/tier";
        ExecutorService executor = Executors.newSingleThreadExecutor();
        try (Connection competingEditor = dataSource.getConnection()) {
            competingEditor.setAutoCommit(false);
            try (PreparedStatement competingUpdate = competingEditor.prepareStatement(
                    "UPDATE auth_schema.users SET display_name = ?, version = version + 1 "
                            + "WHERE id = ?")) {
                competingUpdate.setString(1, "Concurrent Editor");
                competingUpdate.setObject(2, concurrentId);
                assertThat(competingUpdate.executeUpdate())
                        .as("the competing editor must hold the row lock of an uncommitted write")
                        .isEqualTo(1);
            }

            // The PATCH loads the still-committed version, applies the tier
            // change in memory, and then blocks on the row lock at flush.
            Future<ResponseEntity<String>> racingPatch = executor.submit(
                    () -> patchTier(concurrentId, "PRO", adminAccessToken));

            awaitRowLockWaiter();

            // The competing edit commits and releases the lock; the in-flight
            // PATCH now flushes its UPDATE against a bumped version.
            competingEditor.commit();

            ResponseEntity<String> conflict = racingPatch.get(30, TimeUnit.SECONDS);
            assertProblem(conflict, HttpStatus.CONFLICT, "CONCURRENT_MODIFICATION",
                    concurrentTierEndpoint);
        } finally {
            executor.shutdownNow();
        }

        var concurrentRow = jdbcTemplate.queryForMap(
                "SELECT tier, display_name, version, changed_by, changed_at "
                        + "FROM auth_schema.users WHERE id = ?", concurrentId);
        assertThat(concurrentRow.get("tier"))
                .as("the losing PATCH must not apply its tier change")
                .isEqualTo("FREE");
        assertThat(concurrentRow.get("display_name"))
                .as("the competing editor's write must survive")
                .isEqualTo("Concurrent Editor");
        assertThat(((Number) concurrentRow.get("version")).longValue())
                .as("the optimistic-lock version must reflect exactly the competing edit")
                .isEqualTo(1L);
        assertThat(concurrentRow.get("changed_by"))
                .as("the rejected PATCH must not record an audit trail")
                .isNull();
        assertThat(concurrentRow.get("changed_at")).isNull();
    }

    @Test
    void When_Admin_Assigns_Same_Tier_Or_Invalid_Tier_Then_Stable_Error_Codes_Are_Returned()
            throws Exception {
        String marker = "uatier-" + UUID.randomUUID().toString().substring(0, 8);
        String targetPassword = "T1er-Noop-Password!";
        Instant createdAt = Instant.now().truncatedTo(ChronoUnit.MILLIS);

        UUID adminId = seedUser("admin." + marker + "@example.com", "Root Admin",
                "Adm1n-Caller-Secret!", "ACTIVE", "FREE", createdAt, "USER", "ADMIN");
        UUID targetId = seedUser("target." + marker + "@example.com", "Target Client",
                targetPassword, "ACTIVE", "FREE", createdAt, "USER");

        String adminAccessToken = issueAccessToken
                .issue(adminId.toString(), List.of("USER", "ADMIN"), "FREE").value();

        String tierEndpoint = USERS_ENDPOINT + "/" + targetId + "/tier";

        // ---- no-op change: PATCH with the CURRENT tier -> 409 TIER_UNCHANGED ----
        ResponseEntity<String> noopPatch = patchTier(targetId, "FREE", adminAccessToken);
        assertProblem(noopPatch, HttpStatus.CONFLICT, "TIER_UNCHANGED", tierEndpoint);

        // ---- the no-op change must not write anything ----
        var noopRow = jdbcTemplate.queryForMap(
                "SELECT tier, changed_by, changed_at, version FROM auth_schema.users WHERE id = ?",
                targetId);
        assertThat(noopRow.get("tier"))
                .as("a rejected no-op tier change must leave the tier untouched")
                .isEqualTo("FREE");
        assertThat(noopRow.get("changed_by"))
                .as("a rejected no-op tier change must not record an audit trail")
                .isNull();
        assertThat(noopRow.get("changed_at")).isNull();
        assertThat(((Number) noopRow.get("version")).longValue())
                .as("a rejected no-op tier change must not bump the aggregate version")
                .isZero();

        // ---- invalid tier: an unrecognized value -> 400 INVALID_TIER ----
        ResponseEntity<String> invalidPatch = patchTier(targetId, "ULTRA", adminAccessToken);
        assertProblem(invalidPatch, HttpStatus.BAD_REQUEST, "INVALID_TIER", tierEndpoint);

        // ---- the invalid change must not write anything either ----
        var invalidRow = jdbcTemplate.queryForMap(
                "SELECT tier, changed_by, changed_at, version FROM auth_schema.users WHERE id = ?",
                targetId);
        assertThat(invalidRow.get("tier"))
                .as("a rejected invalid tier change must leave the tier untouched")
                .isEqualTo("FREE");
        assertThat(invalidRow.get("changed_by"))
                .as("a rejected invalid tier change must not record an audit trail")
                .isNull();
        assertThat(invalidRow.get("changed_at")).isNull();
        assertThat(((Number) invalidRow.get("version")).longValue())
                .as("a rejected invalid tier change must not bump the aggregate version")
                .isZero();
    }

    // ------------------------------------------------------------------
    // Seeding helpers (directly persisted rows, real database state)
    // ------------------------------------------------------------------

    /**
     * Seeds a directly-persisted user with an Argon2id credential and the
     * given roles so the admin flows under test run against real database
     * state without going through the registration endpoint.
     */
    private UUID seedUser(String email, String displayName, String rawPassword,
                          String status, String tier, Instant createdAt, String... roles) {
        UUID userId = UUID.randomUUID();
        Instant now = createdAt.truncatedTo(ChronoUnit.MILLIS);
        jdbcTemplate.update(
                "INSERT INTO auth_schema.users (id, email, display_name, status, tier, "
                        + "failed_login_attempts, locked_until, created_at, last_login_at, version) "
                        + "VALUES (?, ?, ?, ?, ?, 0, NULL, ?, NULL, 0)",
                userId, email, displayName, status, tier, Timestamp.from(now));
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

    // ------------------------------------------------------------------
    // HTTP helpers
    // ------------------------------------------------------------------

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
     * PATCH /api/v1/users/{userId}/status with an authenticated bearer token
     * and the target status payload.
     */
    private ResponseEntity<String> patchStatus(UUID userId, String targetStatus, String accessToken) {
        HttpHeaders headers = new HttpHeaders();
        headers.setContentType(MediaType.APPLICATION_JSON);
        headers.setBearerAuth(accessToken);
        String payload = "{\"status\": \"" + targetStatus + "\"}";
        return restTemplate.exchange(USERS_ENDPOINT + "/" + userId + "/status",
                HttpMethod.PATCH, new HttpEntity<>(payload, headers), String.class);
    }

    /**
     * PATCH /api/v1/users/{userId}/tier with an authenticated bearer token
     * and the target tier payload.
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
     * GET with an authenticated bearer token.
     */
    private ResponseEntity<String> getWithBearer(String path, String token) {
        HttpHeaders headers = new HttpHeaders();
        headers.setBearerAuth(token);
        return restTemplate.exchange(path, HttpMethod.GET, new HttpEntity<>(headers), String.class);
    }

    // ------------------------------------------------------------------
    // Assertion helpers
    // ------------------------------------------------------------------

    /**
     * Asserts the safe account contract on one representation node: exactly
     * the identity/status/tier/roles/timestamps fields — no credentials,
     * hashes, tokens, lockout, audit, or version fields — and that the raw
     * response body carries none of the forbidden shapes anywhere.
     */
    private void assertSafeAccountShape(JsonNode accountNode, String rawBody) {
        Set<String> fieldNames = new HashSet<>();
        accountNode.fieldNames().forEachRemaining(fieldNames::add);
        assertThat(fieldNames)
                .as("the account representation must carry exactly the safe contract fields")
                .containsExactlyInAnyOrderElementsOf(SAFE_ACCOUNT_FIELDS);

        String lower = rawBody.toLowerCase(Locale.ROOT);
        assertThat(lower)
                .as("the representation must never leak credentials, hashes, tokens, "
                        + "or lockout/audit/internal fields")
                .doesNotContain("password")
                .doesNotContain("argon2")
                .doesNotContain("hash")
                .doesNotContain("token")
                .doesNotContain("credential")
                .doesNotContain("failedloginattempts")
                .doesNotContain("failed_login_attempts")
                .doesNotContain("lockeduntil")
                .doesNotContain("locked_until")
                .doesNotContain("changedby")
                .doesNotContain("changed_at")
                .doesNotContain("\"version\"");
    }

    /**
     * Asserts an RFC 7807 problem response: correct status, stable code,
     * request instance, and a non-empty generic detail.
     */
    private void assertProblem(ResponseEntity<String> response, HttpStatus expectedStatus,
                               String expectedCode, String expectedInstance) {
        assertThat(response.getStatusCode())
                .as("the request must be rejected with %s", expectedStatus)
                .isEqualTo(expectedStatus);
        assertThat(response.getHeaders().getContentType()).isNotNull();
        assertThat(response.getHeaders().getContentType()
                .isCompatibleWith(MediaType.APPLICATION_PROBLEM_JSON))
                .as("the rejection must render an RFC 7807 application/problem+json body")
                .isTrue();

        JsonNode problem = readTree(response);
        assertThat(problem.get("status").asInt()).isEqualTo(expectedStatus.value());
        assertThat(problem.get("code").asText())
                .as("the problem must carry the stable machine-readable code")
                .isEqualTo(expectedCode);
        assertThat(problem.get("instance").asText())
                .as("the problem instance must point at the rejected endpoint")
                .isEqualTo(expectedInstance);
        assertThat(problem.get("detail").asText())
                .as("the problem detail must stay generic and non-empty")
                .isNotBlank();
    }

    /**
     * Asserts the 401 INVALID_TOKEN problem the validation filter renders for
     * a rejected access token (user-level session marker).
     */
    private void assertUnauthorizedInvalidToken(ResponseEntity<String> response,
                                                String expectedInstance) {
        assertProblem(response, HttpStatus.UNAUTHORIZED, "INVALID_TOKEN", expectedInstance);
    }

    /**
     * Asserts the generic 401 INVALID_REFRESH_TOKEN problem every rejected
     * refresh token receives.
     */
    private void assertInvalidRefreshTokenProblem(ResponseEntity<String> response) {
        assertProblem(response, HttpStatus.UNAUTHORIZED, "INVALID_REFRESH_TOKEN", REFRESH_ENDPOINT);
    }

    private Set<String> elementsOf(JsonNode arrayNode) {
        Set<String> values = new LinkedHashSet<>();
        arrayNode.forEach(value -> values.add(value.asText()));
        return values;
    }

    private JsonNode readTree(ResponseEntity<String> response) {
        try {
            return objectMapper.readTree(response.getBody());
        } catch (Exception ex) {
            throw new IllegalStateException("response body is not valid JSON: " + response.getBody(), ex);
        }
    }

    // ------------------------------------------------------------------
    // Concurrency orchestration helpers
    // ------------------------------------------------------------------

    /**
     * Waits until some PostgreSQL session is blocked on a row lock — the
     * in-flight PATCH whose UPDATE is queued on the competing editor's
     * uncommitted write. Bounded; proceeds after the deadline so the outcome
     * is always asserted honestly.
     */
    private void awaitRowLockWaiter() throws Exception {
        long deadline = System.currentTimeMillis() + 10_000L;
        while (System.currentTimeMillis() < deadline) {
            if (anySessionWaitingOnLock()) {
                return;
            }
            Thread.sleep(50L);
        }
    }

    private boolean anySessionWaitingOnLock() throws SQLException {
        try (Connection observer = dataSource.getConnection();
             PreparedStatement statement = observer.prepareStatement(
                     "SELECT count(*) FROM pg_stat_activity WHERE wait_event_type = 'Lock'");
             ResultSet resultSet = statement.executeQuery()) {
            resultSet.next();
            return resultSet.getLong(1) > 0L;
        }
    }

    /**
     * Waits until the wall clock crosses into a strictly later epoch second
     * (plus a small margin) so that an access token minted afterwards carries
     * an observable iat (JWT iat has seconds granularity) strictly after the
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
}
