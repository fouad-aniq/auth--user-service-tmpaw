package com.platform.auth;

import ch.qos.logback.classic.Level;
import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.core.read.ListAppender;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.nimbusds.jwt.SignedJWT;
import io.micrometer.core.instrument.MeterRegistry;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.slf4j.LoggerFactory;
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
import java.time.Instant;
import java.util.List;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * End-to-end integration test for the admin-only role grant/revoke endpoints —
 * POST /api/v1/users/{userId}/roles and DELETE /api/v1/users/{userId}/roles/{role}
 * — against real PostgreSQL and Redis (Testcontainers).
 *
 * <p>Boots the complete application (web server, JPA, Flyway migrations,
 * security chain with method-level {@code @PreAuthorize} enforcement, Redis
 * revocation store) and verifies real observable behaviour over HTTP:</p>
 * <ul>
 *   <li>An ADMIN granting a role to another user receives 204, the
 *       {@code auth_schema.user_roles} join table gains the row, the
 *       role-grant counter increments, a structured audit entry carrying the
 *       acting principal is emitted, and a freshly issued access token (new
 *       login through the real login flow) carries the granted role; after a
 *       204 revoke the row is gone and a newly issued token no longer carries
 *       it — role changes take effect immediately for new tokens.</li>
 *   <li>Business invariants and the 403 authorization posture surface with
 *       stable RFC 7807 codes: self-assignment is rejected with 403
 *       SELF_ASSIGNMENT_FORBIDDEN, revoking the non-revocable USER role with
 *       400 USER_ROLE_NON_REVOCABLE, an unknown role name with 400
 *       UNKNOWN_ROLE, and a grant attempted by a non-ADMIN caller with 403
 *       INSUFFICIENT_PERMISSION whose body never hints at the
 *       {@code roles:assign} permission.</li>
 * </ul>
 */
@Testcontainers
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
class RoleAdminControllerIntegrationTest {

    private static final String LOGIN_ENDPOINT = "/api/auth/login";

    /** Counter meters exposed by {@code AuthMetrics}. */
    private static final String ROLE_CHANGES_METER = "auth.role.changes";
    private static final String AUTHORIZATION_OUTCOMES_METER = "auth.authorization.outcomes";
    private static final String OUTCOME_TAG = "outcome";

    /**
     * The dedicated structured audit logger used by {@code RoleAuditLogger};
     * captured programmatically so the audit trail emitted by the use cases
     * can be asserted as a real observable side effect.
     */
    private static final ch.qos.logback.classic.Logger ROLE_AUDIT_LOGGER =
            (ch.qos.logback.classic.Logger) LoggerFactory.getLogger("ROLE_AUDIT");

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

    @Autowired
    private MeterRegistry meterRegistry;

    private ListAppender<ILoggingEvent> auditAppender;
    private Level originalAuditLevel;

    /**
     * Replaces the default JDK {@code HttpURLConnection} request factory with
     * the {@code java.net.http}-based one so any security-chain rejection is
     * handed back to the test unchanged (same rationale as the sibling
     * integration tests), and starts capturing the structured audit trail.
     */
    @BeforeEach
    void captureClientAndAuditTrail() {
        restTemplate.getRestTemplate().setRequestFactory(new JdkClientHttpRequestFactory());
        originalAuditLevel = ROLE_AUDIT_LOGGER.getLevel();
        ROLE_AUDIT_LOGGER.setLevel(Level.INFO);
        auditAppender = new ListAppender<>();
        auditAppender.start();
        ROLE_AUDIT_LOGGER.addAppender(auditAppender);
    }

    @AfterEach
    void releaseAuditTrailCapture() {
        ROLE_AUDIT_LOGGER.detachAppender(auditAppender);
        ROLE_AUDIT_LOGGER.setLevel(originalAuditLevel);
        auditAppender.stop();
    }

    @Test
    void When_Admin_Grants_And_Revokes_Role_Then_204_And_New_Token_Reflects_Change()
            throws Exception {
        String adminEmail = "grace.hopper@example.com";
        String adminPassword = "C0mpiler-C0b0l!";
        String targetEmail = "margaret.hamilton@example.com";
        String targetPassword = "Ap0llo-Gu1dance-1969!";

        UUID adminId = seedActiveUser(adminEmail, adminPassword, "Grace Hopper", "USER", "ADMIN");
        UUID targetId = seedActiveUser(targetEmail, targetPassword, "Margaret Hamilton", "USER");

        double grantedBefore = counterCount(ROLE_CHANGES_METER, "granted");
        double revokedBefore = counterCount(ROLE_CHANGES_METER, "revoked");

        // ---- authenticate the ADMIN through the real login flow ----
        String adminToken = loginAccessToken(adminEmail, adminPassword);
        assertThat(tokenRoles(adminToken))
                .as("the seeded admin's fresh token must carry both held roles")
                .containsExactlyInAnyOrder("USER", "ADMIN");

        // baseline: the target's freshly issued token carries only USER
        assertThat(tokenRoles(loginAccessToken(targetEmail, targetPassword)))
                .as("before the grant the target's token must carry only the USER role")
                .containsExactly("USER");

        // ---- POST grant as ADMIN: 204 No Content ----
        ResponseEntity<String> grant =
                postGrantWithBearer(adminToken, targetId, "ADMIN");
        assertThat(grant.getStatusCode())
                .as("an ADMIN granting a role to another user must receive 204")
                .isEqualTo(HttpStatus.NO_CONTENT);
        assertThat(grant.getBody())
                .as("the 204 grant response must not carry a body")
                .isNullOrEmpty();

        // ---- the database row proves the mutation actually happened ----
        assertThat(roleAssignmentCount(targetId, "ADMIN"))
                .as("the grant must persist the ADMIN row in auth_schema.user_roles")
                .isEqualTo(1);
        assertThat(roleAssignmentCount(targetId, "USER"))
                .as("the grant must leave the target's USER role untouched")
                .isEqualTo(1);

        // ---- a freshly issued token carries the granted role immediately ----
        String tokenAfterGrant = loginAccessToken(targetEmail, targetPassword);
        assertThat(tokenRoles(tokenAfterGrant))
                .as("a token issued after the grant must reflect the role change immediately")
                .containsExactlyInAnyOrder("USER", "ADMIN");

        assertThat(counterCount(ROLE_CHANGES_METER, "granted"))
                .as("the role-grant counter must have incremented exactly once")
                .isEqualTo(grantedBefore + 1.0);

        // ---- DELETE revoke as ADMIN: 204 No Content ----
        ResponseEntity<String> revoke =
                deleteRevokeWithBearer(adminToken, targetId, "ADMIN");
        assertThat(revoke.getStatusCode())
                .as("an ADMIN revoking a role from another user must receive 204")
                .isEqualTo(HttpStatus.NO_CONTENT);
        assertThat(revoke.getBody())
                .as("the 204 revoke response must not carry a body")
                .isNullOrEmpty();

        // ---- the database row is gone and USER survived ----
        assertThat(roleAssignmentCount(targetId, "ADMIN"))
                .as("the revoke must remove the ADMIN row from auth_schema.user_roles")
                .isEqualTo(0);
        assertThat(roleAssignmentCount(targetId, "USER"))
                .as("the revoke must leave the non-revocable USER role in place")
                .isEqualTo(1);

        // ---- a freshly issued token no longer carries the revoked role ----
        String tokenAfterRevoke = loginAccessToken(targetEmail, targetPassword);
        assertThat(tokenRoles(tokenAfterRevoke))
                .as("a token issued after the revoke must no longer carry the ADMIN role")
                .containsExactly("USER");

        assertThat(counterCount(ROLE_CHANGES_METER, "revoked"))
                .as("the role-revoke counter must have incremented exactly once")
                .isEqualTo(revokedBefore + 1.0);

        // ---- structured audit entries with the acting principal were emitted ----
        assertAuditEntry("action=grant", adminId, targetId, "role=ADMIN", "outcome=SUCCESS");
        assertAuditEntry("action=revoke", adminId, targetId, "role=ADMIN", "outcome=SUCCESS");
    }

    @Test
    void When_Self_Assignment_Or_User_Revocation_Or_Unknown_Role_Then_Rejected_With_Stable_Codes()
            throws Exception {
        String adminEmail = "alan.turing@example.com";
        String adminPassword = "En1gma-Cryptanalysis!";
        String targetEmail = "ada.lovelace@example.com";
        String targetPassword = "An4lytical-Engine!";
        String plainUserEmail = "john.von.neumann@example.com";
        String plainUserPassword = "Min1max-The0rem!";

        UUID adminId = seedActiveUser(adminEmail, adminPassword, "Alan Turing", "USER", "ADMIN");
        UUID targetId = seedActiveUser(targetEmail, targetPassword, "Ada Lovelace", "USER");
        seedActiveUser(plainUserEmail, plainUserPassword, "John von Neumann", "USER");

        String adminToken = loginAccessToken(adminEmail, adminPassword);

        double grantedBefore = counterCount(ROLE_CHANGES_METER, "granted");
        double revokedBefore = counterCount(ROLE_CHANGES_METER, "revoked");
        double deniedBefore = counterCount(AUTHORIZATION_OUTCOMES_METER, "denied_missing_permission");

        // ---- (a) self-assignment: 403 SELF_ASSIGNMENT_FORBIDDEN ----
        ResponseEntity<String> selfGrant =
                postGrantWithBearer(adminToken, adminId, "ADMIN");
        assertProblem(selfGrant, HttpStatus.FORBIDDEN, "SELF_ASSIGNMENT_FORBIDDEN",
                grantEndpoint(adminId));
        assertThat(roleAssignmentCount(adminId, "ADMIN"))
                .as("the rejected self-assignment must not mutate the caller's roles")
                .isEqualTo(1);
        assertAuditEntry("action=rejected", adminId, adminId,
                "role=ADMIN", "reason=SELF_ASSIGNMENT_FORBIDDEN");

        // ---- (b) USER revocation from a target: 400 USER_ROLE_NON_REVOCABLE ----
        ResponseEntity<String> userRevoke =
                deleteRevokeWithBearer(adminToken, targetId, "USER");
        assertProblem(userRevoke, HttpStatus.BAD_REQUEST, "USER_ROLE_NON_REVOCABLE",
                revokeEndpoint(targetId, "USER"));
        assertThat(roleAssignmentCount(targetId, "USER"))
                .as("the USER role is a business invariant and must survive the attempt")
                .isEqualTo(1);
        assertAuditEntry("action=rejected", adminId, targetId,
                "role=USER", "reason=USER_ROLE_NON_REVOCABLE");

        // ---- (c) unknown role name: 400 UNKNOWN_ROLE ----
        ResponseEntity<String> unknownRole =
                postGrantWithBearer(adminToken, targetId, "SUPERADMIN");
        assertProblem(unknownRole, HttpStatus.BAD_REQUEST, "UNKNOWN_ROLE",
                grantEndpoint(targetId));
        assertThat(roleAssignmentCount(targetId, "ADMIN"))
                .as("the unknown role must not be silently granted")
                .isEqualTo(0);

        // ---- (d) grant attempted by a non-ADMIN caller: 403 INSUFFICIENT_PERMISSION ----
        String plainUserToken = loginAccessToken(plainUserEmail, plainUserPassword);
        ResponseEntity<String> nonAdminGrant =
                postGrantWithBearer(plainUserToken, targetId, "ADMIN");
        assertProblem(nonAdminGrant, HttpStatus.FORBIDDEN, "INSUFFICIENT_PERMISSION",
                grantEndpoint(targetId));
        assertThat(nonAdminGrant.getBody())
                .as("the 403 must never hint at the required roles:assign permission")
                .doesNotContain("roles:assign")
                .doesNotContain("assign");
        assertThat(roleAssignmentCount(targetId, "ADMIN"))
                .as("no business logic may execute for the unauthorized caller")
                .isEqualTo(0);
        assertThat(counterCount(AUTHORIZATION_OUTCOMES_METER, "denied_missing_permission"))
                .as("the method-security denial must be counted as a missing-permission outcome")
                .isEqualTo(deniedBefore + 1.0);

        // ---- no role change slipped through any of the rejected attempts ----
        assertThat(counterCount(ROLE_CHANGES_METER, "granted"))
                .as("no rejected attempt may increment the grant counter")
                .isEqualTo(grantedBefore);
        assertThat(counterCount(ROLE_CHANGES_METER, "revoked"))
                .as("no rejected attempt may increment the revoke counter")
                .isEqualTo(revokedBefore);
    }

    // ------------------------------------------------------------------
    // Helpers
    // ------------------------------------------------------------------

    /**
     * Seeds a directly-persisted ACTIVE user with an Argon2id credential and
     * the given roles so the flows under test run against real database state
     * without going through the registration endpoint.
     */
    private UUID seedActiveUser(String email, String rawPassword, String displayName,
                                String... roles) {
        UUID userId = UUID.randomUUID();
        Instant now = Instant.now();
        jdbcTemplate.update(
                "INSERT INTO auth_schema.users (id, email, display_name, status, tier, "
                        + "failed_login_attempts, locked_until, created_at, last_login_at, version) "
                        + "VALUES (?, ?, ?, 'ACTIVE', 'FREE', 0, NULL, ?, NULL, 0)",
                userId, email, displayName, Timestamp.from(now));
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

    /**
     * Authenticates through the real POST /api/auth/login flow and returns the
     * issued access token, so every subsequent call and every asserted claim
     * behaves exactly as it would for a real client.
     */
    private String loginAccessToken(String email, String password) throws Exception {
        HttpHeaders headers = new HttpHeaders();
        headers.setContentType(MediaType.APPLICATION_JSON);
        String payload = "{\"email\": \"" + email + "\", \"password\": \"" + password + "\"}";
        ResponseEntity<String> response = restTemplate.postForEntity(
                LOGIN_ENDPOINT, new HttpEntity<>(payload, headers), String.class);
        assertThat(response.getStatusCode())
                .as("the seeded account %s must authenticate successfully", email)
                .isEqualTo(HttpStatus.OK);
        JsonNode body = objectMapper.readTree(response.getBody());
        String accessToken = body.get("accessToken").asText();
        assertThat(accessToken).isNotBlank();
        return accessToken;
    }

    /** The roles claim of a compact access token. */
    private List<String> tokenRoles(String accessToken) throws Exception {
        return SignedJWT.parse(accessToken).getJWTClaimsSet().getStringListClaim("roles");
    }

    /** POST /api/v1/users/{userId}/roles with a bearer token and a role payload. */
    private ResponseEntity<String> postGrantWithBearer(String token, UUID targetUserId, String role) {
        HttpHeaders headers = new HttpHeaders();
        headers.setContentType(MediaType.APPLICATION_JSON);
        headers.setBearerAuth(token);
        String payload = "{\"role\": \"" + role + "\"}";
        return restTemplate.exchange(grantEndpoint(targetUserId), HttpMethod.POST,
                new HttpEntity<>(payload, headers), String.class);
    }

    /** DELETE /api/v1/users/{userId}/roles/{role} with a bearer token. */
    private ResponseEntity<String> deleteRevokeWithBearer(String token, UUID targetUserId, String role) {
        HttpHeaders headers = new HttpHeaders();
        headers.setBearerAuth(token);
        return restTemplate.exchange(revokeEndpoint(targetUserId, role), HttpMethod.DELETE,
                new HttpEntity<>(headers), String.class);
    }

    private String grantEndpoint(UUID userId) {
        return "/api/v1/users/" + userId + "/roles";
    }

    private String revokeEndpoint(UUID userId, String role) {
        return "/api/v1/users/" + userId + "/roles/" + role;
    }

    /**
     * Asserts a consistent RFC 7807 problem response with the expected status,
     * stable code, and the role-admin endpoint as its instance.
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
        assertThat(problem.get("status").asInt())
                .isEqualTo(expectedStatus.value());
        assertThat(problem.get("code").asText())
                .as("the problem must carry the stable %s code", expectedCode)
                .isEqualTo(expectedCode);
        assertThat(problem.get("instance").asText())
                .as("the problem instance must point at the rejected role-admin endpoint")
                .isEqualTo(expectedInstance);
        assertThat(problem.get("title").asText()).isNotBlank();
        assertThat(problem.get("detail").asText())
                .as("the problem detail must stay generic and non-empty")
                .isNotBlank();
    }

    /**
     * Asserts the structured audit trail carries an entry matching all the
     * expected fragments — in particular the acting principal and the target
     * user — proving the audit requirement of the role-change contract.
     */
    private void assertAuditEntry(String actionFragment, UUID actingPrincipal, UUID targetUser,
                                  String roleFragment, String outcomeFragment) {
        String acting = "actingPrincipal=" + actingPrincipal;
        String target = "targetUser=" + targetUser;
        boolean found = auditAppender.list.stream()
                .map(ILoggingEvent::getFormattedMessage)
                .anyMatch(message -> message != null
                        && message.contains(actionFragment)
                        && message.contains(acting)
                        && message.contains(target)
                        && message.contains(roleFragment)
                        && message.contains(outcomeFragment));
        assertThat(found)
                .as("a structured audit entry %s with %s, %s, %s and %s must have been emitted",
                        actionFragment, acting, target, roleFragment, outcomeFragment)
                .isTrue();
    }

    /** Number of {userId, role} rows currently held in auth_schema.user_roles. */
    private int roleAssignmentCount(UUID userId, String role) {
        Integer count = jdbcTemplate.queryForObject(
                "SELECT count(*) FROM auth_schema.user_roles WHERE user_id = ? AND role_name = ?",
                Integer.class, userId, role);
        return count == null ? 0 : count;
    }

    private double counterCount(String meterName, String outcome) {
        return meterRegistry.get(meterName).tag(OUTCOME_TAG, outcome).counter().count();
    }

    private JsonNode readTree(ResponseEntity<String> response) {
        try {
            return objectMapper.readTree(response.getBody());
        } catch (Exception ex) {
            throw new IllegalStateException("response body is not valid JSON: " + response.getBody(), ex);
        }
    }
}
