package com.platform.auth;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.platform.auth.token.application.IssueAccessToken;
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

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.sql.Timestamp;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * End-to-end integration test for the API-key lifecycle endpoints —
 * POST/GET/DELETE on {@code /api/v1/api-keys} — against real PostgreSQL and
 * Redis (Testcontainers).
 *
 * <p>Boots the complete application (web server, JPA, Flyway migrations,
 * security chain with database-resolved roles and permissions, Redis
 * revocation store) and verifies real observable behaviour over HTTP and in
 * the backing <code>auth_schema.api_keys</code> table:</p>
 * <ul>
 *   <li>creation — a caller holding {@code apikeys:write} receives 201 with
 *       the plaintext secret exactly once together with prefix and metadata,
 *       while the persisted row stores only the SHA-256 hash and the public
 *       prefix (the plaintext appears nowhere in the database), and the
 *       listing endpoint never returns the secret or the hash again;</li>
 *   <li>per-user cap — a caller already holding 10 active keys has an 11th
 *       creation rejected with the stable 409 API_KEY_LIMIT_REACHED problem
 *       with an actionable message; no 11th row is inserted and the oldest
 *       key is not evicted (a different user under the cap still
 *       succeeds);</li>
 *   <li>revocation — DELETE of the caller's own key returns 204 and persists
 *       REVOKED, a second DELETE is idempotent (also 204), and DELETE of
 *       another user's key returns the byte-identical generic 404
 *       API_KEY_NOT_FOUND problem as an unknown key (no ownership leak).</li>
 * </ul>
 */
@Testcontainers
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
class ApiKeyControllerIntegrationTest {

    private static final String API_KEYS_ENDPOINT = "/api/v1/api-keys";

    /**
     * The exact safe projection contract every listed API key must carry —
     * identity, prefix, label, status, and lifecycle timestamps, and nothing
     * else (never the secret or the key hash).
     */
    private static final Set<String> SAFE_LISTING_FIELDS = Set.of(
            "apiKeyId", "prefix", "label", "status", "createdAt", "expiresAt", "lastUsedAt");

    /** The exact contract of the 201 creation response (secret included once). */
    private static final Set<String> CREATED_RESPONSE_FIELDS = Set.of(
            "apiKeyId", "prefix", "secret", "label", "status", "createdAt", "expiresAt");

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
     * The application's own token-issuance pipeline — used to mint RS256
     * tokens signed with the active signing key exactly like a real login
     * would. Both callers hold the seeded USER role, which carries
     * {@code apikeys:read} and {@code apikeys:write}.
     */
    @Autowired
    private IssueAccessToken issueAccessToken;

    /**
     * Replaces the default JDK {@code HttpURLConnection} request factory with
     * the {@code java.net.http}-based one so problem responses on
     * body-carrying methods (POST) are handed back to the test unchanged.
     */
    @BeforeEach
    void useNonStreamingHttpClient() {
        restTemplate.getRestTemplate().setRequestFactory(new JdkClientHttpRequestFactory());
    }

    @Test
    void When_User_Creates_ApiKey_Then_Plaintext_Secret_Is_Returned_Once_And_Only_Hash_Is_Persisted() {
        String marker = "akcrt-" + UUID.randomUUID().toString().substring(0, 8);
        UUID callerId = seedUser("owner." + marker + "@example.com", "Key Owner",
                "0wner-Key-Secret!", "ACTIVE", "FREE", Instant.now(), "USER");
        String accessToken = issueAccessToken
                .issue(callerId.toString(), List.of("USER"), "FREE").value();

        // ---- POST with a valid JWT holding apikeys:write returns 201 ----
        Instant requestStartedAt = Instant.now();
        ResponseEntity<String> created =
                postWithBearer(API_KEYS_ENDPOINT, "{\"label\": \"my-ci-key\"}", accessToken);
        Instant responseReceivedAt = Instant.now();

        assertThat(created.getStatusCode())
                .as("a caller with apikeys:write must create an API key with 201")
                .isEqualTo(HttpStatus.CREATED);
        assertThat(created.getHeaders().getContentType()).isNotNull();
        assertThat(created.getHeaders().getContentType().isCompatibleWith(MediaType.APPLICATION_JSON))
                .as("the creation response must be JSON")
                .isTrue();

        JsonNode body = readTree(created);
        Set<String> bodyFields = new HashSet<>();
        body.fieldNames().forEachRemaining(bodyFields::add);
        assertThat(bodyFields)
                .as("the creation response must carry exactly the creation contract fields")
                .containsExactlyInAnyOrderElementsOf(CREATED_RESPONSE_FIELDS);

        String apiKeyId = body.get("apiKeyId").asText();
        String prefix = body.get("prefix").asText();
        String secret = body.get("secret").asText();

        // ---- the response carries the secret exactly once ----
        assertThat(countOccurrences(created.getBody(), secret))
                .as("the plaintext secret must appear exactly once in the response")
                .isEqualTo(1);

        // ---- prefix, secret shape, and metadata ----
        assertThat(prefix)
                .as("the prefix must follow the public ak_{env}_{8 chars} format")
                .matches("^ak_[a-z0-9]+_[A-Za-z0-9]{8}$");
        assertThat(secret)
                .as("the plaintext secret must start with the public prefix and carry a secret body")
                .startsWith(prefix)
                .matches("^ak_[a-z0-9]+_[A-Za-z0-9]{8}[A-Za-z0-9_-]+$");
        assertThat(UUID.fromString(apiKeyId))
                .as("the apiKeyId must be a valid UUID")
                .isNotNull();
        assertThat(body.get("label").asText()).isEqualTo("my-ci-key");
        assertThat(body.get("status").asText()).isEqualTo("ACTIVE");
        Instant createdAt = Instant.parse(body.get("createdAt").asText());
        Instant expiresAt = Instant.parse(body.get("expiresAt").asText());
        assertThat(createdAt)
                .as("createdAt must be recorded within the request window")
                .isAfter(requestStartedAt.minusSeconds(5))
                .isBefore(responseReceivedAt.plusSeconds(5));
        assertThat(expiresAt)
                .as("the key must expire strictly after its creation")
                .isAfter(createdAt);

        // ---- database: only the SHA-256 hash and the prefix are persisted ----
        String expectedHash = sha256Hex(secret);
        Map<String, Object> row = jdbcTemplate.queryForMap(
                "SELECT id, user_id, prefix, key_hash, status, label, created_at, expires_at, "
                        + "last_used_at FROM auth_schema.api_keys WHERE id = ?",
                UUID.fromString(apiKeyId));
        assertThat(row.get("key_hash"))
                .as("the api_keys row must store exactly the SHA-256 hex digest of the full secret")
                .isEqualTo(expectedHash);
        assertThat(String.valueOf(row.get("prefix")))
                .as("the api_keys row must store the public prefix")
                .isEqualTo(prefix);
        assertThat(String.valueOf(row.get("user_id")))
                .as("the api_keys row must belong to the creating caller")
                .isEqualTo(callerId.toString());
        assertThat(String.valueOf(row.get("status"))).isEqualTo("ACTIVE");
        assertThat(String.valueOf(row.get("label"))).isEqualTo("my-ci-key");
        assertThat(row.get("last_used_at"))
                .as("a freshly created key has never been used")
                .isNull();

        // ---- no plaintext anywhere in the database ----
        for (Map.Entry<String, Object> column : row.entrySet()) {
            assertThat(String.valueOf(column.getValue()))
                    .as("column %s of the persisted api_keys row must never contain the plaintext secret",
                            column.getKey())
                    .doesNotContain(secret);
        }
        Integer rowsCarryingPlaintext = jdbcTemplate.queryForObject(
                "SELECT COUNT(*) FROM auth_schema.api_keys "
                        + "WHERE prefix LIKE ? OR key_hash LIKE ? OR label LIKE ?",
                Integer.class, "%" + secret + "%", "%" + secret + "%", "%" + secret + "%");
        assertThat(rowsCarryingPlaintext)
                .as("the plaintext secret must not be persisted in any api_keys column")
                .isZero();

        // ---- secret-once semantics: the listing never returns the secret again ----
        ResponseEntity<String> listed = getWithBearer(API_KEYS_ENDPOINT, accessToken);
        assertThat(listed.getStatusCode())
                .as("a caller with apikeys:read must list their own keys with 200")
                .isEqualTo(HttpStatus.OK);
        assertThat(listed.getHeaders().getContentType()).isNotNull();
        assertThat(listed.getHeaders().getContentType().isCompatibleWith(MediaType.APPLICATION_JSON))
                .as("the listing response must be JSON")
                .isTrue();

        JsonNode page = readTree(listed);
        assertThat(page.get("page").asInt()).isZero();
        assertThat(page.get("totalElements").asLong())
                .as("the listing must show exactly the one key just created")
                .isEqualTo(1L);
        assertThat(page.get("content")).hasSize(1);

        JsonNode entry = page.get("content").get(0);
        Set<String> entryFields = new HashSet<>();
        entry.fieldNames().forEachRemaining(entryFields::add);
        assertThat(entryFields)
                .as("the listed key must carry exactly the safe projection fields")
                .containsExactlyInAnyOrderElementsOf(SAFE_LISTING_FIELDS);
        assertThat(entry.get("apiKeyId").asText()).isEqualTo(apiKeyId);
        assertThat(entry.get("prefix").asText()).isEqualTo(prefix);
        assertThat(entry.get("label").asText()).isEqualTo("my-ci-key");
        assertThat(entry.get("status").asText()).isEqualTo("ACTIVE");
        assertThat(listed.getBody())
                .as("the listing must never return the plaintext secret or the key hash")
                .doesNotContain(secret)
                .doesNotContain(expectedHash);
    }

    @Test
    void When_User_Creates_Eleventh_Active_ApiKey_Then_Request_Is_Rejected_With_ApiKeyLimitReached() {
        String marker = "akcap-" + UUID.randomUUID().toString().substring(0, 8);
        UUID cappedCallerId = seedUser("capped." + marker + "@example.com", "Capped Caller",
                "C4pped-Secret!", "ACTIVE", "FREE", Instant.now(), "USER");
        UUID otherCallerId = seedUser("other." + marker + "@example.com", "Other Caller",
                "0ther-Secret!", "ACTIVE", "FREE", Instant.now(), "USER");

        // microsecond-aligned so the seeded instants round-trip through the
        // timestamptz columns exactly (the JDBC driver rounds nanoseconds)
        Instant base = Instant.now().truncatedTo(ChronoUnit.MICROS);
        UUID oldestKeyId = seedActiveApiKey(cappedCallerId, "oldest key", base.minusSeconds(100));
        for (int i = 1; i < 10; i++) {
            seedActiveApiKey(cappedCallerId, "seed key " + i, base.minusSeconds(100 - 10 * i));
        }
        // a second user close to the cap: 9 active keys, still one slot left
        for (int i = 0; i < 9; i++) {
            seedActiveApiKey(otherCallerId, "other key " + i, base.minusSeconds(50 - 5 * i));
        }

        Integer activeBefore = jdbcTemplate.queryForObject(
                "SELECT COUNT(*) FROM auth_schema.api_keys WHERE user_id = ? AND status = 'ACTIVE'",
                Integer.class, cappedCallerId);
        assertThat(activeBefore)
                .as("the capped caller must start with exactly 10 active keys")
                .isEqualTo(10);

        String cappedAccessToken = issueAccessToken
                .issue(cappedCallerId.toString(), List.of("USER"), "FREE").value();

        // ---- the 11th active key is rejected with 409 API_KEY_LIMIT_REACHED ----
        ResponseEntity<String> overflow =
                postWithBearer(API_KEYS_ENDPOINT, "{\"label\": \"one key too many\"}", cappedAccessToken);
        assertProblem(overflow, HttpStatus.CONFLICT, "API_KEY_LIMIT_REACHED", API_KEYS_ENDPOINT);
        assertThat(readTree(overflow).get("detail").asText().toLowerCase(Locale.ROOT))
                .as("the rejection detail must be actionable and tell the caller to revoke a key first")
                .contains("revoke");

        // ---- no 11th row is inserted and the oldest key is not evicted ----
        Integer totalAfter = jdbcTemplate.queryForObject(
                "SELECT COUNT(*) FROM auth_schema.api_keys WHERE user_id = ?",
                Integer.class, cappedCallerId);
        assertThat(totalAfter)
                .as("the rejected creation must not insert an 11th row")
                .isEqualTo(10);

        Map<String, Object> oldestRow = jdbcTemplate.queryForMap(
                "SELECT status, created_at FROM auth_schema.api_keys WHERE id = ?", oldestKeyId);
        assertThat(oldestRow.get("status"))
                .as("the oldest key must never be silently evicted by the cap")
                .isEqualTo("ACTIVE");
        assertThat(((Timestamp) oldestRow.get("created_at")).toInstant())
                .as("the oldest key's createdAt must be untouched")
                .isEqualTo(base.minusSeconds(100));
        Integer stillActiveAfter = jdbcTemplate.queryForObject(
                "SELECT COUNT(*) FROM auth_schema.api_keys WHERE user_id = ? AND status = 'ACTIVE'",
                Integer.class, cappedCallerId);
        assertThat(stillActiveAfter)
                .as("all 10 pre-existing keys must remain active after the rejection")
                .isEqualTo(10);

        // ---- the cap is per-user: the second user with 9 keys still succeeds ----
        String otherAccessToken = issueAccessToken
                .issue(otherCallerId.toString(), List.of("USER"), "FREE").value();
        ResponseEntity<String> otherCreated =
                postWithBearer(API_KEYS_ENDPOINT, "{\"label\": \"still allowed\"}", otherAccessToken);
        assertThat(otherCreated.getStatusCode())
                .as("a caller under the cap must still be able to create a key")
                .isEqualTo(HttpStatus.CREATED);
        Integer otherTotal = jdbcTemplate.queryForObject(
                "SELECT COUNT(*) FROM auth_schema.api_keys WHERE user_id = ?",
                Integer.class, otherCallerId);
        assertThat(otherTotal)
                .as("the second user's creation must be persisted (10th key)")
                .isEqualTo(10);
    }

    @Test
    void When_User_Revokes_Own_ApiKey_Twice_Then_Both_Calls_Return_204_And_Other_Users_Key_Returns_404() {
        String marker = "akrev-" + UUID.randomUUID().toString().substring(0, 8);
        UUID ownerId = seedUser("owner." + marker + "@example.com", "Revoking Owner",
                "Revoke-Secret-1!", "ACTIVE", "FREE", Instant.now(), "USER");
        UUID strangerId = seedUser("stranger." + marker + "@example.com", "Stranger Caller",
                "Stranger-Secret!", "ACTIVE", "FREE", Instant.now(), "USER");

        String ownerToken = issueAccessToken
                .issue(ownerId.toString(), List.of("USER"), "FREE").value();
        String strangerToken = issueAccessToken
                .issue(strangerId.toString(), List.of("USER"), "FREE").value();

        // ---- the owner creates a real key through the endpoint under test ----
        ResponseEntity<String> created =
                postWithBearer(API_KEYS_ENDPOINT, "{\"label\": \"to-revoke\"}", ownerToken);
        assertThat(created.getStatusCode()).isEqualTo(HttpStatus.CREATED);
        String apiKeyId = readTree(created).get("apiKeyId").asText();
        String endpoint = API_KEYS_ENDPOINT + "/" + apiKeyId;

        // ---- DELETE of the caller's own key returns 204 and persists REVOKED ----
        ResponseEntity<String> firstDelete = deleteWithBearer(endpoint, ownerToken);
        assertThat(firstDelete.getStatusCode())
                .as("revoking the caller's own key must return 204")
                .isEqualTo(HttpStatus.NO_CONTENT);
        assertThat(firstDelete.getBody()).isNullOrEmpty();

        assertThat(jdbcTemplate.queryForObject(
                "SELECT status FROM auth_schema.api_keys WHERE id = ?",
                String.class, UUID.fromString(apiKeyId)))
                .as("the revocation must persist the terminal REVOKED status")
                .isEqualTo("REVOKED");

        // ---- a second DELETE of the same key is idempotent: also 204 ----
        ResponseEntity<String> secondDelete = deleteWithBearer(endpoint, ownerToken);
        assertThat(secondDelete.getStatusCode())
                .as("revoking an already-revoked key must stay idempotent and return 204")
                .isEqualTo(HttpStatus.NO_CONTENT);
        assertThat(jdbcTemplate.queryForObject(
                "SELECT status FROM auth_schema.api_keys WHERE id = ?",
                String.class, UUID.fromString(apiKeyId)))
                .as("the terminal state must never reverse")
                .isEqualTo("REVOKED");

        // ---- DELETE of another user's key returns the generic 404 ----
        ResponseEntity<String> strangerDelete = deleteWithBearer(endpoint, strangerToken);
        assertProblem(strangerDelete, HttpStatus.NOT_FOUND, "API_KEY_NOT_FOUND", endpoint);
        assertThat(strangerDelete.getBody())
                .as("the 404 for a non-owned key must never disclose the real owner")
                .doesNotContain(ownerId.toString());

        // ---- the same generic 404 body as an unknown key (no ownership leak) ----
        String unknownEndpoint = API_KEYS_ENDPOINT + "/" + UUID.randomUUID();
        ResponseEntity<String> unknownDelete = deleteWithBearer(unknownEndpoint, strangerToken);
        assertProblem(unknownDelete, HttpStatus.NOT_FOUND, "API_KEY_NOT_FOUND", unknownEndpoint);

        JsonNode notOwnedProblem = readTree(strangerDelete);
        JsonNode unknownProblem = readTree(unknownDelete);
        assertThat(notOwnedProblem.get("type").asText())
                .as("the problem type must be identical for a non-owned and an unknown key")
                .isEqualTo(unknownProblem.get("type").asText());
        assertThat(notOwnedProblem.get("title").asText())
                .as("the problem title must be identical for a non-owned and an unknown key")
                .isEqualTo(unknownProblem.get("title").asText());
        assertThat(notOwnedProblem.get("status").asInt())
                .as("the problem status must be identical for a non-owned and an unknown key")
                .isEqualTo(unknownProblem.get("status").asInt());
        assertThat(notOwnedProblem.get("detail").asText())
                .as("the problem detail must be identical for a non-owned and an unknown key")
                .isEqualTo(unknownProblem.get("detail").asText());
        assertThat(notOwnedProblem.get("code").asText())
                .as("the problem code must be identical for a non-owned and an unknown key")
                .isEqualTo(unknownProblem.get("code").asText());

        // ---- the failed foreign attempts left the row untouched ----
        assertThat(jdbcTemplate.queryForObject(
                "SELECT status FROM auth_schema.api_keys WHERE id = ?",
                String.class, UUID.fromString(apiKeyId)))
                .as("a stranger's DELETE must never mutate the owner's key")
                .isEqualTo("REVOKED");
    }

    // ------------------------------------------------------------------
    // Seeding helpers (directly persisted rows, real database state)
    // ------------------------------------------------------------------

    /**
     * Seeds a directly-persisted user with an Argon2id credential and the
     * given roles so the flows under test run against real database state
     * without going through the registration endpoint.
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

    /**
     * Seeds an ACTIVE API key row directly in the database for the per-user
     * cap scenario; the prefix mirrors the public ak_{env}_{8 chars} shape
     * with a globally unique random suffix (the unique index on prefix spans
     * ALL users) and the expiry is in the future so the row counts as active.
     */
    private UUID seedActiveApiKey(UUID ownerId, String label, Instant createdAt) {
        UUID keyId = UUID.randomUUID();
        String prefix = "ak_live_"
                + UUID.randomUUID().toString().replace("-", "").substring(0, 8);
        jdbcTemplate.update(
                "INSERT INTO auth_schema.api_keys (id, user_id, label, prefix, key_hash, status, "
                        + "created_at, expires_at) VALUES (?, ?, ?, ?, ?, 'ACTIVE', ?, ?)",
                keyId, ownerId, label, prefix, "0123456789abcdef".repeat(4),
                Timestamp.from(createdAt), Timestamp.from(Instant.now().plusSeconds(3600)));
        return keyId;
    }

    // ------------------------------------------------------------------
    // HTTP helpers
    // ------------------------------------------------------------------

    /**
     * POST with an authenticated bearer token and a JSON payload.
     */
    private ResponseEntity<String> postWithBearer(String path, String jsonPayload, String token) {
        HttpHeaders headers = new HttpHeaders();
        headers.setContentType(MediaType.APPLICATION_JSON);
        headers.setBearerAuth(token);
        return restTemplate.exchange(path, HttpMethod.POST,
                new HttpEntity<>(jsonPayload, headers), String.class);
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
     * DELETE with an authenticated bearer token.
     */
    private ResponseEntity<String> deleteWithBearer(String path, String token) {
        HttpHeaders headers = new HttpHeaders();
        headers.setBearerAuth(token);
        return restTemplate.exchange(path, HttpMethod.DELETE, new HttpEntity<>(headers), String.class);
    }

    // ------------------------------------------------------------------
    // Assertion helpers
    // ------------------------------------------------------------------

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

    private JsonNode readTree(ResponseEntity<String> response) {
        try {
            return objectMapper.readTree(response.getBody());
        } catch (Exception ex) {
            throw new IllegalStateException("response body is not valid JSON: " + response.getBody(), ex);
        }
    }

    /**
     * Counts the non-overlapping occurrences of a literal substring.
     */
    private static int countOccurrences(String haystack, String needle) {
        if (haystack == null || needle == null || needle.isEmpty()) {
            return 0;
        }
        int count = 0;
        int index = 0;
        while ((index = haystack.indexOf(needle, index)) != -1) {
            count++;
            index += needle.length();
        }
        return count;
    }

    /**
     * Computes the lowercase hex SHA-256 digest of the given value, matching
     * the hashing scheme the application applies to API key secrets.
     */
    private static String sha256Hex(String value) {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            byte[] hash = digest.digest(value.getBytes(StandardCharsets.UTF_8));
            StringBuilder sb = new StringBuilder(hash.length * 2);
            for (byte b : hash) {
                sb.append(Character.forDigit((b >> 4) & 0xF, 16));
                sb.append(Character.forDigit(b & 0xF, 16));
            }
            return sb.toString();
        } catch (NoSuchAlgorithmException ex) {
            throw new IllegalStateException("SHA-256 algorithm not available", ex);
        }
    }
}
