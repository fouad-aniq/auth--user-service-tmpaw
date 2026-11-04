package com.platform.auth;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.client.TestRestTemplate;
import org.springframework.dao.DuplicateKeyException;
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

import java.sql.Timestamp;
import java.time.Instant;
import java.time.ZonedDateTime;
import java.time.format.DateTimeFormatter;
import java.util.HashSet;
import java.util.Set;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatCode;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * End-to-end integration test for POST /api/v1/auth/register against real
 * PostgreSQL (Testcontainers) — the full registration journey.
 *
 * <p>Boots the complete application (web server, JPA, Flyway migrations,
 * security chain) and verifies real observable behaviour over HTTP and in the
 * database: request validation at the boundary, email normalization, Argon2id
 * password hashing, atomic persistence of User + Credential, default
 * role/tier/status assignment, and non-enumerating duplicate handling backed
 * by the database unique index on the normalized email.</p>
 *
 * <p>API-versioning migration coverage: the registration workflow is served
 * at the canonical versioned path /api/v1/auth/register with the SAME
 * RegisterUserResponse schema and 201 status as before the migration, while
 * the legacy unversioned path /api/auth/register no longer serves the
 * workflow directly — it either answers 404 (aliases removed) or the chosen
 * deprecation response (308 Permanent Redirect whose Location points at the
 * canonical path, carrying the Deprecation, Sunset, and
 * Link rel=successor-version signal headers per RFC 8594).</p>
 */
@Testcontainers
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
class RegistrationControllerIntegrationTest {

    private static final String REGISTER_ENDPOINT = "/api/v1/auth/register";
    private static final String LEGACY_REGISTER_ENDPOINT = "/api/auth/register";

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
     * the {@code java.net.http}-based one. The modern client never follows
     * redirects by default, so the legacy path's 308 Permanent Redirect is
     * handed back to the test unchanged (its Location and deprecation headers
     * stay observable); it also avoids the streaming-mode quirk of the legacy
     * connection that refuses to deliver non-2xx responses to body-carrying
     * POSTs.
     */
    @BeforeEach
    void useNonStreamingNonRedirectingHttpClient() {
        restTemplate.getRestTemplate().setRequestFactory(new JdkClientHttpRequestFactory());
    }

    @Test
    void When_New_User_Registers_Then_Account_And_Credential_Are_Persisted_With_Defaults() throws Exception {
        String submittedEmail = "New.Tester@Example.COM";
        String displayName = "Grace Hopper";
        String rawPassword = "NavY-2026-C0re";

        ResponseEntity<String> response = register(submittedEmail, displayName, rawPassword);

        // ---- HTTP contract: 201 with the safe account representation ----
        assertThat(response.getStatusCode()).isEqualTo(HttpStatus.CREATED);
        assertThat(response.getHeaders().getContentType()).isNotNull();
        assertThat(response.getHeaders().getContentType().isCompatibleWith(MediaType.APPLICATION_JSON))
                .as("the success response must be JSON")
                .isTrue();

        JsonNode body = objectMapper.readTree(response.getBody());

        UUID userId = UUID.fromString(body.get("userId").asText());
        assertThat(body.get("email").asText())
                .as("the response email must be the normalized (lowercase) address")
                .isEqualTo("new.tester@example.com");
        assertThat(body.get("displayName").asText()).isEqualTo(displayName);
        assertThat(body.get("status").asText()).isEqualTo("PENDING_VERIFICATION");
        assertThat(body.get("tier").asText()).isEqualTo("FREE");

        JsonNode roles = body.get("roles");
        assertThat(roles).isNotNull();
        assertThat(roles.isArray()).isTrue();
        Set<String> roleNames = new HashSet<>();
        for (JsonNode role : roles) {
            roleNames.add(role.asText());
        }
        assertThat(roleNames)
                .as("a newly registered user must be granted exactly the default USER role")
                .containsExactly("USER");

        Instant createdAt = Instant.parse(body.get("createdAt").asText());
        Instant now = Instant.now();
        assertThat(createdAt)
                .as("createdAt must be stamped at registration time (UTC)")
                .isAfter(now.minusSeconds(300))
                .isBefore(now.plusSeconds(300));

        // ---- no secrets leak in the response ----
        Set<String> fieldNames = new HashSet<>();
        body.fieldNames().forEachRemaining(fieldNames::add);
        assertThat(fieldNames)
                .as("the response body must carry exactly the safe fields — no password, hash or secret")
                .containsExactlyInAnyOrder("userId", "email", "displayName", "status", "tier",
                        "roles", "createdAt");
        assertThat(response.getBody()).doesNotContain(rawPassword);
        assertThat(response.getBody().toLowerCase()).doesNotContain("passwordhash").doesNotContain("password_hash");

        // ---- users row persisted in auth_schema with defaults and normalized email ----
        var usersRow = jdbcTemplate.queryForMap(
                "SELECT email, display_name, status, tier, created_at FROM auth_schema.users WHERE id = ?",
                userId);
        assertThat(usersRow.get("email"))
                .as("the stored email must be normalized to lowercase")
                .isEqualTo("new.tester@example.com");
        assertThat(usersRow.get("display_name")).isEqualTo(displayName);
        assertThat(usersRow.get("status")).isEqualTo("PENDING_VERIFICATION");
        assertThat(usersRow.get("tier")).isEqualTo("FREE");
        assertThat(usersRow.get("created_at")).isNotNull();

        // ---- default USER role persisted on the join table ----
        String storedRole = jdbcTemplate.queryForObject(
                "SELECT role_name FROM auth_schema.user_roles WHERE user_id = ?",
                String.class, userId);
        assertThat(storedRole).isEqualTo("USER");

        // ---- credentials row persisted atomically with an Argon2id hash ----
        var credentialRow = jdbcTemplate.queryForMap(
                "SELECT password_hash, algorithm, updated_at FROM auth_schema.credentials WHERE user_id = ?",
                userId);
        String storedHash = (String) credentialRow.get("password_hash");
        assertThat(credentialRow.get("algorithm")).isEqualTo("ARGON2ID");
        assertThat(credentialRow.get("updated_at")).isNotNull();
        assertThat(storedHash)
                .as("the stored value must be a DelegatingPasswordEncoder-encoded Argon2id hash")
                .startsWith("{argon2id}")
                .contains("argon2id$v=")
                .isNotEqualTo(rawPassword)
                .doesNotContain(rawPassword);
        assertThat(passwordEncoder.matches(rawPassword, storedHash))
                .as("the stored Argon2id hash must verify the submitted password")
                .isTrue();
        assertThat(passwordEncoder.matches("wrong-password-123", storedHash))
                .as("the stored Argon2id hash must not verify a different password")
                .isFalse();
    }

    @Test
    void When_Duplicate_Email_With_Different_Case_Is_Registered_Then_409_Is_Returned_Without_Confirming_Existence()
            throws Exception {
        String firstEmail = "User@Example.com";
        String secondEmail = "user@example.com";

        ResponseEntity<String> first = register(firstEmail, "First User", "C0nta1ner-Mint!");
        assertThat(first.getStatusCode())
                .as("the first registration with mixed-case email must succeed")
                .isEqualTo(HttpStatus.CREATED);

        ResponseEntity<String> second = register(secondEmail, "Second User", "D3coy-R3sponse!");

        // ---- HTTP contract: 409 problem+json with the stable error code ----
        assertThat(second.getStatusCode()).isEqualTo(HttpStatus.CONFLICT);
        assertThat(second.getHeaders().getContentType()).isNotNull();
        assertThat(second.getHeaders().getContentType().isCompatibleWith(MediaType.APPLICATION_PROBLEM_JSON))
                .as("the duplicate response must be an RFC 7807 application/problem+json body")
                .isTrue();

        JsonNode problem = objectMapper.readTree(second.getBody());
        assertThat(problem.get("code").asText())
                .as("the problem body must carry the stable machine-readable code")
                .isEqualTo("EMAIL_ALREADY_REGISTERED");
        assertThat(problem.get("status").asInt()).isEqualTo(409);
        assertThat(problem.get("instance").asText()).isEqualTo(REGISTER_ENDPOINT);

        // ---- non-enumerating: the response must not confirm account existence ----
        assertThat(problem.get("detail").asText()).isNotBlank();
        assertThat(problem.get("detail").asText().toLowerCase())
                .doesNotContain("exists")
                .doesNotContain("user@example.com");
        assertThat(second.getBody().toLowerCase())
                .as("the response must not echo the submitted address in any form")
                .doesNotContain("user@example.com")
                .doesNotContain("d3coy")
                .doesNotContain("c0nta1ner");

        // ---- exactly one users row exists for the normalized address ----
        Integer userCount = jdbcTemplate.queryForObject(
                "SELECT COUNT(*) FROM auth_schema.users WHERE LOWER(email) = ?",
                Integer.class, "user@example.com");
        assertThat(userCount)
                .as("the rejected duplicate must leave exactly one persisted user")
                .isEqualTo(1);
        String storedEmail = jdbcTemplate.queryForObject(
                "SELECT email FROM auth_schema.users WHERE LOWER(email) = ?",
                String.class, "user@example.com");
        assertThat(storedEmail).isEqualTo("user@example.com");

        Integer credentialCount = jdbcTemplate.queryForObject(
                "SELECT COUNT(*) FROM auth_schema.credentials WHERE user_id IN "
                        + "(SELECT id FROM auth_schema.users WHERE LOWER(email) = ?)",
                Integer.class, "user@example.com");
        assertThat(credentialCount).isEqualTo(1);

        // ---- the DB unique index on the normalized email is the enforcement point ----
        Integer indexCount = jdbcTemplate.queryForObject(
                "SELECT COUNT(*) FROM pg_indexes WHERE schemaname = 'auth_schema' "
                        + "AND tablename = 'users' AND indexname = 'uq_users_email_normalized'",
                Integer.class);
        assertThat(indexCount)
                .as("uniqueness of the normalized email must be enforced by the database index")
                .isEqualTo(1);

        // Behavioural proof: a raw insert with different casing collides with the index.
        assertThatThrownBy(() -> jdbcTemplate.update(
                "INSERT INTO auth_schema.users (id, email, display_name, status, tier, created_at) "
                        + "VALUES (?, ?, ?, ?, ?, ?)",
                UUID.randomUUID(), "USER@EXAMPLE.COM", "Raw Case Probe",
                "PENDING_VERIFICATION", "FREE", Timestamp.from(Instant.now())))
                .as("inserting another row for the same normalized email must be rejected by the index")
                .isInstanceOf(DuplicateKeyException.class)
                .hasMessageContaining("uq_users_email_normalized");
    }

    @Test
    void When_User_Registers_On_V1_Path_Then_201_Is_Returned_With_Same_Schema() throws Exception {
        String submittedEmail = "V1.Schema@Example.COM";
        String displayName = "Version One Tester";
        String rawPassword = "M1gration-Pact-2026";

        ResponseEntity<String> response = register(REGISTER_ENDPOINT, submittedEmail, displayName, rawPassword);

        // ---- the versioned path serves registration with the unchanged status code ----
        assertThat(response.getStatusCode())
                .as("POST %s must still answer 201 Created after the path migration", REGISTER_ENDPOINT)
                .isEqualTo(HttpStatus.CREATED);
        assertThat(response.getHeaders().getContentType()).isNotNull();
        assertThat(response.getHeaders().getContentType().isCompatibleWith(MediaType.APPLICATION_JSON))
                .as("the success response must be JSON")
                .isTrue();

        JsonNode body = objectMapper.readTree(response.getBody());

        // ---- the RegisterUserResponse schema is byte-for-byte the same contract ----
        Set<String> fieldNames = new HashSet<>();
        body.fieldNames().forEachRemaining(fieldNames::add);
        assertThat(fieldNames)
                .as("the response schema must be exactly the pre-migration RegisterUserResponse fields")
                .containsExactlyInAnyOrder("userId", "email", "displayName", "status", "tier",
                        "roles", "createdAt");

        UUID userId = UUID.fromString(body.get("userId").asText());
        assertThat(body.get("email").asText())
                .as("the response email must be the normalized (lowercase) address")
                .isEqualTo("v1.schema@example.com");
        assertThat(body.get("displayName").asText()).isEqualTo(displayName);
        assertThat(body.get("status").asText()).isEqualTo("PENDING_VERIFICATION");
        assertThat(body.get("tier").asText()).isEqualTo("FREE");

        JsonNode roles = body.get("roles");
        assertThat(roles).isNotNull();
        assertThat(roles.isArray()).isTrue();
        Set<String> roleNames = new HashSet<>();
        for (JsonNode role : roles) {
            roleNames.add(role.asText());
        }
        assertThat(roleNames)
                .as("the roles field must carry exactly the default USER role")
                .containsExactly("USER");

        Instant createdAt = Instant.parse(body.get("createdAt").asText());
        Instant now = Instant.now();
        assertThat(createdAt)
                .as("createdAt must be a parseable ISO-8601 instant stamped at registration time")
                .isAfter(now.minusSeconds(300))
                .isBefore(now.plusSeconds(300));

        assertThat(response.getBody()).doesNotContain(rawPassword);
        assertThat(response.getBody().toLowerCase())
                .doesNotContain("passwordhash")
                .doesNotContain("password_hash");

        // ---- the migration moved the endpoint, not the behaviour: the same rows land ----
        Integer userCount = jdbcTemplate.queryForObject(
                "SELECT COUNT(*) FROM auth_schema.users WHERE id = ? AND LOWER(email) = ?",
                Integer.class, userId, "v1.schema@example.com");
        assertThat(userCount)
                .as("the registration served on the v1 path must persist exactly one users row")
                .isEqualTo(1);

        Integer credentialCount = jdbcTemplate.queryForObject(
                "SELECT COUNT(*) FROM auth_schema.credentials WHERE user_id = ?",
                Integer.class, userId);
        assertThat(credentialCount)
                .as("the registration served on the v1 path must persist the credential row atomically")
                .isEqualTo(1);

        String storedRole = jdbcTemplate.queryForObject(
                "SELECT role_name FROM auth_schema.user_roles WHERE user_id = ?",
                String.class, userId);
        assertThat(storedRole)
                .as("the default USER role must be granted exactly as before the migration")
                .isEqualTo("USER");
    }

    @Test
    void When_User_Registers_On_Legacy_Path_Then_404_Or_Deprecation_Response_Is_Returned() throws Exception {
        String submittedEmail = "Legacy.Call@Example.com";
        String displayName = "Legacy Path Caller";
        String rawPassword = "Deprec4ted-R0ute!";

        ResponseEntity<String> response =
                register(LEGACY_REGISTER_ENDPOINT, submittedEmail, displayName, rawPassword);

        // ---- the legacy path no longer serves the registration workflow directly ----
        assertThat(response.getStatusCode())
                .as("POST %s must no longer serve registration: either 404 (aliases removed) "
                        + "or the 308 deprecation redirect", LEGACY_REGISTER_ENDPOINT)
                .isIn(HttpStatus.NOT_FOUND, HttpStatus.PERMANENT_REDIRECT);

        if (response.getStatusCode() == HttpStatus.PERMANENT_REDIRECT) {
            // ---- chosen strategy: permanent redirect to the canonical v1 path ----
            assertThat(response.getHeaders().getFirst(HttpHeaders.LOCATION))
                    .as("the redirect Location must point at the canonical versioned endpoint")
                    .isEqualTo(REGISTER_ENDPOINT);

            assertThat(response.getHeaders().getFirst("Deprecation"))
                    .as("the redirect must announce deprecation via the Deprecation header")
                    .isEqualTo("true");

            String sunset = response.getHeaders().getFirst("Sunset");
            assertThat(sunset)
                    .as("the redirect must announce the removal date via the Sunset header")
                    .isNotBlank();
            assertThatCode(() -> ZonedDateTime.parse(sunset, DateTimeFormatter.RFC_1123_DATE_TIME))
                    .as("the Sunset header must be an RFC 8594 IMF-fixdate HTTP date")
                    .doesNotThrowAnyException();

            assertThat(response.getHeaders().getFirst(HttpHeaders.LINK))
                    .as("the redirect must link to the successor version per RFC 8594")
                    .contains("<" + REGISTER_ENDPOINT + ">")
                    .contains("rel=\"successor-version\"");
        }

        // ---- no account representation may be served from the legacy path ----
        String body = response.getBody();
        assertThat(body == null || body.isBlank())
                .as("the legacy path must not answer with the RegisterUserResponse body")
                .isTrue();

        // ---- and the registration workflow must not have run: no rows persisted ----
        Integer userCount = jdbcTemplate.queryForObject(
                "SELECT COUNT(*) FROM auth_schema.users WHERE LOWER(email) = ?",
                Integer.class, "legacy.call@example.com");
        assertThat(userCount)
                .as("the legacy path must not persist a user for the submitted payload")
                .isZero();

        Integer credentialCount = jdbcTemplate.queryForObject(
                "SELECT COUNT(*) FROM auth_schema.credentials WHERE user_id IN "
                        + "(SELECT id FROM auth_schema.users WHERE LOWER(email) = ?)",
                Integer.class, "legacy.call@example.com");
        assertThat(credentialCount)
                .as("the legacy path must not persist a credential for the submitted payload")
                .isZero();
    }

    private ResponseEntity<String> register(String email, String displayName, String password) {
        return register(REGISTER_ENDPOINT, email, displayName, password);
    }

    private ResponseEntity<String> register(String endpoint, String email, String displayName, String password) {
        HttpHeaders headers = new HttpHeaders();
        headers.setContentType(MediaType.APPLICATION_JSON);
        String payload = "{\"email\": \"" + email + "\", \"displayName\": \"" + displayName
                + "\", \"password\": \"" + password + "\"}";
        return restTemplate.postForEntity(endpoint, new HttpEntity<>(payload, headers), String.class);
    }
}
