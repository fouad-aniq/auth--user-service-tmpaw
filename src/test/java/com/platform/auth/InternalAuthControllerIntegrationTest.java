package com.platform.auth;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.nimbusds.jwt.SignedJWT;
import com.platform.auth.common.security.InternalServiceIdentityFilter;
import com.platform.auth.common.web.ApiVersionFilter;
import com.platform.auth.token.application.IssueAccessToken;
import com.platform.auth.token.domain.AccessToken;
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
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.testcontainers.containers.GenericContainer;
import org.testcontainers.containers.PostgreSQLContainer;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;

import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.within;

/**
 * Integration test for the internal verification endpoint
 * {@code GET /internal/auth/validate} against real PostgreSQL and Redis
 * (Testcontainers) — boots the complete application (web server, JPA, Flyway,
 * full security chain) and exercises the internal surface over plain HTTP.
 *
 * <p>Covers the internal service-identity gate (the {@code X-Internal-Key}
 * header validated against the Vault-resolved secret, which falls back to the
 * documented development key when Vault is disabled as in tests), the
 * {@code X-API-Version} check, and the successful validation contract
 * returning exactly {@code {userId, roles, tier, expiresAt}} — never the raw
 * token, key material, or PII beyond sub.</p>
 *
 * <p>Rejections are proven to happen <em>before any token processing</em>:
 * the requests carry a deliberately unparseable bearer token, so if any token
 * parsing occurred the response would carry {@code INVALID_TOKEN} and the
 * {@code auth.jwt.validation} outcome counters would move — both are
 * asserted not to happen, while the {@code auth.internal.caller{outcome=rejected}}
 * counter proves the service-identity filter produced the 401.</p>
 */
@Testcontainers
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
class InternalAuthControllerIntegrationTest {

    private static final String INTERNAL_VALIDATE_ENDPOINT = "/internal/auth/validate";

    /**
     * Vault is disabled in tests, so the internal service-identity filter falls
     * back to the documented development key and accepts it as a valid service
     * credential.
     */
    private static final String DEV_INTERNAL_KEY = "dev-internal-key";

    /**
     * The supported internal API version per {@code auth.internal.supported-api-versions}
     * (application.yml default: v1).
     */
    private static final String SUPPORTED_API_VERSION = "v1";

    /**
     * A bearer token that can never be parsed as a JWS — if the service ever
     * attempted token processing on a rejected internal call it would fail
     * with 401 INVALID_TOKEN and increment the invalid_signature counter.
     */
    private static final String UNPARSEABLE_TOKEN = "this-is-not-a-jwt-token";

    private static final String JWT_VALIDATION_METER = "auth.jwt.validation";
    private static final String INTERNAL_CALLER_METER = "auth.internal.caller";
    private static final String OUTCOME_TAG = "outcome";
    private static final List<String> JWT_VALIDATION_OUTCOMES =
            List.of("success", "missing_token", "invalid_signature", "expired");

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

    /**
     * The application's own token-issuance pipeline — used to mint an RS256
     * token signed with the active signing key (so its kid is present in the
     * JWKS cache) exactly like a real login would.
     */
    @Autowired
    private IssueAccessToken issueAccessToken;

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
    void When_Internal_Call_Has_Valid_Key_And_Supported_Version_Then_Validate_Returns_Principal_Contract()
            throws Exception {
        String userId = UUID.randomUUID().toString();
        AccessToken accessToken = issueAccessToken.issue(userId, List.of("USER"), "PRO");
        String compactToken = accessToken.value();

        Map<String, Double> jwtValidationBefore = snapshotJwtValidationOutcomes();

        HttpHeaders headers = new HttpHeaders();
        headers.set(InternalServiceIdentityFilter.INTERNAL_KEY_HEADER, DEV_INTERNAL_KEY);
        headers.set(ApiVersionFilter.API_VERSION_HEADER, SUPPORTED_API_VERSION);
        headers.setBearerAuth(compactToken);

        ResponseEntity<String> response = restTemplate.exchange(
                INTERNAL_VALIDATE_ENDPOINT, HttpMethod.GET, new HttpEntity<>(headers), String.class);

        // ---- HTTP contract: 200 OK with the compact principal JSON ----
        assertThat(response.getStatusCode())
                .as("a valid internal credential, supported version and valid token must be accepted")
                .isEqualTo(HttpStatus.OK);
        assertThat(response.getHeaders().getContentType()).isNotNull();
        assertThat(response.getHeaders().getContentType().isCompatibleWith(MediaType.APPLICATION_JSON))
                .as("the validation response must be JSON")
                .isTrue();

        JsonNode body = readJson(response);

        // ---- the compact contract carries exactly {userId, roles, tier, expiresAt} ----
        List<String> fieldNames = new ArrayList<>();
        body.fieldNames().forEachRemaining(fieldNames::add);
        assertThat(fieldNames)
                .as("the validate response must carry exactly the compact principal contract fields")
                .containsExactlyInAnyOrder("userId", "roles", "tier", "expiresAt");

        assertThat(body.get("userId").asText())
                .as("userId must be the verified sub claim")
                .isEqualTo(userId);

        assertThat(body.get("roles").isArray()).isTrue();
        List<String> roles = new ArrayList<>();
        body.get("roles").forEach(role -> roles.add(role.asText()));
        assertThat(roles)
                .as("roles must be the verified roles claim")
                .containsExactly("USER");

        assertThat(body.get("tier").asText())
                .as("tier must be the verified tier claim")
                .isEqualTo("PRO");

        Instant expiresAt = Instant.parse(body.get("expiresAt").asText());
        assertThat(body.get("expiresAt").asText())
                .as("expiresAt must be an ISO-8601 instant")
                .isNotBlank();
        assertThat(expiresAt)
                .as("expiresAt must be the token's verified exp claim")
                .isEqualTo(jwtExpiration(compactToken));
        assertThat(expiresAt)
                .as("expiresAt must match the issued token's expiry")
                .isCloseTo(accessToken.expiresAt(), within(5, ChronoUnit.SECONDS));
        assertThat(expiresAt)
                .as("an unexpired token's expiresAt must lie in the future")
                .isAfter(Instant.now());

        // ---- the validation really ran: the success outcome counter moved ----
        Map<String, Double> jwtValidationAfter = snapshotJwtValidationOutcomes();
        assertThat(jwtValidationAfter.get("success"))
                .as("the internal validate use case must have recorded a successful local RS256 validation "
                        + "for this very request")
                .isEqualTo(jwtValidationBefore.get("success") + 1.0);
        assertThat(jwtValidationAfter.get("invalid_signature"))
                .as("no failed validation outcome may be recorded for an accepted request")
                .isEqualTo(jwtValidationBefore.get("invalid_signature"));

        // ---- no raw token, key material, or PII beyond sub is present ----
        String responseBody = response.getBody();
        assertThat(responseBody).isNotNull();
        assertThat(responseBody)
                .as("the raw compact token must never appear in the response")
                .doesNotContain(compactToken);
        for (String segment : compactToken.split("\\.")) {
            assertThat(responseBody)
                    .as("no segment of the token (header, claims, signature) may appear in the response")
                    .doesNotContain(segment);
        }
        assertThat(responseBody)
                .as("the internal service key must never appear in the response")
                .doesNotContain(DEV_INTERNAL_KEY);
        assertThat(fieldNames)
                .as("no PII beyond sub may be exposed — no email or display name")
                .doesNotContain("email", "displayName", "username", "password");
    }

    @Test
    void When_Internal_Call_Missing_Key_Or_Unsupported_Version_Then_Rejected_Before_Token_Processing() {
        Map<String, Double> jwtValidationBefore = snapshotJwtValidationOutcomes();
        double internalCallerRejectedBefore = internalCallerRejectedCount();

        // ---- (a) no X-Internal-Key and no mTLS identity: a plain HTTP request ----
        // carries no client certificate, so the only accepted credential (the key)
        // is absent. The bearer token is deliberately unparseable: any token
        // processing would answer 401 INVALID_TOKEN instead.
        HttpHeaders noKeyHeaders = new HttpHeaders();
        noKeyHeaders.set(ApiVersionFilter.API_VERSION_HEADER, SUPPORTED_API_VERSION);
        noKeyHeaders.setBearerAuth(UNPARSEABLE_TOKEN);

        ResponseEntity<String> missingKeyResponse = restTemplate.exchange(
                INTERNAL_VALIDATE_ENDPOINT, HttpMethod.GET, new HttpEntity<>(noKeyHeaders), String.class);

        assertProblem(missingKeyResponse, HttpStatus.UNAUTHORIZED, "INVALID_INTERNAL_CREDENTIAL");
        assertThat(missingKeyResponse.getBody())
                .as("the rejected-call response must never echo the presented token")
                .doesNotContain(UNPARSEABLE_TOKEN);
        assertThat(internalCallerRejectedCount())
                .as("the service-identity filter must have recorded the rejected internal caller")
                .isEqualTo(internalCallerRejectedBefore + 1.0);
        assertThat(snapshotJwtValidationOutcomes())
                .as("the request must be rejected before any token parsing — no JWT validation "
                        + "outcome counter may move")
                .isEqualTo(jwtValidationBefore);

        // ---- (b1) valid key but the X-API-Version header is missing entirely ----
        HttpHeaders missingVersionHeaders = new HttpHeaders();
        missingVersionHeaders.set(InternalServiceIdentityFilter.INTERNAL_KEY_HEADER, DEV_INTERNAL_KEY);
        missingVersionHeaders.setBearerAuth(UNPARSEABLE_TOKEN);

        ResponseEntity<String> missingVersionResponse = restTemplate.exchange(
                INTERNAL_VALIDATE_ENDPOINT, HttpMethod.GET, new HttpEntity<>(missingVersionHeaders), String.class);

        assertProblem(missingVersionResponse, HttpStatus.BAD_REQUEST, "UNSUPPORTED_API_VERSION");
        assertThat(snapshotJwtValidationOutcomes())
                .as("a missing version must be rejected before any token parsing")
                .isEqualTo(jwtValidationBefore);

        // ---- (b2) valid key but an unsupported X-API-Version ----
        HttpHeaders unsupportedVersionHeaders = new HttpHeaders();
        unsupportedVersionHeaders.set(InternalServiceIdentityFilter.INTERNAL_KEY_HEADER, DEV_INTERNAL_KEY);
        unsupportedVersionHeaders.set(ApiVersionFilter.API_VERSION_HEADER, "v999");
        unsupportedVersionHeaders.setBearerAuth(UNPARSEABLE_TOKEN);

        ResponseEntity<String> unsupportedVersionResponse = restTemplate.exchange(
                INTERNAL_VALIDATE_ENDPOINT, HttpMethod.GET, new HttpEntity<>(unsupportedVersionHeaders), String.class);

        assertProblem(unsupportedVersionResponse, HttpStatus.BAD_REQUEST, "UNSUPPORTED_API_VERSION");
        assertThat(snapshotJwtValidationOutcomes())
                .as("an unsupported version must be rejected before any token parsing")
                .isEqualTo(jwtValidationBefore);
        assertThat(internalCallerRejectedCount())
                .as("version rejections happen after the service credential was accepted, so the "
                        + "internal-caller rejection counter must still only reflect the (a) rejection")
                .isEqualTo(internalCallerRejectedBefore + 1.0);
    }

    // ------------------------------------------------------------------
    // Helpers
    // ------------------------------------------------------------------

    /**
     * Asserts a consistent RFC 7807 problem response with the expected status
     * and stable code, pointing at the internal validate endpoint.
     */
    private void assertProblem(ResponseEntity<String> response, HttpStatus expectedStatus, String expectedCode) {
        assertThat(response.getStatusCode())
                .as("the rejection must be answered with %s", expectedStatus)
                .isEqualTo(expectedStatus);
        assertThat(response.getHeaders().getContentType()).isNotNull();
        assertThat(response.getHeaders().getContentType()
                .isCompatibleWith(MediaType.APPLICATION_PROBLEM_JSON))
                .as("the rejection must render an RFC 7807 application/problem+json body")
                .isTrue();

        JsonNode problem = readJson(response);
        assertThat(problem.get("status").asInt())
                .as("the problem body must report the %d status", expectedStatus.value())
                .isEqualTo(expectedStatus.value());
        assertThat(problem.get("code").asText())
                .as("the problem body must carry the stable %s code", expectedCode)
                .isEqualTo(expectedCode);
        assertThat(problem.get("title").asText())
                .as("the problem title must be the catalogued title for the code")
                .isNotBlank();
        assertThat(problem.get("instance").asText())
                .as("the problem instance must point at the internal validate endpoint")
                .isEqualTo(INTERNAL_VALIDATE_ENDPOINT);
        assertThat(problem.get("detail").asText())
                .as("the problem detail must stay present but generic")
                .isNotBlank();
    }

    /**
     * Snapshots the {@code auth.jwt.validation} outcome counters — any token
     * parsing attempt (filter or internal validate use case) moves one of
     * these, so an unchanged snapshot proves no token processing occurred.
     */
    private Map<String, Double> snapshotJwtValidationOutcomes() {
        Map<String, Double> snapshot = new LinkedHashMap<>();
        for (String outcome : JWT_VALIDATION_OUTCOMES) {
            snapshot.put(outcome, meterRegistry.get(JWT_VALIDATION_METER)
                    .tag(OUTCOME_TAG, outcome)
                    .counter()
                    .count());
        }
        return snapshot;
    }

    private double internalCallerRejectedCount() {
        return meterRegistry.get(INTERNAL_CALLER_METER)
                .tag(OUTCOME_TAG, "rejected")
                .counter()
                .count();
    }

    private Instant jwtExpiration(String compactToken) {
        try {
            return SignedJWT.parse(compactToken).getJWTClaimsSet().getExpirationTime().toInstant();
        } catch (Exception ex) {
            throw new IllegalStateException("token is not a parseable signed JWT: " + compactToken, ex);
        }
    }

    private JsonNode readJson(ResponseEntity<String> response) {
        try {
            return objectMapper.readTree(response.getBody());
        } catch (Exception ex) {
            throw new IllegalStateException("response body is not valid JSON: " + response.getBody(), ex);
        }
    }
}
