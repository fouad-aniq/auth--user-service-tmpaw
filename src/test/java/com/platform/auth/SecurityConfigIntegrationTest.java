package com.platform.auth;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jwt.SignedJWT;
import com.platform.auth.common.security.InternalServiceIdentityFilter;
import com.platform.auth.common.web.ApiVersionFilter;
import com.platform.auth.token.application.IssueAccessToken;
import com.platform.auth.token.domain.AccessToken;
import com.platform.auth.token.domain.TokenClaims;
import com.platform.auth.token.domain.TokenId;
import com.platform.auth.token.domain.TokenSigner;
import io.micrometer.core.instrument.MeterRegistry;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.actuate.observability.AutoConfigureObservability;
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
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.testcontainers.containers.GenericContainer;
import org.testcontainers.containers.PostgreSQLContainer;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;

import java.sql.Timestamp;
import java.time.Duration;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.TimeUnit;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.within;

/**
 * Integration test for the stateless, deny-by-default Spring Security filter
 * chain ({@code com.platform.auth.config.SecurityConfig}) and the JWT
 * authentication filter behaviour on protected endpoints.
 *
 * <p>Boots the complete application (web server, JPA, Flyway migrations,
 * security chain) against real PostgreSQL and Redis (Testcontainers) and
 * verifies the security posture over plain HTTP:</p>
 * <ul>
 *   <li>the public paths — POST /api/v1/auth/register, POST /api/v1/auth/login,
 *       POST /api/v1/auth/refresh and GET /.well-known/jwks.json — are
 *       reachable without authentication;</li>
 *   <li>every other path stays deny-by-default and answers 401 or 403
 *       (for GET and for POST);</li>
 *   <li>a request with a valid, unexpired RS256 token whose kid is published
 *       in the JWKS is accepted — the token's subject must be a resolvable
 *       account, because the JWT filter resolves the caller's CURRENT roles
 *       and effective permissions from the database (the token claims are
 *       only a snapshot; a token for a deleted account is rejected) — the
 *       security context is populated with the caller's identity (sub, roles,
 *       tier), and the request is authorized with the authorities derived
 *       from the database-resolved roles;</li>
 *   <li>expired or tampered-signature tokens are rejected with a consistent
 *       401 RFC 7807 problem response carrying the stable TOKEN_EXPIRED /
 *       INVALID_TOKEN codes and generic detail text that never discloses the
 *       failure reason;</li>
 *   <li>an authenticated caller whose roles do not grant the authority
 *       required by a protected endpoint is rejected with a 403 RFC 7807
 *       problem response carrying the stable INSUFFICIENT_PERMISSION code,
 *       and a caller lacking the {@code roles:assign} permission on the
 *       role-admin endpoints receives the same generic 403 whose body never
 *       hints at the required permission while the denied-missing-permission
 *       metric counter is incremented;</li>
 *   <li>the new identity and role-admin endpoints — GET /api/v1/auth/me,
 *       GET /api/v1/auth/permissions, POST /api/v1/users/{userId}/roles and
 *       DELETE /api/v1/users/{userId}/roles/{role} — sit behind the
 *       deny-by-default chain and answer 401 without a token, while the
 *       public register/login/refresh/JWKS surface stays open;</li>
 *   <li>after the /api/v1 path migration the permitAll matchers cover the
 *       versioned public surface: POST /api/v1/auth/login,
 *       POST /api/v1/auth/register and POST /api/v1/auth/refresh are
 *       reachable without a Bearer token — the filter chain does not answer
 *       them, the endpoints themselves do (validation problems for
 *       login/register, the generic 401 INVALID_REFRESH_TOKEN problem for
 *       tokenless refresh attempts);</li>
 *   <li>POST /api/v1/auth/logout and POST /api/v1/auth/logout-all stayed
 *       behind the authenticated matchers: they answer 401 with the
 *       consistent RFC 7807 problem response when the Authorization header
 *       is missing or carries an invalid token;</li>
 *   <li>the revocation-aware validation filter rejects blacklisted tokens:
 *       POST /api/v1/auth/logout with a valid access token returns 204, writes
 *       {@code jwt:blacklist:{jti}} with TTL = exp - now, and the same access
 *       token is rejected with 401 on the next protected request, while a
 *       duplicate logout still returns 204 idempotently;</li>
 *   <li>no server-side session is ever created — no Set-Cookie/JSESSIONID is
 *       returned by any response (STATELESS policy).</li>
 * </ul>
 *
 * <p>{@code @AutoConfigureObservability} opts this test context back into
 * metrics export (Spring Boot disables it in test contexts by default), so the
 * protected {@code /actuator/prometheus} surface is actually mapped and its
 * scrape exposes the JWT validation-outcome and revocation-rejection counters
 * recorded by the filter.</p>
 */
@Testcontainers
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
@AutoConfigureObservability
class SecurityConfigIntegrationTest {

    private static final String REGISTRATION_ENDPOINT = "/api/v1/auth/register";
    private static final String LOGIN_ENDPOINT = "/api/v1/auth/login";
    private static final String REFRESH_ENDPOINT = "/api/v1/auth/refresh";
    private static final String LOGOUT_ENDPOINT = "/api/v1/auth/logout";
    private static final String LOGOUT_ALL_ENDPOINT = "/api/v1/auth/logout-all";
    private static final String JWKS_ENDPOINT = "/.well-known/jwks.json";
    private static final String OPS_ENDPOINT = "/actuator/prometheus";
    private static final String INTERNAL_VALIDATE_ENDPOINT = "/internal/auth/validate";
    private static final String ME_ENDPOINT = "/api/v1/auth/me";
    private static final String PERMISSIONS_ENDPOINT = "/api/v1/auth/permissions";

    /** Authorization-outcome counter meter exposed by {@code AuthMetrics}. */
    private static final String AUTHORIZATION_OUTCOMES_METER = "auth.authorization.outcomes";
    private static final String OUTCOME_TAG = "outcome";

    /**
     * Redis key prefix of the access-token blacklist written by logout and
     * consulted by the revocation-aware validation filter.
     */
    private static final String BLACKLIST_KEY_PREFIX = "jwt:blacklist:";

    /**
     * Vault is disabled in tests, so the internal service-identity filter falls
     * back to the documented development key and the internal surface accepts
     * it as a valid service credential.
     */
    private static final String DEV_INTERNAL_KEY = "dev-internal-key";
    private static final String SUPPORTED_API_VERSION = "v1";

    /**
     * Representative non-public paths: the protected user surface, an
     * unlisted versioned auth path, an unlisted legacy path (the deprecation
     * aliases only cover the five POST /api/auth/* endpoints), the internal
     * surface, and the actuator / docs surfaces that are not under
     * /actuator/health/**. GET /api/v1/auth/refresh is probed too: the
     * permitAll matcher is scoped to POST, so any other method must stay
     * behind the deny-by-default chain.
     */
    private static final List<String> PROTECTED_GET_PATHS = List.of(
            "/api/users/me",
            "/api/v1/auth/unknown",
            "/api/auth/me",
            "/api/v1/auth/refresh",
            "/api/users",
            "/internal/auth/validate",
            "/actuator/env",
            "/actuator/prometheus",
            "/v3/api-docs");

    /**
     * Protected paths additionally probed with POST — the permitAll additions
     * for login/register/refresh must not have opened any other path or
     * method.
     */
    private static final List<String> PROTECTED_POST_PATHS = List.of(
            "/api/users/me",
            "/api/v1/auth/unknown",
            "/api/auth/me");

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
     * Seeds the resolvable accounts the security chain now requires: the JWT
     * filter resolves the caller's current roles and effective permissions
     * from the database, so a bearer token whose subject does not exist as an
     * account is rejected with 401 (fail closed) instead of being accepted.
     */
    @Autowired
    private JdbcTemplate jdbcTemplate;

    /** Reads the authorization-outcome counters recorded by the chain. */
    @Autowired
    private MeterRegistry meterRegistry;

    /**
     * Direct access to the same Redis instance the application's revocation
     * store writes to — used to observe the blacklist entry and its TTL.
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
     * The domain signing port — used to mint a validly-signed token with
     * custom issue/expiry times for the expired-token rejection case.
     */
    @Autowired
    private TokenSigner tokenSigner;

    /**
     * Replaces the default JDK {@code HttpURLConnection} request factory with
     * the {@code java.net.http}-based one. The legacy connection always runs in
     * streaming mode with spring-web 6.1 and refuses to deliver 401 responses
     * to body-carrying POSTs ("cannot retry due to server authentication, in
     * streaming mode"). The modern client hands any security-chain rejection
     * back to the test unchanged.
     */
    @BeforeEach
    void useNonStreamingHttpClient() {
        restTemplate.getRestTemplate().setRequestFactory(new JdkClientHttpRequestFactory());
    }

    @Test
    void When_Unauthenticated_Request_Hits_Login_Or_Jwks_Then_Access_Is_Permitted_Without_Session() {
        // ---- public: POST /api/v1/auth/login must be permitted by the filter chain ----
        // An intentionally invalid payload must reach the MVC validation layer and be
        // answered with a 400 RFC 7807 problem reporting the login endpoint as its
        // instance — proof the security chain let the request through. A filter-chain
        // rejection can only answer 401/403 and never carries the endpoint's problem
        // body.
        HttpHeaders headers = new HttpHeaders();
        headers.setContentType(MediaType.APPLICATION_JSON);
        ResponseEntity<String> login = restTemplate.postForEntity(
                LOGIN_ENDPOINT, new HttpEntity<>("{}", headers), String.class);

        assertThat(login.getStatusCode())
                .as("unauthenticated POST %s must not be rejected by the filter chain with 401/403 (permitAll)",
                        LOGIN_ENDPOINT)
                .isNotIn(HttpStatus.UNAUTHORIZED, HttpStatus.FORBIDDEN);
        assertThat(login.getHeaders().getContentType()).isNotNull();
        assertThat(login.getHeaders().getContentType().isCompatibleWith(MediaType.APPLICATION_PROBLEM_JSON))
                .as("the reached endpoint must answer with an RFC 7807 problem body")
                .isTrue();
        JsonNode problem = readJson(login);
        assertThat(problem.get("status").asInt())
                .as("the problem body must report the validation failure status")
                .isEqualTo(400);
        assertThat(problem.get("instance").asText())
                .as("the problem instance proves the request was handled at the login endpoint, not blocked by security")
                .isEqualTo(LOGIN_ENDPOINT);
        assertNoSessionCookieIssued(login, "POST " + LOGIN_ENDPOINT);

        // ---- public: GET /.well-known/jwks.json must be permitted by the filter chain ----
        ResponseEntity<String> jwks = restTemplate.getForEntity(JWKS_ENDPOINT, String.class);

        assertThat(jwks.getStatusCode())
                .as("unauthenticated GET %s must not be rejected by the filter chain with 401/403 (permitAll)",
                        JWKS_ENDPOINT)
                .isNotIn(HttpStatus.UNAUTHORIZED, HttpStatus.FORBIDDEN);
        assertThat(jwks.getStatusCode())
                .as("unauthenticated GET %s must be answered with 200", JWKS_ENDPOINT)
                .isEqualTo(HttpStatus.OK);
        assertThat(jwks.getHeaders().getContentType()).isNotNull();
        assertThat(jwks.getHeaders().getContentType().isCompatibleWith(MediaType.APPLICATION_JSON))
                .as("the JWKS document must be served as JSON")
                .isTrue();

        // The served document is a real, parseable JWK set publishing the active
        // signing key — not just a bare 200 from an empty handler.
        JWKSet jwkSet = parseJwks(jwks);
        assertThat(jwkSet.getKeys())
                .as("the JWKS document must publish at least one key")
                .isNotEmpty();
        JWK activeKey = jwkSet.getKeys().get(0);
        assertThat(activeKey.getKeyID())
                .as("the published key must carry its kid")
                .isNotBlank();
        assertThat(activeKey.getAlgorithm())
                .as("the published key must declare alg=RS256")
                .isEqualTo(JWSAlgorithm.RS256);
        assertNoSessionCookieIssued(jwks, "GET " + JWKS_ENDPOINT);
    }

    @Test
    void When_Client_Calls_Unlisted_Path_Then_Deny_By_Default_Is_Preserved() {
        // ---- deny-by-default: unauthenticated GET requests to non-public paths are rejected ----
        for (String path : PROTECTED_GET_PATHS) {
            ResponseEntity<String> response = restTemplate.getForEntity(path, String.class);
            assertThat(response.getStatusCode())
                    .as("unauthenticated GET %s must be rejected with 401 or 403 (deny-by-default)", path)
                    .isIn(HttpStatus.UNAUTHORIZED, HttpStatus.FORBIDDEN);
            assertNoSessionCookieIssued(response, "GET " + path);
        }

        // ---- deny-by-default holds for POST too: the login/register/refresh permitAll
        // additions must not have opened any other path or method ----
        for (String path : PROTECTED_POST_PATHS) {
            ResponseEntity<String> response = restTemplate.postForEntity(path, null, String.class);
            assertThat(response.getStatusCode())
                    .as("unauthenticated POST %s must be rejected with 401 or 403 (deny-by-default)", path)
                    .isIn(HttpStatus.UNAUTHORIZED, HttpStatus.FORBIDDEN);
            assertNoSessionCookieIssued(response, "POST " + path);
        }
    }

    @Test
    void When_Request_Has_Valid_Bearer_Token_Then_Security_Context_Is_Populated_And_Request_Succeeds()
            throws Exception {
        // The JWT filter resolves the caller's roles from the database, so the
        // token's subject must be a resolvable account holding the ADMIN role
        // in auth_schema.user_roles (the token claims carry only a snapshot).
        String userId = seedActiveUser("security.ops-admin@example.com", "USER", "ADMIN").toString();
        AccessToken accessToken = issueAccessToken.issue(userId, List.of("ADMIN"), "FREE");
        String compactToken = accessToken.value();

        // ---- the minted token is a real RS256 JWS whose kid is published in the JWKS ----
        SignedJWT jwt = SignedJWT.parse(compactToken);
        assertThat(jwt.getHeader().getAlgorithm())
                .as("tokens issued by the service must be signed with RS256")
                .isEqualTo(JWSAlgorithm.RS256);
        String kid = jwt.getHeader().getKeyID();
        assertThat(kid).as("the JWS header must carry the active signing key id").isNotBlank();
        JWKSet jwkSet = parseJwks(restTemplate.getForEntity(JWKS_ENDPOINT, String.class));
        Set<String> publishedKids = new HashSet<>();
        jwkSet.getKeys().forEach(key -> publishedKids.add(key.getKeyID()));
        assertThat(publishedKids)
                .as("the token's kid must be present in the published JWKS (the source of the JWKS cache)")
                .contains(kid);

        // ---- the JWT filter accepts the valid token on the protected ops surface ----
        // /actuator/prometheus requires the ADMIN authority, so a 200 proves the
        // whole chain end to end: local RS256 verification (signature, kid, exp) via
        // the cached JWKS, database-backed resolution of the caller's current
        // roles and effective permissions into Spring Security authorities, and a
        // successful authorization decision against those authorities.
        ResponseEntity<String> accepted = getWithBearer(OPS_ENDPOINT, compactToken);
        assertThat(accepted.getStatusCode())
                .as("a valid, unexpired RS256 token with the ADMIN role must be accepted and authorized")
                .isEqualTo(HttpStatus.OK);
        assertThat(accepted.getBody()).isNotNull();
        Double validationSuccessCount = extractCounterValue(accepted.getBody(),
                "auth_jwt_validation_total", "success");
        assertThat(validationSuccessCount)
                .as("the scrape must expose the JWT validation success counter incremented by "
                        + "this very request (the filter verified the token and populated the "
                        + "security context before the response was rendered)")
                .isGreaterThanOrEqualTo(1.0);
        assertNoSessionCookieIssued(accepted, "GET " + OPS_ENDPOINT + " with a valid bearer token");

        // ---- the verified claims carry exactly the caller's identity data ----
        // The internal validate endpoint is the service's own reflection of the
        // verified claim set (it reuses the exact same JwtVerifier and JWKS cache
        // as the filter), so its response proves the principal the security context
        // is populated with: sub -> userId, the roles, and the tier.
        HttpHeaders internalHeaders = new HttpHeaders();
        internalHeaders.set(InternalServiceIdentityFilter.INTERNAL_KEY_HEADER, DEV_INTERNAL_KEY);
        internalHeaders.set(ApiVersionFilter.API_VERSION_HEADER, SUPPORTED_API_VERSION);
        ResponseEntity<String> validated = getWithBearer(INTERNAL_VALIDATE_ENDPOINT, compactToken, internalHeaders);
        assertThat(validated.getStatusCode())
                .as("the verification of a valid token must succeed")
                .isEqualTo(HttpStatus.OK);
        JsonNode principal = readJson(validated);
        assertThat(principal.get("userId").asText())
                .as("the verified sub claim must be the caller's userId")
                .isEqualTo(userId);
        Set<String> verifiedRoles = new HashSet<>();
        assertThat(principal.get("roles").isArray()).isTrue();
        principal.get("roles").forEach(role -> verifiedRoles.add(role.asText()));
        assertThat(verifiedRoles)
                .as("the verified roles claim must carry the granted roles")
                .containsExactly("ADMIN");
        assertThat(principal.get("tier").asText())
                .as("the verified tier claim must carry the commercial tier")
                .isEqualTo("FREE");
        assertThat(Instant.parse(principal.get("expiresAt").asText()))
                .as("the verified exp claim must be the token's expiry")
                .isCloseTo(accessToken.expiresAt(), within(5, ChronoUnit.SECONDS));
    }

    @Test
    void When_Request_Has_Expired_Or_Tampered_Token_Then_401_Problem_Response_Is_Returned_With_Stable_Code() {
        String userId = UUID.randomUUID().toString();

        // ---- (a) an expired but validly-signed token: exp lies 15 minutes in the past ----
        Instant now = Instant.now();
        TokenClaims expiredClaims = TokenClaims.of(userId, List.of("USER"), "FREE",
                now.minus(Duration.ofMinutes(30)), now.minus(Duration.ofMinutes(15)),
                TokenId.generate());
        String expiredToken = tokenSigner.sign(expiredClaims).value();

        // ---- (b) a token with a tampered signature: the signature segment of an
        // otherwise valid token is altered, so RS256 verification must fail ----
        String tamperedToken = tamperSignature(issueAccessToken.issue(userId, List.of("USER"), "FREE").value());

        assertUnauthorizedProblem(getWithBearer("/api/users/me", expiredToken),
                "TOKEN_EXPIRED", "the expired but validly-signed token", "/api/users/me");
        assertUnauthorizedProblem(getWithBearer("/api/users/me", tamperedToken),
                "INVALID_TOKEN", "the tampered-signature token", "/api/users/me");
    }

    @Test
    void When_Authenticated_Caller_Lacks_Required_Authority_Then_403_Problem_Response_Is_Returned() {
        // A resolvable account holding only the USER role: the filter maps the
        // database-resolved roles into authorities, and none of them grants the
        // ADMIN authority required by the protected ops surface.
        String userId = seedActiveUser("security.plain-user@example.com", "USER").toString();

        // A perfectly valid token whose account does NOT hold the ADMIN authority
        // required by the protected ops surface.
        AccessToken userToken = issueAccessToken.issue(userId, List.of("USER"), "FREE");

        ResponseEntity<String> response = getWithBearer(OPS_ENDPOINT, userToken.value());

        assertThat(response.getStatusCode())
                .as("an authenticated caller whose roles lack the required authority must be rejected "
                        + "with 403 — not 401, because the token itself is valid")
                .isEqualTo(HttpStatus.FORBIDDEN);
        assertThat(response.getHeaders().getContentType()).isNotNull();
        assertThat(response.getHeaders().getContentType()
                .isCompatibleWith(MediaType.APPLICATION_PROBLEM_JSON))
                .as("the 403 rejection must render an RFC 7807 application/problem+json body")
                .isTrue();

        JsonNode problem = readJson(response);
        assertThat(problem.get("status").asInt())
                .as("the problem body must report the 403 status")
                .isEqualTo(403);
        assertThat(problem.get("code").asText())
                .as("the problem body must carry the stable INSUFFICIENT_PERMISSION code")
                .isEqualTo("INSUFFICIENT_PERMISSION");
        assertThat(problem.get("instance").asText())
                .as("the problem instance must point at the rejected endpoint")
                .isEqualTo(OPS_ENDPOINT);
        assertThat(problem.get("detail").asText())
                .as("the 403 detail must stay generic")
                .isEqualTo("The caller does not have permission to perform this operation.");
        assertNoSessionCookieIssued(response, "GET " + OPS_ENDPOINT + " with a USER-role token");
    }

    @Test
    void When_Authenticated_Caller_Lacks_Required_Permission_Then_403_Insufficient_Permission_Without_Hint() {
        double deniedBefore = counterCount(AUTHORIZATION_OUTCOMES_METER, "denied_missing_permission");

        // A resolvable USER account and a second target account: the caller's
        // effective permissions (profile:read, urls:*, analytics:read,
        // apikeys:*) do not include the roles:assign permission required by
        // the role-admin endpoint.
        String actingUserId = seedActiveUser("security.role-caller@example.com", "USER").toString();
        UUID targetUserId = seedActiveUser("security.role-target@example.com", "USER");
        AccessToken userToken = issueAccessToken.issue(actingUserId, List.of("USER"), "FREE");

        String grantEndpoint = "/api/v1/users/" + targetUserId + "/roles";
        HttpHeaders headers = new HttpHeaders();
        headers.setContentType(MediaType.APPLICATION_JSON);
        headers.setBearerAuth(userToken.value());

        ResponseEntity<String> response = restTemplate.exchange(grantEndpoint, HttpMethod.POST,
                new HttpEntity<>("{\"role\": \"ADMIN\"}", headers), String.class);

        // ---- 403 problem+json with the stable INSUFFICIENT_PERMISSION code ----
        assertThat(response.getStatusCode())
                .as("a valid USER token lacking the required permission must be rejected with 403")
                .isEqualTo(HttpStatus.FORBIDDEN);
        assertThat(response.getHeaders().getContentType()).isNotNull();
        assertThat(response.getHeaders().getContentType()
                .isCompatibleWith(MediaType.APPLICATION_PROBLEM_JSON))
                .as("the method-security denial must render an RFC 7807 application/problem+json body")
                .isTrue();

        JsonNode problem = readJson(response);
        assertThat(problem.get("status").asInt())
                .as("the problem body must report the 403 status")
                .isEqualTo(403);
        assertThat(problem.get("code").asText())
                .as("the problem body must carry the stable INSUFFICIENT_PERMISSION code")
                .isEqualTo("INSUFFICIENT_PERMISSION");
        assertThat(problem.get("instance").asText())
                .as("the problem instance must point at the rejected role-admin endpoint")
                .isEqualTo(grantEndpoint);
        assertThat(problem.get("detail").asText())
                .as("the 403 detail must stay generic and non-empty")
                .isEqualTo("The caller does not have permission to perform this operation.");

        // ---- the denial must not hint at the required permission ----
        assertThat(response.getBody())
                .as("the 403 body must never mention the roles:assign permission or any specific permission")
                .doesNotContain("roles:assign")
                .doesNotContain("assign");

        // ---- the denied-missing-permission metric counter is incremented ----
        assertThat(counterCount(AUTHORIZATION_OUTCOMES_METER, "denied_missing_permission"))
                .as("the method-security denial must be counted as a denied-missing-permission outcome")
                .isEqualTo(deniedBefore + 1.0);

        // ---- no business logic executed: the target's roles are untouched ----
        Integer grantedAdminRows = jdbcTemplate.queryForObject(
                "SELECT COUNT(*) FROM auth_schema.user_roles WHERE user_id = ? AND role_name = 'ADMIN'",
                Integer.class, targetUserId);
        assertThat(grantedAdminRows)
                .as("the rejected grant must not have mutated the target's roles")
                .isZero();
        assertNoSessionCookieIssued(response, "POST " + grantEndpoint + " with a USER-role token");
    }

    @Test
    void When_New_Endpoints_Are_Called_Without_Token_Then_401_And_Public_Paths_Remain_Open() {
        UUID targetUserId = UUID.randomUUID();

        // ---- the new identity endpoints answer 401 without a token ----
        assertProtectedByProblem401(restTemplate.getForEntity(ME_ENDPOINT, String.class), ME_ENDPOINT);
        assertProtectedByProblem401(
                restTemplate.getForEntity(PERMISSIONS_ENDPOINT, String.class), PERMISSIONS_ENDPOINT);

        // ---- the new role-admin endpoints answer 401 without a token ----
        String grantEndpoint = "/api/v1/users/" + targetUserId + "/roles";
        assertProtectedByProblem401(
                postJson(grantEndpoint, "{\"role\": \"ADMIN\"}"), grantEndpoint);
        String revokeEndpoint = "/api/v1/users/" + targetUserId + "/roles/ADMIN";
        HttpHeaders deleteHeaders = new HttpHeaders();
        assertProtectedByProblem401(
                restTemplate.exchange(revokeEndpoint, HttpMethod.DELETE,
                        new HttpEntity<>(deleteHeaders), String.class), revokeEndpoint);

        // ---- the public paths remain reachable without authentication ----
        ResponseEntity<String> register = postJson(REGISTRATION_ENDPOINT, "{}");
        assertThat(register.getStatusCode())
                .as("unauthenticated POST %s must stay reachable (permitAll)", REGISTRATION_ENDPOINT)
                .isNotIn(HttpStatus.UNAUTHORIZED, HttpStatus.FORBIDDEN);
        assertThat(readJson(register).get("instance").asText())
                .as("the problem instance proves the request reached the registration endpoint")
                .isEqualTo(REGISTRATION_ENDPOINT);

        HttpHeaders loginHeaders = new HttpHeaders();
        loginHeaders.setContentType(MediaType.APPLICATION_JSON);
        ResponseEntity<String> login = restTemplate.postForEntity(
                LOGIN_ENDPOINT, new HttpEntity<>("{}", loginHeaders), String.class);
        assertThat(login.getStatusCode())
                .as("unauthenticated POST %s must stay reachable (permitAll)", LOGIN_ENDPOINT)
                .isNotIn(HttpStatus.UNAUTHORIZED, HttpStatus.FORBIDDEN);
        assertThat(readJson(login).get("instance").asText())
                .as("the problem instance proves the request reached the login endpoint")
                .isEqualTo(LOGIN_ENDPOINT);

        ResponseEntity<String> jwks = restTemplate.getForEntity(JWKS_ENDPOINT, String.class);
        assertThat(jwks.getStatusCode())
                .as("unauthenticated GET %s must stay reachable and answer 200 (permitAll)", JWKS_ENDPOINT)
                .isEqualTo(HttpStatus.OK);
        assertThat(parseJwks(jwks).getKeys())
                .as("the JWKS document must still publish the active signing key without authentication")
                .isNotEmpty();
    }

    @Test
    void When_Logout_Is_Called_Then_Current_Access_Token_Is_Blacklisted_And_Rejected_On_Next_Protected_Request()
            throws Exception {
        // The blacklist flow needs a resolvable account (the filter resolves the
        // subject's roles from the database before any revocation decision).
        String userId = seedActiveUser("security.session-owner@example.com", "USER").toString();
        AccessToken accessToken = issueAccessToken.issue(userId, List.of("USER"), "FREE");
        String compactToken = accessToken.value();

        SignedJWT jwt = SignedJWT.parse(compactToken);
        String jti = jwt.getJWTClaimsSet().getJWTID();
        assertThat(jti)
                .as("the minted access token must carry a jti — the future blacklist key")
                .isNotBlank();

        String blacklistKey = BLACKLIST_KEY_PREFIX + jti;
        assertThat(stringRedisTemplate.hasKey(blacklistKey))
                .as("a freshly issued access token must not be blacklisted yet")
                .isFalse();

        String logoutBody = "{\"refreshToken\": \"some-opaque-refresh-token-material\"}";

        // ---- POST /api/v1/auth/logout with a valid access token returns 204 ----
        Instant justBeforeLogout = Instant.now();
        ResponseEntity<String> logout = postWithBearer(LOGOUT_ENDPOINT, compactToken, logoutBody);
        assertThat(logout.getStatusCode())
                .as("POST %s with a valid access token must return 204 No Content", LOGOUT_ENDPOINT)
                .isEqualTo(HttpStatus.NO_CONTENT);
        assertThat(logout.getBody())
                .as("the 204 logout response must not carry a body")
                .isNullOrEmpty();
        assertNoSessionCookieIssued(logout, "POST " + LOGOUT_ENDPOINT + " with a valid access token");

        // ---- logout wrote jwt:blacklist:{jti} with TTL = exp - now ----
        assertThat(stringRedisTemplate.hasKey(blacklistKey))
                .as("logout must write %s for the caller's access-token jti", blacklistKey)
                .isTrue();
        Long ttlSeconds = stringRedisTemplate.getExpire(blacklistKey, TimeUnit.SECONDS);
        assertThat(ttlSeconds)
                .as("the blacklist entry must carry a positive TTL so it expires with the token")
                .isNotNull()
                .isPositive();
        long expectedRemainingSeconds =
                Duration.between(justBeforeLogout, accessToken.expiresAt()).toSeconds();
        assertThat(ttlSeconds)
                .as("the blacklist TTL must equal the token's remaining lifetime (exp - now); "
                        + "expected about %d seconds", expectedRemainingSeconds)
                .isCloseTo(expectedRemainingSeconds, within(30L));
        assertThat(ttlSeconds)
                .as("the blacklist TTL must never exceed the token's total 15-minute lifetime")
                .isLessThanOrEqualTo(900L);

        // ---- the same access token is rejected with 401 on the next protected request ----
        // The token's signature and exp are still perfectly valid, so these 401s can
        // only come from the revocation check inside the validation filter.
        assertUnauthorizedProblem(getWithBearer("/api/users/me", compactToken),
                "INVALID_TOKEN", "the blacklisted access token", "/api/users/me");
        assertUnauthorizedProblem(postWithBearer(REFRESH_ENDPOINT, compactToken, logoutBody),
                "INVALID_TOKEN", "the blacklisted access token", REFRESH_ENDPOINT);

        // ---- a duplicate logout still returns 204 idempotently ----
        // A second, still-valid access token for the same caller (another session /
        // a retried logout after a refresh) repeating the very same logout request:
        // the already-handled state must never turn into an error.
        AccessToken secondAccessToken = issueAccessToken.issue(userId, List.of("USER"), "FREE");
        ResponseEntity<String> duplicateLogout =
                postWithBearer(LOGOUT_ENDPOINT, secondAccessToken.value(), logoutBody);
        assertThat(duplicateLogout.getStatusCode())
                .as("a duplicate logout must stay idempotent and return 204 again")
                .isEqualTo(HttpStatus.NO_CONTENT);
        assertNoSessionCookieIssued(duplicateLogout, "duplicate POST " + LOGOUT_ENDPOINT);

        // The repeated logout re-ran the (idempotent) blacklist write for its own
        // token without any error — observable in the store.
        assertThat(stringRedisTemplate.hasKey(
                BLACKLIST_KEY_PREFIX + SignedJWT.parse(secondAccessToken.value())
                        .getJWTClaimsSet().getJWTID()))
                .as("the duplicate logout must harmlessly blacklist its own token as well")
                .isTrue();

        // ---- the revocation-aware validation filter recorded the rejections ----
        // Both blacklisted-token requests above incremented the revocation-rejection
        // counter, proving the 401s were blacklist hits rather than signature or
        // expiry failures.
        String scraperAdminId = seedActiveUser("security.ops-scraper@example.com", "USER", "ADMIN").toString();
        AccessToken adminToken = issueAccessToken.issue(scraperAdminId, List.of("ADMIN"), "FREE");
        ResponseEntity<String> scrape = getWithBearer(OPS_ENDPOINT, adminToken.value());
        assertThat(scrape.getStatusCode())
                .as("a fresh ADMIN token must still be able to scrape the ops surface")
                .isEqualTo(HttpStatus.OK);
        Double revocationRejections = extractCounterValueByName(
                scrape.getBody(), "auth_revocation_rejections_total");
        assertThat(revocationRejections)
                .as("the two requests carrying the blacklisted access token must have been "
                        + "counted as revocation rejections by the validation filter")
                .isGreaterThanOrEqualTo(2.0);
    }

    @Test
    void When_Unauthenticated_Client_Calls_Login_Register_Or_Refresh_On_V1_Paths_Then_Request_Is_Permitted() {
        // ---- public: POST /api/v1/auth/login must be permitted by the filter chain ----
        // An intentionally invalid payload must reach the MVC validation layer and be
        // answered with a 400 RFC 7807 problem reporting the login endpoint as its
        // instance — proof the security chain let the request through. A filter-chain
        // rejection can only answer 401/403 and never carries the endpoint's problem
        // body.
        HttpHeaders loginHeaders = new HttpHeaders();
        loginHeaders.setContentType(MediaType.APPLICATION_JSON);
        ResponseEntity<String> login = restTemplate.postForEntity(
                LOGIN_ENDPOINT, new HttpEntity<>("{}", loginHeaders), String.class);

        assertThat(login.getStatusCode())
                .as("unauthenticated POST %s must not be rejected by the filter chain with 401/403 (permitAll)",
                        LOGIN_ENDPOINT)
                .isNotIn(HttpStatus.UNAUTHORIZED, HttpStatus.FORBIDDEN);
        assertThat(login.getHeaders().getContentType()).isNotNull();
        assertThat(login.getHeaders().getContentType()
                .isCompatibleWith(MediaType.APPLICATION_PROBLEM_JSON))
                .as("the reached endpoint must answer with an RFC 7807 problem body")
                .isTrue();
        JsonNode loginProblem = readJson(login);
        assertThat(loginProblem.get("status").asInt())
                .as("the problem body must report the validation failure status")
                .isEqualTo(400);
        assertThat(loginProblem.get("instance").asText())
                .as("the problem instance proves the request was handled at the login endpoint, "
                        + "not blocked by security")
                .isEqualTo(LOGIN_ENDPOINT);
        assertNoSessionCookieIssued(login, "POST " + LOGIN_ENDPOINT);

        // ---- public: POST /api/v1/auth/register must be permitted by the filter chain ----
        ResponseEntity<String> register = postJson(REGISTRATION_ENDPOINT, "{}");

        assertThat(register.getStatusCode())
                .as("unauthenticated POST %s must not be rejected by the filter chain with 401/403 (permitAll)",
                        REGISTRATION_ENDPOINT)
                .isNotIn(HttpStatus.UNAUTHORIZED, HttpStatus.FORBIDDEN);
        assertThat(register.getStatusCode())
                .as("the empty registration payload must be answered by the endpoint's own validation")
                .isEqualTo(HttpStatus.BAD_REQUEST);
        assertThat(register.getHeaders().getContentType()).isNotNull();
        assertThat(register.getHeaders().getContentType()
                .isCompatibleWith(MediaType.APPLICATION_PROBLEM_JSON))
                .as("the reached endpoint must answer with an RFC 7807 problem body")
                .isTrue();
        JsonNode registerProblem = readJson(register);
        assertThat(registerProblem.get("status").asInt())
                .as("the problem body must report the validation failure status")
                .isEqualTo(400);
        assertThat(registerProblem.get("instance").asText())
                .as("the problem instance proves the request was handled at the registration endpoint, "
                        + "not blocked by security")
                .isEqualTo(REGISTRATION_ENDPOINT);
        assertNoSessionCookieIssued(register, "POST " + REGISTRATION_ENDPOINT);

        // ---- public: POST /api/v1/auth/refresh must be permitted by the filter chain ----
        // A tokenless request carrying a well-formed but unknown refresh token must NOT
        // be answered by the security chain — its 401 always carries the INVALID_TOKEN
        // (or TOKEN_EXPIRED) code. The refresh endpoint itself handles the request and
        // answers its own generic 401 INVALID_REFRESH_TOKEN problem with the versioned
        // endpoint as instance, proving the permitAll matcher covers the versioned
        // refresh path.
        ResponseEntity<String> refresh = postJson(
                REFRESH_ENDPOINT, "{\"refreshToken\": \"some-opaque-refresh-token-material\"}");

        assertThat(refresh.getStatusCode())
                .as("the tokenless refresh attempt must be answered by the endpoint itself, not "
                        + "blocked by the filter chain")
                .isNotIn(HttpStatus.FORBIDDEN, HttpStatus.INTERNAL_SERVER_ERROR);
        assertThat(refresh.getHeaders().getContentType()).isNotNull();
        assertThat(refresh.getHeaders().getContentType()
                .isCompatibleWith(MediaType.APPLICATION_PROBLEM_JSON))
                .as("the reached endpoint must answer with an RFC 7807 problem body")
                .isTrue();
        JsonNode refreshProblem = readJson(refresh);
        assertThat(refreshProblem.get("status").asInt())
                .as("the refresh endpoint must answer the tokenless request with its own 401 problem")
                .isEqualTo(401);
        assertThat(refreshProblem.get("code").asText())
                .as("the 401 must carry the endpoint's INVALID_REFRESH_TOKEN code — the filter "
                        + "chain's 401 always carries INVALID_TOKEN/TOKEN_EXPIRED, so this code "
                        + "proves the permitAll matcher let the request through to the endpoint")
                .isEqualTo("INVALID_REFRESH_TOKEN");
        assertThat(refreshProblem.get("instance").asText())
                .as("the problem instance proves the request was handled at the versioned refresh endpoint")
                .isEqualTo(REFRESH_ENDPOINT);
        assertThat(refreshProblem.get("detail").asText())
                .as("the 401 detail must stay generic and non-empty")
                .isNotBlank();
        assertNoSessionCookieIssued(refresh, "POST " + REFRESH_ENDPOINT + " without a Bearer token");
    }

    @Test
    void When_Unauthenticated_Client_Calls_Logout_Or_LogoutAll_On_V1_Paths_Then_401_Is_Returned() {
        // ---- POST /api/v1/auth/logout without an Authorization header: 401 problem ----
        ResponseEntity<String> logout = postJson(
                LOGOUT_ENDPOINT, "{\"refreshToken\": \"some-opaque-refresh-token-material\"}");
        assertProtectedByProblem401(logout, LOGOUT_ENDPOINT);

        // ---- POST /api/v1/auth/logout-all without an Authorization header: 401 problem ----
        ResponseEntity<String> logoutAll =
                restTemplate.postForEntity(LOGOUT_ALL_ENDPOINT, null, String.class);
        assertProtectedByProblem401(logoutAll, LOGOUT_ALL_ENDPOINT);

        // ---- the same two endpoints reject an invalid Bearer token with the 401 problem ----
        // A presented-but-invalid token is rejected by the validation filter before any
        // business logic runs.
        HttpHeaders invalidTokenHeaders = new HttpHeaders();
        invalidTokenHeaders.setContentType(MediaType.APPLICATION_JSON);
        invalidTokenHeaders.setBearerAuth("this-is-not-a-valid-jwt");

        ResponseEntity<String> logoutWithInvalidToken = restTemplate.postForEntity(
                LOGOUT_ENDPOINT,
                new HttpEntity<>("{\"refreshToken\": \"some-opaque-refresh-token-material\"}",
                        invalidTokenHeaders),
                String.class);
        assertProtectedByProblem401(logoutWithInvalidToken, LOGOUT_ENDPOINT);

        ResponseEntity<String> logoutAllWithInvalidToken = restTemplate.postForEntity(
                LOGOUT_ALL_ENDPOINT, new HttpEntity<>(invalidTokenHeaders), String.class);
        assertProtectedByProblem401(logoutAllWithInvalidToken, LOGOUT_ALL_ENDPOINT);
    }

    // ------------------------------------------------------------------
    // Helpers
    // ------------------------------------------------------------------

    /**
     * Seeds a directly-persisted ACTIVE user with the given roles so the
     * security chain can resolve the account behind a bearer token — the JWT
     * filter loads the caller's current roles and effective permissions from
     * the database and fails closed for unresolvable subjects.
     */
    private UUID seedActiveUser(String email, String... roles) {
        UUID userId = UUID.randomUUID();
        Instant now = Instant.now();
        jdbcTemplate.update(
                "INSERT INTO auth_schema.users (id, email, display_name, status, tier, "
                        + "failed_login_attempts, locked_until, created_at, last_login_at, version) "
                        + "VALUES (?, ?, ?, 'ACTIVE', 'FREE', 0, NULL, ?, NULL, 0)",
                userId, email, "Seeded User", Timestamp.from(now));
        for (String role : roles) {
            jdbcTemplate.update(
                    "INSERT INTO auth_schema.user_roles (user_id, role_name) VALUES (?, ?)",
                    userId, role);
        }
        return userId;
    }

    /** The current value of an authorization-outcome counter. */
    private double counterCount(String meterName, String outcome) {
        return meterRegistry.get(meterName).tag(OUTCOME_TAG, outcome).counter().count();
    }

    /**
     * Sends a GET request with an {@code Authorization: Bearer} header, plus
     * optional extra headers (used for the internal service credential).
     */
    private ResponseEntity<String> getWithBearer(String path, String token) {
        return getWithBearer(path, token, null);
    }

    private ResponseEntity<String> getWithBearer(String path, String token, HttpHeaders extraHeaders) {
        HttpHeaders headers = new HttpHeaders();
        if (extraHeaders != null) {
            headers.addAll(extraHeaders);
        }
        headers.setBearerAuth(token);
        return restTemplate.exchange(path, HttpMethod.GET, new HttpEntity<>(headers), String.class);
    }

    /**
     * Sends a JSON POST request with an {@code Authorization: Bearer} header —
     * the shape used by the authenticated session-management endpoints.
     */
    private ResponseEntity<String> postWithBearer(String path, String token, String jsonBody) {
        HttpHeaders headers = new HttpHeaders();
        headers.setContentType(MediaType.APPLICATION_JSON);
        headers.setBearerAuth(token);
        return restTemplate.exchange(path, HttpMethod.POST, new HttpEntity<>(jsonBody, headers), String.class);
    }

    /**
     * Sends an unauthenticated JSON POST request.
     */
    private ResponseEntity<String> postJson(String path, String jsonBody) {
        HttpHeaders headers = new HttpHeaders();
        headers.setContentType(MediaType.APPLICATION_JSON);
        return restTemplate.postForEntity(path, new HttpEntity<>(jsonBody, headers), String.class);
    }

    /**
     * Asserts that a request to a protected endpoint sent without an access
     * token is rejected by the deny-by-default filter chain with the
     * consistent 401 RFC 7807 problem response.
     */
    private void assertProtectedByProblem401(ResponseEntity<String> response, String path) {
        assertThat(response.getStatusCode())
                .as("unauthenticated request to %s must be rejected with 401 by the deny-by-default "
                        + "filter chain (the endpoint requires a valid access token)", path)
                .isEqualTo(HttpStatus.UNAUTHORIZED);
        assertThat(response.getHeaders().getContentType()).isNotNull();
        assertThat(response.getHeaders().getContentType()
                .isCompatibleWith(MediaType.APPLICATION_PROBLEM_JSON))
                .as("the rejection must render the consistent RFC 7807 application/problem+json body")
                .isTrue();

        JsonNode problem = readJson(response);
        assertThat(problem.get("status").asInt())
                .as("the problem body must report the 401 status")
                .isEqualTo(401);
        assertThat(problem.get("code").asText())
                .as("the problem body must carry the stable INVALID_TOKEN code")
                .isEqualTo("INVALID_TOKEN");
        assertThat(problem.get("instance").asText())
                .as("the problem instance must point at the rejected endpoint")
                .isEqualTo(path);
        String detail = problem.get("detail").asText();
        assertThat(detail)
                .as("the 401 detail must stay generic and non-empty")
                .isNotBlank();
        assertNoSessionCookieIssued(response, "request to " + path + " without an access token");
    }

    /**
     * Asserts a consistent 401 RFC 7807 problem response with the expected
     * stable code and generic detail text that does not disclose the failure
     * reason (expiry, tampering, unknown key, revocation, ...).
     */
    private void assertUnauthorizedProblem(ResponseEntity<String> response, String expectedCode,
                                           String tokenKind, String expectedInstance) {
        assertThat(response.getStatusCode())
                .as("%s must be rejected with 401", tokenKind)
                .isEqualTo(HttpStatus.UNAUTHORIZED);
        assertThat(response.getHeaders().getContentType()).isNotNull();
        assertThat(response.getHeaders().getContentType()
                .isCompatibleWith(MediaType.APPLICATION_PROBLEM_JSON))
                .as("%s must be rejected with an RFC 7807 application/problem+json body", tokenKind)
                .isTrue();

        JsonNode problem = readJson(response);
        assertThat(problem.get("status").asInt())
                .as("the problem body must report the 401 status")
                .isEqualTo(401);
        assertThat(problem.get("code").asText())
                .as("%s must be rejected with the stable %s code", tokenKind, expectedCode)
                .isEqualTo(expectedCode);
        assertThat(problem.get("instance").asText())
                .as("the problem instance must point at the rejected endpoint")
                .isEqualTo(expectedInstance);

        String detail = problem.get("detail").asText();
        assertThat(detail).isNotBlank();
        assertThat(detail.toLowerCase())
                .as("the 401 detail must stay generic and never disclose why the token failed")
                .doesNotContain("expire")
                .doesNotContain("tamper")
                .doesNotContain("signature")
                .doesNotContain(" kid")
                .doesNotContain("revok")
                .doesNotContain("blacklist");
        assertNoSessionCookieIssued(response, "request to " + expectedInstance + " with " + tokenKind);
    }

    /**
     * Flips the first character of the signature segment of a compact JWS so
     * the RS256 signature verification fails while the header and claims stay
     * untouched (a genuinely tampered signature, not a garbage string).
     */
    private String tamperSignature(String compactToken) {
        String[] segments = compactToken.split("\\.");
        assertThat(segments.length)
                .as("a compact JWS must have three segments")
                .isEqualTo(3);
        char first = segments[2].charAt(0);
        char replacement = first == 'A' ? 'B' : 'A';
        return segments[0] + "." + segments[1] + "." + replacement + segments[2].substring(1);
    }

    /**
     * Extracts the value of a Prometheus counter line by meter name and
     * outcome tag, e.g. {@code auth_jwt_validation_total{...,outcome="success",...} 3.0}.
     */
    private Double extractCounterValue(String prometheusBody, String meterName, String outcome) {
        Pattern pattern = Pattern.compile(Pattern.quote(meterName)
                + "\\{[^}]*outcome=\"" + Pattern.quote(outcome) + "\"[^}]*}\\s+([0-9]+(?:\\.[0-9]+)?)");
        Matcher matcher = pattern.matcher(prometheusBody);
        assertThat(matcher.find())
                .as("the Prometheus scrape must expose the %s counter with outcome=%s",
                        meterName, outcome)
                .isTrue();
        return Double.parseDouble(matcher.group(1));
    }

    /**
     * Extracts the value of a Prometheus counter line by meter name alone,
     * tolerating any tag set on the line (common tags such as
     * {@code application} and {@code environment} are applied to every
     * meter), e.g.
     * {@code auth_revocation_rejections_total{application="auth-service",...} 2.0}.
     */
    private Double extractCounterValueByName(String prometheusBody, String meterName) {
        Pattern pattern = Pattern.compile("^" + Pattern.quote(meterName)
                        + "(\\{[^}]*})?\\s+([0-9]+(?:\\.[0-9]+)?)\\s*$",
                Pattern.MULTILINE);
        Matcher matcher = pattern.matcher(prometheusBody);
        assertThat(matcher.find())
                .as("the Prometheus scrape must expose the %s counter", meterName)
                .isTrue();
        return Double.parseDouble(matcher.group(2));
    }

    private JsonNode readJson(ResponseEntity<String> response) {
        try {
            return objectMapper.readTree(response.getBody());
        } catch (Exception ex) {
            throw new IllegalStateException("response body is not valid JSON: " + response.getBody(), ex);
        }
    }

    private JWKSet parseJwks(ResponseEntity<String> response) {
        try {
            return JWKSet.parse(response.getBody());
        } catch (Exception ex) {
            throw new IllegalStateException("response body is not a valid JWK set: " + response.getBody(), ex);
        }
    }

    /**
     * The STATELESS session creation policy means no server-side session may be
     * created for any request — public or protected — so no Set-Cookie header
     * (in particular no JSESSIONID) may ever be issued.
     */
    private void assertNoSessionCookieIssued(ResponseEntity<String> response, String request) {
        List<String> setCookies = response.getHeaders().get(HttpHeaders.SET_COOKIE);
        assertThat(setCookies)
                .as("the stateless filter chain must never issue a Set-Cookie/JSESSIONID header "
                        + "(no server-side session) for %s", request)
                .isNullOrEmpty();
    }
}
