package com.platform.auth.authentication.api.deprecated;

import com.platform.auth.config.DeprecatedAuthPathsProperties;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RestController;

import java.time.Instant;
import java.time.ZoneOffset;
import java.time.ZonedDateTime;
import java.time.format.DateTimeFormatter;
import java.time.format.DateTimeParseException;

/**
 * Temporary deprecation aliases for the legacy unversioned /api/auth/* paths.
 *
 * <p>Each alias answers with a 308 Permanent Redirect to the canonical
 * /api/v1/auth/* mapping and carries the deprecation signal headers
 * ({@code Deprecation: true}, {@code Sunset}, and
 * {@code Link: <...>; rel=successor-version}). The aliases run no business
 * logic, issue no tokens, and touch no data; they exist only while the
 * deprecation window is open ({@code auth.deprecated-paths.enabled=true}). When
 * the window is disabled the controller bean is not created, the mappings are
 * not registered, and the old paths return 404 under deny-by-default.</p>
 *
 * <p>The {@code Sunset} header value is normalized to the IMF-fixdate format
 * required by RFC 8594 ({@code Wed, 31 Dec 2025 23:59:59 GMT}); the configured
 * value may be given either as an ISO-8601 instant
 * ({@code 2025-12-31T23:59:59Z}) or directly as an HTTP date. A value that
 * cannot be parsed is emitted verbatim so operators keep full control.</p>
 */
@RestController
@ConditionalOnProperty(name = "auth.deprecated-paths.enabled", havingValue = "true")
public class DeprecatedAuthPathsController {

    private static final String SUCCESSOR_LOGIN = "/api/v1/auth/login";
    private static final String SUCCESSOR_REGISTER = "/api/v1/auth/register";
    private static final String SUCCESSOR_REFRESH = "/api/v1/auth/refresh";
    private static final String SUCCESSOR_LOGOUT = "/api/v1/auth/logout";
    private static final String SUCCESSOR_LOGOUT_ALL = "/api/v1/auth/logout-all";

    private final DeprecatedAuthPathsProperties deprecatedAuthPathsProperties;

    public DeprecatedAuthPathsController(DeprecatedAuthPathsProperties deprecatedAuthPathsProperties) {
        this.deprecatedAuthPathsProperties = deprecatedAuthPathsProperties;
    }

    @PostMapping("/api/auth/login")
    public ResponseEntity<Void> login() {
        return redirect("/api/auth/login", SUCCESSOR_LOGIN);
    }

    @PostMapping("/api/auth/register")
    public ResponseEntity<Void> register() {
        return redirect("/api/auth/register", SUCCESSOR_REGISTER);
    }

    @PostMapping("/api/auth/refresh")
    public ResponseEntity<Void> refresh() {
        return redirect("/api/auth/refresh", SUCCESSOR_REFRESH);
    }

    @PostMapping("/api/auth/logout")
    public ResponseEntity<Void> logout() {
        return redirect("/api/auth/logout", SUCCESSOR_LOGOUT);
    }

    @PostMapping("/api/auth/logout-all")
    public ResponseEntity<Void> logoutAll() {
        return redirect("/api/auth/logout-all", SUCCESSOR_LOGOUT_ALL);
    }

    /**
     * Shared helper building the 308 response with the deprecation signal
     * headers. Never inspects or logs request bodies.
     */
    private ResponseEntity<Void> redirect(String from, String to) {
        HttpHeaders headers = new HttpHeaders();
        headers.add(HttpHeaders.LOCATION, to);
        headers.add("Deprecation", "true");
        String sunset = sunsetHeaderValue();
        if (sunset != null) {
            headers.add("Sunset", sunset);
        }
        headers.add(HttpHeaders.LINK, "<" + to + ">; rel=\"successor-version\"");
        return new ResponseEntity<>(headers, HttpStatus.PERMANENT_REDIRECT);
    }

    /**
     * Resolves the {@code Sunset} header value: {@code null} (header omitted)
     * when unset, the RFC 8594 IMF-fixdate rendering of the configured date
     * when it parses as ISO-8601 or HTTP-date, or the raw configured value
     * otherwise.
     */
    private String sunsetHeaderValue() {
        String configured = deprecatedAuthPathsProperties.getSunset();
        if (configured == null || configured.isBlank()) {
            return null;
        }
        String trimmed = configured.trim();
        Instant instant = parseInstant(trimmed);
        if (instant != null) {
            return DateTimeFormatter.RFC_1123_DATE_TIME
                    .format(ZonedDateTime.ofInstant(instant, ZoneOffset.UTC));
        }
        return trimmed;
    }

    /**
     * Parses the configured sunset value as an ISO-8601 instant, an
     * ISO-8601 offset date-time, or an RFC 1123 HTTP date; returns
     * {@code null} when none of the known formats match.
     */
    private Instant parseInstant(String raw) {
        try {
            return Instant.parse(raw);
        } catch (DateTimeParseException ignored) {
            // Not an ISO instant; try the next format.
        }
        try {
            return ZonedDateTime.parse(raw, DateTimeFormatter.ISO_OFFSET_DATE_TIME).toInstant();
        } catch (DateTimeParseException ignored) {
            // Not an ISO offset date-time; try the next format.
        }
        try {
            return Instant.from(DateTimeFormatter.RFC_1123_DATE_TIME.parse(raw));
        } catch (DateTimeParseException | ArithmeticException ignored) {
            return null;
        }
    }
}
