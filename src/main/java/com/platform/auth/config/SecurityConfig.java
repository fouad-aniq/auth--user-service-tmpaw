package com.platform.auth.config;

import com.platform.auth.common.security.InternalServiceIdentityFilter;
import com.platform.auth.common.security.JwtAuthenticationFilter;
import com.platform.auth.common.security.JwtVerifier;
import com.platform.auth.common.security.PermissionResolver;
import com.platform.auth.common.security.RestAccessDeniedHandler;
import com.platform.auth.common.security.RestAuthenticationEntryPoint;
import com.platform.auth.common.web.ApiVersionFilter;
import com.platform.auth.common.web.PasswordResetRateLimitFilter;
import com.platform.auth.observability.AuthMetrics;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.web.servlet.FilterRegistrationBean;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.HttpMethod;
import org.springframework.security.config.annotation.method.configuration.EnableMethodSecurity;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.UsernamePasswordAuthenticationFilter;
import org.springframework.web.cors.CorsConfiguration;
import org.springframework.web.cors.CorsConfigurationSource;
import org.springframework.web.cors.UrlBasedCorsConfigurationSource;

import java.util.Arrays;
import java.util.List;

/**
 * Stateless Spring Security configuration for the Auth &amp; User Service.
 *
 * <p>Deny-by-default posture: only the public authentication surface is
 * reachable without authentication — POST /api/v1/auth/register, POST
 * /api/v1/auth/login, POST /api/v1/auth/refresh, GET /.well-known/jwks.json,
 * the actuator health probes, and the two public password-reset paths. Every
 * other endpoint requires explicit authentication. No server-side session is
 * ever created.</p>
 *
 * <p>POST /api/v1/auth/logout and POST /api/v1/auth/logout-all require a valid
 * access token (authenticated).</p>
 *
 * <p>While the deprecation window is open
 * ({@code auth.deprecated-paths.enabled=true}) the five legacy /api/auth/*
 * paths are additionally opened permitAll so the deprecation alias controller
 * can answer with 308 Permanent Redirect + Deprecation/Sunset/Link headers.
 * The aliases run no business logic, issue no tokens, and touch no data, so the
 * temporary opening is safe and disappears entirely once the window closes (the
 * old paths then return 404 under deny-by-default).</p>
 *
 * <p>Method security is enabled so {@code @PreAuthorize('hasAuthority(...)')}
 * enforces fine-grained permissions before business logic on the identity
 * endpoints ({@code profile:read}), the role-admin endpoints
 * ({@code roles:assign}), and the admin account-lifecycle endpoints
 * ({@code users:read} / {@code users:manage}). The JWT filter resolves the
 * caller's current roles and effective permissions from the database and maps
 * them into Spring Security authorities so these checks evaluate against fresh
 * account state.</p>
 *
 * <p>The per-IP/per-email rate-limit filter is registered ahead of the two
 * reset endpoints so abuse and email-bombing are rejected before any business
 * logic runs.</p>
 */
@Configuration
@EnableWebSecurity
@EnableMethodSecurity
public class SecurityConfig {

    private static final String REGISTRATION_ENDPOINT = "/api/v1/auth/register";
    private static final String LOGIN_ENDPOINT = "/api/v1/auth/login";
    private static final String REFRESH_ENDPOINT = "/api/v1/auth/refresh";
    private static final String JWKS_ENDPOINT = "/.well-known/jwks.json";
    private static final String PASSWORD_RESET_REQUEST_ENDPOINT = "/api/v1/auth/password-reset/request";
    private static final String PASSWORD_RESET_CONFIRM_ENDPOINT = "/api/v1/auth/password-reset/confirm";
    private static final String ACTUATOR_HEALTH_ENDPOINTS = "/actuator/health/**";
    private static final String ACTUATOR_ENDPOINTS = "/actuator/**";
    private static final String INTERNAL_PATH_PATTERN = "/internal/**";
    private static final String ADMIN_ROLE = "ADMIN";

    private static final String LEGACY_LOGIN_ENDPOINT = "/api/auth/login";
    private static final String LEGACY_REGISTER_ENDPOINT = "/api/auth/register";
    private static final String LEGACY_REFRESH_ENDPOINT = "/api/auth/refresh";
    private static final String LEGACY_LOGOUT_ENDPOINT = "/api/auth/logout";
    private static final String LEGACY_LOGOUT_ALL_ENDPOINT = "/api/auth/logout-all";

    private final List<String> corsAllowedOrigins;
    private final JwtVerifier jwtVerifier;
    private final AuthMetrics authMetrics;
    private final RestAuthenticationEntryPoint restAuthenticationEntryPoint;
    private final RestAccessDeniedHandler restAccessDeniedHandler;
    private final InternalServiceIdentityFilter internalServiceIdentityFilter;
    private final ApiVersionFilter apiVersionFilter;
    private final PasswordResetRateLimitFilter passwordResetRateLimitFilter;
    private final PermissionResolver permissionResolver;
    private final DeprecatedAuthPathsProperties deprecatedAuthPathsProperties;

    public SecurityConfig(
            @Value("${auth.cors.allowed-origins:http://localhost:3000,http://localhost:4200}")
            List<String> corsAllowedOrigins,
            JwtVerifier jwtVerifier,
            AuthMetrics authMetrics,
            RestAuthenticationEntryPoint restAuthenticationEntryPoint,
            RestAccessDeniedHandler restAccessDeniedHandler,
            InternalServiceIdentityFilter internalServiceIdentityFilter,
            ApiVersionFilter apiVersionFilter,
            PasswordResetRateLimitFilter passwordResetRateLimitFilter,
            PermissionResolver permissionResolver,
            DeprecatedAuthPathsProperties deprecatedAuthPathsProperties) {
        this.corsAllowedOrigins = List.copyOf(corsAllowedOrigins);
        this.jwtVerifier = jwtVerifier;
        this.authMetrics = authMetrics;
        this.restAuthenticationEntryPoint = restAuthenticationEntryPoint;
        this.restAccessDeniedHandler = restAccessDeniedHandler;
        this.internalServiceIdentityFilter = internalServiceIdentityFilter;
        this.apiVersionFilter = apiVersionFilter;
        this.passwordResetRateLimitFilter = passwordResetRateLimitFilter;
        this.permissionResolver = permissionResolver;
        this.deprecatedAuthPathsProperties = deprecatedAuthPathsProperties;
    }

    @Bean
    public SecurityFilterChain securityFilterChain(HttpSecurity http) throws Exception {
        JwtAuthenticationFilter jwtAuthenticationFilter =
                new JwtAuthenticationFilter(jwtVerifier, authMetrics, restAuthenticationEntryPoint, permissionResolver);

        http
                .csrf(csrf -> csrf.disable())
                .cors(cors -> cors.configurationSource(corsConfigurationSource()))
                .sessionManagement(session -> session.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
                .formLogin(form -> form.disable())
                .httpBasic(basic -> basic.disable())
                .logout(logout -> logout.disable())
                .exceptionHandling(ex -> ex
                        .authenticationEntryPoint(restAuthenticationEntryPoint)
                        .accessDeniedHandler(restAccessDeniedHandler))
                .authorizeHttpRequests(auth -> {
                    auth.requestMatchers(HttpMethod.POST, REGISTRATION_ENDPOINT).permitAll();
                    auth.requestMatchers(HttpMethod.POST, LOGIN_ENDPOINT).permitAll();
                    auth.requestMatchers(HttpMethod.POST, REFRESH_ENDPOINT).permitAll();
                    auth.requestMatchers(HttpMethod.GET, JWKS_ENDPOINT).permitAll();
                    auth.requestMatchers(HttpMethod.POST, PASSWORD_RESET_REQUEST_ENDPOINT).permitAll();
                    auth.requestMatchers(HttpMethod.POST, PASSWORD_RESET_CONFIRM_ENDPOINT).permitAll();
                    auth.requestMatchers(ACTUATOR_HEALTH_ENDPOINTS).permitAll();
                    if (deprecatedAuthPathsProperties.isEnabled()) {
                        auth.requestMatchers(HttpMethod.POST, LEGACY_LOGIN_ENDPOINT).permitAll();
                        auth.requestMatchers(HttpMethod.POST, LEGACY_REGISTER_ENDPOINT).permitAll();
                        auth.requestMatchers(HttpMethod.POST, LEGACY_REFRESH_ENDPOINT).permitAll();
                        auth.requestMatchers(HttpMethod.POST, LEGACY_LOGOUT_ENDPOINT).permitAll();
                        auth.requestMatchers(HttpMethod.POST, LEGACY_LOGOUT_ALL_ENDPOINT).permitAll();
                    }
                    auth.requestMatchers(ACTUATOR_ENDPOINTS).hasRole(ADMIN_ROLE);
                    auth.requestMatchers(INTERNAL_PATH_PATTERN).authenticated();
                    auth.anyRequest().authenticated();
                })
                .addFilterBefore(internalServiceIdentityFilter, UsernamePasswordAuthenticationFilter.class)
                .addFilterBefore(apiVersionFilter, UsernamePasswordAuthenticationFilter.class)
                .addFilterBefore(jwtAuthenticationFilter, UsernamePasswordAuthenticationFilter.class);
        return http.build();
    }

    @Bean
    public FilterRegistrationBean<InternalServiceIdentityFilter> internalServiceIdentityFilterRegistration(
            InternalServiceIdentityFilter internalServiceIdentityFilter) {
        FilterRegistrationBean<InternalServiceIdentityFilter> registration =
                new FilterRegistrationBean<>(internalServiceIdentityFilter);
        registration.setEnabled(false);
        return registration;
    }

    @Bean
    public FilterRegistrationBean<ApiVersionFilter> apiVersionFilterRegistration(ApiVersionFilter apiVersionFilter) {
        FilterRegistrationBean<ApiVersionFilter> registration = new FilterRegistrationBean<>(apiVersionFilter);
        registration.setEnabled(false);
        return registration;
    }

    /**
     * Registers the per-IP/per-email rate-limit filter ahead of the two reset
     * endpoints so abuse and email-bombing are rejected before any business
     * logic. The filter itself scopes to the two reset paths.
     */
    @Bean
    public FilterRegistrationBean<PasswordResetRateLimitFilter> passwordResetRateLimitFilterRegistration(
            PasswordResetRateLimitFilter passwordResetRateLimitFilter) {
        FilterRegistrationBean<PasswordResetRateLimitFilter> registration =
                new FilterRegistrationBean<>(passwordResetRateLimitFilter);
        registration.addUrlPatterns(PASSWORD_RESET_REQUEST_ENDPOINT, PASSWORD_RESET_CONFIRM_ENDPOINT);
        registration.setOrder(1);
        return registration;
    }

    @Bean
    public CorsConfigurationSource corsConfigurationSource() {
        CorsConfiguration configuration = new CorsConfiguration();
        configuration.setAllowedOrigins(corsAllowedOrigins);
        configuration.setAllowedMethods(Arrays.asList("GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"));
        configuration.setAllowedHeaders(List.of("*"));
        configuration.setExposedHeaders(List.of("X-Correlation-Id", "X-API-Version", "Location"));
        configuration.setMaxAge(3600L);

        UrlBasedCorsConfigurationSource source = new UrlBasedCorsConfigurationSource();
        source.registerCorsConfiguration("/**", configuration);
        return source;
    }
}
