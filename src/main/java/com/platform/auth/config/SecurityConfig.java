package com.platform.auth.config;

import com.platform.auth.common.security.InternalServiceIdentityFilter;
import com.platform.auth.common.security.JwtAuthenticationFilter;
import com.platform.auth.common.security.JwtVerifier;
import com.platform.auth.common.security.RestAccessDeniedHandler;
import com.platform.auth.common.security.RestAuthenticationEntryPoint;
import com.platform.auth.common.web.ApiVersionFilter;
import com.platform.auth.observability.AuthMetrics;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.HttpMethod;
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
 * reachable without authentication — POST /api/auth/register, POST
 * /api/auth/login, GET /.well-known/jwks.json, and the actuator health probes.
 * Every other endpoint requires explicit authentication. No server-side session
 * is ever created.</p>
 *
 * <p>The internal service-identity filter is registered before the JWT filter
 * on {@code /internal/*} so unauthenticated internal callers are rejected
 * before any token parsing. The JWT filter is registered before
 * {@link UsernamePasswordAuthenticationFilter} so it applies to all protected
 * {@code /api/auth/*} endpoints.</p>
 */
@Configuration
@EnableWebSecurity
public class SecurityConfig {

    private static final String REGISTRATION_ENDPOINT = "/api/auth/register";
    private static final String LOGIN_ENDPOINT = "/api/auth/login";
    private static final String JWKS_ENDPOINT = "/.well-known/jwks.json";
    private static final String ACTUATOR_HEALTH_ENDPOINTS = "/actuator/health/**";
    private static final String INTERNAL_PATH_PATTERN = "/internal/**";

    private final List<String> corsAllowedOrigins;
    private final JwtVerifier jwtVerifier;
    private final AuthMetrics authMetrics;
    private final RestAuthenticationEntryPoint restAuthenticationEntryPoint;
    private final RestAccessDeniedHandler restAccessDeniedHandler;
    private final InternalServiceIdentityFilter internalServiceIdentityFilter;
    private final ApiVersionFilter apiVersionFilter;

    public SecurityConfig(
            @Value("${auth.cors.allowed-origins:http://localhost:3000,http://localhost:4200}")
            List<String> corsAllowedOrigins,
            JwtVerifier jwtVerifier,
            AuthMetrics authMetrics,
            RestAuthenticationEntryPoint restAuthenticationEntryPoint,
            RestAccessDeniedHandler restAccessDeniedHandler,
            InternalServiceIdentityFilter internalServiceIdentityFilter,
            ApiVersionFilter apiVersionFilter) {
        this.corsAllowedOrigins = List.copyOf(corsAllowedOrigins);
        this.jwtVerifier = jwtVerifier;
        this.authMetrics = authMetrics;
        this.restAuthenticationEntryPoint = restAuthenticationEntryPoint;
        this.restAccessDeniedHandler = restAccessDeniedHandler;
        this.internalServiceIdentityFilter = internalServiceIdentityFilter;
        this.apiVersionFilter = apiVersionFilter;
    }

    /**
     * Stateless filter chain: CSRF disabled (no cookie-based auth), no server-side
     * session, no form login and no HTTP basic. Only the public authentication
     * surface and the actuator health probes are public; everything else is
     * denied by default so unauthenticated requests to non-public endpoints are
     * rejected.
     */
    @Bean
    public SecurityFilterChain securityFilterChain(HttpSecurity http) throws Exception {
        JwtAuthenticationFilter jwtAuthenticationFilter =
                new JwtAuthenticationFilter(jwtVerifier, authMetrics, restAuthenticationEntryPoint);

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
                .authorizeHttpRequests(auth -> auth
                        .requestMatchers(HttpMethod.POST, REGISTRATION_ENDPOINT).permitAll()
                        .requestMatchers(HttpMethod.POST, LOGIN_ENDPOINT).permitAll()
                        .requestMatchers(HttpMethod.GET, JWKS_ENDPOINT).permitAll()
                        .requestMatchers(ACTUATOR_HEALTH_ENDPOINTS).permitAll()
                        .requestMatchers(INTERNAL_PATH_PATTERN).authenticated()
                        .anyRequest().authenticated())
                .addFilterBefore(apiVersionFilter, UsernamePasswordAuthenticationFilter.class)
                .addFilterBefore(internalServiceIdentityFilter, UsernamePasswordAuthenticationFilter.class)
                .addFilterBefore(jwtAuthenticationFilter, UsernamePasswordAuthenticationFilter.class);
        return http.build();
    }

    /**
     * CORS configuration allowing the Web UI origins that host the registration
     * form and login calls. Origins are externalized through
     * auth.cors.allowed-origins.
     */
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
