package com.platform.auth;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;
import org.springframework.context.ApplicationContext;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.testcontainers.containers.GenericContainer;
import org.testcontainers.containers.PostgreSQLContainer;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Startup smoke test for the Auth &amp; User Service.
 *
 * <p>Boots the complete application — the real Spring context, the embedded
 * web server, Flyway migrations against a clean PostgreSQL instance and the
 * declared Redis dependency — and captures the full startup log as its
 * output. The test fails when the application context cannot start, when
 * Spring Boot never reports a completed startup, or when any startup error is
 * logged. It verifies nothing else.</p>
 */
@Testcontainers
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
@ExtendWith(OutputCaptureExtension.class)
class StartUpTest {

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

    @Test
    void verifyApplicationStartup(@Autowired ApplicationContext applicationContext,
                                  CapturedOutput capturedOutput) {
        assertThat(applicationContext).isNotNull();

        String startupLogs = capturedOutput.getAll();

        assertThat(startupLogs)
                .as("Spring Boot must report a completed application startup")
                .containsPattern("Started \\w+ in \\d+(\\.\\d+)? seconds");

        assertThat(startupLogs)
                .as("The application must start up without any error")
                .doesNotContain("APPLICATION FAILED TO START")
                .doesNotContain("ERROR");
    }
}
