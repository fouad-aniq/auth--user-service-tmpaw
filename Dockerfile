# syntax=docker/dockerfile:1
# =============================================================================
# Auth & User Service — production image
# Multi-stage build:
#   1. build   : Maven + JDK 21 compiles the executable Spring Boot jar
#   2. runtime : minimal JRE 21 (Alpine), non-root user, healthcheck
# =============================================================================

# ---------------------------------------------------------------------------
# Stage 1 — build the application
# ---------------------------------------------------------------------------
FROM maven:3.9-eclipse-temurin-21 AS build
WORKDIR /build

# Copy the dependency manifest first so Docker can cache the (heavy)
# Maven repository layer independently of source changes.
COPY pom.xml ./
RUN mvn -B --no-transfer-progress dependency:go-offline

# Compile and package the executable jar.
# Unit/integration tests (Testcontainers) run in CI, not inside the image build.
COPY src ./src
RUN mvn -B --no-transfer-progress -DskipTests package

# ---------------------------------------------------------------------------
# Stage 2 — minimal runtime
# ---------------------------------------------------------------------------
FROM eclipse-temurin:21-jre-alpine AS runtime
WORKDIR /app

# Run as an unprivileged user.
RUN addgroup -S spring && adduser -S spring -G spring \
    && mkdir -p /app \
    && chown -R spring:spring /app
USER spring

COPY --from=build --chown=spring:spring /build/target/auth-service-*.jar /app/auth-service.jar

# HTTP port served by the application (server.port in application.yml).
EXPOSE 8081

# Container-level healthcheck against the actuator health endpoint.
HEALTHCHECK --interval=10s --timeout=3s --start-period=90s --retries=12 \
    CMD wget -qO- http://localhost:8081/actuator/health | grep -q '"status":"UP"' || exit 1

ENTRYPOINT ["sh", "-c", "exec java $JAVA_OPTS -jar /app/auth-service.jar"]
