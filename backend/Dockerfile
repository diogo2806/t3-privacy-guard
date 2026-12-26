# Privacy Guard backend: the API, the MCP endpoint and the guard runtime module (policy, capability check, protected
# egress, read-back). It serves no dashboard; that is the frontend image (frontend/Dockerfile).
# Build context: this folder.   docker build -t privacy-guard-backend backend
FROM maven:3.9.16-eclipse-temurin-21 AS build
WORKDIR /app
COPY pom.xml ./
COPY src ./src
RUN mvn -q clean package -DskipTests

FROM eclipse-temurin:21.0.13.1_2-jre
WORKDIR /app
RUN useradd --system --uid 10001 appuser \
    && mkdir -p /data/policy /data/replay /data/activity \
    && chown -R appuser:appuser /data
COPY --from=build /app/target/*.jar app.jar
# Seed for the first start; afterwards the dashboard's Policy tab publishes versions under /data/policy. Mount another
# file over GUARD_RUNTIME_POLICY_FILE (or edit the policy in the dashboard) to allow your own security API host.
COPY policy/privacy-guard-policy.json /app/policy/seed.json
ENV GUARD_RUNTIME_POLICY_FILE=/app/policy/seed.json \
    GUARD_RUNTIME_POLICY_DIR=/data/policy \
    GUARD_RUNTIME_REPLAY_FILE=/data/replay/execution-nonces.json \
    GUARD_RUNTIME_ACTIVITY_FILE=/data/activity/activity.jsonl
USER appuser
VOLUME ["/data"]
EXPOSE 8080
# The base image carries the JRE that fixes CVE-2026-114938. The flag stays as defence in depth until the deployed
# JVM has been verified (see docs/production.md); it only turns off the accelerated Base64 intrinsic.
ENTRYPOINT ["java", "-XX:-UseBASE64Intrinsics", "-jar", "/app/app.jar"]
