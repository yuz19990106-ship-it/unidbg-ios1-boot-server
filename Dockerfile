FROM eclipse-temurin:8-jre-jammy

RUN apt-get update \
    && apt-get install -y --no-install-recommends libstdc++6 curl ca-certificates \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

COPY target/unidbg-boot-server-*.jar /app/app.jar

ENV TZ=Asia/Shanghai \
    SPRING_PROFILES_ACTIVE=dev \
    UNIDBG_IPA_PATH=/app/data/ios/doubao-16.0.0.ipa \
    UNIDBG_PRELOAD=true \
    UNIDBG_VERBOSE=false \
    UNIDBG_DYNARMIC=false \
    UNIDBG_MAX_REQUESTS=0 \
    UNIDBG_OP_TIMEOUT_MS=60000 \
    UNIDBG_MS_WORKER_XMX=2g \
    JAVA_OPTS="-Xms512m -Xmx2g -XX:+UseG1GC -Dfile.encoding=UTF-8 -Djava.security.egd=file:/dev/./urandom"

EXPOSE 9999

HEALTHCHECK --interval=15s --timeout=5s --start-period=75s --retries=3 \
    CMD curl -fsS http://127.0.0.1:9999/api/unified/ready || exit 1

ENTRYPOINT ["sh", "-c", "exec java ${JAVA_OPTS} -jar /app/app.jar"]
