package com.anjia.unidbgserver;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import lombok.extern.slf4j.Slf4j;
import org.apache.commons.lang3.StringUtils;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.boot.context.properties.ConfigurationPropertiesScan;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.core.env.Environment;
import org.springframework.scheduling.annotation.EnableAsync;

import java.net.InetAddress;
import java.util.ArrayList;
import java.util.List;

@EnableAsync(proxyTargetClass = true)
@ConfigurationPropertiesScan
@EnableConfigurationProperties
@SpringBootApplication(scanBasePackages = {"com.anjia"})
public class UnidbgServerApplication {
    private static final Logger log = LoggerFactory.getLogger(UnidbgServerApplication.class);


    private static final String SERVER_PORT = "server.port";
    private static final String SERVER_SERVLET_CONTEXT_PATH = "server.servlet.context-path";
    private static final String SPRING_APPLICATION_NAME = "spring.application.name";
    private static final String DEFAULT_APPLICATION_NAME = "unidbg-boot-server";
    private static final String PROFILE_PREFIX = "application";

    public static void main(String[] args) {
        if (args != null && args.length > 0 && "--ms-capture-worker".equals(args[0])) {
            int exitCode = com.anjia.unidbgserver.service.GraceIpaEngine.runMsCaptureWorkerCli(args);
            System.exit(exitCode);
            return;
        }
        SpringApplication app = new SpringApplication(UnidbgServerApplication.class);
        Environment env = app.run(args).getEnvironment();
        logApplicationStartup(env);
    }

    private static void logApplicationStartup(Environment env) {
        String serverPort = env.getProperty(SERVER_PORT);
        String contextPath = env.getProperty(SERVER_SERVLET_CONTEXT_PATH);
        if (StringUtils.isBlank(contextPath)) {
            contextPath = "/";
        }
        String hostAddress = InetAddress.getLoopbackAddress().getHostAddress();
        List<String> profiles = new ArrayList<>(env.getActiveProfiles().length + 1);
        profiles.add(PROFILE_PREFIX);
        for (String profile : env.getActiveProfiles()) {
            profiles.add(PROFILE_PREFIX + "-" + profile);
        }
        log.info("\n----------------------------------------------------------\n\t"
                + "应用: \t\t{} 已启动!\n\t"
                + "地址: \t\thttp://{}:{}{}\n\t"
                + "接口文档: \thttp://{}:{}{}docs  (OpenAPI: http://{}:{}{}openapi.json)\n\t"
                + "演示访问: \tcurl http://{}:{}{}api/tt-encrypt/encrypt (linux)\n\t"
                + "演示访问: \thttp://{}:{}{}api/tt-encrypt/encrypt (windows: 浏览器直接打开)\n\t"
                + "常见问题: \thttps://github.com/anjia0532/unidbg-boot-server/blob/main/QA.md\n\t"
                + "调试日志: \tenabled={} (UNIDBG_DEBUG_LOG), level={}\n\t"
                + "配置文件: \t{}\n----------------------------------------------------------",
            StringUtils.defaultIfBlank(env.getProperty(SPRING_APPLICATION_NAME), DEFAULT_APPLICATION_NAME),
            hostAddress,
            serverPort,
            contextPath,
            hostAddress,
            serverPort,
            contextPath,
            hostAddress,
            serverPort,
            contextPath,
            hostAddress,
            serverPort,
            contextPath,
            hostAddress,
            serverPort,
            contextPath,
            env.getProperty("application.logging.enabled", "false"),
            env.getProperty("logging.level.com.anjia.unidbgserver", "INFO"),
            profiles);
        log.info("\n----------------------------------------------------------\n");
    }
}
