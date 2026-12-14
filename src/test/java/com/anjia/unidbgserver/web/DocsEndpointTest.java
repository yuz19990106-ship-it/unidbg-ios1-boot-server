package com.anjia.unidbgserver.web;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;
import org.springframework.core.io.ClassPathResource;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;

import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import org.apache.commons.io.IOUtils;

import static org.junit.jupiter.api.Assertions.*;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.forwardedUrl;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * 验证本地接口文档入口与 OpenAPI 3.0 规范完整性（纯 Java，无需 IPA / 设备）。
 */
class DocsEndpointTest {

    @Test
    void docsRoutesForwardToStaticIndex() throws Exception {
        MockMvc mvc = MockMvcBuilders.standaloneSetup(new DocsController()).build();
        for (String path : new String[]{"/", "/docs", "/docs/"}) {
            mvc.perform(get(path))
                .andExpect(status().isOk())
                .andExpect(forwardedUrl("/docs/index.html"));
        }
    }

    @Test
    void openApiSpecIsValidAndCoversAllControllerGroups() throws Exception {
        ClassPathResource specRes = new ClassPathResource("static/openapi.json");
        assertTrue(specRes.exists(), "static/openapi.json must exist");

        ObjectMapper mapper = new ObjectMapper();
        try (InputStream is = specRes.getInputStream()) {
            JsonNode root = mapper.readTree(is);
            assertEquals("3.0.3", root.path("openapi").asText());
            assertEquals(9, root.path("tags").size());

            JsonNode paths = root.path("paths");
            String[] requiredPaths = {
                "/api/unified/request",
                "/api/unified/ready",
                "/api/gorgon/sign",
                "/api/turing/argus",
                "/api/tt-encrypt/encrypt",
                "/api/tt-encrypt/decrypt",
                "/api/location/base64",
                "/api/signature/generate",
                "/api/bvx2/decompress",
                "/api/enhanced/fingerprint",
                "/api/enhanced/dtrait/generate",
                "/api/enhanced/sword-pack",
                "/api/enhanced/sword-unpack",
                "/api/enhanced/stats-collect/second",
                "/api/mssdk/report",
                "/api/mssdk/get-token"
            };
            for (String p : requiredPaths) {
                assertTrue(paths.has(p), "Missing OpenAPI path: " + p);
            }
        }
    }

    @Test
    void docsHtmlExistsAndLoadsOpenApiSpec() throws Exception {
        ClassPathResource htmlRes = new ClassPathResource("static/docs/index.html");
        assertTrue(htmlRes.exists(), "static/docs/index.html must exist");
        try (InputStream is = htmlRes.getInputStream()) {
            String html = IOUtils.toString(is, StandardCharsets.UTF_8);
            assertTrue(html.contains("/openapi.json"));
        }
    }
}
