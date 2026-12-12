package com.anjia.unidbgserver.service;

import org.junit.jupiter.api.Test;

import java.util.LinkedHashMap;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Pure offline unit tests for {@link DoubaoV16RequestSupport}.
 * No local IPA, device, or network access required.
 */
class DoubaoV16RequestSupportTest {

    @Test
    void deviceRegisterHeadersOmitPartialTicketGuardAndSetExpectedTag() {
        Map<String, String> headers = new LinkedHashMap<>();
        DoubaoV16RequestSupport.addCommonHeaders(headers, "16.1.1", true);

        assertEquals("482431", headers.get("aid"));
        assertEquals("t=0;n=1;s=-1", headers.get("x-tt-request-tag"));
        assertEquals("-11|50:51:59", headers.get("x-neptune"));
        assertEquals("Grace 16.0.0 rv:16000047 (iPhone; iOS 16.1.1; zh_CN) Cronet", headers.get("user-agent"));
        assertFalse(headers.containsKey("bd-ticket-guard-version"),
            "Should not emit partial bd-ticket-guard-version without complete TicketGuard headers");
        assertFalse(headers.containsKey("bd-ticket-guard-iteration-version"),
            "Should not emit partial bd-ticket-guard-iteration-version without complete TicketGuard headers");
        assertFalse(headers.containsKey("x-omni-request"));
    }

    @Test
    void businessHeadersSelectRequestTagByEndpointPath() {
        Map<String, String> convHeaders = new LinkedHashMap<>();
        DoubaoV16RequestSupport.addCommonHeaders(convHeaders, "16.1.1", false, "/im/conversation/main");
        assertEquals("s=-1", convHeaders.get("x-tt-request-tag"));
        assertEquals("1", convHeaders.get("x-omni-request"));

        Map<String, String> chatHeaders = new LinkedHashMap<>();
        DoubaoV16RequestSupport.addCommonHeaders(chatHeaders, "16.1.1", false, "/chat/completion");
        assertEquals("s=1", chatHeaders.get("x-tt-request-tag"));
        assertEquals("1", chatHeaders.get("x-omni-request"));

        Map<String, String> defaultHeaders = new LinkedHashMap<>();
        DoubaoV16RequestSupport.addCommonHeaders(defaultHeaders, "16.1.1", false);
        assertEquals("s=1", defaultHeaders.get("x-tt-request-tag"));
    }

    @Test
    void buildBusinessUrlEncodesQueryValuesAndIncludesRegisteredIds() {
        EnhancedDeviceFingerprintService.DeviceFingerprint fp =
            new EnhancedDeviceFingerprintService.DeviceFingerprint();
        fp.setDeviceModel("iPhone13,2");
        fp.setIosVersion("16.1.1");
        fp.setDeviceId(3541997363421228L);
        fp.setInstallId(3902583381432480L);
        fp.setOpenudid("abcdef0123456789");

        String url = DoubaoV16RequestSupport.buildBusinessUrl(
            "https://api-normal.doubao.com/im/conversation/main", fp);
        assertFalse(url.contains(" "));
        assertTrue(url.contains("channel=App%20Store"));
        assertTrue(url.contains("device_type=iPhone13%2C2"));
        assertTrue(url.contains("device_id=3541997363421228"));
        assertTrue(url.contains("iid=3902583381432480"));
    }
}
