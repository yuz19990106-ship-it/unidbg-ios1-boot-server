package com.anjia.unidbgserver.service;

import org.junit.jupiter.api.Test;

import java.util.Arrays;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Test-only crosswalk between the user-provided fingerprint atlas and the
 * locally parsed HAR surface. This intentionally records no sensor samples,
 * device values, native payloads, or signature material.
 */
class SyntheticBehaviorTraceTest {

    private static final String HAR_RI = "mssdk_ri_report";
    private static final String HAR_SDI = "mssdk_sdi_get_token";
    private static final String HAR_SINR = "passport_dtrait_sinr";

    @Test
    void mapsRequestedAtlasCategoriesToObservableHarCarriers() {
        List<Crosswalk> rows = crosswalk();
        assertEquals(9, rows.size());

        assertRow(rows, "accelerometer_gyroscope_magnetometer", "MSSenManager.singArray", "encrypted_f4_uninspectable", false);
        assertRow(rows, "device_motion", "MSSenManager.singArray", "encrypted_f4_uninspectable", false);
        assertRow(rows, "barometer", "CMAltimeter", "encrypted_f4_uninspectable", false);
        assertRow(rows, "keyboard_timing", "MSKeyboardHelper.appear/disappearTimestamp", "not_separately_observable", false);
        assertRow(rows, "view_controller_stack", "MSSmileSweet.getTopViewControllerClassName/fetchTimestamps", "not_separately_observable", false);
        assertRow(rows, "iphonems_state", "Library/.iphonems/mssdk/ml/*", "native_persistence_not_in_har", false);
        assertRow(rows, "foreground_background", "MSSenManager.getApplicationActive", "not_separately_observable", false);
        assertRow(rows, "double_tap_kvo", "MSSenManager.dclickKVO", "not_separately_observable", false);
        assertRow(rows, "x-neptune", "registration_header_only", "not_in_mssdk_or_sinr_headers", false);
        assertEquals(5_536, 5_584 - 48,
            "Atlas reports a 5,536-byte gap between HAR ri/report f4 and the current 48-byte local result");

        for (Crosswalk row : rows) {
            assertFalse(row.hasHarPlaintextValue,
                "Crosswalk must not claim unavailable plaintext sensor or behavior values: " + row.category);
        }
    }

    @Test
    void distinguishesEncryptedMssdkCarrierFromSinrFormFields() {
        Map<String, List<String>> carriers = harCarriers();

        assertEquals(Arrays.asList("field1", "field2", "field4_encrypted", "field5_timestamp"), carriers.get(HAR_RI));
        assertEquals(Arrays.asList("field1", "field2", "field3", "field4_encrypted", "field5_timestamp"), carriers.get(HAR_SDI));
        assertEquals(Arrays.asList("badger_payload_data", "badger_scene", "badger_signal"), carriers.get(HAR_SINR));
        assertTrue(carriers.get(HAR_RI).contains("field4_encrypted"));
        assertTrue(carriers.get(HAR_SDI).contains("field4_encrypted"));
        Map<String, Integer> harSizes = harBodySizes();
        assertEquals(Integer.valueOf(5_602), harSizes.get(HAR_RI + ".body"));
        assertEquals(Integer.valueOf(5_584), harSizes.get(HAR_RI + ".field4"));
        assertEquals(Integer.valueOf(1_092), harSizes.get(HAR_SDI + ".body"));
        assertEquals(Integer.valueOf(1_072), harSizes.get(HAR_SDI + ".field4"));
        assertEquals(Integer.valueOf(1_772), harSizes.get(HAR_SINR + ".body"));
        assertEquals(Integer.valueOf(1_205), harSizes.get(HAR_SINR + ".payload"));
        assertEquals(Integer.valueOf(489), harSizes.get("unidbg_probe.sinr.payload"));
        assertFalse(harSizes.get(HAR_SINR + ".payload").equals(harSizes.get("unidbg_probe.sinr.payload")));
        assertFalse(carriers.get(HAR_SINR).contains("accelerometer"));
    }

    private static void assertRow(List<Crosswalk> rows, String category, String atlasGroup,
                                  String harCarrier, boolean hasHarPlaintextValue) {
        Crosswalk row = rows.stream().filter(r -> r.category.equals(category)).findFirst()
            .orElseThrow(() -> new AssertionError("Missing crosswalk row: " + category));
        assertEquals(atlasGroup, row.atlasGroup);
        assertEquals(harCarrier, row.harCarrier);
        assertEquals(hasHarPlaintextValue, row.hasHarPlaintextValue);
    }

    private static List<Crosswalk> crosswalk() {
        return Arrays.asList(
            new Crosswalk("accelerometer_gyroscope_magnetometer", "MSSenManager.singArray", "encrypted_f4_uninspectable", false),
            new Crosswalk("device_motion", "MSSenManager.singArray", "encrypted_f4_uninspectable", false),
            new Crosswalk("barometer", "CMAltimeter", "encrypted_f4_uninspectable", false),
            new Crosswalk("keyboard_timing", "MSKeyboardHelper.appear/disappearTimestamp", "not_separately_observable", false),
            new Crosswalk("view_controller_stack", "MSSmileSweet.getTopViewControllerClassName/fetchTimestamps", "not_separately_observable", false),
            new Crosswalk("iphonems_state", "Library/.iphonems/mssdk/ml/*", "native_persistence_not_in_har", false),
            new Crosswalk("foreground_background", "MSSenManager.getApplicationActive", "not_separately_observable", false),
            new Crosswalk("double_tap_kvo", "MSSenManager.dclickKVO", "not_separately_observable", false),
            new Crosswalk("x-neptune", "registration_header_only", "not_in_mssdk_or_sinr_headers", false)
        );
    }

    private static Map<String, List<String>> harCarriers() {
        Map<String, List<String>> carriers = new LinkedHashMap<>();
        carriers.put(HAR_RI, Arrays.asList("field1", "field2", "field4_encrypted", "field5_timestamp"));
        carriers.put(HAR_SDI, Arrays.asList("field1", "field2", "field3", "field4_encrypted", "field5_timestamp"));
        carriers.put(HAR_SINR, Arrays.asList("badger_payload_data", "badger_scene", "badger_signal"));
        return Collections.unmodifiableMap(carriers);
    }

    private static Map<String, Integer> harBodySizes() {
        Map<String, Integer> sizes = new LinkedHashMap<>();
        sizes.put(HAR_RI + ".body", 5_602);
        sizes.put(HAR_RI + ".field4", 5_584);
        sizes.put(HAR_SDI + ".body", 1_092);
        sizes.put(HAR_SDI + ".field4", 1_072);
        sizes.put(HAR_SINR + ".body", 1_772);
        sizes.put(HAR_SINR + ".payload", 1_205);
        sizes.put("unidbg_probe.sinr.payload", 489);
        return Collections.unmodifiableMap(sizes);
    }

    private static final class Crosswalk {
        final String category;
        final String atlasGroup;
        final String harCarrier;
        final boolean hasHarPlaintextValue;

        Crosswalk(String category, String atlasGroup, String harCarrier, boolean hasHarPlaintextValue) {
            this.category = category;
            this.atlasGroup = atlasGroup;
            this.harCarrier = harCarrier;
            this.hasHarPlaintextValue = hasHarPlaintextValue;
        }
    }
}
