package com.anjia.unidbgserver.service;

import java.security.SecureRandom;
import java.util.Map;

/**
 * 豆包 16.0.0 请求结构常量与构造工具。
 *
 * <p>依据真机抓包 {@code api-normal.doubao.com_2026_12_09_13_09_33.har} 对齐：
 * {@code device_register}（#146）与 {@code chat/completion}（#14）的 Query 参数、Header 结构、
 * User-Agent 与链路头。</p>
 *
 * <p>仅覆盖可从抓包确定性还原的部分（URL / UA / 标准头 / 链路头）；
 * {@code tc} 请求体帧与 {@code bd-ticket-guard-*} 每请求签名头需要额外逆向，
 * 此处不伪造占位值。</p>
 */
public final class DoubaoV16RequestSupport {

    private DoubaoV16RequestSupport() {
    }

    private static final SecureRandom RANDOM = new SecureRandom();

    // 16.0.0 构建元信息（抓包固定值）
    public static final String AID = "482431";
    public static final String APP_NAME = "nova_ai";
    public static final String APP_VERSION = "16.0.0";
    public static final String VERSION_CODE = "16.0.0";
    public static final String VERSION_NAME = "16.0.0";
    public static final String BUILD_NUMBER = "16000047";
    public static final String UPDATE_VERSION_CODE = "16000047";
    public static final String CHANNEL = "App Store";
    public static final String SDK_VERSION = "2";
    public static final String PASSPORT_SDK_VERSION = "5.19.0";
    public static final String PASSPORT_SDK_SETTINGS = "device_transfer_s_0,device_transfer_ab_0";
    public static final String BD_TURING_SDK_VERSION = "4.0.2";
    public static final String FLOW_GIT_COMMIT_ID = "0106aa389b24b896b9f0f8b3d1148682c03ae4e0";
    public static final String FLOW_BUILD_JOB_ID = "978353881";
    public static final String FLOW_BUILD_BRANCH = "release/261123";
    public static final String FLOW_PROCESS_ID = "23848";
    public static final String FLOW_PROCESS_NAME = "Grace";
    public static final String FLOW_APP_VARIANT = "doubao";

    /** 抓包设备（iPhone13,2 / iOS 16.1.1）的屏幕与上下文，作为统一请求的缺省设备画像。 */
    public static final String DEFAULT_DEVICE_MODEL = "iPhone13,2";
    public static final String DEFAULT_IOS_VERSION = "16.1.1";
    public static final String SCREEN_WIDTH = "390.0";
    public static final String SCREEN_HEIGHT = "844.0";

    /** 真实 UA 形如：Grace 16.0.0 rv:16000047 (iPhone; iOS 16.1.1; zh_CN) Cronet */
    public static String buildUserAgent(String iosVersion) {
        return "Grace 16.0.0 rv:" + BUILD_NUMBER + " (iPhone; iOS " + iosVersion + "; zh_CN) Cronet";
    }

    /** 形如 00-{32hex}-{16hex}-01 */
    public static String newTraceId() {
        return "00-" + randomHex(32) + "-" + randomHex(16) + "-01";
    }

    public static String nowMillis() {
        return String.valueOf(System.currentTimeMillis());
    }

    private static String randomHex(int len) {
        StringBuilder sb = new StringBuilder(len);
        for (int i = 0; i < len; i++) {
            sb.append("0123456789abcdef".charAt(RANDOM.nextInt(16)));
        }
        return sb.toString();
    }

    /**
     * 设备注册与对话共用的标准请求头（不含签名头、不含 Cookie）。
     *
     * @param deviceRegister true 为 device_register（带 bd-ticket-guard 静态版本头与 x-neptune），
     *                       false 为对话接口（带 x-omni-request）。
     */
    public static void addCommonHeaders(Map<String, String> headers, String iosVersion, boolean deviceRegister) {
        headers.put("sdk-version", SDK_VERSION);
        headers.put("passport-sdk-version", PASSPORT_SDK_VERSION);
        headers.put("passport-sdk-settings", PASSPORT_SDK_SETTINGS);
        headers.put("x-vc-bdturing-sdk-version", BD_TURING_SDK_VERSION);
        headers.put("tt-request-time", nowMillis());
        headers.put("x-tt-trace-id", newTraceId());
        headers.put("accept", "application/json");
        headers.put("accept-encoding", "gzip, deflate");
        headers.put("user-agent", buildUserAgent(iosVersion));
        if (deviceRegister) {
            headers.put("aid", AID);
            headers.put("x-tt-request-tag", "t=0;n=1;s=-1");
            headers.put("x-neptune", "-11|50:51:59");
            // bd-ticket-guard 静态版本头；client-data / ree-public-key 为每请求签名值，需 guard SDK 逆向，未伪造。
            headers.put("bd-ticket-guard-version", "3");
            headers.put("bd-ticket-guard-iteration-version", "3");
        } else {
            headers.put("x-tt-request-tag", "s=1");
            headers.put("x-omni-request", "1");
        }
    }

    /** 对话接口（chat/completion 等）的 doubao_device_* 设备上下文头。 */
    public static void addDeviceContextHeaders(Map<String, String> headers, String deviceModel, String iosVersion) {
        headers.put("doubao_device_brand", "iPhone");
        headers.put("doubao_device_type", deviceModel);
        headers.put("doubao_device_platform", "iphone");
        headers.put("doubao_os_version", iosVersion);
        headers.put("doubao_update_version_code", UPDATE_VERSION_CODE);
    }
}
