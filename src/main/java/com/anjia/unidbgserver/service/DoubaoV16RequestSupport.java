package com.anjia.unidbgserver.service;

import java.io.UnsupportedEncodingException;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Map;
import java.util.regex.Pattern;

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
    private static final Pattern NON_PHONE_CHARS = Pattern.compile("[\\s\\-()]+");
    private static final Pattern SET_COOKIE_SPLIT = Pattern.compile(",\\s*(?=[A-Za-z0-9_.-]+=)");
    private static final Pattern MAX_AGE_ZERO = Pattern.compile("(?:^|;\\s*)max-age\\s*=\\s*0(?:\\s*;|$)", Pattern.CASE_INSENSITIVE);
    private static final char[] HEX_LOWER = "0123456789abcdef".toCharArray();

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

    /** 每次生成独立的客户端进程号，避免复用固定样本 PID。 */
    public static String newProcessId() {
        return String.valueOf(10000 + RANDOM.nextInt(50000));
    }

    /**
     * 纯 Java 构造 16.0.0 业务接口完整 URL（如 /im/conversation/main、/im/message/share/save），
     * 不依赖任何 HAR 文件，全部参数由当前设备档案动态生成。
     */
    public static String buildBusinessUrl(String baseUrl, EnhancedDeviceFingerprintService.DeviceFingerprint fp) {
        String deviceModel = (fp != null && fp.getDeviceModel() != null && !fp.getDeviceModel().isEmpty())
            ? fp.getDeviceModel()
            : DEFAULT_DEVICE_MODEL;
        String iosVersion = (fp != null && fp.getIosVersion() != null && !fp.getIosVersion().isEmpty())
            ? fp.getIosVersion()
            : DEFAULT_IOS_VERSION;
        String screenWidth = (fp != null && fp.getScreenWidth() != null && !fp.getScreenWidth().isEmpty())
            ? fp.getScreenWidth()
            : EnhancedDeviceFingerprintService.resolveScreenWidth(deviceModel);
        String screenHeight = (fp != null && fp.getScreenHeight() != null && !fp.getScreenHeight().isEmpty())
            ? fp.getScreenHeight()
            : EnhancedDeviceFingerprintService.resolveScreenHeight(deviceModel);

        Map<String, String> params = new LinkedHashMap<>();
        params.put("aid", AID);
        params.put("app_name", APP_NAME);
        params.put("app_version", APP_VERSION);
        params.put("version_code", VERSION_CODE);
        params.put("version_name", VERSION_NAME);
        params.put("build_number", BUILD_NUMBER);
        params.put("update_version_code", UPDATE_VERSION_CODE);
        params.put("doubao_update_version_code", UPDATE_VERSION_CODE);
        params.put("channel", CHANNEL);
        params.put("pkg_type", "release_version");
        params.put("flow_git_commit_id", FLOW_GIT_COMMIT_ID);
        params.put("flow_build_job_id", FLOW_BUILD_JOB_ID);
        params.put("flow_build_branch", FLOW_BUILD_BRANCH);
        params.put("flow_process_id", newProcessId());
        params.put("flow_process_name", FLOW_PROCESS_NAME);
        params.put("flow_app_variant", FLOW_APP_VARIANT);
        params.put("flow_im_arch", "v2");
        params.put("device_type", deviceModel);
        params.put("doubao_device_type", deviceModel);
        params.put("device_brand", "iPhone");
        params.put("doubao_device_brand", "iPhone");
        params.put("device_platform", "iphone");
        params.put("doubao_device_platform", "iphone");
        params.put("os_version", iosVersion);
        params.put("doubao_os_version", iosVersion);
        params.put("screen_width", screenWidth);
        params.put("screen_height", screenHeight);
        params.put("ac", "WIFI");
        params.put("cellularProvider", CHANNEL);
        params.put("carrier", "");
        params.put("carrier_region", "");
        params.put("mcc_mnc", "");
        params.put("sim_region", "");
        if (fp != null && fp.getDeviceId() != null && fp.getDeviceId() > 0L) {
            params.put("device_id", String.valueOf(fp.getDeviceId()));
        }
        if (fp != null && fp.getInstallId() != null && fp.getInstallId() > 0L) {
            params.put("iid", String.valueOf(fp.getInstallId()));
        }
        params.put("openudid", (fp != null && fp.getOpenudid() != null) ? fp.getOpenudid() : "");
        params.put("klink_egdi", (fp != null && fp.getKlinkEgdi() != null) ? fp.getKlinkEgdi() : "");
        params.put("language", "zh");
        params.put("app_language", "zh");
        params.put("system_language_detail", "zh-CN");
        params.put("region", "CN");
        params.put("tz_name", "Asia/Shanghai");
        String uid = (fp != null && fp.getUid() != null) ? fp.getUid() : "";
        boolean loggedIn = fp != null && fp.isLoggedIn();
        params.put("uid", uid);
        params.put("user_is_login", loggedIn ? "1" : "0");
        params.put("use-olympus-account", "1");
        params.put("dora_status", "0");
        params.put("is_dora_user", "0");
        params.put("enterprise_mode", "0");
        params.put("ttnet_heartbeat_interval", "15");
        params.put("ttnet_timeout_millis", "15000");

        StringBuilder sb = new StringBuilder(baseUrl);
        char sep = baseUrl.contains("?") ? '&' : '?';
        for (Map.Entry<String, String> entry : params.entrySet()) {
            sb.append(sep).append(entry.getKey()).append('=').append(encodeQueryValue(entry.getValue()));
            sep = '&';
        }
        return sb.toString();
    }

    private static String encodeQueryValue(String value) {
        if (value == null || value.isEmpty()) {
            return "";
        }
        try {
            return URLEncoder.encode(value, "UTF-8").replace("+", "%20");
        } catch (UnsupportedEncodingException e) {
            return value;
        }
    }

    private static String randomHex(int len) {
        StringBuilder sb = new StringBuilder(len);
        for (int i = 0; i < len; i++) {
            sb.append("0123456789abcdef".charAt(RANDOM.nextInt(16)));
        }
        return sb.toString();
    }

    /**
     * 设备注册与对话共用的标准请求头（不含签名头、不含 Cookie、不含半套 bd-ticket-guard 头）。
     *
     * @param deviceRegister true 为 device_register（带 aid / x-neptune / t=0;n=1;s=-1），
     *                       false 为业务接口（带 x-omni-request）。
     */
    public static void addCommonHeaders(Map<String, String> headers, String iosVersion, boolean deviceRegister) {
        addCommonHeaders(headers, iosVersion, deviceRegister, null);
    }

    /**
     * 按请求路径补充标准链路头（例如 /im/conversation/main 使用 s=-1，/chat/completion 使用 s=1）。
     */
    public static void addCommonHeaders(Map<String, String> headers, String iosVersion,
                                        boolean deviceRegister, String requestPath) {
        headers.put("sdk-version", SDK_VERSION);
        headers.put("passport-sdk-version", PASSPORT_SDK_VERSION);
        headers.put("passport-sdk-settings", PASSPORT_SDK_SETTINGS);
        headers.put("x-vc-bdturing-sdk-version", BD_TURING_SDK_VERSION);
        headers.put("tt-request-time", nowMillis());
        headers.put("x-tt-trace-id", newTraceId());
        headers.put("accept", "application/json");
        headers.put("accept-encoding", "gzip, deflate");
        headers.put("user-agent", buildUserAgent(iosVersion));
        headers.put("x-tt-request-tag", resolveRequestTag(deviceRegister, requestPath));
        if (deviceRegister) {
            headers.put("aid", AID);
            headers.put("x-neptune", "-11|50:51:59");
            // 不再注入半套 bd-ticket-guard-version / iteration-version：
            // 真机抓包中 TicketGuard 头始终成套出现，缺 client-data / ree-public-key 时不应发半套头。
        } else {
            headers.put("x-omni-request", "1");
        }
    }

    public static String resolveRequestTag(boolean deviceRegister, String requestPath) {
        if (deviceRegister) {
            return "t=0;n=1;s=-1";
        }
        if (requestPath != null && requestPath.contains("/im/conversation/")) {
            return "s=-1";
        }
        return "s=1";
    }

    /** 对话接口（chat/completion 等）的 doubao_device_* 设备上下文头。 */
    public static void addDeviceContextHeaders(Map<String, String> headers, String deviceModel, String iosVersion) {
        headers.put("doubao_device_brand", "iPhone");
        headers.put("doubao_device_type", deviceModel);
        headers.put("doubao_device_platform", "iphone");
        headers.put("doubao_os_version", iosVersion);
        headers.put("doubao_update_version_code", UPDATE_VERSION_CODE);
    }

    /**
     * 规范化国际手机号为 {@code +<区号><号码>}（支持 +86 / +852 等区号，去空格/横杠并自动补 '+'）。
     */
    public static String normalizeMobile(String mobile) {
        if (mobile == null || mobile.trim().isEmpty()) {
            throw new IllegalArgumentException("手机号不能为空");
        }
        String cleaned = NON_PHONE_CHARS.matcher(mobile.trim()).replaceAll("");
        if (!cleaned.startsWith("+")) {
            cleaned = "+" + cleaned;
        }
        String digits = cleaned.substring(1);
        if (digits.length() < 7) {
            throw new IllegalArgumentException("非法手机号格式: " + mobile);
        }
        for (int i = 0; i < digits.length(); i++) {
            char c = digits.charAt(i);
            if (c < '0' || c > '9') {
                throw new IllegalArgumentException("非法手机号格式: " + mobile);
            }
        }
        return cleaned;
    }

    /**
     * 字节 Passport {@code mix_mode=1} 的 XOR 0x05 小写十六进制编码。
     */
    public static String xorHex(String plain) {
        if (plain == null) {
            return "";
        }
        byte[] bytes = plain.getBytes(StandardCharsets.UTF_8);
        char[] out = new char[bytes.length * 2];
        for (int i = 0; i < bytes.length; i++) {
            int v = (bytes[i] & 0xFF) ^ 0x05;
            out[i * 2] = HEX_LOWER[v >>> 4];
            out[i * 2 + 1] = HEX_LOWER[v & 0x0F];
        }
        return new String(out);
    }

    /**
     * 构造豆包 16.0.0 Passport AccountSDK 接口完整 URL（对齐 HAR /passport/* 62 键结构）。
     */
    public static String buildPassportUrl(String baseUrl, EnhancedDeviceFingerprintService.DeviceFingerprint fp) {
        String deviceModel = (fp != null && fp.getDeviceModel() != null && !fp.getDeviceModel().isEmpty())
            ? fp.getDeviceModel()
            : DEFAULT_DEVICE_MODEL;
        String iosVersion = (fp != null && fp.getIosVersion() != null && !fp.getIosVersion().isEmpty())
            ? fp.getIosVersion()
            : DEFAULT_IOS_VERSION;
        String resolution = (fp != null && fp.getResolution() != null && !fp.getResolution().isEmpty())
            ? fp.getResolution()
            : EnhancedDeviceFingerprintService.resolveResolution(deviceModel);
        String screenWidth = (fp != null && fp.getScreenWidth() != null && !fp.getScreenWidth().isEmpty())
            ? fp.getScreenWidth()
            : EnhancedDeviceFingerprintService.resolveScreenWidth(deviceModel);
        String screenHeight = (fp != null && fp.getScreenHeight() != null && !fp.getScreenHeight().isEmpty())
            ? fp.getScreenHeight()
            : EnhancedDeviceFingerprintService.resolveScreenHeight(deviceModel);
        String iidStr = (fp != null && fp.getInstallId() != null && fp.getInstallId() > 0L)
            ? String.valueOf(fp.getInstallId())
            : "";

        Map<String, String> params = new LinkedHashMap<>();
        params.put("aid", AID);
        params.put("app_name", APP_NAME);
        params.put("app_version", APP_VERSION);
        params.put("version_code", VERSION_CODE);
        params.put("version_name", VERSION_NAME);
        params.put("build_number", BUILD_NUMBER);
        params.put("update_version_code", UPDATE_VERSION_CODE);
        params.put("doubao_update_version_code", UPDATE_VERSION_CODE);
        params.put("channel", CHANNEL);
        params.put("pkg_type", "release_version");
        params.put("flow_git_commit_id", FLOW_GIT_COMMIT_ID);
        params.put("flow_build_job_id", FLOW_BUILD_JOB_ID);
        params.put("flow_build_branch", FLOW_BUILD_BRANCH);
        params.put("flow_process_id", newProcessId());
        params.put("flow_process_name", FLOW_PROCESS_NAME);
        params.put("flow_app_variant", FLOW_APP_VARIANT);
        params.put("device_type", deviceModel);
        params.put("doubao_device_type", deviceModel);
        params.put("device_brand", "iPhone");
        params.put("doubao_device_brand", "iPhone");
        params.put("device_platform", "iphone");
        params.put("doubao_device_platform", "iphone");
        params.put("os_version", iosVersion);
        params.put("doubao_os_version", iosVersion);
        params.put("screen_width", screenWidth);
        params.put("screen_height", screenHeight);
        params.put("ac", "WIFI");
        params.put("cellularProvider", CHANNEL);
        params.put("carrier", "");
        params.put("carrier_region", "");
        params.put("mcc_mnc", "");
        params.put("sim_region", "");
        if (fp != null && fp.getDeviceId() != null && fp.getDeviceId() > 0L) {
            params.put("device_id", String.valueOf(fp.getDeviceId()));
        }
        if (!iidStr.isEmpty()) {
            params.put("iid", iidStr);
        }
        params.put("openudid", (fp != null && fp.getOpenudid() != null) ? fp.getOpenudid() : "");
        params.put("klink_egdi", (fp != null && fp.getKlinkEgdi() != null) ? fp.getKlinkEgdi() : "");
        params.put("language", "zh");
        params.put("app_language", "zh");
        params.put("system_language_detail", "zh-CN");
        params.put("region", "CN");
        params.put("tz_name", "Asia/Shanghai");
        params.put("uid", (fp != null && fp.getUid() != null) ? fp.getUid() : "");
        params.put("user_is_login", (fp != null && fp.isLoggedIn()) ? "1" : "0");
        params.put("use-olympus-account", "1");
        params.put("dora_status", "0");
        params.put("is_dora_user", "0");
        params.put("enterprise_mode", "0");
        params.put("ttnet_heartbeat_interval", "15");
        params.put("ttnet_timeout_millis", "15000");
        // AccountSDK / Passport 专属 13 键
        params.put("app_version_in_dbact_sdk", "16.0.0.47");
        params.put("doubao_account_sdk_version", "0.0.2");
        params.put("identity_token_client_request", "1");
        params.put("install_id", iidStr);
        params.put("is_from_ttaccountsdk", "1");
        params.put("multi_login", "1");
        params.put("os_type", "5");
        params.put("passport-sdk-version", PASSPORT_SDK_VERSION);
        params.put("passport_support_flow", "flow_ban,verify");
        params.put("resolution", resolution);
        params.put("ssmix", "a");
        params.put("terminal_type", "4");
        params.put("use_new_token_expire_rule", "1");

        StringBuilder sb = new StringBuilder(baseUrl);
        char sep = baseUrl.contains("?") ? '&' : '?';
        for (Map.Entry<String, String> entry : params.entrySet()) {
            sb.append(sep).append(entry.getKey()).append('=').append(encodeQueryValue(entry.getValue()));
            sep = '&';
        }
        return sb.toString();
    }

    /**
     * 解析逗号拼接的多条 {@code Set-Cookie} 响应头（安全跳过 {@code Expires=Tue, ...} 逗号，
     * 过滤 {@code Max-Age=0} 清除项，同名 Cookie 后值覆盖前值）。
     */
    public static Map<String, String> parseSetCookieHeader(String setCookieHeader) {
        Map<String, String> out = new LinkedHashMap<>();
        if (setCookieHeader == null || setCookieHeader.trim().isEmpty()) {
            return out;
        }
        String[] entries = SET_COOKIE_SPLIT.split(setCookieHeader);
        for (String entry : entries) {
            if (entry == null) {
                continue;
            }
            String trimmed = entry.trim();
            int semi = trimmed.indexOf(';');
            String pair = semi >= 0 ? trimmed.substring(0, semi).trim() : trimmed;
            int eq = pair.indexOf('=');
            if (eq <= 0) {
                continue;
            }
            String name = pair.substring(0, eq).trim();
            String value = pair.substring(eq + 1).trim();
            if (name.isEmpty()) {
                continue;
            }
            if (value.isEmpty() || MAX_AGE_ZERO.matcher(trimmed).find()) {
                out.remove(name);
                continue;
            }
            out.put(name, value);
        }
        return out;
    }

    /**
     * 将表单键值对编码为 {@code application/x-www-form-urlencoded} 请求体。
     */
    public static String encodeFormUrlEncoded(Map<String, String> form) {
        if (form == null || form.isEmpty()) {
            return "";
        }
        StringBuilder sb = new StringBuilder();
        for (Map.Entry<String, String> entry : form.entrySet()) {
            if (entry.getKey() == null) {
                continue;
            }
            if (sb.length() > 0) {
                sb.append('&');
            }
            try {
                sb.append(URLEncoder.encode(entry.getKey(), "UTF-8"))
                  .append('=')
                  .append(URLEncoder.encode(entry.getValue() == null ? "" : entry.getValue(), "UTF-8"));
            } catch (UnsupportedEncodingException e) {
                throw new IllegalStateException("UTF-8 encoding unavailable", e);
            }
        }
        return sb.toString();
    }

    /** 判断某 Header 名（忽略大小写）是否为仅对话接口使用的 doubao_* 设备头。 */
    public static boolean isDoubaoDeviceContextHeader(String headerName) {
        if (headerName == null) {
            return false;
        }
        String lower = headerName.toLowerCase(Locale.ROOT);
        return lower.startsWith("doubao_") || "x-omni-request".equals(lower);
    }
}
