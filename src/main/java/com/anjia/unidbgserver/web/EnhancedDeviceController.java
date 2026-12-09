package com.anjia.unidbgserver.web;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import com.anjia.unidbgserver.service.EnhancedDeviceFingerprintService;
import com.anjia.unidbgserver.service.EnhancedDeviceFingerprintService.DeviceFingerprint;
import com.anjia.unidbgserver.service.DoubaoV16RequestSupport;
import com.anjia.unidbgserver.service.OutboundHttpClientService;
import com.anjia.unidbgserver.service.TTEncryptServiceWorker;
import com.anjia.unidbgserver.service.GorgonServiceWorker;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import javax.annotation.Resource;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.UnsupportedEncodingException;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.*;
import java.util.zip.GZIPOutputStream;

/**
 * 增强的设备注册控制器
 * 基于Frida逆向分析结果实现
 */
@RestController
@RequestMapping(path = "/api/enhanced", produces = MediaType.APPLICATION_JSON_VALUE)
public class EnhancedDeviceController {
    private static final Logger log = LoggerFactory.getLogger(EnhancedDeviceController.class);


    @Resource
    private EnhancedDeviceFingerprintService fingerprintService;

    @Resource(name = "ttEncryptWorker")
    private TTEncryptServiceWorker ttEncryptWorker;

    @Resource(name = "gorgonWorker")
    private GorgonServiceWorker gorgonWorker;

    @org.springframework.beans.factory.annotation.Autowired(required = false)
    private OutboundHttpClientService outboundHttpClientService;

    /**
     * 生成新的设备指纹
     * GET /api/enhanced/fingerprint
     */
    @GetMapping("fingerprint")
    public Map<String, Object> generateFingerprint() {
        DeviceFingerprint fingerprint = fingerprintService.generateFullFingerprint();

        Map<String, Object> result = new HashMap<>();
        result.put("idfv", fingerprint.getIdfv());
        result.put("openudid", fingerprint.getOpenudid());
        result.put("clientudid", fingerprint.getClientudid());
        result.put("device_model", fingerprint.getDeviceModel());
        result.put("ios_version", fingerprint.getIosVersion());
        result.put("device_id", fingerprint.getDeviceId());
        result.put("install_id", fingerprint.getInstallId());

        log.info("生成设备指纹: device_id={}", fingerprint.getDeviceId());
        return result;
    }

    /**
     * 测试设备注册（对齐 iOS 16.0.0 真机 device_register：新设备指纹 + GZIP + tcEncrypt）
     * POST /api/enhanced/register
     *
     * @param fresh 默认 true：每次重置生成全新 vendor_id/cdid，不携带旧 device_id/old_did/klink_egdi
     */
    @PostMapping("register")
    public ResponseEntity<Map<String, Object>> testRegister(
        @RequestParam(required = false, defaultValue = "true") boolean fresh
    ) {
        try {
            if (fresh) {
                fingerprintService.resetFingerprint();
            }
            // 生成设备指纹
            DeviceFingerprint fingerprint = fingerprintService.generateFullFingerprint();
            if (fresh) {
                fingerprint.setDeviceId(0L);
                fingerprint.setInstallId(0L);
            }

            // 构造 16.0.0 真机对齐的注册请求 body（新设备模式：不含旧 device_id / old_did / klink_egdi）
            Map<String, Object> body = buildRegistrationBody(fingerprint);

            // 真机 16.0.0 链路：JSON -> GZIP (0x1f8b) -> tcEncrypt (74 63 05 10 00 00 + 32B seed + AES-128-CBC)
            String bodyJson = com.alibaba.fastjson.JSON.toJSONString(body);
            byte[] gzippedBody = gzipCompress(bodyJson.getBytes(StandardCharsets.UTF_8));
            byte[] encryptedBody = ttEncryptWorker.tcEncrypt(gzippedBody).get();

            // 构造URL
            String url = buildRegistrationUrl(fingerprint);

            // 生成签名（tt_data=a 请求应直接对线上加密后的二进制请求体进行签名）
            Map<String, String> signs = gorgonWorker.getGorgon(url, encryptedBody).get();

            // 组装真实请求头并发送到豆包 device_register 接口（16.0.0 结构对齐 HAR #146）
            Map<String, String> reqHeaders = new LinkedHashMap<>(signs);
            reqHeaders.put("Content-Type", "application/octet-stream;tt-data=a");
            DoubaoV16RequestSupport.addCommonHeaders(reqHeaders, fingerprint.getIosVersion(), true);

            OutboundHttpClientService client = outboundHttpClientService != null
                ? outboundHttpClientService
                : new OutboundHttpClientService();
            OutboundHttpClientService.OutboundResponse upstream =
                client.send("POST", url, reqHeaders, encryptedBody);

            // 返回真实注册响应结果（兼容 Java 8，不使用 Map.of）
            Map<String, Object> fpSummary = new LinkedHashMap<>();
            fpSummary.put("vendor_id", fingerprint.getIdfv());
            fpSummary.put("cdid", fingerprint.getClientudid());
            fpSummary.put("device_model", fingerprint.getDeviceModel());
            fpSummary.put("ios_version", fingerprint.getIosVersion());
            fpSummary.put("fresh", fresh);

            Map<String, Object> result = new LinkedHashMap<>();
            result.put("status", "sent");
            result.put("fingerprint", fpSummary);
            result.put("url", url);
            result.put("url_length", url.length());
            result.put("plain_body_length", bodyJson.getBytes(StandardCharsets.UTF_8).length);
            result.put("gzip_body_length", gzippedBody.length);
            result.put("encrypted_body_length", encryptedBody.length);
            result.put("has_signs", !signs.isEmpty());
            result.put("signs", signs);
            result.put("upstream", upstream.toMap());
            result.put("message", "已真实发送 16.0.0 tc 设备注册请求，上游状态码: " + upstream.getStatus());

            log.info("真实设备注册完成: vendorId={} cdid={} upstreamStatus={} respBytes={}",
                fingerprint.getIdfv(), fingerprint.getClientudid(), upstream.getStatus(), upstream.getBodyBytes().length);
            return ResponseEntity.ok(result);

        } catch (Exception e) {
            log.error("测试注册失败", e);
            Map<String, Object> error = new HashMap<>();
            error.put("status", "error");
            error.put("message", e.getMessage());
            return ResponseEntity.status(HttpStatus.INTERNAL_SERVER_ERROR).body(error);
        }
    }

    /**
     * 重置设备指纹
     * POST /api/enhanced/reset
     */
    @PostMapping("reset")
    public Map<String, Object> resetFingerprint() {
        fingerprintService.resetFingerprint();

        Map<String, Object> result = new HashMap<>();
        result.put("status", "success");
        result.put("message", "设备指纹已重置");
        return result;
    }

    /**
     * 构造注册请求URL（16.0.0 对齐 HAR #146 device_register）
     * 域名从 api5-normal-gl 切换为 api-normal，Query 参数补全至真机 16.0.0 结构。
     */
    String buildRegistrationUrl(DeviceFingerprint fingerprint) {
        StringBuilder url = new StringBuilder("https://api-normal.doubao.com/service/2/device_register/?");

        Map<String, String> params = new LinkedHashMap<>();
        // 设备标识（续期注册样式：带本地生成的 device_id；首次注册应为 0）
        params.put("device_id", String.valueOf(fingerprint.getDeviceId()));
        params.put("is_activated", "0");  // 16.0.0 抓包实值为 0
        // 应用与构建元信息
        params.put("aid", DoubaoV16RequestSupport.AID);
        params.put("tt_data", "a");
        params.put("app_name", DoubaoV16RequestSupport.APP_NAME);
        params.put("app_version", DoubaoV16RequestSupport.APP_VERSION);
        params.put("version_code", DoubaoV16RequestSupport.VERSION_CODE);
        params.put("version_name", DoubaoV16RequestSupport.VERSION_NAME);
        params.put("build_number", DoubaoV16RequestSupport.BUILD_NUMBER);
        params.put("update_version_code", DoubaoV16RequestSupport.UPDATE_VERSION_CODE);
        params.put("doubao_update_version_code", DoubaoV16RequestSupport.UPDATE_VERSION_CODE);
        params.put("channel", DoubaoV16RequestSupport.CHANNEL);
        params.put("pkg_type", "release_version");
        params.put("flow_git_commit_id", DoubaoV16RequestSupport.FLOW_GIT_COMMIT_ID);
        params.put("flow_build_job_id", DoubaoV16RequestSupport.FLOW_BUILD_JOB_ID);
        params.put("flow_build_branch", DoubaoV16RequestSupport.FLOW_BUILD_BRANCH);
        params.put("flow_process_id", DoubaoV16RequestSupport.FLOW_PROCESS_ID);
        params.put("flow_process_name", DoubaoV16RequestSupport.FLOW_PROCESS_NAME);
        params.put("flow_app_variant", DoubaoV16RequestSupport.FLOW_APP_VARIANT);
        // 设备硬件 / 系统 / 网络
        params.put("device_type", fingerprint.getDeviceModel());
        params.put("doubao_device_type", fingerprint.getDeviceModel());
        params.put("device_brand", "iPhone");
        params.put("doubao_device_brand", "iPhone");
        params.put("device_platform", "iphone");
        params.put("doubao_device_platform", "iphone");
        params.put("os_version", fingerprint.getIosVersion());
        params.put("doubao_os_version", fingerprint.getIosVersion());
        params.put("screen_width", DoubaoV16RequestSupport.SCREEN_WIDTH);
        params.put("screen_height", DoubaoV16RequestSupport.SCREEN_HEIGHT);
        params.put("ac", "WIFI");
        params.put("cellularProvider", DoubaoV16RequestSupport.CHANNEL);
        params.put("carrier", "");
        params.put("carrier_region", "");
        params.put("mcc_mnc", "");
        params.put("sim_region", "");
        params.put("openudid", "");  // 16.0.0 抓包 Query 中 openudid 为空（真实值在 tc 帧内）
        params.put("klink_egdi", ""); // 首次注册为空；续期注册由服务端下发后带回
        // 语言 / 地区 / 时区
        params.put("language", "zh");
        params.put("app_language", "zh");
        params.put("system_language_detail", "zh-CN");
        params.put("region", "CN");
        params.put("tz_name", "Asia/Shanghai");
        // 账号与实验状态
        params.put("uid", "");
        params.put("user_is_login", "0");
        params.put("use-olympus-account", "1");
        params.put("dora_status", "0");
        params.put("is_dora_user", "0");
        params.put("enterprise_mode", "0");
        params.put("ttnet_heartbeat_interval", "15");
        params.put("ttnet_timeout_millis", "15000");

        params.forEach((k, v) -> {
            if (url.charAt(url.length() - 1) != '?') {
                url.append("&");
            }
            url.append(k).append("=").append(encodeQueryValue(v));
        });

        return url.toString();
    }

    private static String encodeQueryValue(String value) {
        try {
            return URLEncoder.encode(value == null ? "" : value, "UTF-8").replace("+", "%20");
        } catch (UnsupportedEncodingException e) {
            throw new IllegalStateException("UTF-8 encoding unavailable", e);
        }
    }

    /**
     * 构造 16.0.0 真机对齐的注册请求 body（对照 HAR #146 解密明文）。
     * 新设备注册时不传 device_id / old_did / klink_egdi，使用全新 vendor_id(IDFV) 与 cdid。
     */
    Map<String, Object> buildRegistrationBody(DeviceFingerprint fingerprint) {
        String deviceModel = fingerprint.getDeviceModel() != null
            ? fingerprint.getDeviceModel()
            : DoubaoV16RequestSupport.DEFAULT_DEVICE_MODEL;
        String iosVersion = fingerprint.getIosVersion() != null
            ? fingerprint.getIosVersion()
            : DoubaoV16RequestSupport.DEFAULT_IOS_VERSION;

        Map<String, Object> custom = new LinkedHashMap<>();
        custom.put("dora_series_no", "none");
        custom.put("open_method", "did_enter_background");
        custom.put("is_push", 0);
        custom.put("system_language_detail", "zh-CN");
        custom.put("flow_app_variant", DoubaoV16RequestSupport.FLOW_APP_VARIANT);
        custom.put("sim_region", "");
        custom.put("dora_g_series_no", "none");
        custom.put("app_version_minor", DoubaoV16RequestSupport.APP_VERSION);
        custom.put("group_id", "0");
        custom.put("dora_proprietary_protocol", "none");
        custom.put("aid", DoubaoV16RequestSupport.AID);
        custom.put("app_language", "zh");
        custom.put("dora_g_proprietary_protocol", "none");
        custom.put("dora_FW_version", "none");
        custom.put("tenant_id", "");
        custom.put("dora_e_proprietary_protocol", "none");
        custom.put("dora_e_FW_version", "none");
        custom.put("update_version_code", Integer.parseInt(DoubaoV16RequestSupport.UPDATE_VERSION_CODE));
        custom.put("dora_e_series_no", "none");
        custom.put("mcc_mnc", "");
        custom.put("rule_id", "0");
        custom.put("if_subscribed", "0");
        custom.put("is_screen_reader_enabled", false);
        custom.put("subs_status", "free");
        custom.put("carrier_region", "");
        custom.put("dora_g_FW_version", "none");
        custom.put("network_quality", 5);
        custom.put("is_minor_mode", false);
        custom.put("push_content_type", "default");

        Map<String, Object> header = new LinkedHashMap<>();
        header.put("region", "CN");
        header.put("access", "WIFI");
        header.put("os_version", iosVersion);
        header.put("device_model", deviceModel);
        header.put("vendor_id", fingerprint.getIdfv());
        header.put("sdk_version", "1.12.8-alpha.22-doubao");
        header.put("custom", custom);
        header.put("appName", DoubaoV16RequestSupport.APP_NAME);
        header.put("model_display_name", deviceModel);
        header.put("display_name", "豆包");
        header.put("device_token", "");
        header.put("channel", DoubaoV16RequestSupport.CHANNEL);
        header.put("app_region", "CNY");
        header.put("hardware_model", resolveHardwareModel(deviceModel));
        header.put("user_agent", DoubaoV16RequestSupport.buildUserAgent(iosVersion));
        header.put("idfa", "00000000-0000-0000-0000-000000000000");
        header.put("device_platform", "iphone");
        header.put("os", "iOS");
        // 模拟近期系统启动时间（秒.微秒）
        long bootSec = (System.currentTimeMillis() / 1000L) - 86400L * 3 - (new Random().nextInt(86400));
        header.put("mb_time", String.format(Locale.US, "%d.%06d", bootSec, new Random().nextInt(1_000_000)));
        header.put("tz_name", "Asia/Shanghai");
        header.put("tz_offset", 28800);
        header.put("app_language", "zh");
        header.put("local_tz_name", "Asia/Shanghai");
        header.put("is_upgrade_user", false);
        header.put("aid", DoubaoV16RequestSupport.AID);
        header.put("package", "com.bot.doubao");
        header.put("cdid", fingerprint.getClientudid());
        header.put("app_version", "16.0.0.47");
        header.put("resolution", resolveResolution(deviceModel));
        header.put("timezone", 8);

        Map<String, Object> body = new LinkedHashMap<>();
        body.put("magic_tag", "ss_app_log");
        body.put("header", header);
        return body;
    }

    private static String resolveHardwareModel(String deviceModel) {
        if ("iPhone12,1".equals(deviceModel)) return "N104AP";
        if ("iPhone13,2".equals(deviceModel)) return "D53gAP";
        if ("iPhone14,5".equals(deviceModel)) return "D17AP";
        if ("iPhone15,2".equals(deviceModel)) return "D73AP";
        return "D53gAP";
    }

    private static String resolveResolution(String deviceModel) {
        if ("iPhone12,1".equals(deviceModel)) return "828*1792";
        if ("iPhone15,2".equals(deviceModel)) return "1179*2556";
        return "1170*2532";
    }

    private static byte[] gzipCompress(byte[] input) throws IOException {
        ByteArrayOutputStream baos = new ByteArrayOutputStream();
        try (GZIPOutputStream gzos = new GZIPOutputStream(baos)) {
            gzos.write(input);
        }
        return baos.toByteArray();
    }
}
