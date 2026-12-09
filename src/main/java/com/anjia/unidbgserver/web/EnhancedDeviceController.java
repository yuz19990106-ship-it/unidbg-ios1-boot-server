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
import java.io.UnsupportedEncodingException;
import java.net.URLEncoder;
import java.util.*;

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
     * 测试设备注册（使用增强的设备指纹）
     * POST /api/enhanced/register
     */
    @PostMapping("register")
    public ResponseEntity<Map<String, Object>> testRegister() {
        try {
            // 生成设备指纹
            DeviceFingerprint fingerprint = fingerprintService.generateFullFingerprint();

            // 构造注册请求body
            Map<String, Object> body = buildRegistrationBody(fingerprint);

            // TC加密
            String bodyJson = com.alibaba.fastjson.JSON.toJSONString(body);
            byte[] encryptedBody = ttEncryptWorker.ttEncrypt(null, bodyJson).get();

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
            fpSummary.put("idfv", fingerprint.getIdfv());
            fpSummary.put("device_id", fingerprint.getDeviceId());
            fpSummary.put("install_id", fingerprint.getInstallId());

            Map<String, Object> result = new LinkedHashMap<>();
            result.put("status", "sent");
            result.put("fingerprint", fpSummary);
            result.put("url", url);
            result.put("url_length", url.length());
            result.put("encrypted_body_length", encryptedBody.length);
            result.put("has_signs", !signs.isEmpty());
            result.put("signs", signs);
            result.put("upstream", upstream.toMap());
            result.put("message", "已真实发送设备注册请求，上游状态码: " + upstream.getStatus());

            log.info("真实设备注册完成: device_id={} upstreamStatus={} respBytes={}",
                fingerprint.getDeviceId(), upstream.getStatus(), upstream.getBodyBytes().length);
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
     * 构造注册请求body
     *
     * <p>注意：16.0.0 真机 device_register 的请求体是 {@code tc} 协议帧
     * （魔数 {@code 74 63 05 10}，约 998B，含设备真实注册结构），而非下面的
     * {@code ss_app_log} JSON。tc 帧编码目前尚未逆向，故此处保留旧结构并经
     * {@code ttEncrypt}（0xBD01）加密后发送；服务端据此返回的 device_id/install_id
     * 仍为 0。待 tc 帧编码补齐后替换此方法。</p>
     */
    private Map<String, Object> buildRegistrationBody(DeviceFingerprint fingerprint) {
        Map<String, Object> body = new HashMap<>();

        // magic_tag
        body.put("magic_tag", "ss_app_log");

        // header
        Map<String, Object> header = new HashMap<>();
        header.put("display_name", "豆包");
        header.put("update_version_code", 16000047);
        header.put("manifest_version_code", 16000047);
        header.put("aid", 482431);
        header.put("app_version", "16.0.0");
        header.put("version_code", 16000047);
        header.put("package", "com.bot.doubao");
        header.put("channel", "App Store");
        header.put("device_id", fingerprint.getDeviceId());
        header.put("device_type", fingerprint.getDeviceModel());
        header.put("device_brand", "iPhone");
        header.put("os", "iOS");
        header.put("os_version", fingerprint.getIosVersion());
        header.put("os_api", 18);
        header.put("language", "zh-Hans-CN");
        header.put("resolution", "414x896");
        header.put("display_density", "3.0");
        header.put("timezone", 8);
        header.put("access", "WIFI");
        header.put("rom", fingerprint.getIosVersion());
        header.put("rom_version", fingerprint.getIosVersion());
        header.put("openudid", fingerprint.getOpenudid());
        header.put("clientudid", fingerprint.getClientudid());
        header.put("sdk_version", "3.9.6.7");
        header.put("cpu_abi", "arm64");
        header.put("region", "CN");
        header.put("sys_region", "CN");

        body.put("header", header);
        body.put("device_id", fingerprint.getDeviceId());

        return body;
    }
}
