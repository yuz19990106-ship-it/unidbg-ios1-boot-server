package com.anjia.unidbgserver.web;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import com.anjia.unidbgserver.service.EnhancedDeviceFingerprintService;
import com.anjia.unidbgserver.service.EnhancedDeviceFingerprintService.DeviceFingerprint;
import com.anjia.unidbgserver.service.DoubaoV16RequestSupport;
import com.anjia.unidbgserver.service.OutboundHttpClientService;
import com.anjia.unidbgserver.service.TTEncryptServiceWorker;
import com.anjia.unidbgserver.service.GorgonServiceWorker;
import com.anjia.unidbgserver.service.GraceIpaEngine;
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

    @org.springframework.beans.factory.annotation.Autowired(required = false)
    private GraceIpaEngine graceIpaEngine;

    /**
     * 获取当前匿名设备档案（默认固定 iPhone13,2 / iOS 16.1.1，调用 reset 后才会更换随机标识）
     * GET /api/enhanced/fingerprint
     */
    @GetMapping("fingerprint")
    public Map<String, Object> generateFingerprint() {
        DeviceFingerprint fingerprint = fingerprintService.generateFullFingerprint();

        Map<String, Object> result = new LinkedHashMap<>();
        result.put("idfv", fingerprint.getIdfv());
        result.put("vendor_id", fingerprint.getIdfv());
        result.put("openudid", fingerprint.getOpenudid());
        result.put("clientudid", fingerprint.getClientudid());
        result.put("cdid", fingerprint.getClientudid());
        result.put("req_id", fingerprint.getReqId());
        result.put("device_model", fingerprint.getDeviceModel());
        result.put("hardware_model", fingerprint.getHardwareModel());
        result.put("ios_version", fingerprint.getIosVersion());
        result.put("resolution", fingerprint.getResolution());
        result.put("mb_time", fingerprint.getMbTime());
        result.put("device_id", fingerprint.getDeviceId());
        result.put("install_id", fingerprint.getInstallId());
        result.put("klink_egdi", fingerprint.getKlinkEgdi());
        result.put("registered", fingerprint.isRegistered());

        log.info("获取设备档案: model={} ios={} registered={} device_id={}",
            fingerprint.getDeviceModel(), fingerprint.getIosVersion(), fingerprint.isRegistered(), fingerprint.getDeviceId());
        return result;
    }

    /**
     * 测试设备注册（对齐 openhongguo 匿名设备档案模型 + 豆包 iOS 16.0.0 GZIP + tcEncrypt）
     * POST /api/enhanced/register
     *
     * @param fresh       默认 true：每次重置生成全新软件标识（IDFV/CDID/OpenUDID/ReqID），固定真实机型画像
     * @param deviceModel 可选机型覆盖（默认 iPhone13,2）
     * @param iosVersion  可选系统版本覆盖（默认 16.1.1）
     * @param proxy       可选代理地址（如 socks5://host:port 或 http://host:port；不传时按 UNIDBG_OUTBOUND_PROXY 或直连）
     */
    @PostMapping("register")
    public ResponseEntity<Map<String, Object>> testRegister(
        @RequestParam(required = false, defaultValue = "true") boolean fresh,
        @RequestParam(required = false) String deviceModel,
        @RequestParam(required = false) String iosVersion,
        @RequestParam(required = false) String proxy
    ) {
        try {
            if (fresh) {
                fingerprintService.resetFingerprint();
            }
            // 生成或复用匿名设备档案（固定机型画像，随机 5 个软件标识）
            DeviceFingerprint fingerprint = fingerprintService.generateFullFingerprint(deviceModel, iosVersion);
            if (fresh) {
                fingerprint.setDeviceId(0L);
                fingerprint.setInstallId(0L);
                fingerprint.setKlinkEgdi("");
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
                (proxy != null && !proxy.trim().isEmpty())
                    ? client.send("POST", url, reqHeaders, encryptedBody, proxy)
                    : client.send("POST", url, reqHeaders, encryptedBody);

            // 解析服务端返回的 device_id / install_id / klink_egdi / Set-Cookie 并回填到当前设备档案
            Map<String, Object> parsedReg = parseAndPersistRegistration(upstream);

            // 返回真实注册响应结果（兼容 Java 8，不使用 Map.of）
            Map<String, Object> fpSummary = new LinkedHashMap<>();
            fpSummary.put("vendor_id", fingerprint.getIdfv());
            fpSummary.put("cdid", fingerprint.getClientudid());
            fpSummary.put("openudid", fingerprint.getOpenudid());
            fpSummary.put("req_id", fingerprint.getReqId());
            fpSummary.put("device_model", fingerprint.getDeviceModel());
            fpSummary.put("hardware_model", fingerprint.getHardwareModel());
            fpSummary.put("ios_version", fingerprint.getIosVersion());
            fpSummary.put("resolution", fingerprint.getResolution());
            fpSummary.put("device_id", fingerprint.getDeviceId());
            fpSummary.put("install_id", fingerprint.getInstallId());
            fpSummary.put("registered", fingerprint.isRegistered());
            fpSummary.put("fresh", fresh);

            Map<String, Object> result = new LinkedHashMap<>();
            result.put("status", "sent");
            result.put("fingerprint", fpSummary);
            if (!parsedReg.isEmpty()) {
                result.put("registered_identity", parsedReg);
            }
            result.put("url", url);
            result.put("url_length", url.length());
            result.put("plain_body_length", bodyJson.getBytes(StandardCharsets.UTF_8).length);
            result.put("gzip_body_length", gzippedBody.length);
            result.put("encrypted_body_length", encryptedBody.length);
            result.put("has_signs", !signs.isEmpty());
            result.put("signs", signs);
            String maskedProxy = OutboundHttpClientService.maskProxySpec(proxy);
            if (maskedProxy != null) {
                result.put("proxy", maskedProxy);
            }
            result.put("upstream", upstream.toMap());
            result.put("message", "已真实发送 16.0.0 tc 设备注册请求，上游状态码: " + upstream.getStatus());

            log.info("真实设备注册完成: model={} vendorId={} cdid={} assignedDid={} upstreamStatus={} respBytes={}",
                fingerprint.getDeviceModel(), fingerprint.getIdfv(), fingerprint.getClientudid(),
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
     * 用 unidbg 直调原生 +[BDInstallDtraitBizUtil encryptDtraitWithType:timtout:path:outError:]
     * 生成 BDInstallDtrait 绑定载荷（type=0/1，成功字段 bdinstall_payload_data）。
     * 本接口不合成 Badger(scene=23) 信封，不得把返回值当 sinr badger_payload_data 发送。
     * 前置：先 POST /api/enhanced/register 成功拿到 dtrait_pk1/pk2（会自动回填到当前设备档案）。
     * POST /api/enhanced/dtrait/generate
     *
     * 拆链：BDInstallDtrait 链 type 仅 0/1（默认 0，bind-dtrait）；Badger 链 scene=23
     * 须 BadgerHandler collect 回调产出 reportData，未就绪前返回 501 NOT_IMPLEMENTED，
     * 不再用 encryptDtraitWithType(23) 撞 nil→500。调用方传 scene=23 同样走 501。
     *
     * @param deviceId   可选覆盖 did_dtrait，默认用当前档案 device_id
     * @param timeoutMs  超时 ms，默认 15000
     * @param bindDtrait config bind_dtrait 标志（客户端内部标志，非服务端下发），默认 true
     * @param type       BDInstallDtrait type，仅 0/1，默认 0
     * @param scene      Badger scene；传 23 表示请求 Badger 链，未就绪返回 501
     */
    @PostMapping("dtrait/generate")
    public ResponseEntity<Map<String, Object>> generateDtraitPayload(
        @RequestParam(required = false) String deviceId,
        @RequestParam(required = false, defaultValue = "15000") long timeoutMs,
        @RequestParam(required = false, defaultValue = "true") boolean bindDtrait,
        @RequestParam(required = false) String pk1Override,
        @RequestParam(required = false) String pk2Override,
        @RequestParam(required = false) String pk1Version,
        @RequestParam(required = false) String pk2Version,
        @RequestParam(required = false) String gfConfig,
        @RequestParam(required = false, defaultValue = "0") long type,
        @RequestParam(required = false) String scene
    ) {
        try {
            if (graceIpaEngine == null || !graceIpaEngine.isReady()) {
                Map<String, Object> err = new HashMap<>();
                err.put("status", "error");
                err.put("message", "unidbg 引擎未就绪（IPA 缺失或未加载完成），无法直调 dtrait");
                return ResponseEntity.status(HttpStatus.SERVICE_UNAVAILABLE).body(err);
            }
            // Badger 链(scene=23)与 BDInstallDtrait(type=0/1)拆开：23 不是 BDInstall type。
            boolean wantsBadger = "23".equals(scene) || !GraceIpaEngine.isSupportedBdInstallDtraitType(type);
            if (wantsBadger && !graceIpaEngine.isBadgerReportDataReady()) {
                Map<String, Object> err = new LinkedHashMap<>();
                err.put("status", "error");
                err.put("code", "NOT_IMPLEMENTED");
                err.put("badger_scene", "23");
                err.put("bdinstall_type", type);
                err.put("badger_report_ready", graceIpaEngine.isBadgerReportDataReady());
                err.put("gf_config_present", graceIpaEngine.hasGfCollectConfig());
                err.put("message", "Badger(scene=23) 链未产出有效 reportData（须 BadgerHandler collect 回调），"
                    + "BDInstallDtrait 链仅支持 type=0/1；不再透传 encryptDtraitWithType(23)");
                err.put("missing", Arrays.asList(
                    "BadgerHandler collect:completion: reportData (scene=23 payload)",
                    "BDInstallDtraitBizUtil.encryptDtraitWithType only accepts type=0/1"));
                return ResponseEntity.status(HttpStatus.NOT_IMPLEMENTED).body(err);
            }
            DeviceFingerprint fp = fingerprintService.generateFullFingerprint();
            if (deviceId == null || deviceId.trim().isEmpty()) {
                deviceId = fp.getDeviceId() != null ? String.valueOf(fp.getDeviceId()) : null;
            }
            // 优先用调用方传入的 pk（容器重启后内存状态丢失时可直接传设备文件里的值）
            String pk1 = (pk1Override != null && !pk1Override.trim().isEmpty()) ? pk1Override : fp.getDtraitPk1();
            String pk2 = (pk2Override != null && !pk2Override.trim().isEmpty()) ? pk2Override : fp.getDtraitPk2();
            String pk1Ver = (pk1Version != null && !pk1Version.trim().isEmpty()) ? pk1Version.trim() : fp.getDtraitPk1Version();
            String pk2Ver = (pk2Version != null && !pk2Version.trim().isEmpty()) ? pk2Version.trim() : fp.getDtraitPk2Version();
            // 如果调用方传了 pk，同步写回内存档案，让后续请求不用重复传
            if (pk1Override != null && !pk1Override.trim().isEmpty()) {
                fingerprintService.applyDtraitConfig(pk1Override, pk2Override, pk1Ver, pk2Ver, null, null, bindDtrait);
            }
            if (pk1 == null || pk1.isEmpty() || pk2 == null || pk2.isEmpty()) {
                Map<String, Object> err = new HashMap<>();
                err.put("status", "error");
                err.put("message", "缺少 dtrait_pk1/pk2，请先 POST /api/enhanced/register?fresh=true 完成注册");
                return ResponseEntity.status(HttpStatus.BAD_REQUEST).body(err);
            }
            if (gfConfig != null && !gfConfig.trim().isEmpty()) {
                graceIpaEngine.setGfCollectConfig(gfConfig.trim());
            }
            int dtraitVersion = fp.getDtraitVersion() != null ? fp.getDtraitVersion() : 0;
            byte[] payload = graceIpaEngine.generateBdInstallDtraitPayload(
                deviceId, pk1, pk2,
                pk1Ver, pk2Ver,
                dtraitVersion, bindDtrait, timeoutMs, type);
            if (payload == null || payload.length == 0) {
                Map<String, Object> err = new HashMap<>();
                err.put("status", "error");
                err.put("message", "unidbg 直调 encryptDtraitWithType 失败（返回 nil，详见引擎日志）");
                return ResponseEntity.status(HttpStatus.INTERNAL_SERVER_ERROR).body(err);
            }
            long signal = System.currentTimeMillis();
            Map<String, Object> result = new LinkedHashMap<>();
            result.put("status", "success");
            result.put("bdinstall_payload_data", Base64.getEncoder().encodeToString(payload));
            if (isPrintableAscii(payload)) {
                result.put("encrypted_dtrait", new String(payload, StandardCharsets.UTF_8));
            }
            result.put("bdinstall_type", type);
            result.put("chain", "bdinstall");
            result.put("signal", String.valueOf(signal));
            result.put("payload_length", payload.length);
            result.put("did_dtrait", deviceId);
            result.put("bind_dtrait", bindDtrait);
            log.info("dtrait bdinstall_payload_data 生成成功 type={} did={} len={}", type, deviceId, payload.length);
            return ResponseEntity.ok(result);
        } catch (Exception e) {
            log.error("dtrait 生成失败", e);
            Map<String, Object> err = new HashMap<>();
            err.put("status", "error");
            err.put("message", e.getMessage());
            return ResponseEntity.status(HttpStatus.INTERNAL_SERVER_ERROR).body(err);
        }
    }

    /**
     * POST /api/enhanced/gf-config
     * 将 stats_collect 响应的 {@code data} 字段（加密 GF 采集配置 base64 串）注入 GraceIpaEngine。
     * 注入后 dtrait 生成时 {@code -[BDInstallGFManager dtraitCollectConfigEmpty]} 返回 0，
     * encryptDtraitWithType 才能正常产出非空载荷。
     *
     * 请求参数：
     *   config  stats_collect 响应体 {@code data} 字段原始 base64 串（URL 编码）
     *
     * 返回示例：
     * {"status":"success","config_len":560,"engine_ready":true}
     */
    @PostMapping("gf-config")
    public ResponseEntity<Map<String, Object>> setGfConfig(
        @RequestParam String config
    ) {
        Map<String, Object> result = new LinkedHashMap<>();
        try {
            if (graceIpaEngine == null) {
                result.put("status", "error");
                result.put("message", "GraceIpaEngine 未就绪（IPA 缺失或未启用）");
                return ResponseEntity.status(HttpStatus.SERVICE_UNAVAILABLE).body(result);
            }
            String trimmed = config == null ? "" : config.trim();
            if (trimmed.isEmpty()) {
                result.put("status", "error");
                result.put("message", "config 不能为空");
                return ResponseEntity.status(HttpStatus.BAD_REQUEST).body(result);
            }
            graceIpaEngine.setGfCollectConfig(trimmed);
            log.info("[GF-CONFIG] GF 采集配置已注入 engineId={} config_len={}", graceIpaEngine.getEngineId(), trimmed.length());
            result.put("status", "success");
            result.put("config_len", trimmed.length());
            result.put("engine_ready", graceIpaEngine.isReady());
            return ResponseEntity.ok(result);
        } catch (Exception e) {
            log.error("[GF-CONFIG] 注入失败", e);
            result.put("status", "error");
            result.put("message", e.getMessage());
            return ResponseEntity.status(HttpStatus.INTERNAL_SERVER_ERROR).body(result);
        }
    }

    /**
     * POST /api/enhanced/sword-pack
     * 调用原生 {@code -[BDInstallGFManager swordData:]} 将请求体明文（JSON/UTF-8 字节）
     * 封装为 BDInstall Sword 帧（Base64 文本，解码后以 {@code AC 00 14 00} 开头），
     * 用于动态构造 {@code /service/3/device_sdk/stats_collect/} 的 {@code header} 与外层请求体。
     */
    @PostMapping("sword-pack")
    public ResponseEntity<Map<String, Object>> swordPack(
        @RequestBody(required = false) byte[] body
    ) {
        Map<String, Object> result = new LinkedHashMap<>();
        try {
            if (graceIpaEngine == null || !graceIpaEngine.isReady()) {
                result.put("status", "error");
                result.put("message", "GraceIpaEngine 未就绪（IPA 缺失或未加载完成）");
                return ResponseEntity.status(HttpStatus.SERVICE_UNAVAILABLE).body(result);
            }
            if (body == null || body.length == 0) {
                result.put("status", "error");
                result.put("message", "body 不能为空");
                return ResponseEntity.status(HttpStatus.BAD_REQUEST).body(result);
            }
            String swordB64 = graceIpaEngine.swordPack(body);
            if (swordB64 == null || swordB64.isEmpty()) {
                result.put("status", "error");
                result.put("message", "原生 BDInstallGFManager.swordData: 返回为空");
                return ResponseEntity.status(HttpStatus.INTERNAL_SERVER_ERROR).body(result);
            }
            result.put("status", "success");
            result.put("sword_b64", swordB64);
            result.put("b64_length", swordB64.length());
            try {
                byte[] decoded = Base64.getDecoder().decode(swordB64);
                result.put("bin_length", decoded.length);
                StringBuilder hex = new StringBuilder();
                for (int i = 0; i < Math.min(8, decoded.length); i++) {
                    hex.append(String.format("%02x", decoded[i] & 0xFF));
                }
                result.put("head_hex", hex.toString());
            } catch (IllegalArgumentException ignored) {
                // 原生若返回非标准 Base64 字符集，跳过解码元数据
            }
            return ResponseEntity.ok(result);
        } catch (Exception e) {
            log.error("[SWORD-PACK] 封装失败", e);
            result.put("status", "error");
            result.put("message", e.getMessage());
            return ResponseEntity.status(HttpStatus.INTERNAL_SERVER_ERROR).body(result);
        }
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
        params.put("flow_process_id", DoubaoV16RequestSupport.newProcessId());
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
        params.put("screen_width", fingerprint.getScreenWidth() != null
            ? fingerprint.getScreenWidth()
            : EnhancedDeviceFingerprintService.resolveScreenWidth(fingerprint.getDeviceModel()));
        params.put("screen_height", fingerprint.getScreenHeight() != null
            ? fingerprint.getScreenHeight()
            : EnhancedDeviceFingerprintService.resolveScreenHeight(fingerprint.getDeviceModel()));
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
        header.put("hardware_model", fingerprint.getHardwareModel() != null
            ? fingerprint.getHardwareModel()
            : EnhancedDeviceFingerprintService.resolveHardwareModel(deviceModel));
        header.put("user_agent", DoubaoV16RequestSupport.buildUserAgent(iosVersion));
        header.put("idfa", "00000000-0000-0000-0000-000000000000");
        header.put("device_platform", "iphone");
        header.put("os", "iOS");
        String mbTime = fingerprint.getMbTime();
        if (mbTime == null || mbTime.isEmpty()) {
            long bootSec = (System.currentTimeMillis() / 1000L) - 86400L * 3;
            mbTime = String.format(Locale.US, "%d.000000", bootSec);
        }
        header.put("mb_time", mbTime);
        header.put("tz_name", "Asia/Shanghai");
        header.put("tz_offset", 28800);
        header.put("app_language", "zh");
        header.put("local_tz_name", "Asia/Shanghai");
        header.put("is_upgrade_user", false);
        header.put("aid", DoubaoV16RequestSupport.AID);
        header.put("package", "com.bot.doubao");
        header.put("cdid", fingerprint.getClientudid());
        header.put("app_version", "16.0.0.47");
        header.put("resolution", fingerprint.getResolution() != null
            ? fingerprint.getResolution()
            : EnhancedDeviceFingerprintService.resolveResolution(deviceModel));
        header.put("timezone", 8);

        Map<String, Object> body = new LinkedHashMap<>();
        body.put("magic_tag", "ss_app_log");
        body.put("header", header);
        return body;
    }

    private Map<String, Object> parseAndPersistRegistration(OutboundHttpClientService.OutboundResponse upstream) {
        Map<String, Object> parsed = new LinkedHashMap<>();
        if (upstream == null || upstream.getStatus() < 200 || upstream.getStatus() >= 300) {
            return parsed;
        }
        byte[] bodyBytes = upstream.getBodyBytes();
        if (bodyBytes == null || bodyBytes.length == 0) {
            return parsed;
        }
        try {
            com.alibaba.fastjson.JSONObject json = com.alibaba.fastjson.JSON.parseObject(new String(bodyBytes, StandardCharsets.UTF_8));
            if (json == null) {
                return parsed;
            }
            long did = parsePositiveLong(json.getString("device_id_str"), json.getLongValue("device_id"));
            long iid = parsePositiveLong(json.getString("install_id_str"), json.getLongValue("install_id"));
            String egdi = json.getString("klink_egdi");
            Integer newUser = json.getInteger("new_user");
            // dtrait 绑定材料（16.0.0 device_register 下发，供 unidbg 直调 BDInstallDtraitBizUtil 生成 badger_payload_data）
            String dtraitPk1 = json.getString("dtrait_pk1");
            String dtraitPk2 = json.getString("dtrait_pk2");
            String dtraitPk1Version = json.getString("dtrait_pk1_version");
            String dtraitPk2Version = json.getString("dtrait_pk2_version");
            Integer dtraitVersion = json.getInteger("dtrait_version");
            String deviceToken = json.getString("device_token");

            String setCookie = findHeaderIgnoreCase(upstream.getHeaders(), "set-cookie");
            String ttreq = extractCookieValue(setCookie, "ttreq");
            String odinTt = extractCookieValue(setCookie, "odin_tt");
            String odinTtV2 = extractCookieValue(setCookie, "odin_tt_v2");

            if (did > 0L && iid > 0L) {
                fingerprintService.applyRegistrationResult(did, iid, egdi, ttreq, odinTt, odinTtV2);
                // 新注册设备默认需要绑定 dtrait（bind_dtrait 为客户端内部标志，非服务端下发字段）
                fingerprintService.applyDtraitConfig(dtraitPk1, dtraitPk2, dtraitPk1Version, dtraitPk2Version,
                    dtraitVersion, deviceToken, true);
                parsed.put("device_id", did);
                parsed.put("install_id", iid);
                if (newUser != null) parsed.put("new_user", newUser);
                if (egdi != null && !egdi.isEmpty()) parsed.put("klink_egdi", egdi);
                if (ttreq != null) parsed.put("has_ttreq", true);
                if (odinTt != null) parsed.put("has_odin_tt", true);
                parsed.put("has_dtrait_pk1", dtraitPk1 != null && !dtraitPk1.isEmpty());
                parsed.put("has_dtrait_pk2", dtraitPk2 != null && !dtraitPk2.isEmpty());
            }
        } catch (Exception e) {
            log.debug("解析 device_register 响应失败: {}", e.getMessage());
        }
        return parsed;
    }

    private static long parsePositiveLong(String strVal, long fallback) {
        if (strVal != null && !strVal.trim().isEmpty()) {
            try {
                long v = Long.parseLong(strVal.trim());
                if (v > 0L) return v;
            } catch (NumberFormatException ignored) {
            }
        }
        return fallback > 0L ? fallback : 0L;
    }

    private static String findHeaderIgnoreCase(Map<String, String> headers, String name) {
        if (headers == null) return null;
        for (Map.Entry<String, String> e : headers.entrySet()) {
            if (e.getKey() != null && e.getKey().equalsIgnoreCase(name)) {
                return e.getValue();
            }
        }
        return null;
    }

    private static String extractCookieValue(String setCookieHeader, String cookieName) {
        if (setCookieHeader == null || setCookieHeader.isEmpty()) return null;
        String prefix = cookieName + "=";
        int idx = setCookieHeader.indexOf(prefix);
        while (idx >= 0) {
            boolean boundary = (idx == 0) || !Character.isLetterOrDigit(setCookieHeader.charAt(idx - 1)) && setCookieHeader.charAt(idx - 1) != '_';
            if (boundary) {
                int start = idx + prefix.length();
                int end = setCookieHeader.indexOf(';', start);
                int comma = setCookieHeader.indexOf(',', start);
                if (comma >= 0 && (end < 0 || comma < end)) end = comma;
                String val = (end >= 0 ? setCookieHeader.substring(start, end) : setCookieHeader.substring(start)).trim();
                return val.isEmpty() ? null : val;
            }
            idx = setCookieHeader.indexOf(prefix, idx + 1);
        }
        return null;
    }

    private static byte[] gzipCompress(byte[] input) throws IOException {
        ByteArrayOutputStream baos = new ByteArrayOutputStream();
        try (GZIPOutputStream gzos = new GZIPOutputStream(baos)) {
            gzos.write(input);
        }
        return baos.toByteArray();
    }

    private static boolean isPrintableAscii(byte[] bytes) {
        if (bytes == null || bytes.length == 0) {
            return false;
        }
        for (byte b : bytes) {
            int v = b & 0xFF;
            if (v < 0x20 || v > 0x7E) {
                return false;
            }
        }
        return true;
    }
}
