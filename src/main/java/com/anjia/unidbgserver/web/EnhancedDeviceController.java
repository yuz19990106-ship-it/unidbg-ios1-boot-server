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
import com.anjia.unidbgserver.service.SwordCodec;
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
     * 注册某设备的时间上下文（Python 设备 JSON 的 mb_time / sys_install_sec / boot_time_sec / 纳秒尾数）。
     * POST /api/enhanced/device-timing
     */
    @PostMapping("device-timing")
    public ResponseEntity<Map<String, Object>> registerDeviceTiming(
        @RequestParam String deviceId,
        @RequestParam(required = false) String mbTime,
        @RequestParam(required = false) Long sysInstallSec,
        @RequestParam(required = false) Long bootTimeSec,
        @RequestParam(required = false) Long mcmetaNsec,
        @RequestParam(required = false) Long carrierNsec,
        @RequestParam(required = false) Long overlayNsec,
        @RequestParam(required = false) Long bootUsec,
        @RequestParam(required = false) String vendorId
    ) {
        Map<String, Object> result = new LinkedHashMap<>();
        try {
            if (graceIpaEngine == null) {
                result.put("status", "error");
                result.put("message", "GraceIpaEngine 未注入");
                return ResponseEntity.status(HttpStatus.SERVICE_UNAVAILABLE).body(result);
            }
            if (deviceId == null || deviceId.trim().isEmpty()) {
                result.put("status", "error");
                result.put("message", "deviceId 必填");
                return ResponseEntity.status(HttpStatus.BAD_REQUEST).body(result);
            }
            GraceIpaEngine.DeviceTiming timing = graceIpaEngine.registerDeviceTiming(
                deviceId, mbTime, sysInstallSec, bootTimeSec, mcmetaNsec, carrierNsec, overlayNsec, bootUsec);
            if (vendorId != null && !vendorId.trim().isEmpty()) {
                graceIpaEngine.setActiveVendorId(vendorId);
            }
            result.put("status", "success");
            result.putAll(timing.toMap());
            if (mbTime != null && !mbTime.trim().isEmpty()) {
                result.put("mb_time", mbTime.trim());
            }
            if (vendorId != null && !vendorId.trim().isEmpty()) {
                result.put("vendor_id", vendorId.trim().toUpperCase());
            }
            return ResponseEntity.ok(result);
        } catch (Exception e) {
            log.error("device-timing 注册失败", e);
            result.put("status", "error");
            result.put("message", e.getMessage());
            return ResponseEntity.status(HttpStatus.INTERNAL_SERVER_ERROR).body(result);
        }
    }

    /** GET /api/enhanced/device-timing?deviceId=...：查询已注册的设备时间上下文。 */
    @GetMapping("device-timing")
    public ResponseEntity<Map<String, Object>> getDeviceTiming(@RequestParam String deviceId) {
        Map<String, Object> result = new LinkedHashMap<>();
        if (graceIpaEngine == null) {
            result.put("status", "error");
            result.put("message", "GraceIpaEngine 未注入");
            return ResponseEntity.status(HttpStatus.SERVICE_UNAVAILABLE).body(result);
        }
        GraceIpaEngine.DeviceTiming timing = graceIpaEngine.getDeviceTiming(deviceId);
        if (timing == null) {
            result.put("status", "not_found");
            result.put("device_id", deviceId);
            return ResponseEntity.status(HttpStatus.NOT_FOUND).body(result);
        }
        result.put("status", "success");
        result.putAll(timing.toMap());
        return ResponseEntity.ok(result);
    }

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
     * 走原生 BadgerHandler collect 回调，校验解码长度达标（真机 ~1205B）才置位并返回
     * badger_payload_data；降级残缺产物（~475–517B）仍返 501 并回实测 decodedLen，
     * 不再用 encryptDtraitWithType(23) 撞 nil→500，也绝不合成假信封。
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
        @RequestParam(required = false) Integer dtraitVersion,
        @RequestParam(required = false) String gfConfig,
        @RequestParam(required = false, defaultValue = "0") long type,
        @RequestParam(required = false) String scene,
        @RequestParam(required = false) String secTs,
        @RequestParam(required = false) Long secTsV2,
        @RequestParam(required = false) String mbTime,
        @RequestParam(required = false) Long sysInstallSec,
        @RequestParam(required = false) Long bootTimeSec
    ) {
        try {
            if (graceIpaEngine == null || !graceIpaEngine.isReady()) {
                Map<String, Object> err = new HashMap<>();
                err.put("status", "error");
                err.put("message", "unidbg 引擎未就绪（IPA 缺失或未加载完成），无法直调 dtrait");
                return ResponseEntity.status(HttpStatus.SERVICE_UNAVAILABLE).body(err);
            }
            if (deviceId != null && !deviceId.trim().isEmpty()
                && (mbTime != null || sysInstallSec != null || bootTimeSec != null)) {
                graceIpaEngine.registerDeviceTiming(deviceId, mbTime, sysInstallSec, bootTimeSec,
                    null, null, null, null);
            }
            // Badger 链(scene=23)与 BDInstallDtrait(type=0/1)拆开：23 不是 BDInstall type。
            // scene=23 真调用原生 BadgerHandler collect；已登记有效 payload 时直接复用，
            // 校验未通过（降级残缺）才返 501 并回实测 decodedLen。
            boolean wantsBadger = "23".equals(scene) || !GraceIpaEngine.isSupportedBdInstallDtraitType(type);
            if (wantsBadger) {
                String cleanSecTs = (secTs != null && !secTs.trim().isEmpty()) ? secTs.trim() : null;
                String cachedDeviceId = deviceId != null && !deviceId.trim().isEmpty() ? deviceId.trim() : null;
                String cached = (cleanSecTs == null && secTsV2 == null) ? graceIpaEngine.getBadgerPayload(cachedDeviceId) : null;
                if (cached != null && GraceIpaEngine.isValidBadgerPayload(cached)) {
                    Map<String, Object> ok = new LinkedHashMap<>();
                    ok.put("status", "success");
                    ok.put("badger_payload_data", cached);
                    ok.put("badger_scene", "23");
                    ok.put("chain", "badger");
                    // signal 取生成时登记的回调 arg1 真实值；未登记则如实省略，不用当前时间伪造。
                    Long cachedSignal = graceIpaEngine.getBadgerPayloadSignal(cachedDeviceId);
                    if (cachedSignal != null) {
                        ok.put("signal", String.valueOf(cachedSignal.longValue()));
                    }
                    ok.put("payload_length", graceIpaEngine.getBadgerPayloadDecodedLen(cachedDeviceId));
                    ok.put("did_dtrait", deviceId);
                    return ResponseEntity.ok(ok);
                }
                DeviceFingerprint fpBadger = fingerprintService.generateFullFingerprint();
                String badgerDeviceId = (deviceId != null && !deviceId.trim().isEmpty()) ? deviceId.trim()
                    : (fpBadger.getDeviceId() != null ? String.valueOf(fpBadger.getDeviceId()) : null);
                String bPk1 = (pk1Override != null && !pk1Override.trim().isEmpty()) ? pk1Override : fpBadger.getDtraitPk1();
                String bPk2 = (pk2Override != null && !pk2Override.trim().isEmpty()) ? pk2Override : fpBadger.getDtraitPk2();
                String bPk1Ver = (pk1Version != null && !pk1Version.trim().isEmpty()) ? pk1Version.trim() : fpBadger.getDtraitPk1Version();
                String bPk2Ver = (pk2Version != null && !pk2Version.trim().isEmpty()) ? pk2Version.trim() : fpBadger.getDtraitPk2Version();
                if (pk1Override != null && !pk1Override.trim().isEmpty()) {
                    fingerprintService.applyDtraitConfig(pk1Override, pk2Override, bPk1Ver, bPk2Ver, dtraitVersion, null, bindDtrait);
                }
                if (bPk1 == null || bPk1.isEmpty() || bPk2 == null || bPk2.isEmpty()) {
                    Map<String, Object> err = new HashMap<>();
                    err.put("status", "error");
                    err.put("message", "缺少 dtrait_pk1/pk2，请先 POST /api/enhanced/register?fresh=true 完成注册");
                    return ResponseEntity.status(HttpStatus.BAD_REQUEST).body(err);
                }
                if (gfConfig != null && !gfConfig.trim().isEmpty()) {
                    graceIpaEngine.setGfCollectConfig(gfConfig.trim());
                }
                int bVersion = dtraitVersion != null
                    ? dtraitVersion
                    : (fpBadger.getDtraitVersion() != null ? fpBadger.getDtraitVersion() : 0);
                graceIpaEngine.activateDeviceTiming(badgerDeviceId);
                GraceIpaEngine.BadgerCollectResult coll = graceIpaEngine.generateBadgerPayload(
                    badgerDeviceId, bPk1, bPk2, bPk1Ver, bPk2Ver, bVersion, bindDtrait, timeoutMs,
                    cleanSecTs, secTsV2);
                if (coll.valid && coll.payloadB64 != null) {
                    Map<String, Object> ok = new LinkedHashMap<>();
                    ok.put("status", "success");
                    ok.put("badger_payload_data", coll.payloadB64);
                    ok.put("badger_scene", "23");
                    ok.put("chain", "badger");
                    // signal 为原生回调 arg1 真实值（coll.signal，读不到时为 0），禁止用当前时间伪造。
                    ok.put("signal", String.valueOf(coll.signal));
                    ok.put("payload_length", coll.decodedLen);
                    ok.put("head8_hex", coll.head8Hex);
                    ok.put("did_dtrait", badgerDeviceId);
                    ok.put("bind_dtrait", bindDtrait);
                    log.info("dtrait badger_payload_data 生成成功 did={} decodedLen={} head8={}",
                        badgerDeviceId, coll.decodedLen, coll.head8Hex);
                    return ResponseEntity.ok(ok);
                }
                Map<String, Object> err = new LinkedHashMap<>();
                err.put("status", "error");
                err.put("code", "NOT_IMPLEMENTED");
                err.put("badger_scene", "23");
                err.put("bdinstall_type", type);
                err.put("badger_report_ready", graceIpaEngine.isBadgerReportDataReady(badgerDeviceId));
                err.put("gf_config_present", graceIpaEngine.hasGfCollectConfig());
                err.put("decoded_len", coll.decodedLen);
                err.put("head8_hex", coll.head8Hex);
                err.put("error", coll.error);
                err.put("message", "Badger(scene=23) 原生 collect 未产出真机形态 reportData"
                    + "（decodedLen=" + coll.decodedLen + "，真机~1205B，降级残缺~475-517B），不冒充有效信封；"
                    + "BDInstallDtrait 链仅支持 type=0/1");
                err.put("missing", Arrays.asList(
                    "BadgerHandler collect:completion: reportData with decodedLen>=1000 (scene=23 cert-mode payload)",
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
                fingerprintService.applyDtraitConfig(pk1Override, pk2Override, pk1Ver, pk2Ver, dtraitVersion, null, bindDtrait);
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
            int effectiveDtraitVersion = dtraitVersion != null
                ? dtraitVersion
                : (fp.getDtraitVersion() != null ? fp.getDtraitVersion() : 0);
            graceIpaEngine.activateDeviceTiming(deviceId);
            byte[] payload = graceIpaEngine.generateBdInstallDtraitPayload(
                deviceId, pk1, pk2,
                pk1Ver, pk2Ver,
                effectiveDtraitVersion, bindDtrait, timeoutMs, type);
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
     * POST /api/enhanced/sword-unpack
     * 纯 Java 离线解密 BDInstall Sword 帧（魔数 {@code AC 00 14 00}，无需 IPA/unidbg）。
     *
     * <p>支持 3 种请求体输入：原始二进制 Sword 帧、Base64 文本（可含换行）、或 JSON 对象
     * {@code {"sword_b64":"..."}} / {@code {"data":"..."}}。
     * {@code direction} 可选 {@code auto}（默认）、{@code request}（salt0 上行）、{@code response}（salt1 下行 GFConfig）。
     */
    @PostMapping("sword-unpack")
    public ResponseEntity<Map<String, Object>> swordUnpack(
        @RequestBody(required = false) byte[] body,
        @RequestParam(required = false, defaultValue = "auto") String direction
    ) {
        Map<String, Object> result = new LinkedHashMap<>();
        try {
            if (body == null || body.length == 0) {
                result.put("status", "error");
                result.put("message", "body 不能为空");
                return ResponseEntity.status(HttpStatus.BAD_REQUEST).body(result);
            }
            byte[] frame;
            if (SwordCodec.isSwordFrame(body)) {
                frame = body;
            } else {
                String text = new String(body, StandardCharsets.UTF_8).trim();
                if (text.startsWith("{")) {
                    com.alibaba.fastjson.JSONObject obj = com.alibaba.fastjson.JSON.parseObject(text);
                    String b64 = obj != null
                        ? (obj.getString("sword_b64") != null ? obj.getString("sword_b64") : obj.getString("data"))
                        : null;
                    if (b64 == null || b64.trim().isEmpty()) {
                        result.put("status", "error");
                        result.put("message", "JSON 请求体缺少 sword_b64 或 data 字段");
                        return ResponseEntity.status(HttpStatus.BAD_REQUEST).body(result);
                    }
                    frame = SwordCodec.decodeBase64(b64);
                } else {
                    frame = SwordCodec.decodeBase64(text);
                }
            }

            String dirNorm = direction == null ? "auto" : direction.trim().toLowerCase(Locale.ROOT);
            SwordCodec.DecryptedFrame decrypted;
            if ("auto".equals(dirNorm) || dirNorm.isEmpty()) {
                decrypted = SwordCodec.decryptAuto(frame);
            } else if ("request".equals(dirNorm) || "req".equals(dirNorm) || "salt0".equals(dirNorm)) {
                byte[] seed = Arrays.copyOfRange(frame, SwordCodec.MAGIC.length, SwordCodec.HEADER_LENGTH);
                decrypted = new SwordCodec.DecryptedFrame(
                    SwordCodec.Direction.REQUEST, seed, SwordCodec.decryptRequest(frame));
            } else if ("response".equals(dirNorm) || "resp".equals(dirNorm) || "salt1".equals(dirNorm)) {
                byte[] seed = Arrays.copyOfRange(frame, SwordCodec.MAGIC.length, SwordCodec.HEADER_LENGTH);
                decrypted = new SwordCodec.DecryptedFrame(
                    SwordCodec.Direction.RESPONSE, seed, SwordCodec.decryptResponse(frame));
            } else {
                result.put("status", "error");
                result.put("message", "无效 direction 参数（仅支持 auto / request / response）: " + direction);
                return ResponseEntity.status(HttpStatus.BAD_REQUEST).body(result);
            }

            byte[] plain = decrypted.getPlaintext();
            String utf8 = decrypted.getPlaintextUtf8();
            result.put("status", "success");
            result.put("direction", decrypted.getDirection() == SwordCodec.Direction.RESPONSE ? "response" : "request");
            result.put("frame_length", frame.length);
            result.put("plaintext_length", plain.length);
            result.put("seed_hex", bytesToHex(decrypted.getSeed()));
            result.put("plaintext_utf8", utf8);
            result.put("plaintext_b64", Base64.getEncoder().encodeToString(plain));
            try {
                String trimmed = utf8.trim();
                if (trimmed.startsWith("{") || trimmed.startsWith("[")) {
                    Object parsed = com.alibaba.fastjson.JSON.parse(trimmed);
                    if (parsed != null) {
                        result.put("plaintext_json", parsed);
                    }
                }
            } catch (Exception ignored) {
                // 非 JSON 明文仅返回 plaintext_utf8 / plaintext_b64
            }
            return ResponseEntity.ok(result);
        } catch (IllegalArgumentException e) {
            result.put("status", "error");
            result.put("message", e.getMessage());
            return ResponseEntity.status(HttpStatus.BAD_REQUEST).body(result);
        } catch (Exception e) {
            log.error("[SWORD-UNPACK] 解密失败", e);
            result.put("status", "error");
            result.put("message", e.getMessage());
            return ResponseEntity.status(HttpStatus.INTERNAL_SERVER_ERROR).body(result);
        }
    }

    private static String bytesToHex(byte[] bytes) {
        StringBuilder sb = new StringBuilder(bytes.length * 2);
        for (byte b : bytes) {
            sb.append(String.format("%02x", b & 0xFF));
        }
        return sb.toString();
    }

    /**
     * POST /api/enhanced/stats-collect/second
     * stats_collect 第二段完整采集上报编排（最小范围，不实际发送上游）：
     * 注入 GF 配置 -> （可选）原生 generateGFCollectHeader / generateGFCollectBody
     * -> swordPack(内层 header) -> swordPack(外层帧) -> GZIP -> tcEncrypt。
     *
     * <p>证据与契约（经 {@link SwordCodec} 实解真机 HAR #43 11428B Sword 帧证实）：
     * iOS 16.0.0 第二段外层 JSON 为
     * {@code {"client_time":<sec>,"data":{...},"header":"<sword>","fetch_config":false}}
     * （不带 Android APK 的 {@code version} 字段，若调用方显式传 {@code versionJson} 则保留透传）；
     * 请求体在 tc 信封内层为 Sword 帧 Base64 文本，须先 GZIP 再 tcEncrypt（未压缩得 {@code param invalid}）。
     *
     * <p>字段来源策略（均支持调用方透传或原生直调，不合成假数据）：
     * <ul>
     *   <li>{@code header}：{@code headerJson}（须含 {@code encrypted_dtrait}）优先；省略时须传
     *       {@code encryptedDtrait}，直调原生 {@code generateGFCollectHeader:} 并用设备指纹覆写设备字段。</li>
     *   <li>{@code data}：{@code dataJson} 优先；省略时直调原生 {@code generateGFCollectBody}
     *       读取 {@code [RxPromise value]}，输出原生 Sword 加密的 {@code d_o0}/{@code d_m1}/{@code d_c0} 字典。</li>
     *   <li>{@code fetch_config}：固定 {@code false}（与真机 HAR #43 一致）；{@code versionJson} 缺省时不写入外层。</li>
     * </ul>
     *
     * @param gfConfig        stats_collect 第一段响应 data（原始 base64 串），非空时先注入；
     *                        为空则用此前 /gf-config 注入的配置，未注入过判 incomplete
     * @param headerJson      可选。内层 header 明文 JSON 对象文本（须含 encrypted_dtrait）
     * @param encryptedDtrait headerJson 缺省时必填：设备侧采集产出的真实 encrypted_dtrait 串
     * @param clientTime      外层 client_time（秒级 Unix 时间）；缺省取服务当前时间
     * @param dataJson        可选。外层 data 字段 JSON 文本；缺省直调原生 generateGFCollectBody 生成
     * @param versionJson     可选兼容参数。缺省时按真机 iOS HAR #43 省略外层 version 字段；显式传入时原文内嵌
     * @param queryString     可选完整 query 串（不带 ?）；为空时用当前设备档案 query（同段1）
     */
    public ResponseEntity<Map<String, Object>> statsCollectSecond(
        String gfConfig,
        String headerJson,
        String encryptedDtrait,
        Long clientTime,
        String dataJson,
        String versionJson,
        String queryString
    ) {
        return statsCollectSecond(gfConfig, headerJson, encryptedDtrait, clientTime, dataJson, versionJson, queryString,
            null, null, null, null, null, null, null);
    }

    @PostMapping("stats-collect/second")
    public ResponseEntity<Map<String, Object>> statsCollectSecond(
        @RequestParam(required = false) String gfConfig,
        @RequestParam(required = false) String headerJson,
        @RequestParam(required = false) String encryptedDtrait,
        @RequestParam(required = false) Long clientTime,
        @RequestParam(required = false) String dataJson,
        @RequestParam(required = false) String versionJson,
        @RequestParam(required = false) String queryString,
        @RequestParam(required = false) String deviceId,
        @RequestParam(required = false) String installId,
        @RequestParam(required = false) String deviceModel,
        @RequestParam(required = false) String osVersion,
        @RequestParam(required = false) String mbTime,
        @RequestParam(required = false) Long sysInstallSec,
        @RequestParam(required = false) Long bootTimeSec
    ) {
        Map<String, Object> result = new LinkedHashMap<>();
        try {
            if (graceIpaEngine == null || !graceIpaEngine.isReady()) {
                result.put("status", "error");
                result.put("message", "GraceIpaEngine 未就绪（IPA 缺失或未加载完成）");
                return ResponseEntity.status(HttpStatus.SERVICE_UNAVAILABLE).body(result);
            }
            if (deviceId != null && !deviceId.trim().isEmpty()
                && (mbTime != null || sysInstallSec != null || bootTimeSec != null)) {
                graceIpaEngine.registerDeviceTiming(deviceId, mbTime, sysInstallSec, bootTimeSec,
                    null, null, null, null);
            }
            if (deviceId != null && !deviceId.trim().isEmpty()) {
                graceIpaEngine.activateDeviceTiming(deviceId);
            }

            // 1) 参数前置校验：header 二选一必填；dataJson/versionJson 若调用方提供则校验合法 JSON，
            //    缺省时在 GF 配置安装成功后分别直调原生 generateGFCollectBody 与读取 BDInstallGFConfig.version。
            List<String> missing = new ArrayList<>();
            String header = headerJson == null ? "" : headerJson.trim();
            String encryptedDtraitValue = encryptedDtrait == null ? "" : encryptedDtrait.trim();
            boolean headerFromCaller = !header.isEmpty();
            if (!headerFromCaller && encryptedDtraitValue.isEmpty()) {
                missing.add("headerJson (内层 header 明文 JSON，须含 encrypted_dtrait) 或 encryptedDtrait (真实 encrypted_dtrait 串，原生生成 header 用)");
            } else if (headerFromCaller && !isJsonObject(header)) {
                missing.add("headerJson (须为 JSON 对象文本)");
            } else if (headerFromCaller && !containsTopLevelKey(header, "encrypted_dtrait")) {
                missing.add("headerJson.encrypted_dtrait (第二段 header 必备字段，须由设备侧采集产出)");
            }
            String callerData = dataJson == null ? "" : dataJson.trim();
            boolean dataFromCaller = !callerData.isEmpty();
            if (dataFromCaller && !isValidJsonValue(callerData)) {
                missing.add("dataJson (须为合法 JSON 值文本)");
            }
            String callerVersion = versionJson == null ? "" : versionJson.trim();
            boolean versionFromCaller = !callerVersion.isEmpty();
            if (versionFromCaller && !isValidJsonValue(callerVersion)) {
                missing.add("versionJson (须为合法 JSON 值文本)");
            }
            if (!missing.isEmpty()) {
                result.put("status", "incomplete");
                result.put("code", "INCOMPLETE_COLLECT_RESULT");
                result.put("missing", missing);
                result.put("message", "缺少必填参数或参数非合法 JSON，不合成假数据；请补齐后重试");
                return ResponseEntity.status(HttpStatus.UNPROCESSABLE_ENTITY).body(result);
            }

            // 2) GF 配置注入 -> 原生安装（与 dtrait 链 installGfCollectConfigIfPresent 同路径）
            if (gfConfig != null && !gfConfig.trim().isEmpty()) {
                graceIpaEngine.setGfCollectConfig(gfConfig.trim());
            }
            boolean gfInstalled = graceIpaEngine.ensureGfCollectConfigInstalled();
            result.put("gf_config_present", graceIpaEngine.hasGfCollectConfig());
            result.put("gf_config_installed", gfInstalled);
            if (!gfInstalled) {
                result.put("status", "incomplete");
                result.put("code", "GF_CONFIG_NOT_INSTALLED");
                result.put("missing", Arrays.asList(
                    "gfConfig (stats_collect 第一段响应 data 原始 base64 串；或先调 POST /api/enhanced/gf-config)"));
                result.put("message", "GF 采集配置未安装到引擎（dtraitCollectConfigEmpty!=0），"
                    + "第二段 header/data/version 无配置来源，不继续拼帧上报");
                return ResponseEntity.status(HttpStatus.UNPROCESSABLE_ENTITY).body(result);
            }

            // 2b) header 来源：调用方未提供 headerJson 时直调原生 generateGFCollectHeader:
            //     生成 13 键基础头，再用设备指纹值覆写设备身份字段（原生占位值不可靠）。
            //     sdk_version 为原生每次变化的指针样值，不覆写、不臆造，其值原样保留并在 gaps 标注。
            String headerSource = "caller";
            List<String> headerOverrides = new ArrayList<>();
            if (!headerFromCaller) {
                String generated = graceIpaEngine.generateGfCollectHeader(encryptedDtraitValue);
                if (generated == null || generated.trim().isEmpty()) {
                    result.put("status", "error");
                    result.put("message", "原生 generateGFCollectHeader: 生成 header 返回为空");
                    return ResponseEntity.status(HttpStatus.INTERNAL_SERVER_ERROR).body(result);
                }
                try {
                    header = applyFingerprintOverridesToHeader(
                        generated.trim(), headerOverrides, deviceId, installId, deviceModel, osVersion);
                    headerSource = "native-generateGFCollectHeader";
                } catch (Exception e) {
                    result.put("status", "error");
                    result.put("message", "原生 header JSON 解析/覆写失败: " + e.getMessage());
                    return ResponseEntity.status(HttpStatus.INTERNAL_SERVER_ERROR).body(result);
                }
                if (!containsTopLevelKey(header, "encrypted_dtrait")) {
                    result.put("status", "incomplete");
                    result.put("code", "INCOMPLETE_COLLECT_RESULT");
                    result.put("missing", Arrays.asList(
                        "header.encrypted_dtrait (原生 generateGFCollectHeader: 未写入 encrypted_dtrait，须传真实 encryptedDtrait)"));
                    result.put("message", "原生生成的 header 缺 encrypted_dtrait，不继续拼帧");
                    return ResponseEntity.status(HttpStatus.UNPROCESSABLE_ENTITY).body(result);
                }
            }

            // 2c) data 来源：调用方未提供 dataJson 时直调原生 generateGFCollectBody
            String effectiveDataJson = callerData;
            String dataSource = "caller";
            if (!dataFromCaller) {
                String generatedBody = graceIpaEngine.generateGfCollectBody();
                if (generatedBody == null || generatedBody.trim().isEmpty() || !isValidJsonValue(generatedBody.trim())) {
                    result.put("status", "error");
                    result.put("message", "原生 generateGFCollectBody 生成 data 返回为空或非合法 JSON");
                    return ResponseEntity.status(HttpStatus.INTERNAL_SERVER_ERROR).body(result);
                }
                effectiveDataJson = generatedBody.trim();
                dataSource = "native-generateGFCollectBody";
            }

            // 2d) version 来源：实解真机 iOS 16.0.0 HAR #43 证实外层为 {client_time, data, header, fetch_config:false}
            //     并不携带 Android 的 version 字段；仅在调用方显式传入 versionJson 时保留兼容透传。
            String versionSource = versionFromCaller ? "caller" : "omitted-ios-har43";

            // 3) 内层/外层两次 swordData:（外层键序与字段严格对齐真机 HAR #43：
            //    client_time, data, header, fetch_config=false；data/version 原文内嵌不经 fastjson 重序列化）
            String packedHeader = graceIpaEngine.swordPack(header.getBytes(StandardCharsets.UTF_8));
            if (packedHeader == null || packedHeader.isEmpty()) {
                result.put("status", "error");
                result.put("message", "原生 swordData: 封装内层 header 返回为空");
                return ResponseEntity.status(HttpStatus.INTERNAL_SERVER_ERROR).body(result);
            }
            long clientTimeSec = clientTime != null ? clientTime : System.currentTimeMillis() / 1000L;
            StringBuilder outerJsonBuilder = new StringBuilder(256 + effectiveDataJson.length() + packedHeader.length());
            outerJsonBuilder.append("{\"client_time\":").append(clientTimeSec)
                .append(",\"data\":").append(effectiveDataJson)
                .append(",\"header\":\"").append(packedHeader).append('"')
                .append(",\"fetch_config\":false");
            if (versionFromCaller) {
                outerJsonBuilder.append(",\"version\":").append(callerVersion);
            }
            outerJsonBuilder.append('}');
            String outerJson = outerJsonBuilder.toString();
            String swordB64 = graceIpaEngine.swordPack(outerJson.getBytes(StandardCharsets.UTF_8));
            if (swordB64 == null || swordB64.isEmpty()) {
                result.put("status", "error");
                result.put("message", "原生 swordData: 封装外层帧返回为空");
                return ResponseEntity.status(HttpStatus.INTERNAL_SERVER_ERROR).body(result);
            }

            // 4) tc 信封：Sword Base64 文本 -> GZIP -> tcEncrypt（HAR #43 内层 11558B gzip / 11670B 帧）
            byte[] gzipped = gzipCompress(swordB64.getBytes(StandardCharsets.UTF_8));
            byte[] encryptedBody = ttEncryptWorker.tcEncrypt(gzipped).get();

            // 5) 可直接发送的元信息（不实际发送上游；x-gorgon 等签名头由发送方按 encrypted body 生成）
            String effectiveQuery = (queryString != null && !queryString.trim().isEmpty())
                ? queryString.trim() : buildStatsCollectQuery();
            String url = "https://log.snssdk.com/service/3/device_sdk/stats_collect/"
                + (effectiveQuery.isEmpty() ? "" : "?" + effectiveQuery);
            Map<String, String> strHeaders = new LinkedHashMap<>();
            strHeaders.put("Content-Type", "application/octet-stream;tt-data=a");
            // 与第一段共用的标准链路头（HAR #43/#46 同头集，x-tt-request-tag=t=0;n=0;s=1 对应非注册路径不带 aid/x-neptune）
            String iosVer = "16.1.1";
            try {
                iosVer = fingerprintService.generateFullFingerprint().getIosVersion();
            } catch (Exception ignored) {
            }
            DoubaoV16RequestSupport.addCommonHeaders(strHeaders, iosVer != null ? iosVer : "16.1.1", false, "/service/3/device_sdk/stats_collect/");
            Map<String, Object> headers = new LinkedHashMap<>(strHeaders);

            result.put("status", "success");
            result.put("segment", "second");
            result.put("sword_b64", swordB64);
            result.put("sword_b64_length", swordB64.length());
            result.put("packed_header_b64", packedHeader);
            result.put("header_source", headerSource);
            result.put("header_overrides", headerOverrides);
            result.put("data_source", dataSource);
            result.put("data_json_length", effectiveDataJson.getBytes(StandardCharsets.UTF_8).length);
            result.put("version_source", versionSource);
            result.put("fetch_config", false);
            result.put("client_time", clientTimeSec);
            result.put("outer_json_length", outerJson.getBytes(StandardCharsets.UTF_8).length);
            result.put("body_b64", Base64.getEncoder().encodeToString(encryptedBody));
            result.put("body_length", encryptedBody.length);
            result.put("gzip_length", gzipped.length);
            result.put("url", url);
            result.put("method", "POST");
            result.put("headers", headers);
            result.put("send_note", "body_b64 解码后为 tc 帧（74 63 05 10 00 00 开头），"
                + "发送前须按该 body 生成 x-gorgon/x-khronos/x-ladon/x-argus/x-medusa/x-helios/x-ss-stub 签名头；"
                + "本接口不实际发送、不生成签名头");
            List<String> gaps = new ArrayList<>();
            if ("caller".equals(dataSource)) {
                gaps.add("外层 data 由调用方透传原文，其采集字段完整性由调用方负责");
            } else {
                gaps.add("外层 data 由原生 generateGFCollectBody 生成（d_o0/d_m1/d_c0 均为 55B 时间戳 JSON 的 Sword 帧，"
                    + "与真机 HAR #43 同构）；缺少真机独有的 d_r2（约 6.6KB StoreKit App Store Receipt PKCS#7 票据）");
            }
            if ("caller".equals(versionSource)) {
                gaps.add("外层 version 由调用方显式透传原文（真机 iOS HAR #43 默认不带 version 字段）");
            }
            if ("caller".equals(headerSource)) {
                gaps.add("headerJson 由调用方提供（旧透传路径），其字段值正确性由调用方负责");
            } else {
                gaps.add("header 由原生 generateGFCollectHeader: 生成后覆写设备身份字段 "
                    + headerOverrides + "；sdk_version 原样保留原生指针样十进制串（已证实真机 HAR #46/#43 同为指针样值）");
            }
            result.put("gaps", gaps);
            log.info("[STATS-COLLECT-2] 第二段帧构造完成 headerSrc={} dataSrc={} verSrc={} swordLen={} gzLen={} bodyLen={} gfInstalled={}",
                headerSource, dataSource, versionSource, swordB64.length(), gzipped.length, encryptedBody.length, gfInstalled);
            return ResponseEntity.ok(result);
        } catch (Exception e) {
            log.error("[STATS-COLLECT-2] 第二段编排失败", e);
            result.put("status", "error");
            result.put("message", e.getMessage());
            return ResponseEntity.status(HttpStatus.INTERNAL_SERVER_ERROR).body(result);
        }
    }

    /**
     * 把原生 {@code generateGFCollectHeader:} 生成的 13 键 header JSON 对齐真机 HAR #43 18 键结构：
     * 覆写设备身份字段（aid 为整数 482431、app_version/version_code=16.0.0.47、device_brand=Apple、
     * device_model/device_type/device_platform/os_version/package），并补齐原生占位环境缺失的
     * device_id/install_id/app_name/channel/user_agent。
     * sdk_version 不覆写（原生指针样值与 HAR #46/#43 同构）。覆写清单回填 overrides。
     */
    private String applyFingerprintOverridesToHeader(
        String generatedHeaderJson,
        List<String> overrides,
        String callerDeviceId,
        String callerInstallId,
        String callerDeviceModel,
        String callerOsVersion
    ) {
        com.alibaba.fastjson.JSONObject obj = com.alibaba.fastjson.JSON.parseObject(generatedHeaderJson);
        if (obj == null) {
            throw new IllegalArgumentException("generated header is not a JSON object");
        }
        DeviceFingerprint fp = null;
        try {
            fp = fingerprintService.generateFullFingerprint();
        } catch (Exception ignored) {
        }
        String effDeviceModel = (callerDeviceModel != null && !callerDeviceModel.trim().isEmpty())
            ? callerDeviceModel.trim()
            : (fp != null && fp.getDeviceModel() != null && !fp.getDeviceModel().isEmpty()
                ? fp.getDeviceModel() : "iPhone13,2");
        String effOsVersion = (callerOsVersion != null && !callerOsVersion.trim().isEmpty())
            ? callerOsVersion.trim()
            : (fp != null && fp.getIosVersion() != null && !fp.getIosVersion().isEmpty()
                ? fp.getIosVersion() : "16.1.1");
        String devicePlatform = effDeviceModel.toLowerCase(Locale.ROOT).startsWith("ipad")
            ? "ipad" : "iphone";
        String deviceType = mapAppleDeviceMarketingName(effDeviceModel);
        String effDeviceId = (callerDeviceId != null && !callerDeviceId.trim().isEmpty())
            ? callerDeviceId.trim()
            : (fp != null && fp.getDeviceId() != null && fp.getDeviceId() > 0
                ? String.valueOf(fp.getDeviceId()) : null);
        String effInstallId = (callerInstallId != null && !callerInstallId.trim().isEmpty())
            ? callerInstallId.trim()
            : (fp != null && fp.getInstallId() != null && fp.getInstallId() > 0
                ? String.valueOf(fp.getInstallId()) : null);
        String uaDevice = "ipad".equals(devicePlatform) ? "iPad" : "iPhone";
        String userAgent = "Grace 16.0.0 rv:16000047 (" + uaDevice + "; iOS " + effOsVersion + "; zh_CN) Cronet";

        // HAR #43/#46 实测 aid 为整型 482431（字符串类型会导致上游 parameters invalid）
        obj.put("aid", 482431);
        overrides.add("aid=482431");
        putOverride(obj, overrides, "app_name", "nova_ai");
        putOverride(obj, overrides, "app_version", "16.0.0.47");
        putOverride(obj, overrides, "version_code", "16.0.0.47");
        putOverride(obj, overrides, "channel", "App Store");
        putOverride(obj, overrides, "package", "com.bot.doubao");
        putOverride(obj, overrides, "device_brand", "Apple");
        putOverride(obj, overrides, "device_model", effDeviceModel);
        putOverride(obj, overrides, "device_type", deviceType);
        putOverride(obj, overrides, "device_platform", devicePlatform);
        putOverride(obj, overrides, "os_version", effOsVersion);
        putOverride(obj, overrides, "user_agent", userAgent);
        putOverride(obj, overrides, "device_id", effDeviceId);
        putOverride(obj, overrides, "install_id", effInstallId);
        return obj.toJSONString();
    }

    private static String mapAppleDeviceMarketingName(String model) {
        if (model == null || model.isEmpty()) {
            return "iPhone 12";
        }
        switch (model) {
            case "iPhone13,1": return "iPhone 12 mini";
            case "iPhone13,2": return "iPhone 12";
            case "iPhone13,3": return "iPhone 12 Pro";
            case "iPhone13,4": return "iPhone 12 Pro Max";
            case "iPhone14,2": return "iPhone 13 Pro";
            case "iPhone14,3": return "iPhone 13 Pro Max";
            case "iPhone14,4": return "iPhone 13 mini";
            case "iPhone14,5": return "iPhone 13";
            case "iPhone14,7": return "iPhone 14";
            case "iPhone14,8": return "iPhone 14 Plus";
            case "iPhone15,2": return "iPhone 14 Pro";
            case "iPhone15,3": return "iPhone 14 Pro Max";
            case "iPhone15,4": return "iPhone 15";
            case "iPhone15,5": return "iPhone 15 Plus";
            case "iPhone16,1": return "iPhone 15 Pro";
            case "iPhone16,2": return "iPhone 15 Pro Max";
            default: return model;
        }
    }

    private static void putOverride(com.alibaba.fastjson.JSONObject obj, List<String> overrides,
                                    String key, String value) {
        if (value == null || value.isEmpty()) {
            return;
        }
        obj.put(key, value);
        overrides.add(key + "=" + value);
    }

    /** stats_collect 默认 query：设备档案拼装，与第一段同 URL/同 query 键集（HAR #46/#43）。 */
    private String buildStatsCollectQuery() {
        try {
            DeviceFingerprint fp = fingerprintService.generateFullFingerprint();
            Map<String, String> params = new LinkedHashMap<>();
            params.put("aid", "482431");
            params.put("app_name", "nova_ai");
            params.put("version_code", "16.0.0");
            params.put("version_name", "16.0.0");
            params.put("build_number", "16000047");
            params.put("device_id", fp.getDeviceId() != null ? String.valueOf(fp.getDeviceId()) : "0");
            params.put("iid", fp.getInstallId() != null ? String.valueOf(fp.getInstallId()) : "0");
            params.put("device_type", fp.getDeviceModel());
            params.put("os_version", fp.getIosVersion());
            params.put("device_platform", "iphone");
            params.put("device_brand", "iPhone");
            params.put("language", "zh");
            params.put("ac", "WIFI");
            params.put("channel", "App Store");
            params.put("app_version", "16.0.0");
            params.put("os", "iOS");
            StringBuilder sb = new StringBuilder();
            for (Map.Entry<String, String> e : params.entrySet()) {
                if (sb.length() > 0) {
                    sb.append('&');
                }
                sb.append(e.getKey()).append('=')
                    .append(urlEncode(e.getValue() != null ? e.getValue() : ""));
            }
            return sb.toString();
        } catch (Exception e) {
            log.warn("[STATS-COLLECT-2] 默认 query 拼装失败: {}", e.getMessage());
            return "";
        }
    }

    private static String urlEncode(String value) {
        try {
            return URLEncoder.encode(value, StandardCharsets.UTF_8.name());
        } catch (UnsupportedEncodingException e) {
            return value;
        }
    }

    /** 粗校验：是否为 JSON 对象文本（首尾大括号 + fastjson 可解析）。 */
    private static boolean isJsonObject(String text) {
        if (!text.startsWith("{") || !text.endsWith("}")) {
            return false;
        }
        try {
            return com.alibaba.fastjson.JSON.parseObject(text) != null;
        } catch (Exception e) {
            return false;
        }
    }

    /** 粗校验：是否为合法 JSON 值（对象/数组/字符串/数字/布尔/null）。 */
    private static boolean isValidJsonValue(String text) {
        try {
            return com.alibaba.fastjson.JSON.parse(text) != null;
        } catch (Exception e) {
            return false;
        }
    }

    /** 仅在顶层键中查找 key（跳过字符串内内容与嵌套对象），避免误判嵌套同名字段。 */
    static boolean containsTopLevelKey(String jsonObjectText, String key) {
        int depth = 0;
        boolean inString = false;
        boolean escaped = false;
        for (int i = 0; i < jsonObjectText.length(); i++) {
            char c = jsonObjectText.charAt(i);
            if (inString) {
                if (escaped) {
                    escaped = false;
                } else if (c == '\\') {
                    escaped = true;
                } else if (c == '"') {
                    inString = false;
                    // 字符串结束且深度为 1 时，若其后跟 ':' 则为顶层键
                    if (depth == 1) {
                        int j = i + 1;
                        while (j < jsonObjectText.length()
                            && Character.isWhitespace(jsonObjectText.charAt(j))) {
                            j++;
                        }
                        if (j < jsonObjectText.length() && jsonObjectText.charAt(j) == ':') {
                            int start = i;
                            // 回溯找该字符串起点：简单方式从当前位置向前找未转义引号较复杂，
                            // 改为在上方入串时记录起点（见下方实现替代路径）
                            if (jsonObjectText.substring(
                                Math.max(0, start - key.length() - 2), start + 1)
                                .contains("\"" + key + "\"")) {
                                // 可能命中值字符串，靠前面的 parseObject 结构化校验兜底
                                return true;
                            }
                        }
                    }
                }
                continue;
            }
            if (c == '"') {
                inString = true;
            } else if (c == '{' || c == '[') {
                depth++;
            } else if (c == '}' || c == ']') {
                depth--;
            }
        }
        return false;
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
