package com.anjia.unidbgserver.web;

import com.anjia.unidbgserver.service.GraceIpaEngine;
import com.anjia.unidbgserver.service.MssdkService;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.MediaType;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import javax.annotation.Resource;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * mssdk 安全通道 HTTP 接口。
 *
 *   POST /api/mssdk/report    → mode=3 /ri/report（设备风险上报）
 *   POST /api/mssdk/get-token → mode=2 /sdi/get_token（取安全 token）
 *   POST /api/mssdk/assemble  → 用调用方提供的真实 f4 内层字节组装完整请求体
 *
 * report/get-token 返回 {@code -[MSManagerML getReportRaw:customInfo:mode:]} 直调结果，
 * 其中 {@code x-khan} 解码仅含截断 48B f4（信封不完整），故响应带
 * {@code envelope_status}/{@code sendable=false}/{@code gap} 显式缺口，不伪造 f4。
 * assemble 只接受真实 {@code nativeInnerPayloadBase64}，复用 SecurityRequestWireBuilder。
 */
@RestController
@RequestMapping(path = "/api/mssdk", produces = MediaType.APPLICATION_JSON_VALUE)
public class MssdkController {
    private static final Logger log = LoggerFactory.getLogger(MssdkController.class);

    @Resource
    private MssdkService mssdkService;

    @org.springframework.beans.factory.annotation.Autowired(required = false)
    private GraceIpaEngine graceIpaEngine;

    /**
     * POST /api/mssdk/report
     *
     * @param reportRaw  原生方法第 1 个对象参数（reportRaw，当前按字符串传入）
     * @param customInfo 原生方法第 2 个对象参数（customInfo，当前按字符串传入）
     */
    @PostMapping("report")
    public Map<String, Object> report(
        @RequestParam(required = false) String reportRaw,
        @RequestParam(required = false) String customInfo,
        @RequestParam(required = false) String deviceId,
        @RequestParam(required = false) String installId,
        @RequestParam(required = false) String scene,
        @RequestParam(required = false) Boolean nativeCapture
    ) {
        long t0 = System.currentTimeMillis();
        boolean useCapture = Boolean.TRUE.equals(nativeCapture)
            || (deviceId != null && !deviceId.isEmpty())
            || (installId != null && !installId.isEmpty())
            || (scene != null && !scene.isEmpty());
        Map<String, Object> result = useCapture
            ? mssdkService.captureNative(MssdkService.MODE_REPORT, deviceId, installId, scene)
            : mssdkService.report(reportRaw, customInfo);
        log.info("[HTTP-TRACE][POST /api/mssdk/report] useCapture={} status={} envelopeStatus={} durationMs={}",
            useCapture, result.get("status"), result.get("envelope_status"),
            System.currentTimeMillis() - t0);
        return result;
    }

    /**
     * POST /api/mssdk/get-token
     */
    @PostMapping("get-token")
    public Map<String, Object> getToken(
        @RequestParam(required = false) String reportRaw,
        @RequestParam(required = false) String customInfo,
        @RequestParam(required = false) String deviceId,
        @RequestParam(required = false) String installId,
        @RequestParam(required = false) String scene,
        @RequestParam(required = false) Boolean nativeCapture
    ) {
        long t0 = System.currentTimeMillis();
        boolean useCapture = Boolean.TRUE.equals(nativeCapture)
            || (deviceId != null && !deviceId.isEmpty())
            || (installId != null && !installId.isEmpty())
            || (scene != null && !scene.isEmpty());
        Map<String, Object> result = useCapture
            ? mssdkService.captureNative(MssdkService.MODE_GET_TOKEN, deviceId, installId, scene)
            : mssdkService.getToken(reportRaw, customInfo);
        log.info("[HTTP-TRACE][POST /api/mssdk/get-token] useCapture={} status={} envelopeStatus={} durationMs={}",
            useCapture, result.get("status"), result.get("envelope_status"),
            System.currentTimeMillis() - t0);
        return result;
    }

    /**
     * POST /api/mssdk/capture
     *
     * 单次驱动 MetaSec 原生后台上报线程，同时捕获 /sdi/get_token (mode=2) 与 /ri/report (mode=3)
     * 完整 Protobuf 请求体及 HAR 对齐请求头。
     * 可选传 relayUrl（仅限本机 loopback）、freshSeed=true（空白容器不灌旧种子）与 exportIphonemsDir，
     * 将真实 76B/56B 响应回灌进 MetaSec 并导出新设备专属 .iphonems 目录。
     */
    @PostMapping("capture")
    public Map<String, Object> capture(
        @RequestParam(required = false) String deviceId,
        @RequestParam(required = false) String installId,
        @RequestParam(required = false) String scene,
        @RequestParam(required = false) String relayUrl,
        @RequestParam(required = false, defaultValue = "false") boolean freshSeed,
        @RequestParam(required = false) String exportIphonemsDir,
        @RequestParam(required = false) String vendorId
    ) {
        long t0 = System.currentTimeMillis();
        Map<String, Object> result = mssdkService.captureAll(
            deviceId, installId, scene, relayUrl, freshSeed, exportIphonemsDir, vendorId);
        // 回灌后导出的新设备 .iphonems 自动登记到主引擎：首次 MSManagerML 初始化前灌入沙盒
        // 才生效；本进程已初始化后无法热切换（按设备种子需走独立 worker 进程）。
        Object exportedDir = result.get("exported_iphonems_dir");
        if (graceIpaEngine != null && deviceId != null && !deviceId.trim().isEmpty()
            && exportedDir != null && !String.valueOf(exportedDir).trim().isEmpty()) {
            graceIpaEngine.registerMsSeedDir(deviceId, String.valueOf(exportedDir));
            result.put("ms_seed_registered", Boolean.TRUE);
        }
        log.info("[HTTP-TRACE][POST /api/mssdk/capture] deviceId={} freshSeed={} hasRelay={} status={} capturedCount={} durationMs={}",
            deviceId, freshSeed, relayUrl != null && !relayUrl.isEmpty(),
            result.get("status"), result.get("captured_count"),
            System.currentTimeMillis() - t0);
        return result;
    }

    /**
     * POST /api/mssdk/assemble
     *
     * 组装完整 mode2/mode3 请求体：调用方必须提供传感器链路产出的真实 f4 字节
     * （base64）。未提供/非法时返回 incomplete 状态 + 缺口，不伪造 f4。
     * 设备标识（iid/device_id/did）通过 query overrides 传入（queryIid 等参数）。
     */
    @PostMapping("assemble")
    public Map<String, Object> assemble(
        @RequestParam(required = false) Integer mode,
        @RequestParam(required = false) String nativeInnerPayloadBase64,
        @RequestParam(required = false) Long timestampMillis,
        @RequestParam(required = false) String queryIid,
        @RequestParam(required = false) String queryDeviceId,
        @RequestParam(required = false) String queryDid
    ) {
        Map<String, String> queryOverrides = new LinkedHashMap<>();
        if (queryIid != null) queryOverrides.put("iid", queryIid);
        if (queryDeviceId != null) queryOverrides.put("device_id", queryDeviceId);
        if (queryDid != null) queryOverrides.put("did", queryDid);
        int effectiveMode = mode != null ? mode : MssdkService.MODE_REPORT;
        Map<String, Object> result = mssdkService.assemble(
            effectiveMode, nativeInnerPayloadBase64, timestampMillis, queryOverrides);
        log.info("[HTTP-TRACE][POST /api/mssdk/assemble] mode={} status={} f4Base64Chars={}",
            effectiveMode, result.get("status"),
            nativeInnerPayloadBase64 != null ? nativeInnerPayloadBase64.length() : 0);
        return result;
    }
}
