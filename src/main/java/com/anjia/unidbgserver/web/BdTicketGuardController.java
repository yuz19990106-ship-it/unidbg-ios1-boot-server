package com.anjia.unidbgserver.web;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * bd-ticket-guard App Attest / TEE 材料端点（缺口契约，非生成器）。
 *
 * <p>结论（静态证据）：本项目 unidbg 引擎无法产出 {@code client-cert / server-cert-sn /
 * req_sign_ree / ree-public-key} 四项材料，也不伪造：</p>
 * <ul>
 *   <li>iOS 侧在 SDK 中分为两条独立链路（详见 docs/SECURITY_SDK_ANALYSIS.md 第 1、7 节）：
 *       (1) CSR 证书签发层：{@code BDTGCertLoader} / {@code BDTGKeyPair} 向
 *       {@code security.snssdk.com/passport/ticket_guard/get_client_cert/} 提交表单
 *       {@code csr} + {@code server_data=1} 换取 {@code cert} / {@code server_cert} / {@code server_sn}；
 *       (2) 硬件密钥证明层：{@code BDTGKeyAttestationManager} / {@code TTAccountTicketGuard(Attest)}
 *       调 {@code DCAppAttestService}，经 {@code /passport/ticket_guard/verify_pub_key|
 *       get_attestkey|attest_compensation_check/} 提交 Apple App Attest 硬件证明。</li>
 *   <li>unidbg-ios 0.9.9 自带 DeviceCheck.framework（iOS 7.1）无任何 attest 符号，
 *       无 DCAppAttestService 实现可供原生调用。</li>
 *   <li>GraceIpaEngine#installTicketGuardSecurityShims 把 SecKeyCreateRandomKey /
 *       SecKeyCreateSignature / SecKeyCopyExternalRepresentation 等槽绑成返回 0 的空桩，
 *       只消 NULL 解引用、明确不伪造 keychain 内容；TEE 元数据类仅定位到
 *       {@code -[BDSecTeeMeta deleteKeypair:]}（SecTeeMetaProbeTest 只验证不崩溃）。</li>
 * </ul>
 *
 * <p>因此本端点恒返回 501 + {@code available=false} 与缺失清单，不返回任何 cert/sn/签名值。
 * 设备显式持有的材料应由调用方经设备文件（bd_ticket_* 字段）提供，脚本侧负责组装请求头。
 * 待具备真实 App Attest 运行时（真机/硬件证明环境）后，在此接入原生调用并返回
 * {@code available=true} 与 {@code material{client_cert,server_cert_sn,req_sign_ree,ree_public_key}}。</p>
 */
@RestController
@RequestMapping("/api/bd-ticket-guard")
public class BdTicketGuardController {

    private static final Logger log = LoggerFactory.getLogger(BdTicketGuardController.class);

    /** 四项材料与对应请求头名（缺口清单与脚本字段一一对应，不得增删待生成值）。 */
    static final Map<String, String> MATERIAL_FIELDS = new LinkedHashMap<>();
    static {
        MATERIAL_FIELDS.put("client_cert", "bd-ticket-guard-client-cert");
        MATERIAL_FIELDS.put("server_cert_sn", "bd-ticket-guard-server-cert-sn");
        MATERIAL_FIELDS.put("req_sign_ree", "req_sign_ree (bd-ticket-guard-client-data 内)");
        MATERIAL_FIELDS.put("ree_public_key", "bd-ticket-guard-ree-public-key");
    }

    static final List<String> MISSING = new ArrayList<String>() {{
        add("DCAppAttestService 原生实现 (unidbg-ios 0.9.9 DeviceCheck.framework 无 attest 符号)");
        add("Security.framework 真实 SecKey 密钥创建/签名/导出 (当前为 GraceIpaEngine 返回 0 的空桩)");
        add("BDSecTeeMeta 生成密钥对/导出公钥的原生方法接入 (仅有 deleteKeypair: 崩溃修复验证)");
        add("get_client_cert(CSR 证书签发) 与 verify_pub_key/get_attestkey(App Attest 硬件证明) 的原生 SecKey/App Attest 运行时未接入");
    }};

    @PostMapping("/material")
    public ResponseEntity<Map<String, Object>> material(@RequestBody(required = false) Map<String, Object> request) {
        Object deviceId = request == null ? null : request.get("device_id");
        log.info("bd-ticket-guard 材料请求 (device_id={}): unidbg 无 App Attest 原生路径，报告缺口，不生成材料",
            deviceId);
        Map<String, Object> result = new LinkedHashMap<>();
        result.put("success", false);
        result.put("available", false);
        result.put("status", "unavailable_no_native_app_attest");
        result.put("device_id", deviceId == null ? "" : String.valueOf(deviceId));
        // 关键契约：不返回 headers/material 中的任何伪造值。
        result.put("headers", new LinkedHashMap<String, String>());
        result.put("material", new LinkedHashMap<String, String>());
        result.put("material_fields", new ArrayList<>(MATERIAL_FIELDS.keySet()));
        result.put("missing", MISSING);
        result.put("note", "四项材料须由真机 App Attest/TEE 产出后经设备文件 bd_ticket_* 字段提供；"
            + "签名服不得用 Java 重写算法或空桩返回值冒充。");
        return ResponseEntity.status(HttpStatus.NOT_IMPLEMENTED).body(result);
    }
}
