package com.anjia.unidbgserver.service;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;

import java.security.SecureRandom;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;

/**
 * 设备指纹服务（对齐 openhongguo 的匿名设备档案模型与豆包 iOS 16.0.0 真机画像）。
 *
 * <p>设计原则：
 * 1. 使用 {@link SecureRandom} 一次性生成全新软件/安装标识（IDFV / CDID / OpenUDID / ReqID / mb_time），
 *    在调用 {@link #resetFingerprint()} 前保持稳定；
 * 2. 硬件机型默认固定为经过 HAR #146 实证的 iPhone13,2 / iOS 16.1.1（D53gAP, 1170*2532, 390.0x844.0），
 *    避免不同接口间机型、分辨率与 User-Agent 漂移；
 * 3. 注册前 {@code deviceId} / {@code installId} 为 0，注册成功后将服务端下发的
 *    {@code device_id} / {@code install_id} / {@code klink_egdi} 与 Cookie（{@code ttreq} / {@code odin_tt} / {@code odin_tt_v2}）
 *    持久化到当前档案中供后续请求复用。</p>
 */
@Service
public class EnhancedDeviceFingerprintService {

    private static final Logger log = LoggerFactory.getLogger(EnhancedDeviceFingerprintService.class);

    private static final SecureRandom SECURE_RANDOM = new SecureRandom();
    private static final char[] HEX_LOWER = "0123456789abcdef".toCharArray();

    // KeyChain 模拟存储与当前活跃设备档案
    private final Map<String, Object> keyChainStorage = new ConcurrentHashMap<>();
    private volatile DeviceFingerprint currentProfile;

    /**
     * 设备指纹完整档案
     */
    public static class DeviceFingerprint {
        private String idfv;
        private String openudid;
        private String clientudid;
        private String reqId;
        private String deviceModel;
        private String hardwareModel;
        private String iosVersion;
        private String deviceBrand;
        private String resolution;
        private String screenWidth;
        private String screenHeight;
        private String mbTime;
        private Long deviceId;
        private Long installId;
        private String klinkEgdi;
        private String ttreq;
        private String odinTt;
        private String odinTtV2;
        private String dtraitPk1;
        private String dtraitPk2;
        private String dtraitPk1Version;
        private String dtraitPk2Version;
        private Integer dtraitVersion;
        private String deviceToken;
        private boolean bindDtrait;
        private String uid;
        private String secUserId;
        private String mobile;
        private String xTtToken;
        private final Map<String, String> sessionCookies = new ConcurrentHashMap<>();

        public String getIdfv() { return idfv; }
        public void setIdfv(String idfv) { this.idfv = idfv; }

        public String getOpenudid() { return openudid; }
        public void setOpenudid(String openudid) { this.openudid = openudid; }

        public String getClientudid() { return clientudid; }
        public void setClientudid(String clientudid) { this.clientudid = clientudid; }

        public String getReqId() { return reqId; }
        public void setReqId(String reqId) { this.reqId = reqId; }

        public String getDeviceModel() { return deviceModel; }
        public void setDeviceModel(String deviceModel) { this.deviceModel = deviceModel; }

        public String getHardwareModel() { return hardwareModel; }
        public void setHardwareModel(String hardwareModel) { this.hardwareModel = hardwareModel; }

        public String getIosVersion() { return iosVersion; }
        public void setIosVersion(String iosVersion) { this.iosVersion = iosVersion; }

        public String getDeviceBrand() { return deviceBrand; }
        public void setDeviceBrand(String deviceBrand) { this.deviceBrand = deviceBrand; }

        public String getResolution() { return resolution; }
        public void setResolution(String resolution) { this.resolution = resolution; }

        public String getScreenWidth() { return screenWidth; }
        public void setScreenWidth(String screenWidth) { this.screenWidth = screenWidth; }

        public String getScreenHeight() { return screenHeight; }
        public void setScreenHeight(String screenHeight) { this.screenHeight = screenHeight; }

        public String getMbTime() { return mbTime; }
        public void setMbTime(String mbTime) { this.mbTime = mbTime; }

        public Long getDeviceId() { return deviceId; }
        public void setDeviceId(Long deviceId) { this.deviceId = deviceId; }

        public Long getInstallId() { return installId; }
        public void setInstallId(Long installId) { this.installId = installId; }

        public String getKlinkEgdi() { return klinkEgdi; }
        public void setKlinkEgdi(String klinkEgdi) { this.klinkEgdi = klinkEgdi; }

        public String getTtreq() { return ttreq; }
        public void setTtreq(String ttreq) { this.ttreq = ttreq; }

        public String getOdinTt() { return odinTt; }
        public void setOdinTt(String odinTt) { this.odinTt = odinTt; }

        public String getOdinTtV2() { return odinTtV2; }
        public void setOdinTtV2(String odinTtV2) { this.odinTtV2 = odinTtV2; }

        public String getDtraitPk1() { return dtraitPk1; }
        public void setDtraitPk1(String dtraitPk1) { this.dtraitPk1 = dtraitPk1; }

        public String getDtraitPk2() { return dtraitPk2; }
        public void setDtraitPk2(String dtraitPk2) { this.dtraitPk2 = dtraitPk2; }

        public String getDtraitPk1Version() { return dtraitPk1Version; }
        public void setDtraitPk1Version(String dtraitPk1Version) { this.dtraitPk1Version = dtraitPk1Version; }

        public String getDtraitPk2Version() { return dtraitPk2Version; }
        public void setDtraitPk2Version(String dtraitPk2Version) { this.dtraitPk2Version = dtraitPk2Version; }

        public Integer getDtraitVersion() { return dtraitVersion; }
        public void setDtraitVersion(Integer dtraitVersion) { this.dtraitVersion = dtraitVersion; }

        public String getDeviceToken() { return deviceToken; }
        public void setDeviceToken(String deviceToken) { this.deviceToken = deviceToken; }

        public boolean isBindDtrait() { return bindDtrait; }
        public void setBindDtrait(boolean bindDtrait) { this.bindDtrait = bindDtrait; }

        public String getUid() { return uid; }
        public void setUid(String uid) { this.uid = uid; }

        public String getSecUserId() { return secUserId; }
        public void setSecUserId(String secUserId) { this.secUserId = secUserId; }

        public String getMobile() { return mobile; }
        public void setMobile(String mobile) { this.mobile = mobile; }

        public String getXTtToken() { return xTtToken; }
        public void setXTtToken(String xTtToken) { this.xTtToken = xTtToken; }

        public Map<String, String> getSessionCookies() {
            return Collections.unmodifiableMap(sessionCookies);
        }

        public void putSessionCookies(Map<String, String> cookies) {
            if (cookies == null || cookies.isEmpty()) {
                return;
            }
            for (Map.Entry<String, String> entry : cookies.entrySet()) {
                if (entry.getKey() != null && !entry.getKey().trim().isEmpty()
                        && entry.getValue() != null && !entry.getValue().trim().isEmpty()) {
                    sessionCookies.put(entry.getKey().trim(), entry.getValue().trim());
                }
            }
        }

        public boolean isLoggedIn() {
            if (uid != null && !uid.isEmpty()) {
                return true;
            }
            if (xTtToken != null && !xTtToken.isEmpty()) {
                return true;
            }
            return sessionCookies.containsKey("sessionid")
                || sessionCookies.containsKey("sessionid_ss")
                || sessionCookies.containsKey("sid_tt")
                || sessionCookies.containsKey("uid_tt");
        }

        public boolean isRegistered() {
            return deviceId != null && deviceId > 0L && installId != null && installId > 0L;
        }
    }

    public EnhancedDeviceFingerprintService() {
        initializeKeyChain();
    }

    private void initializeKeyChain() {
        keyChainStorage.put("com.bytedance.safeguard.service", randomUuidLower());
        keyChainStorage.put("kBDCommonClientABStorageManagerServerSettingFeatureUserDefaultKey", "{}");
        log.info("[EnhancedDeviceFingerprint] KeyChain存储初始化完成");
    }

    public String generateIDFV() {
        return (String) keyChainStorage.computeIfAbsent("IDFV", k -> {
            String idfv = randomUuidUpper();
            log.info("[EnhancedDeviceFingerprint] 生成新的IDFV: {}", idfv);
            return idfv;
        });
    }

    public String generateOpenUDID() {
        return (String) keyChainStorage.computeIfAbsent("OpenUDID", k -> {
            String openudid = randomHex(16);
            log.info("[EnhancedDeviceFingerprint] 生成新的OpenUDID: {}", openudid);
            return openudid;
        });
    }

    public String generateClientUDID() {
        return (String) keyChainStorage.computeIfAbsent("ClientUDID", k -> {
            String cdid = randomUuidUpper();
            log.info("[EnhancedDeviceFingerprint] 生成新的ClientUDID(CDID): {}", cdid);
            return cdid;
        });
    }

    public String generateReqId() {
        return (String) keyChainStorage.computeIfAbsent("ReqID", k -> randomUuidLower());
    }

    public String generateMbTime() {
        return (String) keyChainStorage.computeIfAbsent("MbTime", k -> {
            long bootSec = (System.currentTimeMillis() / 1000L) - 86400L * 3 - SECURE_RANDOM.nextInt(86400 * 7);
            return String.format(Locale.US, "%d.%06d", bootSec, SECURE_RANDOM.nextInt(1_000_000));
        });
    }

    /** 默认固定为经过 16.0.0 HAR 实证的真机型号（不再每次随机漂移）。 */
    public String getDeviceModel() {
        return DoubaoV16RequestSupport.DEFAULT_DEVICE_MODEL;
    }

    /** 默认固定为经过 16.0.0 HAR 实证的系统版本（不再每次随机漂移）。 */
    public String getIOSVersion() {
        return DoubaoV16RequestSupport.DEFAULT_IOS_VERSION;
    }

    public static String resolveHardwareModel(String deviceModel) {
        if ("iPhone12,1".equals(deviceModel)) return "N104AP";
        if ("iPhone13,2".equals(deviceModel)) return "D53gAP";
        if ("iPhone14,5".equals(deviceModel)) return "D17AP";
        if ("iPhone15,2".equals(deviceModel)) return "D73AP";
        return "D53gAP";
    }

    public static String resolveResolution(String deviceModel) {
        if ("iPhone12,1".equals(deviceModel)) return "828*1792";
        if ("iPhone15,2".equals(deviceModel)) return "1179*2556";
        return "1170*2532";
    }

    public static String resolveScreenWidth(String deviceModel) {
        if ("iPhone12,1".equals(deviceModel)) return "414.0";
        if ("iPhone15,2".equals(deviceModel)) return "393.0";
        return DoubaoV16RequestSupport.SCREEN_WIDTH;
    }

    public static String resolveScreenHeight(String deviceModel) {
        if ("iPhone12,1".equals(deviceModel)) return "896.0";
        if ("iPhone15,2".equals(deviceModel)) return "852.0";
        return DoubaoV16RequestSupport.SCREEN_HEIGHT;
    }

    public Object secItemCopyMatching(String service, String account) {
        String key = service + ":" + account;
        Object value = keyChainStorage.get(key);
        if (value == null) {
            value = keyChainStorage.get(service);
        }
        return value;
    }

    public int secItemAdd(String service, String account, Object data) {
        String key = service + ":" + account;
        keyChainStorage.put(key, data);
        return 0;
    }

    /**
     * 获取或创建当前匿名设备档案（默认固定 iPhone13,2 / iOS 16.1.1，
     * 仅 5 个软件标识使用 SecureRandom 生成并在重置前保持稳定）。
     */
    public synchronized DeviceFingerprint generateFullFingerprint() {
        return generateFullFingerprint(null, null);
    }

    public synchronized DeviceFingerprint generateFullFingerprint(String deviceModelOverride, String iosVersionOverride) {
        boolean customModel = deviceModelOverride != null && !deviceModelOverride.trim().isEmpty();
        boolean customOs = iosVersionOverride != null && !iosVersionOverride.trim().isEmpty();
        if (currentProfile != null && !customModel && !customOs) {
            return currentProfile;
        }

        String model = customModel ? deviceModelOverride.trim() : getDeviceModel();
        String iosVer = customOs ? iosVersionOverride.trim() : getIOSVersion();

        DeviceFingerprint fp = new DeviceFingerprint();
        fp.setIdfv(generateIDFV());
        fp.setOpenudid(generateOpenUDID());
        fp.setClientudid(generateClientUDID());
        fp.setReqId(generateReqId());
        fp.setMbTime(generateMbTime());
        fp.setDeviceModel(model);
        fp.setHardwareModel(resolveHardwareModel(model));
        fp.setIosVersion(iosVer);
        fp.setDeviceBrand("iPhone");
        fp.setResolution(resolveResolution(model));
        fp.setScreenWidth(resolveScreenWidth(model));
        fp.setScreenHeight(resolveScreenHeight(model));
        fp.setDeviceId(0L);
        fp.setInstallId(0L);
        fp.setKlinkEgdi("");

        this.currentProfile = fp;
        log.info("[EnhancedDeviceFingerprint] 生成匿名设备档案: model={} ios={} IDFV={} CDID={} OpenUDID={}",
            fp.getDeviceModel(), fp.getIosVersion(), fp.getIdfv(), fp.getClientudid(), fp.getOpenudid());
        return fp;
    }

    /**
     * 注册成功后回填服务端下发的设备身份与游客 Cookie，供后续请求复用。
     */
    public synchronized void applyRegistrationResult(
        long deviceId, long installId, String klinkEgdi,
        String ttreq, String odinTt, String odinTtV2
    ) {
        DeviceFingerprint fp = generateFullFingerprint();
        if (deviceId > 0L) {
            fp.setDeviceId(deviceId);
        }
        if (installId > 0L) {
            fp.setInstallId(installId);
        }
        if (klinkEgdi != null && !klinkEgdi.isEmpty()) {
            fp.setKlinkEgdi(klinkEgdi);
        }
        if (ttreq != null && !ttreq.isEmpty()) {
            fp.setTtreq(ttreq);
        }
        if (odinTt != null && !odinTt.isEmpty()) {
            fp.setOdinTt(odinTt);
        }
        if (odinTtV2 != null && !odinTtV2.isEmpty()) {
            fp.setOdinTtV2(odinTtV2);
        }
    }

    /**
     * 注册成功后回填 device_register 响应里的 dtrait 绑定材料（RSA 公钥 / 版本 / token），
     * 供后续 unidbg 直调 {@code BDInstallDtraitBizUtil} 生成 badger_payload_data。
     */
    public synchronized void applyDtraitConfig(
        String dtraitPk1, String dtraitPk2,
        String dtraitPk1Version, String dtraitPk2Version,
        Integer dtraitVersion, String deviceToken, boolean bindDtrait
    ) {
        DeviceFingerprint fp = generateFullFingerprint();
        if (dtraitPk1 != null && !dtraitPk1.isEmpty()) {
            fp.setDtraitPk1(dtraitPk1);
        }
        if (dtraitPk2 != null && !dtraitPk2.isEmpty()) {
            fp.setDtraitPk2(dtraitPk2);
        }
        if (dtraitPk1Version != null && !dtraitPk1Version.isEmpty()) {
            fp.setDtraitPk1Version(dtraitPk1Version);
        }
        if (dtraitPk2Version != null && !dtraitPk2Version.isEmpty()) {
            fp.setDtraitPk2Version(dtraitPk2Version);
        }
        if (dtraitVersion != null) {
            fp.setDtraitVersion(dtraitVersion);
        }
        if (deviceToken != null && !deviceToken.isEmpty()) {
            fp.setDeviceToken(deviceToken);
        }
        fp.setBindDtrait(bindDtrait);
    }

    /**
     * 短信登录或 Passport 响应后回填账号登录态（uid / sec_user_id / x-tt-token / Session Cookies），
     * 供后续 /im/conversation/main、/chat/completion、/im/message/share/save 自动复用。
     */
    public synchronized void applyLoginSession(
        String uid, String secUserId, String mobile, String xTtToken, Map<String, String> cookies
    ) {
        DeviceFingerprint fp = generateFullFingerprint();
        if (uid != null && !uid.trim().isEmpty() && !"0".equals(uid.trim())) {
            fp.setUid(uid.trim());
        }
        if (secUserId != null && !secUserId.trim().isEmpty()) {
            fp.setSecUserId(secUserId.trim());
        }
        if (mobile != null && !mobile.trim().isEmpty()) {
            fp.setMobile(mobile.trim());
        }
        if (xTtToken != null && !xTtToken.trim().isEmpty()) {
            fp.setXTtToken(xTtToken.trim());
        }
        if (cookies != null && !cookies.isEmpty()) {
            String odinTt = cookies.get("odin_tt");
            if (odinTt != null && !odinTt.isEmpty()) {
                fp.setOdinTt(odinTt);
            }
            String odinTtV2 = cookies.get("odin_tt_v2");
            if (odinTtV2 != null && !odinTtV2.isEmpty()) {
                fp.setOdinTtV2(odinTtV2);
            }
            String ttreq = cookies.get("ttreq");
            if (ttreq != null && !ttreq.isEmpty()) {
                fp.setTtreq(ttreq);
            }
            fp.putSessionCookies(cookies);
        }
    }

    public synchronized void resetFingerprint() {
        keyChainStorage.remove("IDFV");
        keyChainStorage.remove("OpenUDID");
        keyChainStorage.remove("ClientUDID");
        keyChainStorage.remove("ReqID");
        keyChainStorage.remove("MbTime");
        this.currentProfile = null;
        log.info("[EnhancedDeviceFingerprint] 设备档案已重置");
    }

    private static String randomUuidUpper() {
        return randomUuid().toUpperCase(Locale.ROOT);
    }

    private static String randomUuidLower() {
        return randomUuid().toLowerCase(Locale.ROOT);
    }

    private static String randomUuid() {
        byte[] bytes = new byte[16];
        SECURE_RANDOM.nextBytes(bytes);
        bytes[6] = (byte) ((bytes[6] & 0x0F) | 0x40); // version 4
        bytes[8] = (byte) ((bytes[8] & 0x3F) | 0x80); // RFC 4122 variant
        long msb = 0L;
        long lsb = 0L;
        for (int i = 0; i < 8; i++) {
            msb = (msb << 8) | (bytes[i] & 0xFFL);
        }
        for (int i = 8; i < 16; i++) {
            lsb = (lsb << 8) | (bytes[i] & 0xFFL);
        }
        return new UUID(msb, lsb).toString();
    }

    private static String randomHex(int byteLen) {
        byte[] bytes = new byte[byteLen];
        SECURE_RANDOM.nextBytes(bytes);
        char[] out = new char[byteLen * 2];
        for (int i = 0; i < byteLen; i++) {
            int v = bytes[i] & 0xFF;
            out[i * 2] = HEX_LOWER[v >>> 4];
            out[i * 2 + 1] = HEX_LOWER[v & 0x0F];
        }
        return new String(out);
    }
}
