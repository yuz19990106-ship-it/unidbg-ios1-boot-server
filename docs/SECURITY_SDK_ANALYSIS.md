# 豆包安全 SDK 实现逻辑分析（bd-ticket-guard / dtrait-sinr-Badger / mssdk）

> 分析对象：iOS `research/豆包-16.0.0.ipa`（主二进制 `Grace`，548MB arm64）与 Android `codex/ciyuan/android/doubao-unidbg-analysis-main`（`com.larus.nova`）。
> 三个 SDK 均静态链入主二进制（iOS 无独立安全 framework；Android 在 classes*.dex + `libmetasec_ml.so`）。

## 结论速览

| SDK | 作用 | iOS 侧 | Android 侧 |
|---|---|---|---|
| bd-ticket-guard | 设备「票据」+ 下游请求签名 `bd-ticket-guard-key-sign` | `BDTicketGuard` + `TTAccountTicketGuard(Attest)`，Apple App Attest 硬件 | `com.bytedance.android.sdk.bdticketguard` + `com.bytedance.sdk.account.ticketguard`，软件私钥 ECDSA |
| dtrait/sinr（Badger） | 设备 trait 加密上报 `secDtrait` → `/passport/dtrait/sinr/` | `BDInstallGFManager` / `BDInstallDtraitGenerator` 等 | Android dex/so 均无 dtrait/sinr（iOS 专属） |
| mssdk（metasec） | 移动安全 SDK：`ri/report` 上报 + `sdi/get_token` 取 token | `AVDML` + `FlowMetaSecManager` + `BDMetaSecInterface` | `com.bytedance.mobsec.metasec.ml.*` + `libmetasec_ml.so` |

三者关系：mssdk 是最底层安全通道，bd-ticket-guard 的 key-sign 与 7 个 x- 签名头都是它每次请求的标配请求头。

> **线上验证结论（2026-12-10）**：用 unidbg 引擎签名的 `POST /api/enhanced/register?fresh=true` 成功注册了两台新游客设备（`device_id` `3128529970027936` / `489702062827228`，均 `new_user=1`），随后在新身份上做隔离矩阵与单比特翻转实验，确认服务端对 `x-medusa` / `x-helios` 做**密码学校验**且**接受了 unidbg 的输出**。其余 5 头在该端点不被强制校验。完整实验见 `docs/GORGON_NATIVE_ANALYSIS.md`「线上服务端校验实测」。

---

## 1. bd-ticket-guard（设备票据守卫）

### Android（`work/apk-analysis/classes25.dex` strings）
- 类：`com.bytedance.android.sdk.bdticketguard.*`（SDK 本体：b1/c1/i1/v0/w0/z0/r/s/t/u/v、data/c、init/a、setting/c、setting/l、TicketGuardEventHelper）
  + `com.bytedance.sdk.account.ticketguard.*`（账号接入层：AccountTicketGuardManager/Helper、TicketGuardSettingsInit、TokenInitOptConfig）。
- 流程（strings 串联）：
  1. `bd_ticket_guard_get_private_key` —— 取私钥
  2. `bd_ticket_guard_create_signature` —— 生成签名 → `bd-ticket-guard-key-sign` 头
  3. `bd_ticket_guard_add_get_ticket_headers` / `bd_ticket_guard_add_use_ticket_headers` —— 注入请求头
- 开关/配置：`enable_ticket_guard`、`enable_ticket_guard_network_delegate`（`KEY_ENABLE_TICKET_GUARD_NETWORK_DELEGATE` / `DEFAULT_ENABLE_TICKET_GUARD_NETWORK_DELEGATE`）、`bd_ticket_guard_config`、`bd_ticket_guard_full_path`。
- 埋点：`bd_ticket_guard_request_track` / `response_track` / `ticket_guard_client_data` / `ticket_guard_iteration_version` / `ticket_guard_result` / `ticket_guard_use_ticket_fail(_no_sign)`。
- 依赖 mssdk：`getVersionByMSSDK`（取 mssdk 版本）。

### iOS（`Grace` 二进制反汇编实证）
- 核心类分层：
  - **证书签发与存储层**：`BDTGCertLoader`（`0x112cdf9c8`）、`BDTGCertManager`（`0x10033cd0c` / `0x112ce0f64`）、`BDTGKeyPair`（`0x112ce8800` / `0x112ce8e24`）、`BDTGREEPrivateKeyManager` / `BDTGTEEPrivateKeyManager`、`BDTGStorageKit`（`0x112cf0b40`）、`BDTGDomainConfig`（`0x112ce1e5c` → `security.snssdk.com`）、`BDTGNetworkPath`（`0x112cecd08` / `0x112cecd14`）。
  - **硬件证明层（App Attest）**：`BDTGKeyAttestationManager`（`0x112ce345c` / `0x112ce3994` / `0x112ce4170`）、`TTAccountTicketGuard(Attest)`、`TTAccountTicketGuardAttestConfig`。
  - **网络注入层**：`BDTicketGuardPublicDefine`、`TTAccountTicketGuardRequestFilter` / `TTAccountTicketGuardResponseFilter`、`TTAccountTicketGuardSettings`。
- **两条分离的协议链路（勘误：2026-12-13 双端 IPA + Android `classes49.dex` 交叉验证）**：
  1. **CSR 客户端证书签发（不依赖 App Attest）**：
     - 端点：`POST https://security.snssdk.com/passport/ticket_guard/get_client_cert/`（默认域见 `+[BDTGDomainConfig defaultDomain]` 与 Android `TicketGuardNetworkHelper.HOST`）。
     - 请求体：`application/x-www-form-urlencoded`，字段 `csr=<Base64(PEM CSR)>` 与 `server_data=1`；其中 CSR 由 `+[BDTGKeyPair buildCSRInfoWithPublicKeyBits:]`（`0x112ce8e24`）与 Android `TeeApi.genCsr`（`classes49.dex`）生成标准 ECDSA P-256（`prime256v1` / `ecdsa-with-SHA256`）PKCS#10，Subject 为 `CN=bd-ticket-guard`。
     - 响应解析：`data.cert`（Base64 编码的 ByteDance CA `ticket_guard_ca_ecdsa_256` 签发 PEM `client_cert`）、`data.server_cert`（原始 PEM）、`data.server_sn`（`server_cert_sn`）。
  2. **硬件密钥证明（App Attest / Android KeyStore Attestation）**：
     - 端点：`/passport/ticket_guard/verify_pub_key/`（`+[BDTGNetworkPath verifyPubKeyPathString]` / Android `PATH_ATTEST`）、`/passport/ticket_guard/get_attestkey/`、`/passport/ticket_guard/attest_compensation_check/`。
     - iOS 侧经 `DCAppAttestService` 走 Apple Secure Enclave 硬件证明；Android 侧经 `TeeApi.getAttestationCertChain` 提交 KeyStore 硬件证明链（`challenge = SHA-256(teePub + "#" + reePub)`）。
- Attest 方法：`requestAttestKeyTsSign:`、`handleAttestCompensationResponse:response:retryCount:`、`loadAttestTsSign`、`safeUpdateAttestTsSign:`、`handleResponseAttestInvalidate:`。
- 本地持久化（MMKV + `NSUserDefaults` + Keychain `kBDTGKeychainService`）：
  - 证书：`kBDTGClientCertStorageKey`、`kBDTGServerCertStorageKey`、`kBDTGServerCertSNStorageKey`、`kBDTGHasLoadCertKey`、`kBDTGTicketGuardServerDataKey`；
  - 密钥：`kBDTGCachedReePrivateKey` / `kBDTGCachedPublicKey`（REE 软件密钥，见 `cachedReePrivateKeyInSandboxWithError:` `0x10034b684`）；TEE 密钥托管于 Secure Enclave（`BDSecTeeMeta`）；
  - 票据签名：`kTTAccountTicketGuardSecUserIdTsSignDic`、`ticketGuardPlainToken`、`ticketGuardPlainTokenTsSign`；配置类 `TTAccountTicketGuardAttestConfig` / `SecUidConfig` / `TokenConfig`。

### 实测产物（`doubao-mssdk-20260825.har`）
- `bd-ticket-guard-key-sign` = **128 hex = 64 字节 = 512-bit**（ECDSA P-256 r‖s），同一会话内 6 个 mssdk 请求值相同（设备级签名，非请求级）。

---

## 2. dtrait/sinr（Badger，设备 trait）

### iOS（主战场；Android dex/so 搜不到 dtrait/sinr）
- 类体系：
  - `BDInstallGFManager`（调度器）
  - `BDInstallDtraitGenerator` + `BDInstallDtraitRequestParam` + `BDInstallDtraitHttpRequestSerializer`
  - `BDInstallDtraitConfig`（含 `publicKeyWithBase64String:` 加载 RSA 公钥）+ `BDInstallCacheDtrait`
  - `BDInstallDtraitBizUtil addDtraitRequestFilter`（请求过滤器）
- 流程（由 log strings 还原）：
  1. `dtraitConfigFromFile` / `preloadDtrait` / `refreshDtraitConfig:` —— 读本地 `tt_install_dtrait_config`
  2. `startStatusCollectWithFetchConfig:secDtrait:retryCount:callback:` —— 采集设备状态
  3. `BDInstallDtraitGenerator` 生成 `secDtrait`，失败分支：`cache empty` → `pub key fail` → `encrypt fail` → `version empty` → `succ`
  4. `requestBindDtrait` → POST **`/passport/dtrait/sinr/`**
- 关键字段：`secDtrait`、`highRiskSecDtrait`/`lowRiskSecDtrait`（高/低风险两档）、`passwordData`（Keychain，`passwordDataForService:account:`）、`dtrait_token`、`generateSecDtraitTimestamp`。
- 加密：`p_handlePasswordDataWithParams:withEngimaType:`（内部名「Enigma」类型的密码数据加密）；`swordData:` 同属该流程。
- `dtrait_token` 真机 dump（`work/db_dump/nova_live/final_scan/dtrait_sp.xml`）为空 → 运行时才下发、偶发为空。

### dtrait/sinr = 新注册游客设备能「对话」的前置（2026-12-10 实测）
- 线上现象：unidbg 新注册游客设备（device_id/install_id 服务端真实签发、new_user=1、bind_dtrait=True），`/im/conversation/main` 建会话成功，但 `/chat/completion` 恒返 `710022002 当前服务访问频繁`。
- 已排除项（均有实测）：出口 IP（韩国/英国/新加坡/香港/日本 IEPL/中国移动住宅共 6 个出口全一样）；签名头（完全不带 7 个 x- 头 vs 带 unidbg 头，均 710022002）。
- 根因定位：register 响应含 `bind_dtrait=True` + `dtrait_pk1`/`dtrait_pk2`（服务端要求绑定设备 trait），而我们注册后从未调用 `/passport/dtrait/sinr/`。旧设备 HAR（`data/captured/api-normal.doubao.com_2026_12_09_13_09_33.har` entry 15）恰在 entry 14 `/chat/completion` 前 1 秒 POST 了该端点。
- 端点细节：`content-type: application/x-www-form-urlencoded`，3 字段 = `badger_payload_data`（标准 base64，解码 1205 字节高熵）、`badger_scene="23"`、`badger_signal=<毫秒时间戳>`。响应无 Set-Cookie（服务端按 device_id 记状态）。空 payload → `error_code:-2 "decode_fail"`；旧设备 payload 配新身份 → 同样 decode_fail（payload 设备绑定，不可复用）。

### Enigma 信封结构（CJPayISec，frida 真机运行时破解）
- 加密引擎：`+[CJPayISecEngimaImpl getEngimaProtocolBy:useCert:]` 返回引擎实例；`+shouldOneKeyAssemble`=false；`+globalSM4KeyData`=16 字节 `ff4ed4169eb79feabe7c4c5bfb13270b`（硬编码全局 SM4 密钥）。
- `-encryptDataToBinary:errorCode:`(data, NULL) 输出信封 = `<u32 BE 总长(总字节-4)>` + 顺序 TLV：每段 `<u32 BE 长度><payload>`。实测 22 字节明文 → 总 193B = [field0=32B][field1=113B][field2=32B]。
- 字段属性（同明文多 run + 同引擎多 run 实测，`/tmp/doubao_ipa/enc_det.out`）：
  - field0（32B）：**同一进程内恒定**（跨 run、跨 engine 不变），跨 app 启动变 → 会话级密钥材料。
  - field1（113B）：**每次 run 随机**；首字节恒 `0x04`（SEC1 未压缩 ECC 公钥前缀，即 `0x04||X32||Y32` + 48B）→ 临时 ECC 公钥 + 附加数据。
  - field2：**同明文确定性**（同明文多次 run 字节级相同），长度 = `ceil(n/16)*16`，n%16==0 时 +16 → PKCS#7 填充的 16 字节分块密文。
- 关键推论：field2 的加密密钥**不依赖 field1**（field1 随机而 field2 确定性），依赖 field0 或全局密钥；field0/global 直接当 SM4-CBC/ECB 密钥 + 各 IV 组合实测解密均不命中已知明文 → 真实 key 经 KDF 派生或 nil-cert 回退路径另有算法。反汇编证据（`encryptDataToBinary` IMP 0x10556c404 起）：`rev w8; str w8,[x0]`（大端长度序列化）、tag 常量 `#0x8/0x9/0xa/0xb00000000` + `lsr` 逐字节 BE，大量 `bl #0x10a4cda4c + mov x29,x29`（控制流混淆调度器）。
- dtrait_pk1/pk2（register 下发）= base64(PEM "BEGIN RSA PUBLIC KEY")，PEM 内 body 再 base64 → DER 270 字节 → RSA-2048、指数 65537；`dtrait_pk1_version=a0`/`pk2_version=b0`/`dtrait_version=0`。真机 dtrait 走 **cert 模式**（RSA 包 SM4 会话钥），信封 field 布局与上面 nil-cert 回退模式可能不同。

### Badger（并列的账号红点角标，非同一职责）
- Android：`com.bytedance.badger.BadgerCore` + `com.ss.android.badger.AccountBadger`，`getPullRedBadgeRequestIntervalInSecond`、`enable_account_badger`。
- iOS：`TTAccountBadgerInput` + `TTAccount(...) triggerBadgerWithDict:` + `setUpBadger` / `cleanBadgerCollect`。

> dtrait/sinr 是设备特征上报；Badger 是账号红点。iOS 两者都挂在 TTAccount/BDInstall 体系下常被一起提，但端点与职责不同。

---

## 3. mssdk（metasec 移动安全 SDK）

### Android
- Java 层：`com.bytedance.mobsec.metasec.ml`（MS/MSB/MSC/MSConfig/MSManager/MSManagerUtils）。
- native：`libmetasec_ml.so`（ARM64，stripped），入口类 `ms/bd/c/p2`，方法 `a(IIJLjava/lang/String;Ljava/lang/Object;)Ljava/lang/Object;`。
- opcode：`INIT=67108865`、`GET_HANDLE=67108866`、`FEATURE_HASH=33554438`、`FRAME_SIGN=33554442`，`SIGN_MODES={0..4}`。
- unidbg signer（`work/reverse/metasec/metasec-signer-f93f.java`）输出 6 个头：X-Argus/X-Gorgon/X-Helios/X-Khronos/X-Ladon/X-Medusa。

### iOS
- `AVDML_1.1.290.53_IOS` / `AVDML_2.1.290.53_IOS`（iOS ML 引擎版本）、`FlowMetaSecManager`（Swift `_TtC10FlowCommon18FlowMetaSecManager`）、`BDMetaSecInterface`、`CJPayMetaSecManager/Service`。
- 特征头：`x-metasec-bypass-mssdk`、`x-metasec-bypass-ttnet-features`、`X-METASEC-MODE`；配置键 `metasec_sdk_config`、`metasecsdk_use_thread_pool`。

### iOS 真机运行时验证（192.168.3.72，Frida，2026-12-09）
- **核心类**：`MSManagerML`（24 实例方法 + 5 类方法）是 iOS mssdk 主体；另有 `FlowMSManager`（Swift 包装类，`+configWithAppId:channel:sessionId:` + `-whoisGame:`）、`CJPayMetaSecManager`（9 方法）、`BDTicketGuard`(91)、`TTAccountTicketGuard`(58)。
- **单例**：`+[MSManagerML get:]` 传 appID `"482431"` → 有效实例；`versionInfo` = `version v04.10.05.04-bugfix-ml-iOS, versionCode 67765505`（Android 为 `v04.09.07-ml-android`，iOS 更新）。传 nil appID 崩溃并泄漏源码路径 `MetaSecSDK_ML/module/sdk_main/ios/MSManager.mm:135`。
- **精确 ObjC 方法签名**（类型编码）：
  - `+ get:` = `@24@0:8@16`（1 个对象参数 = appID）
  - `- getFeatureHash:Body:` = `@32@0:8@16@24`（2 对象参数）
  - `- getReportRaw:customInfo:mode:` = `@36@0:8@16@24i32`（2 对象 + int32 mode）
  - `- report:toHost:` = `v32@0:8@16@24`；`- reportForScene:` = `v24@0:8@16`
  - `- setDeviceID/setMode/setInstallID` = `@?16@0:8`（**无冒号、无参、返回 block**——早前带冒号 hook 是错的）
- **`getFeatureHash:Body:` 直调成功**（纠正早前「传 `(url,"hello")` 会崩」结论；崩溃是当时 App 处于崩溃循环、非参数问题）：传 `(url, nil)` / `(url, 空 NSData)` / `(url, 16B NSData)` 均返回 `__NSDictionaryM`，**固定 6 个头，无 x-perseus**：
  - `X-Argus` = `lDYaaw==`（4 字节，**正常值**：= khronos 的小端 uint32 `0x6b1a3694`，非退化短桩、也不是 6B）、`X-Gorgon` = 44hex、`X-Helios` = 长 base64、`X-Khronos` = 时间戳、`X-Ladon` = `AAAAAA==`（**v16 真机常态值**，109/109 抓包均为该值，非退化）、`X-Medusa` = 936 字符 base64（701 字节档 = mssdk 端点形态）。
  - Body 参数变化只改 Helios/Medusa（含每调用 nonce）；Argus/Gorgon/Ladon/Khronos 对同一 url+秒确定。
  - **关键**：iOS `getFeatureHash:Body:`（=Android `FEATURE_HASH` opcode）**不产出 x-perseus**；Android 同 opcode 返回 6 头 + x-perseus（第 7 项），iOS 只有 6 头。见第 4 节「iOS 不产 x-perseus」。
- **`getReportRaw:customInfo:mode:`**（=报告体加密，`mode=2` sdi/get_token、`mode=3` ri/report）直调返回 `__NSDictionaryM`，**仅一个键 `X-Khan`**（长 base64，mode 2/3 值相同）→ 这是报告内层密文对应的头，独立于 6 个 x- 头。
- **签名头不在 NSURLRequest 标准 API 里**（Frida hook `setAllHTTPHeaderFields:` 346 次 / `setValue:forHTTPHeaderField:` 21 次）：只见到 `Accept`/`User-Agent`/`x-tt-tnc-summary`（32hex MD5），**无任何 x- 签名头** → x-argus/x-perseus 等在更低层（自定义 NSURLProtocol / TTNet / socket）注入，不走 NSURLSession 头 API。
- `report:toHost:` 实跑入参：`"message"`（22 次）与 `"did-iid-update"`（13 次）。
- 网络层 = TTNet：日志 `tt_tnc_client.cc ColdStartFinish`；QUIC 连接报 `QUIC_TRANSPORT_PARAMETERS_MISCONFIGURED extension 65445`（ByteDance 自定义 TLS 扩展，被代理/网络阻断）。

### iOS Grace 二进制静态证据（metasec native 字符串表）
- 以下头名在 `Grace` 二进制里**有字面量**（offset 450955394 附近）：`X-BD-KMSV`、`X-BD-CLIENT-KEY`、`X-Pluto`、`X-Neptune`、`X-Cylons`、`x-bdms-dy`/`x-bdms-ctrl`/`x-bdms-payload`、`x-t-zhg`、`%s&x-bdms-payload=%s`。
- `X-BD-KMSV` 头由字段拼装：`PAYLOAD_MD5`、`kd`/`id`/`rl`/`cs`/`ap`/`jb`、`frametype`/`signversion`/`signinfo`/`signvalue`、格式串 `%d|%s`（signversion|signvalue）、`%08x`。这是**独立于 7 个 x- 头的一套签名机制**。
- 配置类字面量：`MSConfigML`（含 ObjC 类型编码，如 `@"MSConfigML"24@?0@"NSString"8@"NSString"16` = 两个 NSString 构造 config），对应 Android `MSConfig$Builder`。
- **7 个核心头 + x-perseus 无字面量**：全二进制 grep `x-(argus|perseus|medusa|gorgon|ladon|khronos|helios|ss-stub)` = 0（"argus" 65 处全是 `BDArgus` SDK 属性 `_argusPkgTimestamp` 等，非 X-Argus 头）→ 这些头名运行时动态构造（与 Android .so 里 `_X-Perseus` 带下划线前缀的构造方式不同，iOS 侧连下划线前缀都搜不到）。

### 实测流量（`doubao-mssdk-20260825.har`，`mssdk.doubao.com`）
- 端点：`/ri/report`（`mode=3`，上报设备信息）、`/sdi/get_token`（`mode=2`，取 token）。
- 请求体 = protobuf（`content-type: application/octet-stream`，body base64 解开头 `08 C4 20 80…` 即 protobuf varint）。
- query 带 30+ 设备参数：`iid`/`did`/`cdid`/`aid=482431`/`app_name=nova_ai`/`sdk_ver=v04.09.07-ml-android`/`device_type`/`device_brand`/`resolution`/`dpi`/`os_api`/`os_version`/`ac`/`uid`/`region`/`tz_name`/`klink_egdi` 等。
- 请求头完整清单（mssdk = 签名头集成点）：

| 头 | 说明 |
|---|---|
| `x-ss-stub` / `x-argus` / `x-gorgon` / `x-helios` / `x-khronos` / `x-ladon` / `x-medusa` | 7 个 x- 签名头 |
| `x-perseus` | 第 8 个签名头（长 base64，约 916 字符），见下文 |
| `bd-ticket-guard-key-sign` | ticket-guard 的 64 字节签名 |
| `x-tt-token` / `x-tt-token-supplement` / `x-tt-passport-mfa-token` | passport token 族 |
| `passport-sdk-version: 60592` / `passport-sdk-settings: device_transfer_s_0,device_transfer_ab_0` | passport |
| `x-vc-bdturing-sdk-version: 4.1.1.cn` | bdturing（AVDML）版本 |
| `session-tlb-tag` / `token-tlb-tag` / `x-tt-trace-id` / `x-tt-request-tag` | 链路追踪 |

### iOS 实测流量（16.0.0 HAR，`mssdk.bytedance.com`）
> 来源：`src/main/resources/static/docs/har-analysis.json`（iOS 16.0.0 冷启动抓包 147 条）及 `2026-12-25 21:04` iOS `16.3.0` 真机新建容器抓包（`doubao163/records.jsonl`）。**勘误（2026-12-26）**：16.0.0 抓包中两个端点均发 `mssdk.bytedance.com`，但 **16.3.0 iOS 真机已拆分为 `/sdi/get_token` 走 `mssdk.bytedance.com`、`/ri/report` 走 `mssdk.doubao.com`**，且两端点均携带完整 `bd-ticket-guard` v3 请求头（不再是「无 ticket-guard」）。

- 端点同 Android：`/ri/report`（16.0.0 5602B / 16.3.0 5330B，200）与 `/sdi/get_token`（16.0.0 1092B / 16.3.0 1076B，200），均 `sigs: 6/6`、带 Cookie；16.3.0 新增 `bd-ticket-guard` v3 头。
- **请求体 = Protobuf 外层信封 + 内层密文**（内层 `f4` 熵 7.97/7.79，即加密；完整逐字节解析见 `docs/MSSDK_PROTOBUF_ANALYSIS.md`）：
  - 外层字段：`f1=0x40400844`（魔数/版本）、`f2=2`、`f3=2`（仅 sdi/get_token 出现 → 即 `mode=2`；ri/report 省略）、`f4_bytes`（内层密文：ri 5584B / sdi 1072B）、`f5`（`sint64` ZigZag 编码客户端毫秒时间戳，如 `3593585850924 >> 1 = 1796792925462`）。
  - 响应（原始 Protobuf，头标 `text/plain; charset=utf-8`）：`f1=0x40240624`、`f2=2`、`f5=2`（仅 sdi）、`f6_bytes`（16B 对齐密文/令牌块：ri 返回 32B 熵 4.75、sdi 返回 64B 熵 5.71）、`f7`（仅 ri，`sint64` ZigZag 服务端毫秒时间戳 `3593585852640 >> 1 = 1796792926320`，与响应头 `x-tt-timestamp` 仅差 3ms）、`f8`（仅 ri，原始 varint 毫秒时间戳 `1796792927164`）。
- 对应关系校正（unidbg 离线验证，2026-12-11）：`getFeatureHash:Body:` 可产出 6 个 x- 签名头；但 `getReportRaw:customInfo:mode:` 当前只产出 `X-Khan` 和 48B f4，无法构成 HAR 所需的 ri/report 5584B 或 sdi/get_token 1072B f4。直接将该 48B 结果组装后发送会被服务端拒绝；因此完整 mssdk 请求仍需先通过 App 的风险传感器采集/上报链路产生真实 f4，不能把 `X-Khan` 等同于完整报告密文。

---

## 4. x-perseus 追查结论

### 来源（native 层）
- `libmetasec_ml-analysis.so` 字符串表（offset `0x2a27f9`）含 `_X-Perseus`，紧邻 `ML_DoHttpReqSignIT`、`X-BD-KMSV`。同一 .so 还有 http_sign 子系统符号：
  - `http_sign_init_all` / `http_sign_init_error`
  - `http_sign_gen_all` / `http_sign_gen_error`
  - `http_sign_callstack_check_all` / `http_sign_callstack_check_error`
- **结论**：`x-perseus` 由 metasec 的 `ML_DoHttpReqSignIT` → `http_sign_gen_*` 生成，与 x-argus/gorgon/ladon/medusa/khronos/helios 同源。
- 另有两个未见过的头名字符串：`X-BD-KMSV`、`X-Khan`（`X-Khan` 附近是 callstack 检查 JSON `{"x1":{0},"x2":{1},…}`，对应 `http_sign_callstack_check_*`）。**两者在所有 HAR 中都未出现**（grep=0）→ 是 metasec 共享库为其他 ByteDance 产品预留/条件触发（callstack 检查失败、KMS 版本检查）的头，豆包正常流量不带。

### 值结构（实测 HAR 解码）
- 形态：`x-perseus` = 916 字符 base64 ≈ **685/686 字节**（个别 676 字节），高熵、每次请求都变。
- 长度可拆成「16 字节头部 + 变长主体 + 16 字节尾部」（如 685 = 16 + 653 + 16），主体长度非 16 的倍数 → 主体是**流式加密**（密文长 = 明文长），不是 CBC（CBC 密文必须块对齐）。此拆分是假设，边界未证实。
- x-perseus 与请求内容相关联（同一 khronos 的样本值也不同），但现有 HAR 不能区分是 URL/body 摘要、请求 nonce、环境状态还是内部计数器导致。

### native 实现证据（libmetasec_ml-analysis.so 静态分析）
> `.so` 为 ARM64 ELF，R|X 段 `vaddr==file_off`（PH1 off=0 vaddr=0），故下列偏移既是文件偏移也是 VA。IDA/rea provider 打开失败（`cleanup_incomplete`），结论来自 capstone + 常量扫描。

- **加密原语 = 软件 AES，且只加密不解密**（关键证据，修正了早前「AES-GCM」的误判）：
  - AES S-box（256×`uint32`，`00 00 00 XX` 布局）：`0x5c1f0`，首字节 `63 7c 77 7b` = 标准 S-box。
  - 交错式 Te 表（`[Te0[i] Te1[i] Te2[i] Te3[i]]` 连续 4 字 / 项，共 4096B）：`0x5e218`，首 4 字 `a56363c6 847c7cf8 997777ee 8d7b7bf6` = 标准 Te0..Te3[0]。
  - RCON 数组：`0x53a31`（`01 02 04 08 …`）。
  - **无**逆 S-box / Td 表（解密表）→ 只用 AES 加密方向。
  - **无** GHASH/GCM 归约常量表（早前在 `0x5c573` 等找到的 `e1000000`/`87000000` 实为 S-box 值 `0xE1`/`0x87` 的零填充，是**误报**）→ 排除 GCM。
  - **无** SHA-1/SHA-256/SM3/MD5 常量 → 无 HMAC 类校验；若带 16 字节 tag，更可能是 **AES-CMAC / CCM**（复用 AES 加密方向，无需独立 hash）。
- ARMv8 加密扩展指令（AESE/AESMC/PMULL 等）计数 = 0 → 纯软件实现，未用硬件加速。
- 结论：x-perseus 最可能是 **AES 流式模式（CTR）或其带 CMAC 的变体（CCM）** 的密文；`16 字节头部 = nonce/IV`、`尾部 16 字节 = 可选 tag`。要坐实仍需定位 `http_sign_gen_all`（字符串 @`0x57aa0`）反汇编确认模式与 nonce/tag 来源。

### IDA 无头会话新证据（ida-multi-mcp，2026-12-09）
- 用 `mcp__magpie__ida-multi-mcp` 的 `idalib_open` 成功打开 `libmetasec_ml-analysis.so`（instance `eraq`）；`analysis_wait` 后 248 个函数、`functions_added=0`（已 settle）。此前 rea/ida provider 的 `cleanup_incomplete` 换这条路走通了。
- 导出符号仅 `JNI_OnLoad @0x1add90`（size 0x714）一个，其余 140 个全是 libc 导入（st_value=0）。
- **混淆墙**：`JNI_OnLoad` 反编译只有 `sub_1ADDD8(...)+52; __asm{BR X1}`——72 字节 stub + 间接跳转；`sub_1ADDD8` 也只有 24B、返回栈值 `v11`。真正的 RegisterNatives（把 `ML_DoHttpReqSignIT` 等映射到函数指针）在间接跳转之后，静态追踪被切断。
- IDA 自动分析**漏掉** http_sign 函数：`analyze_function(0xafbf0/0xafe4c/0xafed0/…)` 全返回 `No function at ...`（stripped + 混淆控制流）；仅 `sub_AF6E4` 等少数被识别。capstone 手动定位到 `http_sign_gen_*` 函数 prologue @`0xafbf0`（`sub sp,sp,#0x190`），但 IDA 未建函数。
- Java 层交叉：`classes25.dex` 含 `metasec`×19、`classes35.dex` 无；两个 dex 里 **都没有** `ML_DoHttpReqSignIT`/`perseus`/`X-Khan`/`X-BD-KMSV`/`http_sign` → 这些是 native 内部标识符（JNI 侧字符串 + 头名常量），不是 Java 声明的方法名；Java 入口仍是 `ms/bd/c/p2.a`（signer 已确认）。

### .rodata http_sign 段新发现的字符串（VA）
- **risk sensor（风险传感器）子系统**：`ri_module_isNull @0x58a4f`（`ri`=risk info 模块，对应端点 `/ri/report`）、`risk_sensor_cache @0x58b77`、`disable_risk_sensor @0x58a84`、`autoReport @0x58b44`——mssdk 内部有一个「风险传感器」收集设备 trait 并缓存在 `risk_sensor_cache`，经 `ri` 模块上报。
- **上报 JSON 模板**：`{"tct":{0}, "rfct":{1}} @0x58c4c`（tct/rfct 两字段）与 `{"x1":{0},"x2":{1},"x3":{2},"x4":{3},"x5":{4},"x6":{5}} @0x58dce`——`x1..x6` 正好对应 6 个 x- 头（Argus/Gorgon/Helios/Khronos/Ladon/Medusa）的 feature hash 上报格式。
- **metasec 配置缓存文件名**：`%s.msc_d5026c8c87548131832e0a6aaea7dfda @0x58c17`（`.msc_`+32hex）。
- **hex 表**：`0123456789abcdef @0x58a69`（小写，签名输出）、`0123456789ABCDEF @0x58d9d`（大写）。
- **X-Khan 确认**：`X-Khan @0x58d81`（.rodata 明文头名，紧邻 callstack JSON）。
- **32hex MD5 形常量**（feature key/配置校验用）：`0x57c70`、`0x58a98`、`0x58b4f`、`0x58e59`、`0x58e7a`、`0x58ec3`。
- **callstack 反篡改**：`getStackTrace @0x58ea8`、`getClassName @0x58eb6`（Java 反射取调用栈/类名，配合 `http_sign_callstack_check_*`）；`/proc/self/maps @0x58e0b`（读自身内存映射，反调试/定位 so 基址）；`/dev/log/main @0x58ac4`、`/dev/log/events @0x58ad2`（native 日志）。
- 其余 `http_sign_*` 字符串定位：`http_sign_gen_all @0x57aa0`、`http_sign_gen_error @0x580f4`、`http_sign_init_error @0x5841f`、`http_sign_callstack_check_all @0x58ae2`、`http_sign_callstack_check_error @0x58dae`、`sdk_init_all @0x57f6b`、`not_init @0x58081`。

### 覆盖范围
- x-perseus 与 x-argus/gorgon/helios/khronos/ladon/medusa **同进同出**：整个 HAR 里 51 条带 x-argus 的请求全部带 x-perseus（含非 mssdk 的 www.doubao.com、mon.zijieapi.com、log.doubao.com、gecko、webcast-open 等），证明它是 metasec frame-sign 集合的一员，不是 mssdk 独有。

### 缺口
- 7 个 x- 头名字（Argus/Gorgon/…）在 .so 里**不是明文字符串**（运行时动态构造/解密），只有 `_X-Perseus`、`X-Khan`、`X-BD-KMSV` 三个以明文残留。
- **【定论】iOS 16.0.0 不产出、也不发送 x-perseus**（2026-12-10 三重证据，把早前「大概率不产出」升级为定论）：
  1. **真机直调**：`getFeatureHash:Body:` 返回固定 6 头（argus/gorgon/helios/khronos/ladon/medusa），无 x-perseus；`getReportRaw:customInfo:mode:` 只返回 `X-Khan`。
  2. **iOS 16.0.0 HAR 全量**（`har-analysis.json`，147 条）：`perseus` 全文 0 命中；所有 POST 均 `sigs: 6/6`（`x-gorgon/x-argus/x-ladon/x-medusa/x-helios/x-ss-stub`），**无 x-perseus、无 x-khronos**（khronos 由 getFeatureHash 产出但落包时被 ss-stub 取代/不计入 6 头）。
  3. **二进制全类扫描**：139300 个 ObjC 类里无任何类实现 FrameSign selector（`getFrameSignInfoWithFrameType:index:extra:` 仅在 `__objc_methname` 有字符串、无绝对指针引用，仅两个转发器类 respondsToSelector 泛化命中）→ iOS 侧 FrameSign 路径是死代码/被 strip。
- 结论：**x-perseus 是 Android 专属**（Android `FEATURE_HASH`/`FRAME_SIGN` opcode 返回 6 头 + x-perseus 第 7 项；iOS 同 opcode 只返回 6 头）。unidbg iOS 引擎（`GraceIpaEngine.java`）**无需实现 x-perseus**；Android signer（metasec-signer-f93f.java）才需要它。
- 当前 unidbg iOS 引擎未实现 x-perseus 是**正确**的（真机 iOS 也没有）；Android signer 已含 `OPTIONAL_PERSEUS_HEADER` 提取逻辑（DoubaoMetaSecSigner.java L100/L330-334）。IDA provider（rea）打开 .so 失败，但 **ida-multi-mcp 的 `idalib_open` 能打开**（见上）。

---

## 5. mssdk 端点全貌（HAR 实测）

mssdk 共 3 个 API 端点 + 1 个 HTTPDNS，均在 `mssdk.doubao.com`：

| 端点 | mode | 作用 | 请求体 |
|---|---|---|---|
| `/ri/report` | 3 | 设备信息/风险上报 | protobuf（约 10KB） |
| `/sdi/get_token` | 2 | 取安全 token | protobuf（约 1.2KB） |
| `/pilvinen/v1/sseelfk/haku` | 2 | 云端配置拉取（pilvinen=芬兰语「多云」；haku=「取」；`sseelfk` 为混淆路径段，带 `log_id`/`pid`/`deploy_ids`/`sdk_type`） | protobuf |
| `dig.bdurl.net/resolve?domain=mssdk.doubao.com&...` | — | HTTPDNS 解析（.so 内明文 `dig-edge.bdurl.net`），返回真实 IP | query 签名 `sign=md5` |

- ri/report 与 sdi/get_token 响应均为 protobuf（base64 解开是 `08… 12… 28…` 字段结构），token 在响应的字段 2 里。

### 安全请求头矩阵（HAR 全量 51 条带 x-argus 的请求）
标记 `[S=ss-stub P=perseus G=ticket-guard T=tt-token]`：

| 目标 | 特征 |
|---|---|
| mssdk / mon.zijieapi / log.doubao / gecko / security.snssdk / abtest-ch | `[SPGT]` 四件套全带 |
| www.doubao.com `/model/api/*`、`/effect/api/panel/check`、ichannel、webcast-open、settings | `[-PGT]`（**不带 ss-stub**） |
| mon.snssdk.com `/im/gateway/`、tnc `/get_domains/v5/`、bytegecko CDN、`argus/security/policy/*` | `[-P--]`（**只带 perseus**） |
| 末尾两条 log/settings（未登录） | `[SP--]`（无 guard/tt-token） |

结论：7 个 x- 头 + x-perseus 是全局 frame-sign，始终随 x-argus 出现；`x-ss-stub` 只上安全敏感接口；`bd-ticket-guard-key-sign` 与 `x-tt-token` 受登录态/票据可用性控制。

### 其他安全头（HAR 首次出现值）
- `x-cylons`：`hQVvDEWXw7RBz5I+oWMqiIvh`（24 字符 base64，18 字节）—— ByteDance Cylons 反爬。
- `x-tt-s-sign`：`MEUCIQC9…`（DER 编码 ECDSA P-256 签名）。
- `x-neptune`：`-8|50:51:59:30:40:47:49:31:39`（冒号分隔的采样/性能数据）。
- `smbyttnet: 1`（byttnet 网络库开关标记）。
- `x-ss-dp: 482431`（SS Device Profile = app id）。
- `odin-tt`：128 hex = 64 字节 —— Odin 设备 ID（`odin` 体系）。

---

## 6. 与当前 unidbg 7 头方案的关联

1. **`x-perseus` 是 Android 专属第 8 签名头**（916 字符 base64），Android signer 已覆盖（`DoubaoMetaSecSigner.java` L100/L330-334 的 `OPTIONAL_PERSEUS_HEADER` 提取）；**iOS 16.0.0 真机不产它**（见第 4 节定论），故 `GraceIpaEngine.java` 无需实现。唯一遗留缺口：Android 侧 perseus 值目前与 HAR 真机值长度/前缀不一致（652B vs 685B），根因=签名时间取值错（应取 khronos 而非 HAR startedDateTime）+ HAR body 缺失 + 设备画像缺失，与 iOS 无关。
2. `bd-ticket-guard-key-sign` 不属 metasec 签名体系：Android 软件私钥 ECDSA、iOS App Attest 硬件，是 ticket-guard 模块单独计算。复现完整 mssdk 请求时须单独接 ticket-guard，不能指望 metasec signer 吐出。
3. iOS 与 Android 的 mssdk 域名不同（`mssdk.bytedance.com` vs `mssdk.doubao.com`），复现时按目标平台选域名。

---

## 7. iOS 16.0.0 安全与风控链路调用的苹果系统接口清单（`Grace` 实证）

> 依据：`GraceIpaEngine.java` 中 `__DATA_CONST` chained-fixup bind 槽解码（L635–L642、L852–L899）、`BdTicketGuardController.java` 缺口契约、HAR `#43` `d_r2` PKCS#7 实解（见 `docs/APPLOG_PROTOCOL_ANALYSIS.md` 第 8 节）及 `docs/GORGON_NATIVE_ANALYSIS.md` Keychain 观测。

### 7.1 `DeviceCheck.framework` — Apple App Attest（`bd-ticket-guard` 硬件证明）

- **App 侧调用方**：`TTAccountTicketGuard(Attest)`、`TTAccountTicketGuardAttestConfig`（含 `enableKeyAttestation`、`enableAttestSign`、`enableTeeStaticSign`、`attestTsSign` 等开关/流程）。
- **苹果本地系统 API**：
  - `+[DCAppAttestService sharedService]` / `-isSupported`
  - `-generateKeyWithCompletionHandler:`（在真机 **Secure Enclave** 内生成不可导出的 EC P-256 硬件私钥，返回 `keyId`）
  - `-attestKey:clientDataHash:completionHandler:`（请求苹果签发硬件证明）
  - `-generateAssertion:clientDataHash:completionHandler:`（用该硬件私钥对请求摘要生成断言签名）
- **苹果系统与云端交互**：
  - 由 iOS 系统守护进程 `devicecheckd` 协同 Secure Enclave 与苹果 App Attest 服务交互，签发 **Apple App Attest Root CA** 体系 X.509 证明证书链（返回 CBOR 格式 attestation 对象）。
  - App 再经 `/passport/ticket_guard/verify_pub_key/`、`/passport/ticket_guard/get_attestkey/`、`/passport/ticket_guard/attest_compensation_check/` 提交硬件证明与刷新 `attestTsSign`；而 `/passport/ticket_guard/get_client_cert/`（默认域 `security.snssdk.com`）属于独立的 CSR 客户端证书签发层（表单提交 `csr` + `server_data=1` 换取 `data.cert` / `server_cert` / `server_sn`，见第 1 节）。
- **unidbg 边界**：unidbg-ios 0.9.9 自带旧版 `DeviceCheck.framework` 无任何 `DCAppAttestService` 符号，且纯软件模拟器无法访问真机 Secure Enclave 或获苹果签发证书链；服务端 `POST /api/bd-ticket-guard/material` 恒返回 `501 unavailable_no_native_app_attest`。

### 7.2 `Security.framework` — Secure Enclave / Keychain / 非对称加解密

以下符号均已从 `Grace` 主二进制 `__DATA_CONST` bind 槽确认（地址见 `GraceIpaEngine.java`）：

| 类别 | 对应业务模块 | 绑定 C 函数 / 常量符号 | Bind 槽地址（`Grace` VA） |
|---|---|---|---|
| **Secure Enclave / TEE 密钥与签名** | `bd-ticket-guard` / `BDSecTeeMeta` | `SecKeyCreateRandomKey`、`SecKeyCopyPublicKey`、`SecKeyCopyExternalRepresentation`、`SecKeyCreateSignature`、`SecKeyVerifySignature`、`SecKeyCopyKeyExchangeResult`、`SecAccessControlCreateWithFlags` | `0x11dd274f0` / `0x11dd274d8` / `0x11dd274c8` / `0x11dd274f8` / `0x11dd27540` / `0x11dd274d0` / `0x11dd27450` |
| **密钥与安全区属性常量** | `bd-ticket-guard` / Keychain | `kSecAttrTokenID`、`kSecAttrTokenIDSecureEnclave`、`kSecAttrKeyType`、`kSecAttrKeyTypeEC`、`kSecAttrKeyTypeECSECPrimeRandom`、`kSecAttrKeyTypeRSA`、`kSecAttrKeySizeInBits`、`kSecAttrKeyClass` / `Private` / `Public`、`kSecAttrApplicationTag`、`kSecAttrIsPermanent`、`kSecPrivateKeyAttrs` | `0x11dd27808`、`0x11dd27810`、`0x11dd27628`–`0x11dd276d0`、`0x11dd278e0` |
| **RSA 加密与密码学随机数** | `BDInstallDtrait` / `Badger` | `SecKeyCreateWithData`、`SecKeyEncrypt`、`SecKeyDecrypt`、`SecKeyGetBlockSize`、`SecRandomCopyBytes` | `0x11dd27500` / `0x11dd27510` / `0x11dd27508` / `0x11dd27518` / `0x11dd27568` |
| **Keychain 项读写删除** | `MSSDK`（`MSSmileSweet`）/ `Badger` / `TicketGuard` | `SecItemCopyMatching`、`SecItemAdd`、`SecItemDelete`；配合 `kSecClass`、`kSecClassKey`、`kSecClassGenericPassword`、`kSecClassIdentity`、`kSecClassInternetPassword` | `SecItemDelete` @ `0x11dd274b8`；常量 `0x11dd27818`–`0x11dd27838` |

### 7.3 `StoreKit` / `Foundation` / `UIKit` — App Store Receipt（`stats_collect` `d_r2`）

- **App 侧调用方**：`BDInstallGFManager`（`collectDR2` / `generateGFCollectBody`）。
- **苹果本地系统 API**：
  - `[[NSBundle mainBundle] appStoreReceiptURL]`：读取应用沙盒内的 `StoreKit/receipt`（Apple PKCS#7 DER 票据）；
  - `[[UIDevice currentDevice] identifierForVendor]`（`IDFV`）：票据 ASN.1 属性 `type=5` 为 `SHA-1(IDFV_16B || OpaqueValue || BundleID_DER)`，与单机 `IDFV` 强绑定；
  - 票据缺失时的标准刷新接口为 `StoreKit.framework` 的 `SKReceiptRefreshRequest`（与 Apple App Store / iTunes Store 交互）。
- **苹果签发证书链**（HAR `#43` `d_r2` 实解）：`Apple Root CA` → `Apple Worldwide Developer Relations Certification Authority (G5)` → `Mac App Store and iTunes Store Receipt Signing`（证书有效期至 `2028-05-24 GMT`，业务票据无 `type=21` 过期字段，但绑定单机 `IDFV` 与下载单号，不可跨设备复用）。

### 7.4 其他基础 iOS 系统接口（环境采集与生命周期）

- **`UIKit` 生命周期通知**（bind 槽 `0x11dd21578` / `0x11dd21598` / `0x11dd21658`）：`UIApplicationDidFinishLaunchingNotification`、`UIApplicationDidBecomeActiveNotification`、`UIApplicationWillEnterForegroundNotification`。
- **`Foundation` / POSIX / Darwin**：`NSUserDefaults`（如账户安装时间与配置项）、`stat`/`lstat`（`BDInstallGFManager` 采集 `/var/mobile/Library/Carrier Bundles` 等路径 `mtime`）、`sysctl` / Mach / dyld 与设备硬件及传感器运行时信息查询。

---

## 8. `device_token` 与 `odin_tt` / `odin_tt_v2` 双端（IPA + APK）静态核查结论

> 依据：iOS 16.0.0 `Grace` 二进制反汇编 + Android 14.3.0 `base.apk` 全 52 dex 与原生 `.so` 扫描 + 双端真机 HAR 实测对照（2026-12-13）。

### 8.1 `device_token` 生命周期与“设备激活”边界

1. **唯一签发与写入入口**：双端 `BDInstall` 的 `device_token` 均仅来自 `/service/2/device_register/` 服务端响应，客户端无任何独立激活或本地改写逻辑：
   - **iOS**：`device_register` 回调（`0x1006d3160`）解析 `device_token` → `-[BDInstall setDToken:]`（`0x1006a37a8`）持久化至 `kDeviceTokenStorageKey`；
   - **Android**：`classes16.dex` `ki4/m.java:507` 与 `classes38.dex` `pna/e.java:300` 解析 `device_token` → `com.bytedance.bdinstall.s.updateToken()` 写入 SP `"device_token"`。
2. **外带方式（双端对称）**：
   - **请求头 `x-tt-dt`**：iOS `+[BDInstall addDTokenForRequest:]`（`0x112cd5d50`）与 Android `com.bytedance.bdinstall.a.getRequestHeader()` / `nna/r.java:258` 均将其填入 `x-tt-dt`（注：iOS 16.0.0 HAR 147 条抓包中 `x-tt-dt` 出现 0 次，默认未全局挂载）；
   - **参数/Body**：iOS `+[BDInstallNetworkUtility onTheFlyParameter]`（`0x100389868`）写入 `header.device_token`，`commonURLParameters`（`0x1006b5334`）将其带入 `/service/2/app_alert_check/` Query 参数。
3. **客户端「设备激活」接口**：为 `/service/2/app_alert_check/`（iOS `-[BDInstall activateDeviceWithRetryTimes:completionHandler:]` `0x10071cff4`；Android `com.bytedance.bdinstall.c.java`），仅将 `is_activated` 置为 `1`（iOS 写 `kTTInstallServiceIsActivated` 并广播 `BDInstallDeviceDidActivatedNotification` `0x1006eb4f8`），**不更新 `device_token`**。
4. **同名但无关模块**：iOS `BDUGDeviceTokenManager` / Android `luckydog.tokenunion`（`/luckycat/activity/apply_token/`，拉新归因）与 APNs / HMS Push（`/service/1/update_token/`，推送 token）均非 `BDInstall.device_token`。
5. **125 字符 vs 151 字符实证规律**：Base32 解码（前缀均为 `00 01`）双端完全一致——`new_user=1` 均为 **125 字符（78B）**，`new_user=0` 老设备均为 **151 字符（94B，多 1 个 16B 密文块）**，系服务端注册时直接签发的不透明结构。

### 8.2 `odin_tt` 与 `odin_tt_v2` 客户端零生成与换发链路

1. **客户端完全不生成、不解析**：
   - `odin_tt_v2` 在 iOS `Grace` 与 Android 全 52 dex + `.so`（含 `libsscronet.so`）中均出现 **0 次**；
   - `odin_tt` 仅在少数业务适配处被**只读**提取作为标识（iOS：`+[BDPClientAIDetectionNetworkUtils requestWordListFromRequestString:wordKey:completion:]` `0x11205b0dc`；Android：`classes11.dex` `InternalHostUserWrapper.hostUserIdentifier()`、`classes24.dex` `com.bytedance.locallife...c.hostUserIdentifier()`），全由服务端 `Set-Cookie` 下发并由网络栈 CookieJar（iOS `NSHTTPCookieStorage`/TTNet、Android `CookieManager`/`libsscronet.so`）按域自动托管与映射至 `x-ss-cookie`。
2. **格式与下发节点**：
   - `odin_tt_v2`（iOS 224 hex / 112B；Android 192 hex / 96B）：由 `/service/2/device_register/` 随 `install_id`、`ttreq` 一同下发；
   - `odin_tt`（双端均为 160 hex / 80B，按 `doubao.com` / `snssdk.com` 域独立颁发）：既可由业务网关下发（如 iOS HAR `#100` `www.doubao.com/model/api/arithmetics`、`#140` `effect.snssdk.com/effect/api/checkUpdate`），也可由 Passport 链路刷新。
3. **双端 Passport / TicketGuard 刷新链（镜像对称）**：
   - `POST https://security.snssdk.com/passport/ticket_guard/get_client_cert/`（证书/CSRF 节点）→ 客户端读取 `passport_csrf_token` / `passport_csrf_token_default` 并注入 CSRF 头（iOS：`+[TTAccountCookie csrfTokenInCookie]` `0x1005366e4` + `+[TTAccountNetworkManager addPassportNetRequestFilter]` `0x100682b98`；Android：`il7/k.getCsrfTokenFromCookie()` + `com.bytedance.sdk.account.impl.y.java:761` 注入 `x-tt-passport-csrf-token`）→ `GET /passport/account/info/v2/`（iOS `TTAccountTicketGuard` `0x10034ec24` / `TTAccountSessionXTTToken` `0x101223900`；Android `TokenFactory.java:1036`）触发服务端刷新会话级 `odin_tt` 与 `x-tt-token`。

---

## 9. iOS 16.3.0 新增与全链路实解加密机制补充（2026-12-26 `guest2104` 真机未脱敏实证）

> 基于 `2026-12-25 21:04` 真机新建 Crane 容器完整冷启抓包（`device_id=2319294798814256`、`install_id=2319294798818352`、`uid=1474869868368512`、`user_type=12`）。

### 9.1 勘误：`dtrait` vs `Badger/sinr` 完整分离与精确算法

- **`/service/2/dtrait/`（`a0_...` / `b0_...`）** 与 `CJPayISecEngimaImpl` 无关，实为 `BDInstallDtraitGenerator.m`：`sub_1004D0ACC` 采集 4 个时间特征（`d_m1[8]`、`d_c0[5]`、`d_o0[6]`、`d_b0[2]`），由 `sub_1004D131C` 用标准 `MurmurHash3_x86_32(seed=0)`（高危二次哈希、低危单次哈希）拼成 20B，再在 `sub_1004D2894` 组装为 `[1B ver|type][20B 4×(idx+be32)][1B 0x5F '_'][8B be64 ts]`（共 30B）后用 `dtrait_pk1`/`dtrait_pk2` 做 RSA-2048 PKCS#1 加密（256B）。详见证伪与完整字节表见 `docs/DTRAIT_SINR_ANALYSIS.md` 第 5 节。
- **`/passport/dtrait/sinr/`（`badger_payload_data`）** 实为 **Badger v3.0**（`HKDF-SHA256 + ChaCha20 (counter=5) + MurmurHash3_x86_32(seed=0x1313abcd)`），并非“红点角标”。真机 `id=839` 已完整解出 1364B JSON 明文，其 `fts["11"]`/`fts["12"]`/`fts["3003"]`/`fts["3004"]`/`fts["3012"]` 与 `device_register` (`mb_time`)、`stats_collect #2` (`d_m1`/`d_c0`/`d_o0`) 纳秒级一致；且真机新容器首次 `sinr` 同样携带 `err.3013="dtrait risk cache empty"`。

### 9.2 Keyhub v2 应用层 Body 端到端加密（位于 `FlowBasicDynamic.framework`，已 100% 逆向并现场实解 `id=875`）

1. **二进制归属（勘误修正）**：此前仅扫描 `16.0.0` 主二进制 `Grace` 得出 0 命中，现已核实 **Keyhub v2（`../../net/tt_net/encrypt/tt_encrypt_key_manager.cc`）与 Heimdallr 均编译在动态库 `Payload/Grace.app/Frameworks/FlowBasicDynamic.framework/FlowBasicDynamic`（179MB）内**（早在 `16.0.0` 即已内嵌，并非 `16.3.0` 才引入，但 `16.3.0` 默认开启对 `/im/chain/*` 与 `/chat/completion` 的 Body 加密）。
2. **精确加密算法（`cipher_suite = 4097 / 0x1001` 实锤为纯流密码 `ChaCha20`，零 MAC Tag）**：
   - 密钥对象构造函数 `0x243934` 绑定虚表 `0x9d217f0`：
     - `vtable[+0x0]`（`0x662df9c`）：整段加解密，直接调用 BoringSSL **`_CRYPTO_chacha_20(out, in, len, key32, nonce12, counter=0)`**；
     - `vtable[+0x8]`（`0x42bd9c`）：分段流式加解密（加载 `0x848a380` 处标准 IETF 常量 `"expand 32-byte k"`，按字节偏移 `w5 / 64` 算块计数器、`w5 % 64` 对齐块内偏移），用于支持 `/chat/completion` 的 `text/event-stream` SSE 流式分片解密；
     - 请求头 `x-tt-e-p` 为 12B 随机 Nonce 的 Base64；探针模式（`0x42b0c8..0x42b138`）还会把 5B 字面量 `"hello"` 用 `vtable[+0x0]` 加密后放入 `x-tt-e-h`。
3. **三级密钥来源与握手参数（`FlowBasicDynamic` 反汇编实锤）**：
   - **兜底预共享密钥（`type=3`，内部 ID `"504273700a3d721f"`，`0x149fc8`）**：由 `GET tnc3-bjlgy.zijieapi.com/get_domains/v5/`（`id=636`）在 `data.encrypt_config_v1` 中以明文直接下发：
     - `url`: `"https://keyhub.zijieapi.com/handshake"`、`ver=3`、`enabled=1`、`s_exp=600`、`l_exp=900`、`wildchar_hosts=["api-normal.doubao.com"]`
     - `bk_k`: `"vcqSP1f9cE+jekl4+a6OghVX2yHJyYuTfHcDLOBXxLI="`（32B Base64 密钥）
     - `bk_t`: `"MIGOEwdkZWZhdWx0AgUAoTaX0RMQZmFsbGJhY2tmNzY4ZDQ2YQQMPTc7sO+1wUhwrxZkAgIQAQQwLTfB7Z8EGwalfaa9mHPkcjsAvtM890fKuoqI085mSFM7S4Ac52KNiFJb11k6kdazBCBgh3YtBBFZCIqlZd+rmIs/ncfLd9OVIGPfJjBGxEjWzgIEaNKO0Q=="`（`domain="default"`, `key_id="fallbackf768d46a"`）
   - **握手短期/长期密钥（`type=1` / `type=2`，内部 ID `"6a15c5844fffc436"`，`0x46eb98`）**：
     - `POST https://keyhub.zijieapi.com/handshake`（`id=872`/`884`/`1025`），请求头带 `x-tt-s-sign`（ECDSA 签名），请求体提交 `version=2`、`app_id="482431"`、`did="2319294798814256"`、`cipher_suites=[4097]`（`0x46e560` 硬编码 `0x1001`）、临时 `secp256r1` 公钥与 32B `random`；服务端返回 `keyhub-server-cert`（`CN=keyhub_root` 签发）、服务端 `secp256r1` 公钥、`random`、`ticket`（`ticket_exp=10800`）、`ticket_long`（`ticket_long_exp=259200`）及 `x-tt-s-cert-sign` / `x-tt-s-sign`。
     - 响应解析（`0x46f0bc..0x46f300`）：强校验 `cipher_suite == 0x1001 (4097)` 与 `curve == "secp256r1"`，验签后调 `_ECDH_compute_key`（`0x46f214`）算 32B 共享密钥，再用 `_HKDF`（`0x662ea9c → 0x75eddfc`，`EVP_sha256`，`salt = client_random || server_random` 64B）派生两把 32B ChaCha20 密钥：
       - `info = "4e30514609050cd3"`（`0x46f274`）→ 短期密钥（绑定 `ticket`，`type=1`）
       - `info = "cab4ac74f61b5835"`（`0x46f2c8`）→ 长期密钥（绑定 `ticket_long`，`type=2`，用于 `id=886`/`899`/`984`/`1022`）
4. **真机 `id=875`（`/im/chain/recent_conv`）现场双向实解验证（未脱敏）**：
   - `id=875` 在首次 `/handshake` 生效前触发，请求头 `x-tt-e-t` 与 `id=636` 下发的 `bk_t` 逐字节一致，请求 `x-tt-e-p="Rno3j3e+FJ/ZaUyG"`、响应 `x-tt-e-p="+dKHn22jxy7RaJIV"`；
   - 使用 `key = Base64Decode("vcqSP1f9cE+jekl4+a6OghVX2yHJyYuTfHcDLOBXxLI=")` + `ChaCha20(counter=0)` 现场双向 100% 解出明文：
     - **上行 512B 密文 → 512B 明文 JSON**：`{"uplink_body":{"pull_recent_conv_chain_uplink_body":{"option":{"exclude_archive":false,"lazy_load_strategy":0,"only_archive":false},"coco_only":false,"limit_conv_version":0,"api_version":1,"limit":10,"direction":3,"conv_version":0,"message_count_per_conv":5,"need_bot":true}},"cmd":3200,"version":"1","sequence_id":"b5dce359-b241-4a4f-bbcd-38f71b13e0e2"}`
     - **下行 242B 密文 → 242B GZIP → 338B 明文 JSON**：`{"cmd":3200,"sequence_id":"b5dce359-b241-4a4f-bbcd-38f71b13e0e2","downlink_body":{"pull_recent_conv_chain_downlink_body":{"messages":[],"next_conv_version":"0","first_conv_version":"0","has_more":false,"cells":[],"user_id":"1474869868368512","extra":{"extra":{}}}},"version":"1","status_code":0,"status_desc":"OK","ext":{"tt_stable":"1"}}`
   - （对照：冷启早期 `id=577` 在 `id=636` 下发 `encrypt_config_v1` 之前发起 `/im/chain/recent_conv`，上行与下行均为明文 JSON，仅响应头带 `x-tt-e-b: 1` 提示支持加密；后续 `id=886`/`899`/`984`/`1022` 切换为 `id=872`/`884` 握手协商的 `ticket_long` 密钥——静态核验 `FlowBasicDynamic` 于 `0x46e100` 调 `_EC_KEY_new_by_curve_name(secp256r1)`、`0x46e114` 调 BoringSSL CSPRNG `_EC_KEY_generate_key` 生成一次性临时私钥并仅驻留内存，服务端封装 `x-tt-e-t[5]`（48B `wrapped_session_key`）的主密钥 `a3e3317d633bf9b4` 亦仅存于后端，故对离线抓包 `id=886`/`899`/`984`/`1022` 具备完整 **NIST P-256 ECDH 前向保密（PFS）**，密码学上不可离线解密，仅可在运行时 Hook `_HKDF`（`0x46f27c`/`0x46f2d0`）或 `_CRYPTO_chacha_20`（`0x662e038`）取得明文。）
5. **业务加密头与 `x-tt-e-t` 结构**：覆盖 `/im/chain/recent_conv`（`id=875`/`984`）、`/im/chain/single`（`id=886`/`899`）与 `/chat/completion`（`id=1022`，请求体 `4730B` 熵 `7.96` → SSE 响应流 `9406B` 熵 `7.98`）：
   - `x-tt-e-b: 1`：开启 Body 加密标记（请求与响应均带）；
   - `x-tt-e-p`：12B Base64 ChaCha20 Nonce（请求与响应各自独立，如 `id=1022` 请求 `pNJPZzL3nz45Ifzs`、响应 `oGinHxLM5JVULk66`）；
   - `x-tt-e-t`：143–145B Base64 编码的 **ASN.1 DER `SEQUENCE`** Ticket，包含 8 字段：`[0] PrintableString domain ("doubao"/"default")`、`[1] INTEGER expire_ts (issued+259200s)`、`[2] PrintableString key_id ("a3e3317d633bf9b4"/"fallbackf768d46a")`、`[3] OCTET_STRING(12B) ticket_nonce`、`[4] INTEGER cipher_suite (4097)`、`[5] OCTET_STRING(48B) wrapped_session_key`、`[6] OCTET_STRING(32B) binding_digest`、`[7] INTEGER issued_ts`。

### 9.3 其他全链路加密报文实解汇总

- **`BDTuring` 验证码配置（`id=542` `POST vcs.zijieapi.com/vc/setting`，`tt-data=g`）——已 100% 逆向并现场解出 8726B 明文**：
  - 静态定位到 `-[BDTuringSettings aes256gcmDecryptedResponse:withKeySeed:andIvSeed:]`（`0x100a339c4`）、`keyFromSeed:`（`0x100a33cb8`，调 `btd_sha256String` → `dataWithHexString:`）与 `ivFromSeed:`（`0x100a33dbc`，调 `btd_md5String` → `dataWithHexString:` → `subdataWithRange:{0,12}`）。
  - 精确解密算法：`AES-256-GCM(key=SHA256(req.key), iv=MD5(req.iv)[:12], tag=tail16, aad=empty)` + `GZIP` 解压。
  - `id=542` 未脱敏实解参数：`req.key="88358E8F-820B-4493-AAC9-306209B4"` → `key=837f575484599da5e6acd0f873f320783d07402a2d87bdd8f5491792d713a2ea`；`req.iv="F8CBE83E-A38"` → `iv=72d61333b4a23ea7ffacd9fa`；2459B 密文 → 8726B JSON 明文（`common.host.cn="https://vcs.zijieapi.com/"`、`popup_url.cn="https://rmc.bytedance.com/verifycenter/normal-popup"`、`h5_verify_acc_switch=1`、`h5_verify_gyro_switch=1`、`sensor_update_interval=0.05`、`sec_mode=1` 等验证码策略）。
- **`Heimdallr` 监控批量上报（`id=616`/`710`/`737`/`879`/`1073` `POST mon.{zijieapi,doubao}.com/monitor/collect/batch/`）——已 100% 逆向并全解双向明文**：
  - 上行：`TTEncrypt v16 (tc) + gzip` 封装的 Hermas JSON（`settings_params` + `list[]`）。
  - 下行：`FlowBasicDynamic` 内 `+[HeimdallrUtilities payloadWithDecryptData:withKey:iv:]`（`0x3668f0`）+ `-[NSData HMDAES128Operation:key:iv:]`（`0x37b048`）+ `+[HeimdallrUtilities removeDollarPadding:]`（`0x2fb6fc`）：取 **HTTP 响应头 `ran`**（16B ASCII，本次 5 条均为 `yuNttCSojTyxZods`）作密钥，对响应 JSON `data`（Base64 → 400B）做 **`AES-128-ECB` 无标准填充解密**并剥离尾部 `'$'`（`0x24`，12~16B）即得完整 JSON 明文（`id=616/710/879/1073` 为 `message="success"` + `downgrade_rule`，`id=737` 为 `message="drop data", is_crash=1, success_count=-1`，详录见 `docs/APPLOG_PROTOCOL_ANALYSIS.md` 第 9.3 节）。
- **`stats_collect`（`id=544`/`768`）三层嵌套**：外层 `TTEncrypt v16 (74 63 05 10 00 00)` → `gzip` → `Base64(Sword 外层 ac 00 14 00)` → 内层 `header` 与 `data.{d_m1, d_c0, d_o0}` 各自再包一层 `Sword`；响应 `data` 为 `Sword(RESPONSE)`。
- **`log_settings`（`id=605`）与全部 29 批 `app_log`（`id=621..1147`）响应加密**：请求明文自带 32B `key`（`31976E04-3F5E-4A64-9A86-8A9F188E`）与 16B `iv`（`B725EF3A-F778-40`），响应体为 `AES-256-CBC(PKCS7(gzip(json)))`；28 条非空 `app_log` 响应均已 100% 解出游客匿名档案 `{"magic_tag":"ss_app_log","message":"success","server_time":...,"uid":1474869868368512,"user_is_auth":0,"user_is_login":0,"user_type":12}`。
- **`location/info/`（`id=709`/`869`/`1004`）**：请求 `locinfo` 与响应 `data` 均为 `Base64 + 全字节 XOR 0x9d`；真机抓包中如实上报 `is_vpn=true, is_proxy=true` 仍正常通过游客对话。
- **关键凭据原始字节核验（未脱敏）**：
  - `device_token`（`id=556`，125 字符 Base32 → 78B）：`000152171e3c5558a9f7290f4129e93afb8bfe4fe818067361aefa8a62af83b57c15217fdbec1d8e966d4fce8ba2923e899cd3ad6e557f47a157fc1ddf43b2f297739df47f7bab92e3bc2e792d83`（前 2B 版本头 `00 01` + 76B 载荷）；
  - `klink_egdi`（`id=556`，56 字符 Base64URL → 42B）：`00024872d7ee2b3e79eb0338617ce94812d72b7f15f993afad92e98ecf0cf42a268bdd675d7bdc0d51da`（前 2B `00 02`）；
  - `bd-ticket-guard-sec-ts`（`id=589`，去 `#` 后 Base64 → 45B）：`4945d704cbeecbab5d141b4c22b323d1e32d29ebb0165ae83d4ee2fdbb63619bf51b6c39fd76abb8f6336c667a`；
- **AppAttest 在新容器游客冷启中的实态**：`-[TTAccountTicketGuard requestAttestKeyTsSign:]`（`0x11259e4cc`）对应的 `/passport/ticket_guard/get_attestkey/` 在整个新建容器游客会话中调用 **0 次**；`get_client_cert`（`id=574`）提交的 502B 请求体为纯标准 P-256 X.509 v1 CSR（`Attributes: (none)`，无 AppAttest 扩展）；且全部 29 批 `app_log` 实锤本地 5 次 App Attest 均以 `com.apple.devicecheck.error错误3` 失败告终。
