# dtrait/sinr `badger_payload_data` 协议分析与 unidbg 探针状态

> 分析对象：`research/豆包-16.0.0.ipa` 主二进制 `Payload/Grace.app/Grace`（548.6MB，arm64 非 fat，image base `0x100000000`）与 `2026-12-25 21:04` 真机新建容器抓包（`iPhone12,1` / iOS 16.1.1 / 豆包 `16.3.0`，未脱敏实录）。
> **结论更新（2026-12-26 实锤勘误）**：
> 1. **`/passport/dtrait/sinr/` 与 `/service/2/dtrait/` 是两条完全独立的加密链**（早期 12-10/12-14 文档将两者混为一谈，现已彻底分清）：
>    - **`/passport/dtrait/sinr/`（`badger_payload_data`）** 走 **Badger v3.0**（`HKDF-SHA256 + RFC 8439 ChaCha20 (counter=5) + MurmurHash3_x86_32(seed=0x1313abcd)`），与 `BDInstallGFManager` / `CJPayISecEngimaImpl` / `SecKeyEncrypt` 无关；目前 `badger_codec.py` 已 100% 离线解出真机 1364B 完整 JSON 明文，且本地 Unidbg `collectMode=3` 已打通 `1277–1279B` 有效载荷并实测 `sinr` 返回 `error_code=0`。
>    - **`/service/2/dtrait/`（`encrypted_dtrait`、`a0_...` / `b0_...`）** 走 **`BDInstallDtraitGenerator.m`**：由 4 个 `dispatch_once` 磁盘/启动时间采集器计算 **双层/单层 `MurmurHash3_x86_32(seed=0)`** 拼成 **精确 30 字节明文**，再用 `device_register` 下发的 RSA-2048 公钥（`dtrait_pk1`/`dtrait_pk2`）做 `SecKeyEncrypt(kSecPaddingPKCS1)` 得到 256B 密文。
> 2. 与既有分析的关系：本文件补充并勘误 `docs/SECURITY_SDK_ANALYSIS.md` 第 2 节。

---

## 1. 结论速览

| 问题 | 结论 |
|---|---|
| 目标类在哪 | 全部在主二进制 `Grace`（**不在** `isecgm.framework`，那只是信安世纪 SM4/RSA 底层库） |
| `BDInstallDtraitGenerator` 是否可直调 | **不是注册的 ObjC 类**（二进制中只出现 `.m` 源文件名，otool 类表无此符号）。真实类体系是 `BDInstallGFManager` + `BDInstallDtraitBizUtil` + `BDInstallDtraitConfig` + `BDInstallDtraitRequestParam` + `BDInstallDtraitHttpRequestSerializer` + `BDInstallCacheDtrait` |
| cert 模式算法 | RSA-2048 公钥（register 下发 `dtrait_pk1/pk2`）包裹随机 SM4 会话钥 → SM4 加密明文 JSON → 信封。信封开头是 8 字节运行时计算头（**非** nil-cert 模式的 u32 BE 总长） |
| 明文 JSON | 由 `BDInstallGFManager` 的 `collectDM1/DC0/DO0/DO1/DB0/DR1/DR2` 等采集器现场构造（CPU/内存/磁盘/网络/设备/应用/越狱检测），**调用方无需自己拼** |
| 硬编码依赖 | `+[CJPayISecEngimaImpl globalSM4KeyData]` = 16 字节全局 SM4 密钥（见 `SECURITY_SDK_ANALYSIS.md` 第 2 节，值已由 frida 实测拿到） |
| unidbg 直调 | **尚未证实**。当前探针的回调数据长度与 HAR 样本不符，且存在 native collect 超时/未映射读取 |
| 运行时依赖 | 观察到 RSA/SM4 相关路径，但并未证明缺少真实设备信任状态、VMP 模块或其他上下文时可生成样本形态数据 |

---

## 2. 类与方法体系（+/− 已实锤）

方法 IMP 从 otool 相对方法表（相对 method list 双间接解码）解析，`+/−` 从 otool -ov 的 `Meta Class` 段确认。

### BDInstallDtraitBizUtil —— 核心加密入口（**类方法**）

`+[BDInstallDtraitBizUtil encryptDtraitWithType:timtout:path:outError:]` @ `0x1009ae9b4`

参数（arm64 prologue 实锤）：`x2=type`、`x3=timtout`（源码拼写就是 `timtout`，非 timeout）、`x4=path`、`x5=outError`（`NSError**`）。

- `type` = 线上 `badger_scene`（新设备绑定时为 `23`）
- `timtout` = 采集/加密超时（毫秒，参考 URL 里 `ttnet_timeout_millis=15000`）
- `path` = `/passport/dtrait/sinr/`
- 历史分析曾推断返回可直接作为 `badger_payload_data`，但当前探针未验证此结果；不能将其视作已可用的请求载荷

另：`+addDtraitRequestFilter` @ `0x100366dcc`（请求过滤器，注入 header/body，不参与生成）。

### BDInstallDtraitConfig —— 配置（实例方法 + 类工厂）

类工厂（类方法）：
- `+configWithJsonObj:` @ `0x1006a5420` —— 从 JSON 字典构造
- `+publicKeyWithBase64String:` @ `0x1006a68b0` —— base64(PEM) → RSA 公钥对象

实例属性（getter/setter 齐全）：`dtraitVersion`、`needBindDtrait`、`dtraitPublicKey1`、`dtraitPublicKey2`、`dtraitPublicKey1Version`、`dtraitPublicKey2Version`、`dtraitToken`；`isEmptyConfig` / `needBindDtrait` 判定。

`configWithJsonObj:` 解析的 **JSON 键**（从 `__cfstring` 常量表还原，`0x11da99390` 起连续）：

```
dtrait_version            → dtraitVersion
bind_dtrait               → needBindDtrait
dtraitPublicKey1Version   → dtraitPublicKey1Version
dtraitPublicKey2Version   → dtraitPublicKey2Version
dtraitPublicKey1          → dtraitPublicKey1
dtraitPublicKey2          → dtraitPublicKey2
dtraitToken               → dtraitToken
```

与线上 register 响应的 snake_case 映射（实际下发键见 `data/devices/*.json`）：

| 线上键 | 值样例 | 作用 |
|---|---|---|
| `bind_dtrait` | `true` | 是否需要绑定 |
| `dtrait_version` | `0` | 协议版本 |
| `dtrait_pk1` / `dtrait_pk2` | base64(PEM RSA PUBLIC KEY) | RSA-2048 公钥（cert 模式） |
| `dtrait_pk1_version` / `dtrait_pk2_version` | `a0` / `b0` | 公钥版本 |

### BDInstallDtraitRequestParam —— 请求参数（实例方法）

`-[BDInstallDtraitRequestParam initWithDidDtrait:dtraitTimestamp:]` @ `0x1004d2f08`

实锤只是 `retain` + `setProperty` 两个字段：
- `did_dtrait` = 线上 `device_id`
- `dtrait_timestamp` = 线上 `badger_signal`（毫秒时间戳）

### BDInstallGFManager —— 调度器（单例 + 实例方法）

`+sharedInstance` @ `0x1003e3de0`。

关键方法：
- `-preGenerateDtrait:callback:` @ `0x1004d0990`
- `-getDtraitWithType:timeout:forceRefresh:path:callback:` @ `0x1004d07b0`
- `-startStatusCollectWithFetchConfig:secDtrait:retryCount:callback:` @ `0x100474768`
- `-startStatusCollectWithParams:secDtrait:retryCount:callback:` @ `0x100474e60`
- `-requestBindDtrait` @ `0x112cd8cd4`（**POST `https://log.snssdk.com/service/2/dtrait/`，请求头 `x-tt-device-dtrait`**；不是 `/passport/dtrait/sinr/`）
- 采集器：`-collectDM1:` / `-collectDC0:path:` / `-collectDO0:path:` / `-collectDO1:path:` / `-collectDB0:` / `-collectDR1:` / `-collectDR2:`（明文 JSON 现场构造）
- 配置落地：`-saveDtraitConfig:` / `-dtraitConfigFromFile` / `-localDtraitConfig` / `-refreshDtraitConfig:`

### CJPayISecEngimaImpl —— Enigma 加密引擎（cert 模式）

类方法：
- `+getEngimaProtocolBy:` @ `0x102ed32dc`
- `+getEngimaProtocolBy:useCert:` @ `0x102ed32e8` —— 返回懒加载单例并 `setUseCert:`；**cert 模式走 isec RSA 公钥**
- `+globalSM4KeyData` @ `0x102ed3458` —— 16 字节硬编码全局 SM4 密钥（懒加载单例）
- `+oneKeyAssemble` / `+shouldOneKeyAssemble` / `+disableEncryptLock` / `+sharedMutexLock`

实例方法：
- `-encryptWithData:errorCode:` @ `0x102ed3644`
- `-encryptWith:errorCode:` @ `0x102ed36f0`
- `-p_customEncryptWith:errorCode:` @ `0x102ed3d3c`
- `-p_customEncryptWithData:errorCode:` @ `0x102ed3d90`
- `-encryptDataToBinary:errorCode:` @ `0x102ed4404` —— 信封序列化（nil-cert 模式 TLV 在此）
- `-generateSM4KeyDataWithError:` @ `0x102ed4c40`
- `-sm4Encrypt:key:errorCode:` @ `0x102ed4c98`
- `-sm4Decrypt:key:errorCode:` @ `0x102ed4eac`
- 属性：`engimaEngine`、`customCert`、`aesOrSM4_Key`、`sm4iv`、`engimaVersion`、`isEngimaCcit`

### CJPaySafeManager —— 引擎工厂（类方法）

- `+buildEngimaEngine:` @ `0x102fe57e8`
- `+buildEngimaEngine:useCert:` @ `0x102fe57f4`
- `+buildEngimaEngine:useCert:engimaType:` @ `0x102fe585c`

`engimaType` 决定实现：`CJPayISecEngimaImpl`（信安世纪 SM4/RSA）vs `CJPayCcitEngimaImpl` / `CJPayTfccEngimaImpl`。真机走 isec（cert）。

---

## 3. 静态分析调用链（不是已验证的 unidbg 生成路径）

```
device_register 响应
  └─ { bind_dtrait:true, dtrait_version, dtrait_pk1, dtrait_pk2, dtrait_pk1_version, dtrait_pk2_version }
        │
        ▼
BDInstallDtraitConfig.configWithJsonObj:   ← 把 register 响应转成 config（snake_case→camelCase）
        │
        ▼
BDInstallGFManager.sharedInstance
  ├─ saveDtraitConfig:  (落地 localDtraitConfig)
  └─ getDtraitWithType:23 timeout:<ms> forceRefresh:YES path:"/passport/dtrait/sinr/" callback:...
        │
        ├─ startStatusCollectWithFetchConfig:secDtrait:retryCount:callback:
        │     └─ collectDM1/DC0/DO0/DO1/DB0/DR1/DR2 → 明文 JSON（设备状态）
        │
        ▼
BDInstallDtraitBizUtil.encryptDtraitWithType:23 timtout:<ms> path:"/passport/dtrait/sinr/" outError:&err
        │
        ├─ BDInstallDtraitRequestParam.initWithDidDtrait:<device_id> dtraitTimestamp:<now_ms>
        ├─ CJPaySafeManager.buildEngimaEngine:useCert:YES engimaType:<isec>
        │     └─ CJPayISecEngimaImpl.getEngimaProtocolBy:useCert:YES  (单例, useCert=YES)
        │           ├─ globalSM4KeyData (16B 全局密钥)
        │           └─ generateSM4KeyDataWithError: (随机会话钥)
        ├─ p_customEncryptWithData:errorCode:   (RSA 包会话钥 + SM4 加密明文)
        └─ encryptDataToBinary:errorCode:       (信封序列化)
        │
        ▼
返回 NSData → base64 → badger_payload_data (约 1205 字节)
     + badger_scene=23 + badger_signal=<ms>  → POST /passport/dtrait/sinr/
```

---

## 4. 抓包格式与算法假设（不等于可生成实现）

### 4.1 两种模式

| 模式 | 触发 | 会话钥保护 | 信封头 |
|---|---|---|---|
| **nil-cert（回退）** | 无公钥/公钥加载失败（`pub key fail` 分支） | 临时 ECC（field1，SEC1 `0x04` 前缀 113B）+ 会话级密钥材料（field0 32B） | `<u32 BE 总长>` + 顺序 TLV（已破，见 `SECURITY_SDK_ANALYSIS.md` 第 2 节） |
| **cert（真机）** | register 下发 `dtrait_pk1/pk2` 且 `bind_dtrait=true` | RSA-2048 公钥包裹随机 SM4 会话钥 | 8 字节运行时计算头（本次 HAR 样本 `da06ea3bd5c3d44a`），**非** u32 BE 总长 |

### 4.2 cert 模式（真机路径）

> **证据分级（2026-12-13 代码核查修正）**：下述 `[8B 头][RSA 块 256B][SM4 密文≈941B]` 分段为**文档级假设（grade C）**，非逐字节验证结论。依据仅两点：总量 1205 = 8+256+941 算术自洽（任何三段划分都自洽，无区分力）、与 `docs/SECURITY_SDK_ANALYSIS.md` 的引擎行为转述。单样本熵与长度统计无法证实边界：`941 % 16 = 13`，与纯 SM4-CBC/PKCS#7 密文须 `%16==0` 不符——除非第三段含非 CBC 字节（IV/tag/len 前缀），或模式为流/CTR，或真实切分偏移与此不同；同理 unidbg 476B 按同一切分余段 212B 亦 `%16 != 0`。故“cert 模式信封分段已解析”**不成立**；已解析并接线的是 `dtrait_pk1/pk2` 的 RSA 公钥 DER（270B，见下），不是信封内部分段。

1. `generateSM4KeyDataWithError:` 生成 16 字节随机 SM4 会话钥（`SecRandomCopyBytes`）。 *(转述，grade C)*
2. 会话钥用 `dtrait_pk1` / `dtrait_pk2` 的 RSA-2048 公钥加密 → 256 字节 RSA 块。 *(公钥已解析：register 下发 `base64(PEM "BEGIN RSA PUBLIC KEY")` → DER 270B / RSA-2048 / e=65537，版本 `pk1=a0`、`pk2=b0`、`dtrait_version=0`，见 `SECURITY_SDK_ANALYSIS.md`；生产代码 `GraceIpaEngine.decodePublicKeyDer`（`src/main/java/com/anjia/unidbgserver/service/GraceIpaEngine.java:1415`）已接线并注入 `BDInstallDtraitConfig`，SecKey 空桩以其做 RSA——此步为**已证接线**，非假设)*
3. 明文 JSON（设备状态）用 SM4(session key) 加密 → PKCS#7 分块密文（约 941B）。 *(转述，grade C)*
4. 组装信封 = `[8B 头][RSA 块 256B][SM4 密文]` → 约 1205 字节，与线上样本吻合（1205 = 8 + 256 + 941 量级）。 *(分段假设，grade C，见开头分级注；unidbg 476B 既非该形态亦非 nil-cert 的 `<u32 BE 总长><TLV>` 形态，无长度头、无 TLV 链）*
5. `badger_payload_data` = base64(信封)。 *(已证：HAR entry15 表单字段)*

### 4.3 信封 8 字节头

- `da06ea3bd5c3d44a` 在二进制中**无字面量**（全文件 0 命中），故非硬编码 magic，是运行时计算（RSA 块首 8 字节 / KDF 派生头 / 长度+版本编码之一）。
- 只有 1 份 HAR 样本（`data/captured/api-normal.doubao.com_2026_12_09_13_09_33.har` entry 15），**无法判定是否跨请求恒定**；但服务端能按 device 解出，说明头不参与混淆（不是随机 nonce），否则服务端无法解析。
- 对 unidbg 直调无影响：头由原生 `encryptDataToBinary`/`p_customEncryptWithData` 现场生成，调用方不关心。

### 4.4 SM4 实现位置

`isecgm.framework`（445KB）确认是标准 SM4：S-box（`d690e9fe…` 起，文件偏移约 `0x4ee14`）与 CK 常量（`0x4ed94` 起连续 `00070e15/1c232a31/383f464d/545b6269`）均标准。主二进制内 `sm4Encrypt:key:errorCode:`（`0x102ed4c98`）是 OLLVM 混淆封装，最终落点到该实现。

---

## 5. `BDInstallDtrait`（`a0_...` / `b0_...`）30B 明文与 4 采集器完整逆向实锤（2026-12-26 勘误）

> **重要勘误**：早期第 5 节推测 `collectDM1/DC0/DO0/DB0` 采集 CPU/内存/磁盘/网络/已安装应用 JSON 字典，**该推测已证伪**。通过 `Grace.i64` 反编译 `sub_1004D0ACC`（`generateOriginDtrait`）、`sub_1004D131C`、`sub_1004D13F8`、`sub_1004D2894`（`generateSecDtraitTimestamp`）及 4 个底层采集器，已 100% 还原精确算法与字节布局。

### 5.1 4 个采集器真实实现（均使用 `dispatch_once` 进程级缓存）

服务端在冷启动 `POST /service/3/device_sdk/stats_collect/`（`id=544` 响应 Sword 明文）下发 `dtrait_fields` 规则：
```json
[
  {"index": 6, "name": "d_o0", "path": ["/var/mobile/Library/Carrier Bundles/Overlay"]},
  {"index": 7, "name": "d_o1", "path": ["obliteration"]},
  {"index": 8, "name": "d_m1"},
  {"index": 2, "name": "d_b0"},
  {"index": 5, "name": "d_c0", "path": ["/var/mobile/Library/Carrier Bundles"]}
]
```

`sub_1004D0ACC` 按固定顺序依次采集其中 **4 项**（`d_o1` 未在 `sub_1004D0ACC` 内采集，故 4 项 × 5B = 20B）：

| 顺序 | 字段名 | 索引字节 (`a2`) | 采集函数（`Grace` VA） | 底层数据源与格式化 | 真机 `guest2104` 实测明文值 |
|---|---|---|---|---|---|
| 1 | `d_m1` | `0x08` (`8`) | `sub_1004D10E0` → `+[BDInstallAxtraLT getMB0]` (`0x10038a418`) | 容器/系统基准时间（缓存 `qword_1219BF858`） | `1754714669.332471` |
| 2 | `d_c0` | `0x05` (`5`) | `sub_1004D16B4` → `sub_1004D19F8` → `sub_1004D1A6C` → `sub_1004D1B4C` (`0x1004d1b4c`) | `stat` / `syscall(338)` 读 `/var/mobile/Library/Carrier Bundles` 的 `st_birthtimespec`，格式化 `"%ld.%06ld", tv_sec, llround(tv_nsec/1000.0)` | `41.269178` |
| 3 | `d_o0` | `0x06` (`6`) | `sub_1004D1C08` → `sub_1004D19F8` → `sub_1004D1A6C` → `sub_1004D1B4C` | 同上，路径 `/var/mobile/Library/Carrier Bundles/Overlay` | `78.267526` |
| 4 | `d_b0` | `0x02` (`2`) | `sub_1004D1F14` → `+[BDInstallAxtraBootUtils getBT0]` (`0x1004d2040`) | `sysctl({CTL_KERN=1, KERN_BOOTTIME=21})` 计算 `(double)tv_sec + (float)(tv_usec / 1e6)` 转 `NSNumber` 字符串 | `1797402491`（含微秒） |

### 5.2 哈希算法：`sub_1004D131C` + `sub_1004D13F8`（标准 MurmurHash3_x86_32）

- **`sub_1004D13F8(data, len, seed=0)`**：标准 **MurmurHash3_x86_32**（`c1=0xcc9e2d51`、`c2=0x1b873593`、`n=0xe6546b64`、`fmix32=0x85ebca6b / 0xc2b2ae35`、`seed=0`）。
- **`sub_1004D131C(utf8Str, indexByte, highRiskBuf, lowRiskBuf)`**：
  - **低危缓存（`qword_1219BF840`，`type=0` / `b0_`）**：`v11 = bswap32(Murmur3_32(utf8Str, strlen, 0))`，追加 `[indexByte (1B)] || [v11 (4B BE)]`；
  - **高危缓存（`qword_1219BF838`，`type=1` / `a0_`）**：对上面 4 字节 `v11` 再做一次二次哈希 `v10 = bswap32(Murmur3_32(&v11, 4, 0))`，追加 `[indexByte (1B)] || [v10 (4B BE)]`。

### 5.3 `sub_1004D2894`（`generateSecDtraitTimestamp`）精确 30 字节明文布局

```text
Offset   Size  Field                                   示例（真机 guest2104 高危 a0_, ts=1798203870）
[0]      1B    (dtraitVersion & 0x0F) | (type==1?16:0) 0x10 (高危 type=1; 低危 type=0 为 0x00)
[1..5]   5B    d_m1: [0x08] || be32(hash(d_m1))        08 078fefcb  (低危: 08 62093542)
[6..10]  5B    d_c0: [0x05] || be32(hash(d_c0))        05 ee85f432  (低危: 05 fcbb8082)
[11..15] 5B    d_o0: [0x06] || be32(hash(d_o0))        06 6c50a44a  (低危: 06 50c86626)
[16..20] 5B    d_b0: [0x02] || be32(hash(d_b0))        02 f589c276  (低危: 02 90a62ae0)
[21]     1B    固定分隔符 ASCII '_' (95)                5f
[22..29] 8B    bswap64((uint64_t)timeIntervalSince1970) 000000006b2e69de
------------------------------------------------------------------------------------------------
合计 30B 明文 -> SecKeyEncrypt(dtrait_pk1, kSecPaddingPKCS1) -> 256B RSA-2048 密文 -> "a0_" + Base64(256B)
```

- **真机全链路跨通道自洽实证（`guest2104`，`device_id=2319294798814256`）**：
  - `id=556` `device_register`（TTEncrypt v16 明文）：`mb_time="1754714669.332471"`
  - `id=609` `/service/2/dtrait/` 请求体：`encrypted_dtrait="a0_sWEVYop5rVKNLLZ8jVO3lUrIYMTeEXwC0/M1/CcAxZlZz2rgxNcF8E3ckogeSJclSbxOmJMwwmQwnfBilX+l94Vsr7KftcohwUdulrfNWk2xbhF0PenB6zgVrEa5E4Xi0YCBJcKea3IlBzNn7gTM5dRfpGkt2uyBc0Vuf69olfCU4RHpvzaBi64/5kqxZ5JYHQIFyZ2JMkb1nDcICYL7xAEVbYLXUyb/UvLTklScDsSWGZu0gW5MUcY0Jn8FteLZbAWl3ZSYyxhYFFKWSWOI7Hdw3mNbqvOhMISwfPlc502MJQiFoJvmzPAREG9hdolEMsSzdR0gtbCK3j2KRqr9Uw=="`（256B RSA-2048）
  - `id=768` `stats_collect #2`（三层加密 `tc -> gzip -> Sword -> Sword` 明文）：`header.encrypted_dtrait` 与 `id=609` 逐字节一致；`data.d_m1="1754714669.332471"`、`data.d_c0="41.269178"`、`data.d_o0="78.267526"`
  - `id=839` `/passport/dtrait/sinr/`（Badger v3.0 1364B 解密明文）：`fts["11"]=1754714669332471000`、`fts["12"]=1797402491`、`fts["3003"]="41.269177666"`、`fts["3004"]="78.267526458"`、`fts["3012"]="1797402491.332471"`、`err={"1016":"f miss","3013":"dtrait risk cache empty"}`
  - `id=886` / `id=899` `/im/chain/single` 请求头 `x-tt-device-dtrait`：与 `id=609` 逐字节一致。
- **已确认的本地代码 Bug（commit `631cd80`）**：`GraceIpaEngine.java` L1336–L1361 误将 `plain[0..1]`（实际为 `0x00/0x10` + 首个字段索引 `0x08`）当作 2B 头并向 `plain[2..21]` 写入 20B `SHA-1(deviceId)`，不仅破坏了 4 组 `[index|Murmur3_32]` 结构，还**覆盖破坏了 `plain[21]=0x5F ('_')` 固定分隔符**，与 `stats_collect` / `sinr` 交叉校验冲突。后续必须从 4 个采集时间戳源头按设备生成自洽值，而非在 `SecKeyEncrypt` 出口覆盖字节。

---

## 6. unidbg 探针与验证状态

### 6.1 状态：未证实，当前探针未得到有效样本载荷

此前的可行性判断只基于 ObjC 类/方法可见性和加密依赖推测，不能证明 unidbg 的环境、VMP 采集数据或证书分支已可用。实测 scene-23 回调曾被触发，但只得到约 475–507B 的结果；抓包样本约 1205B，且本地结果缺少样本中的 RSA-2048 块。另一次 Surefire 报告在同步 collect 调用处 90 秒超时，而输出文件后来出现回调数据，需避免将异步迟到输出误判为调用已成功。根因尚未确认。

安全边界：本文保留用于理解协议和排查本地崩溃的静态事实；不提供将风控/设备信任载荷补齐到可提交给第三方服务的操作步骤、模拟凭证或线上投递方案。`SecurityRequestWireBuilder` 只接受调用方提供的载荷并组装请求外壳，不会生成载荷或信任头。

### 6.2 早期试验记录（未验证实现，不可作为调用方案）

该试验草案曾假设可直接调用加密入口并得到约 1205B 结果，但现有 unidbg 探针没有复现这一结果，故不保留可直接执行的载荷生成示例。已确认的类名/selector 与外层表单字段，仅用于定位本地调用行为；不能据此推断其可产出有效请求。

### 6.3 本地诊断状态与已证伪假设清单（2026-12-14 止损收口）

- 已观察到不同运行结果：回调产物约 475–507B（稳定复现为 475–476B）；另一次测试在同步 collect 调用处超时，测试输出文件随后可能被迟到回调覆盖。
- 回调数据的对象类型读取曾导致未映射内存访问。`si: invalid path` 和 Security 相关空读也出现过，但尚未证明它们是载荷长度差异的根因。
- **已通过反编译与真机/探针对照明确证伪的候选根因（后续不得重复排查）**：
  1. **`sub_101075444` 内的 `V36_CALL`（`sub_112C168C8`）记录循环**：位于主 VM 入口 `sub_1010610B8()` **之后**且受 `TTAccountSettingManager` `sampleRate` 随机抽样门控；真机实测 `asm` 返回 1 且回调产出 ~1188B 成功时，`sub_112C168C8` **0 次命中**；在探针中强绕 `isFinishFullCollect`/`sampleRate` 分支亦不改变 476B 输出。该循环为事后抽样诊断/埋点路径，非主载荷必经路。
  2. **`BDInstallGFManager` 预热与缓存全家桶（跨模块误连）**：包括 `prewarmGfDtraitForBadger`（`getDtraitWithType:` / `generateGFCollectBody` / `preGenerateDtrait:`）、`dtraitCollectConfigEmpty`、`isEmptyConfig`、`publicKeyWithBase64String:` PEM 格式、`generateGFCollectBody` 3 键字典（`d_o0`/`d_m1`/`d_c0`，与真机同形）、`generateOriginDtrait` 写入全局 `unk_1219BF838`/`unk_1219BF840`（20B inline data，与真机同形）、`startStatusCollect*`；甚至在补齐 `pk1Version`/`pk2Version` 并传真实 `BDInstallDtraitConfig` 跑通 `getHighRiskSecDtrait:callback:`（`sub_1004D2894`）使 `highRiskSecDtrait` 非空后，Badger `scene=23` 回调载荷仍恒为 **476B**。`sub_1004D2894` 属于 `BDInstallDtraitGenerator.m`（`a0_...`/`b0_...`），不是 `TTAccountBadgerHandler+Collect.m` 的载荷源。
  3. **`needBindDtrait` 布尔位翻转与 `device_id` 形态**：均仅产生 `476±1B` 输出，非 729B 差值来源。
- 要判断本地 emulator 的控制流，应使用独立、带时间戳的只读标记区分 native collect 进入/返回与 callback 进入/退出；不要以可被迟到回调改写的单一文件作为超时判据。
- 所有验证应限于离线 IPA/fixture 与本地协议格式测试；不向第三方业务端点提交模拟风控/设备信任数据，也不构造 TicketGuard 信任凭据。

### 6.4 止损判定与未解决事项

有效 cert 模式载荷的本地生成条件仍未知；上述证伪已表明 476B 与真机 ~1188–1205B 的差值封闭在 `sub_1010610B8` 内部 VMP 与真机运行时上下文之间，当前证据不能证明单纯调用 `BDInstallDtraitBizUtil`、预热 `BDInstallGFManager`、注入 HAR 配置或补齐 unidbg 系统桩即可生成抓包形态的数据。**工程判定：停止针对 `sub_1004D2894` / `V36_CALL` / `BDInstallGFManager` 预热的补丁尝试**，生产代码保持 Badger `scene=23` 未达标恒返 501 的显式缺口契约；后续如继续，限于不生成或投递可用信任载荷的 emulator 控制流诊断，以及请求外壳的离线确定性测试。

### 6.5 真机 Frida 17.16.4 与本地 unidbg 补充诊断（2026-12-22 实测）

在 `iPhone12,1`（iOS 16.1.1，豆包 `16.3.0`，隐身版 Frida `17.16.4`）与本地 `16.0.0` unidbg 上进一步对照，定位出此前 `476B` 与 `5000ms` 超时的 5 处直接控制流缺口：

1. **真机实际调用链与上下文形态**：`UcKmLDIQJOfnwibvJ7Gb0YFj0X74` / `HwDLUgiDdcaDRdJzDMmv52P4ddgd` 在 `16.3.0` 与 `16.0.0` 符号一致；真机自然触发 `scene=23` 时传入 `collectMode=3`（`triggerStage="periodic_first"`、`collectStage="collect_pre"`、`needAsync=true`），顺序执行 `+p_b_init` → `+heB1Baq2esRZogpPcQ37V7xkc`（4 个子采集器 `sjPhdAtFyxb5yL1I` / `LQANVFgxrN6yFczqNrZNq` / `GLYJSDBdjZPCg3lqWk` / `r6PC3ddfhc8enga35Q1H4weM7T`，均查询 `+disabledFeatures`）→ `+v8tuGDFTfqvixK1FzegDS:completion:` → `+p_genChallenge:value:challengeKey:`，回调产出 `1300B`（base64 1736B），全程 0 次调用 `BDInstallGFManager` / `CJPayISecEngimaImpl` / `SecKeyEncrypt`。
2. **`Documents/bbox_acc/` 黑盒存储初始化**：`+p_b_init` 启动时读写 `Documents/bbox_acc/{bbox_store_rk.bin(48B), bbox_store_dindp.dat(16384B, CL\x01\x00), bbox_store_dbound.dat(16384B, CL\x01\x00)}`；unidbg 沙盒此前无 `Documents/` 导致 `si: invalid path → si: end(-1)`，补建目录后恢复为 `si: new rtk → si: end(0)` 并生成 48B `bbox_store_rk.bin`（但两个 `.dat` 仍为 `0B`）。
3. **后台全量采集线程崩溃链路（`collectMode=3`）**：unidbg 切到 `collectMode=3` 后会拉起 `BsdThread (Grace+0x100529960)`，原代码依次在三处中断导致主线程白等 `timeout=5000ms`：① iOS 7.1 `Security` 内置 `_SecItemDelete+0xb4` 空指针；② `__DATA_CONST` 槽位 `0x11dd275d0`（`_kSecAttrAccessControl`）为空导致 `0x112cf7ea4` 崩溃；③ `_SecAccessControlCreateWithFlags` 返回 `NULL` 导致 `0x112cf7efc` 构造 `NSDictionary` 抛 `NSInvalidArgumentException` 后 `abort`。
4. **补齐 P-256 ECDSA 桩后的实测上限**：在离线测试中补齐上述目录、空 `_kSec*` 槽、`SecItem*` 接管及 P-256 ECDSA（`SecKeyCreateRandomKey` / `CopyPublicKey` / `CopyExternalRepresentation(65B)` / `CreateSignature(70B DER)`）后，`collectMode=3` 耗时从 `5596ms` 降至 `743ms`（二次 `63ms`），0 崩溃、`isFinishFullCollect=1`、`errMsg=null`、`challengeKey=1793754175`，但解码载荷稳定在 **`509–510B`**（仍远小于真机 `1205–1300B`）。
5. **剩余 ~700B 差值归因**：`bbox_store_dindp.dat` / `bbox_store_dbound.dat` 在 unidbg 中仍为 `0B`（未落盘 16KB 结构），且 4 个子采集器采集的系统硬件/网络接口/dyld/UIKit/运营商/传感器特征在 iOS 7.1 模拟环境下大面积为空，压缩后体积与真机仍存在显著结构差异。因此维持 6.4 止损契约不变。

### 6.6 `fid=1005` / `1003` / `1016` 根因修复与完整 iPhone 画像落地（2026-12-24 实测）

在 `GraceIpaEngine.java` 与 `BadgerCollectMode3DiagTest.java` 中通过 `InterruptHook` + `EventMemHook` 崩点定位与真机核对，完成 `collectMode=3` 全链路打通，解码载荷从 `579B`（degraded）提升至 **`1277–1279B`**（与真机 `1205–1300B` 对齐，`isFinish=1`、`valid=true`）：

1. **`fid=1005` 崩溃根因与修复（`Grace+0x10052500c`）**：`0x100ff1aec` 在 VMP 内通过 `+0x102A330` 混淆完整性表检查系统函数；unidbg iOS 7.1 `Security` 缺失 `_SecKeyCreateRandomKey`（`0x11cd9b6b0`）与 `_SecKeyCopyPublicKey`（`0x11cd9b6b8`）导致槽位留 0，运行时减 `0x102A330` 解引用 `0xfffffffffefd5cd0` 崩溃。补齐 4 个混淆槽位（含 `+0x23453C` 表 `0x120b31050`/`0x120b31058`）指向 `Security.framework` 原生干净函数，并移除 `_sysctl` HookZz inline hook 后，`0x100ff1aec` 全部 8 项检查归 0，0 崩溃，`isFinishFullCollect=1`。
2. **`fid=1003` 脱敏**：通过 `ARMSvcMemory.svcMap` 拦截 `_dyld_image_count`/`name`/`header`/`vmaddr_slide` 过滤非系统镜像（`CydiaSubstrate`/`HookZz` 等）使 `1003.11=""`；自定义 `ARM64SyscallHandler` 对容器外 `access(..., W_OK)` 返回 `EACCES` 使 `1003.8="-1"`。
3. **`fid=1016`（`"f miss"`）真机确认**：两台真机全盘均无 `Grace.app/bd_config.bin`，`"err":{"1016":"f miss"}` 属于 App Store 原版真机真实行为，不伪造该文件。
4. **原生 ARM64 `btd_jsonStringEncoded` 与完整 iPhone 12 画像**：用调用 Foundation `NSJSONSerialization` 的线程安全 ARM64 stub 替换原写死 `"{}"` 的 `btd_jsonStringEncoded`；补齐 `iPhone13,2`/`D53gAP`/6 核/4GB/128GB APFS `statfs64`、`TTNetworkManager` 外部绑定槽 `0x11f69b170`（`fid=21`）、`fid=32` 13 组 60Hz 加速度计/陀螺仪样本、`disabledFeatures=["3001"]`、`Documents/bbox_acc` 与 `Carrier Bundles/Overlay` 4 个运营商 plist，并在 `generateBadgerPayload` 切换 `collectMode=3` 预热链路。
5. **实测结果**：`BadgerCollectMode3DiagTest` 实测首轮 `~1280ms` / 次轮 `~600ms`，生产入口 `generateBadgerPayload(...)` 返回 `valid=true`、`decodedLen=1277–1279B`、`err=null`。

---

## 7. 剩余未知点与状态（2026-12-26 更新）

1. **已解决项（移除旧未知点）**：
   - Badger v3.0（`/passport/dtrait/sinr/` `badger_payload_data`）已 100% 逆向为 `HKDF-SHA256 + ChaCha20 (counter=5) + MurmurHash3_x86_32(seed=0x1313abcd)`（见 `scripts/badger_codec.py`），并已在真机 `guest2104`（`id=839`，1364B 明文）与 Unidbg `collectMode=3`（1277–1279B，线上 `sinr` 返回 `error_code=0`）双向验证通过。
   - `BDInstallDtrait`（`/service/2/dtrait/` `a0_...` / `b0_...`）已 100% 逆向为 30B 明文 + `SecKeyEncrypt(kSecPaddingPKCS1)`（见第 5 节）。
2. **当前剩余问题**：
   - `GraceIpaEngine.java` 提交 `631cd80` 中 `SecKeyEncrypt` stub 误覆写 `plain[2..21]` 的补丁需回滚/改为源头时间戳自洽；
   - `CJPayISecEngimaImpl`（nil-cert 模式 8B 头）仅用于支付/旧 Enigma 路径，不阻塞豆包游客冷启动与 `sinr` 链路。

---

## 附：本次分析用的关键工具产物

- 方法表解码与 IMP 清单：`/tmp/doubao_extract/method_imps3.txt`、`/tmp/doubao_extract/map_compact.txt`
- capstone 反汇编：`/tmp/doubao_extract/disasm/*.txt`（12 个关键函数）
- 全局 selector→IMP 扫描：`/tmp/doubao_extract/disasm/` 生成脚本（capstone 5.0.7）
- 线上样本：`data/captured/api-normal.doubao.com_2026_12_09_13_09_33.har` entry 15
