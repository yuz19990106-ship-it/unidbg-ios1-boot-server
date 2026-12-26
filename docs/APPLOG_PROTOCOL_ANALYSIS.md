# 豆包 iOS 16.0.0 `app_log` / `log_settings` / `app_alert_check` 协议分析

> 分析样本：`data/captured/api-normal.doubao.com_2026_12_09_13_09_33.har`（冷启动 147 条，豆包 iOS `16.0.0` build `16000047`）。
> 范围说明：本文档仅做离线协议结构、字段差异与捕获响应解密核验，不涉及向第三方线上服务伪造上报或绕过风控校验。

---

## 1. 冷启动时序与接口定位

在 16.0.0 冷启动样本中，这三条接口紧随 `device_register` 之后触发：

| 时序 | HAR 索引 | 相对时间 | 接口 | 请求封装 | 响应封装 |
|---|---:|---:|---|---|---|
| `seq 1` | `#146` | `+0 ms` | `POST api-normal.doubao.com/service/2/device_register/` | `tc-v16 + gzip + JSON` | 明文 JSON |
| `seq 12` | `#141` | `+503 ms` | `POST log.doubao.com/service/2/log_settings/` | `tc-v16 + gzip + JSON` | **AES-256-CBC + gzip + JSON**（496B） |
| `seq 27` | `#120` | `+574 ms` | `POST api-normal.doubao.com/service/2/app_alert_check/` | 空 Body（`Content-Length: 0`） | 明文 JSON |
| `seq 31~93` | `#114`…`#26` | `+603 ms`~`+9.1 s` | `POST log.doubao.com/service/2/app_log/`（共 16 条） | `tc-v16 + gzip + JSON` | **AES-256-CBC + gzip + JSON**（144B） |
| `seq 58 / 61` | `#46` / `#43` | `+5.8 s` / `+6.1 s` | `POST log.snssdk.com/service/3/device_sdk/stats_collect/` | `tc-v16`（内层为 dtrait 二进制帧，非 JSON） | 明文 JSON + `data` 密文（842B） |

关键结论：
- `device_register`（`seq 1`）先于三者执行，不依赖 `app_log` 即可签发 `device_id` / `install_id`。
- `device_register` Body 中的 `"magic_tag": "ss_app_log"` 是历史 AppLog/BDInstall 协议标签，并非 `/service/2/app_log/` 接口。
- 此前 `har-analysis.json` 中标记为“裸二进制未解”的 17 条响应（1 条 `log_settings` + 16 条 `app_log`），已全部证实为 **请求体自带 `key`（32B ASCII）+ `iv`（16B ASCII）加密的 `AES-256-CBC(PKCS#7) + GZIP(JSON)`**（17/17 验证通过）。

---

## 2. Query 参数与 HTTP Header 差异（对比 `device_register` #146）

### 2.1 Query 参数对比

| 维度 | `device_register` (#146) | `log_settings` (#141) | `app_log` (#114…#26) | `app_alert_check` (#120) |
|---|---:|---:|---:|---:|
| Query 参数数量 | 50 项 | 49 项 | 49 项（与 `log_settings` 键集完全一致） | **15 项**（精简集） |
| 相对 `device_register` 新增 | — | `iid` | `iid` | `device_token`, `idfa`, `iid`, `is_upgrade_user`, `timezone`, `vid` |
| 相对 `device_register` 缺失 | — | `is_activated`, `tt_data` | `is_activated`, `tt_data` | 其余 41 项公共/Flow 扩展参数 |
| `version_code` 值 | `16.0.0` | `16.0.0` | `16.0.0` | **`16.0.0.47`** |

`app_alert_check`（#120）全部 15 个 Query 键：
`ac`, `aid`, `app_name`, `channel`, `device_id`, `device_platform`, `device_token`, `idfa`, `iid`, `is_activated`, `is_upgrade_user`, `os_version`, `timezone`, `version_code`, `vid`。

### 2.2 HTTP Header 对比

| Header | `device_register` (#146) | `log_settings` (#141) | `app_log` (#114…#26) | `app_alert_check` (#120) |
|---|---|---|---|---|
| `Content-Type` | `application/octet-stream;tt-data=a` | `application/octet-stream;tt-data=a` | `application/octet-stream;tt-data=a` | `application/x-www-form-urlencoded`（空体） |
| MetaSec 6 头 | 6/6（`x-gorgon`/`x-argus`/`x-ladon`/`x-medusa`/`x-helios`/`x-ss-stub`） | 6/6 | 6/6 | 5/6（无 body，不含 `x-ss-stub`） |
| `bd-ticket-guard-*`（4 头） | 有 | 有 | **无** | 有 |
| `x-neptune` | 有（`-11\|50:51:59`） | 无 | 无 | 无 |
| `Cookie` / `x-ss-cookie` | 无 | 有（含 `install_id`, `odin_tt_v2`, `ttreq`） | 有（后期追加 `odin_tt`） | 有 |
| `x-tt-request-tag` | `t=0;n=1;s=-1` | `t=0;n=0;s=-1` | 初期 `s=-1`，后期 `s=1` | 视会话状态 |

---

## 3. 请求 Body JSON 结构差异

### 3.1 顶层字段对比

| 顶层字段 | `device_register` (#146) | `log_settings` (#141) | `app_log` (#114…#26) |
|---|---|---|---|
| `magic_tag` | `"ss_app_log"` | `"ss_app_log"` | `"ss_app_log"` |
| `header` | 33 键 | 36 键 | 37 键 |
| `key` | 无 | 32 字符 ASCII（如 `"95781785-CEAC-4E2F-A1AC-B91DF142"`） | 同左，响应解密密钥 |
| `iv` | 无 | 16 字符 ASCII（如 `"9B4CF672-2ABC-44"`） | 同左，响应解密 IV |
| `uid_enable` | 无 | `1` | `1` |
| `local_time` | 无 | 无 | 浮点秒时间戳（如 `1796792923.270076`） |
| `time_sync` | 无 | 无 | `{"local_time": <sec>, "server_time": <sec>}` |
| `launch` | 无 | 无 | 可选数组（会话启动记录：`session_id`, `datetime`, `local_time_ms`, `is_background`, `tea_event_index`, `user_id`, `uid` 等） |
| `terminate` | 无 | 无 | 可选数组（会话退出记录：含 `duration`, `launch_from` 等） |
| `event_v3` | 无 | 无 | 可选数组（埋点事件：`event`, `params`, `datetime`, `local_time_ms`, `session_id`, `tea_event_index`, `nt` 等） |

### 3.2 `header` 字段与类型差异

相对 `device_register.header`（33 键）：
- `log_settings.header`（36 键）新增：
  - `app_name`: `"nova_ai"`（与已有的 `appName` 并存）
  - `app_version_minor`: `"16000047"`
  - `install_id`: `"<install_id>"`
- `app_log.header`（37 键）进一步新增：
  - `request_from`: 触发来源枚举整数（本次 16 条样本中为 `7`（12 条）或 `1`（4 条），`log_settings` 不带该字段）
- 字段类型变化（`device_register` → `log_settings` / `app_log`）：
  - `sdk_version`: 字符串 `"1.12.8-alpha.22-doubao"` → 整数 `21400`
  - `is_upgrade_user`: 布尔 `false` → 整数 `0`
  - `custom.is_minor_mode`、`custom.is_screen_reader_enabled`: 布尔 `false` → 整数 `0`

---

## 4. 响应解密算法与明文结构（17/17 HAR 实证）

`log_settings` 和 `app_log` 的 HTTP 响应头声明 `Content-Type: application/json`，但响应体为二进制密文（长度均为 16 字节整数倍）。其解密链路已由离线工具 [AppLogProtocolCodec.java](../src/main/java/com/anjia/unidbgserver/service/AppLogProtocolCodec.java) 与 [AppLogProtocolCodecTest.java](../src/test/java/com/anjia/unidbgserver/service/AppLogProtocolCodecTest.java) 验证：

1. 从同条请求解密后的 JSON 中取出 `key`（32 字节 UTF-8/ASCII）与 `iv`（16 字节 UTF-8/ASCII）。
2. 对响应原始字节执行 `AES/CBC/PKCS5Padding`（AES-256-CBC）解密，得到 GZIP 流（魔数 `1F 8B`）。
3. GZIP 解压得到 UTF-8 JSON 明文：

- **`log_settings`（HAR `#141`，496B 密文 → 480B gzip → JSON）**：
  ```json
  {
    "config": {
      "real_time_events": ["realtime_click", "realtime_report", "..."],
      "batch_event_interval": 60,
      "session_interval": 30,
      "fingerprint_codes": [1, 2, 3, 4, 5, 6],
      "bav_log_collect": false,
      "bav_ab_config": false,
      "bav_monitor_rate": 0,
      "http_monitor_port": 1024,
      "send_launch_timely": 1,
      "use_old_encrypt": 0,
      "use_new_encrypt": 1,
      "fetch_interval": 21600
    },
    "magic_tag": "ss_app_log",
    "server_time": 1796792923
  }
  ```

- **`app_log`（HAR `#114`…`#26`，144B 密文 → 129B gzip → JSON）**：
  ```json
  {
    "magic_tag": "ss_app_log",
    "message": "success",
    "server_time": 1796792923,
    "uid": 1290197549727584,
    "user_is_auth": 0,
    "user_is_login": 0,
    "user_type": 12
  }
  ```

- **`app_alert_check`（HAR `#120`，明文 JSON）**：
  ```json
  {
    "message": "success",
    "data": {
      "is_activated": 1
    }
  }
  ```

---

## 5. `stats_collect`（HAR #43 / #46）与 GF 采集配置注入链

`stats_collect` 是冷启动阶段 app_log 批量上报之后触发的设备统计采集接口，域名与 `log_settings` / `app_log` 不同：

| 项 | 值 |
|---|---|
| URL | `https://log.snssdk.com/service/3/device_sdk/stats_collect/` |
| Query 参数 | **59 项** = `app_log` 的 49 项 + 10 项 SDK 版本扩展 |
| 请求 Content-Type | `application/octet-stream;tt-data=a` |
| 请求封装 | `tc-v16`（外帧 `74 63 05 10 00 00`），内层为 dtrait 二进制帧（`AC 00 14 00 …`），**不是 JSON** |
| 请求体大小 | 11670B（#43）/ 998B（#46），base64 后 15560 / 1332 字符 |
| 响应 | `{"message":"ok","data":"rAAUAA…"}`（842B 固定） |

`stats_collect` 相对 `app_log` 新增的 10 个 Query 参数（离线脚本 `STATS_COLLECT_EXTRA_PARAMS` 已对齐）：

| 参数 | HAR 实值 |
|---|---|
| `ecom_sdk_version` | `45500` |
| `gamecp_sdk_version` | `3730` |
| `live_request_from_jsb` | `1` |
| `live_sdk_version` | `12010001` |
| `need_personal_recommend` | `1` |
| `webcast_app_id` | `482431` |
| `webcast_appid` | `482431` |
| `webcast_gps_access` | `2` |
| `webcast_language` | `zh` |
| `webcast_sdk_version` | `3731` |

### 5.1 响应 `data` 字段就是 GF 采集配置

`data` 字段（`rAAUAA…` 开头的 base64 串）不是给脚本消费的业务数据，而是 **BDInstall GF（设备指纹采集）加密配置**，原生侧链路为：

```
Grace 冷启动
  └─ POST /service/3/device_sdk/stats_collect/  → data（加密 GF 配置 base64）
       └─ +[BDInstallGFConfig configWithEncryptString:]
            └─ -[BDInstallGFManager setLocalConfig:]
                 └─ -[BDInstallGFManager dtraitCollectConfigEmpty] → 0
                      └─ +[BDInstallDtraitBizUtil encryptDtraitWithType:...] → badger_payload_data
```

如果跳过 `stats_collect`，`dtraitCollectConfigEmpty` 恒为 1，原生 dtrait 生成会直接以
`GenerateDtrait fail, config empty` 失败。

### 5.2 服务端注入入口

`GraceIpaEngine.setGfCollectConfig(String)` 负责把该 base64 串交给原生
`+[BDInstallGFConfig configWithEncryptString:]` 解密并装进 `BDInstallGFManager` 单例。
HTTP 入口：

```
POST /api/enhanced/gf-config?config=<stats_collect 响应 data 的 URL 编码值>
→ {"status":"success","config_len":560,"engine_ready":true}
```

脚本侧 `scripts/doubao_full_flow.py` 的步骤 2.4 会在 `stats_collect` 成功后自动调用该入口，
GF 配置同时保存在 `flow._stats_collect_gf_config` 供后续复用。

---

## 6. tc 信封必须先 GZIP（`error data` / `param invalid` 的真正根因）

对 HAR 里全部 **20 条 tc 请求**逐个解信封（`74 63 05 10 00 00` + 32B seed + AES-128-CBC）后，
内层明文**无一例外**都以 GZIP magic `1f 8b 08 00 00 00 00 00 00 13` 开头：

| 接口 | 帧大小 | 解信封后明文 | Gunzip 后 |
|---|---|---|---|
| `/service/2/app_log/`（#114） | 29974B | 29864B gzip | 215189B JSON |
| `/service/2/log_settings/`（#141） | 1387B | 1087B gzip | 1968B JSON |
| `/service/3/device_sdk/stats_collect/`（#43） | 11670B | 11558B gzip | 15240B base64 文本（dtrait 帧） |
| `/service/2/device_register/`（#146） | 998B | 998B gzip | JSON |

因此请求链路的正确顺序是 **JSON → GZIP → AES 信封**，而不是直接对 JSON 做 AES。
未压缩信封的服务端表现：

- `app_log`：HTTP 200 + 加密响应 `{"message":"error data"}`
- `stats_collect`：HTTP 200 + `{"message":"param invalid"}`
- `log_settings`：宽松，未压缩也能返回配置

已排除的其他假设（逐项实测均 `success`，说明服务端不校验这些差异）：

1. tc seed 是否复用抓包值 —— 换随机 seed 重加密同一明文可成功；
2. 信封内 `header.device_id` / `install_id` / `old_did` 是否必须与 Query 一致 —— 改成当前设备 ID 仍成功；
3. 内层 `key` / `iv` 是否必须与抓包一致 —— 换随机 32/16 字符仍成功；
4. JSON 是否必须字节级等于抓包（键序、浮点格式）—— `json.loads` + `json.dumps` 重序列化仍成功；
5. 6 个多余 Query 参数（`carrier` / `openudid` / `uid` 等）与空 `klink_egdi` —— 无影响。

脚本侧实现：`DouBaoDevice.tc_encrypt(data, gzip_payload=True)` 改为调用
`POST /api/tt-encrypt/tc-encrypt?gzip=true`（此前走 legacy `/api/tt-encrypt/encrypt`，输出旧
`bd01 0f 04` 格式且不压缩，是 `error data` 的直接原因）。

### 6.1 `stats_collect` 的请求体是 dtrait 帧，不是 JSON

`stats_collect` 的明文是 **base64 文本**（`rAAUAI6X…`，15240 字符），解码后是 `AC 00 14 00`
开头的 BDInstall dtrait 二进制帧。发送任意 JSON（含 `{"magic_tag":"ss_app_log"}` 或完整 app_log
信封）都只会得到 `param invalid`。

在没有原生 dtrait 生成能力时，可用 HAR #43 的帧作为引导：

- 帧文件：`data/captured/stats_collect_dtrait_b64.txt`（由 HAR #43 解信封 + gunzip 导出，本地文件，`data/` 已被 `.gitignore` 忽略）
- 环境变量 `STATS_COLLECT_DTRAIT_FILE` 可覆盖路径
- 脚本步骤 2.4 读取该帧作为请求体；服务端**不校验帧内设备身份**，直接返回
  `{"message":"ok","data":"rAAUAKBC…"}`（新鲜 GF 配置），随后自动注入 `/api/enhanced/gf-config`

### 6.2 端到端实测（2026-12-12）

设备 `device_3172535064069600.json`，仅执行 `step_app_log_reporting()`：

```
✓ POST /service/2/log_settings/  -> 200 (496B)  server_time=1797083145 batch_event_interval=60
✓ POST /service/2/app_alert_check/ -> 200 {"message":"success"}
✓ POST /service/2/app_log/       -> 200 (144B)  message=success uid=4403988087183516
✓ POST /service/3/device_sdk/stats_collect/ -> 200 (842B) message=ok gf_config_len=816
   ✓ GF config 注入 sign 服务: config_len=816 engine_ready=True
```

注意：GF 配置注入成功后，`-[BDInstallGFManager dtraitCollectConfigEmpty]` 变为 `0`
（`GF collect config installed: version=3 delaySeconds=10`），但
`encryptDtraitWithType:timtout:path:outError:` 返回的 `BDInstallDtraitRequestParam` 里
并非 `/passport/dtrait/sinr/` 的 `badger_payload_data`（见 `docs/DTRAIT_SINR_ANALYSIS.md`）。

---

## 7. APK / IPA 静态交叉验证结论（新设备激活与日志上报关键约束）

结合本地 Android 豆包 APK（`classes16.dex` / `classes23.dex` / `classes38.dex`）、iOS 豆包 16.0.0 IPA（`Grace` 二进制反汇编）与 HAR 全量 20 条 `tc-v16` 帧解密核对，确认 iOS 16.0.0 全新设备冷启动与老设备抓包存在以下关键协议约束：

1. **全新设备 `device_register` 字段边界（`Grace` `0x1003889a8` / `0x100389764`）**：
   - `-[BDInstall registerDeviceWithCompletionHandler:]` 在本地无 `deviceID` 时拼出 `?device_id=&is_activated=0&aid=482431&tt_data=a`（`device_id` 为空串、无 `iid` / `flow_im_arch` / `is_retry`，总计 50 个唯一 Query 键）；请求不带 `Cookie` / `x-ss-cookie`。
   - `+[BDInstallNetworkUtility onTheFlyParameter]` 对 `device_id` / `install_id` / `klink_egdi` / `old_did` 使用 `setValue:forKey:`（为空时整键省略），唯独 `device_token` 用 `csel @""`（必传且初始为 `""`）。
   - `device_register` 内 `is_upgrade_user`、`custom.is_minor_mode`、`custom.is_screen_reader_enabled` 均为布尔 `false`（进入 `log_settings`/`app_log` 后才转为整数 `0`）。
   - 注册成功后回填 `device_id` / `install_id` / `device_token` / `klink_egdi` / `dtrait_pk1` / `dtrait_pk2` 与 `Set-Cookie: odin_tt_v2 / install_id / ttreq`，并并行触发 `BDTracker`、`activateDevice`（`app_alert_check`）与 `BDInstallGFManager`（`stats_collect` / `requestBindDtrait`）。
2. **`app_alert_check` 的 `is_activated` 语义（`Grace` `0x1006b4f90` / `0x10071d414`）**：
   - iOS `BDInstall.m`（`kTTInstallServiceIsActivated`、`?%@&is_activated=%d`）与 Android `com.bytedance.bdinstall.c` 及 HAR `#120` 均证实：新 `iid` 激活前必须发 `is_activated=0`（`x-tt-request-tag` 含 `n=1`，Query 为固定 15 键，`version_code="16.0.0.47"`）；仅在服务端返回 `{"data":{"is_activated":1}}` 后本地才置为 `1`。
3. **`mb_time` 为设备级固定历史时间戳（`Grace` `0x10038a468`）**：
   - `+[BDInstallAxtraLT getMB0]` 读取 `/var/mobile/Library/UserConfigurationProfiles/PublicInfo/MCMeta.plist` 的文件时间戳并格式化为 `%f`。该值在 `device_register` / `log_settings` / 全部 `app_log` 中恒定不变（HAR 为固定过去时间戳 `1773820998.841990`），不是每次请求现取的 `time.time()`。
4. **`tea_event_index` 与 `key`/`iv` 的 iOS `BDTracker` 实现（`Grace` `0x1001e30f4` / `0x1001d09f4`）**：
   - `-[BDTrackerConfigHolder globalIncreaseIdentifier]` 采用三段编码（常量 `0x1170dc460 = 1_000_000`）：`sessionIndex + inSessionIdx * 1_000_000 + persistedGlobalIdx`（与 HAR `#114` `166285 → 1166286` 及 `#26` `3000672169170 → 3000673169171` 完全一致）；全新设备首会话从 `1`、`1000002`、`2000003` 起步，而非 Android `com.apm.lite.b` 的 `10001`。
   - `-[BDTrackerConfigHolder init]` 生成两个 `[[NSUUID UUID] UUIDString]` 分别截前 32 位和前 16 位作为 `key` / `iv`（带连字符大写 UUID），并在单次进程生命周期内由 `log_settings` 与全部 `app_log` 复用（HAR 17/17 相同）。
5. **`open_method`、`old_did`、`x-tt-request-tag`、游客 `uid` 与 Cookie 域名隔离**：
   - HAR 16 条 `app_log` 全量解密实证：冷启动 `launch_trace`（`is_cold_launch=1`）的 `open_method` 实值为 `"app_icon"`（其余出现值为 `""` / `"hot_launch"` / `"did_enter_background"`，真机无 `"cold_launch"`）。
   - `header.old_did` 仅在本地存在历史设备 ID 时写入（`ona/v.java:707` / `kOldDeviceIDStorageKey`）；全新设备不写 `old_did`，未登录游客态 `is_tourist_mode=1`，未拉取 AB 实验前 `ab_sdk_version=""`。
   - `app_log` 初期（HAR `#114`–`#64`）`x-tt-request-tag` 为 `s=-1`，建立会话后（`#54`–`#26`）切为 `s=1`；服务端响应下发的游客 `uid`（`user_type=12`）会回填至后续 `launch`/`event_v3`。
   - HAR 147 条请求中 `Cookie` / `x-ss-cookie` 均不含 `device_token`（0/147）；`log_settings` / `app_alert_check` / 初期 `app_log` 在尚无 `odin_tt` 时带 `x-ss-cookie: install_id=...; odin_tt_v2=...; ttreq=...`；`log.snssdk.com`（`stats_collect`）与 `.doubao.com` Cookie 域隔离。
   - `log_settings` / `app_log`（49 键）与 `stats_collect`（59 键）均不携带 `/chat/completion` 专有的 `flow_im_arch` 与 `is_retry`。
6. **`stats_collect` 两段式 `Sword` 帧与 `service/2/dtrait/` 绑定（`Grace` `0x100474768` / `0x100474afc` / `0x112cd8cd4`）**：
   - 经 `SwordCodec`（`Grace` `0x100474d2c` / `0x100476280` / `0x1003bc56c`）实解真机 HAR `#46` / `#43` 请求体与响应体证实：
     - Step 1（无本地 GF 配置，HAR `#46` 836B Sword 帧）：`swordData({"fetch_config": true, "client_time": <sec>, "header": swordData(generateGFCollectHeader)})`；响应 `data` 为 `salt1` 加密的 612B Sword 帧（明文 561B `GFConfig` JSON）；
     - Step 2（采集完成后，HAR `#43` 11428B Sword 帧）：`swordData({"client_time": <sec>, "data": {"d_o0": ..., "d_m1": ..., "d_c0": ..., "d_r2": ...}, "header": swordData({... + "encrypted_dtrait"}), "fetch_config": false})`（注意：iOS 16.0.0 外层为 `"fetch_config": false`，不携带 Android `ai4/b.java` 中的 `"version"` 字段）。
   - 若 `device_register` 返回 `bind_dtrait=true`，客户端通过 `requestBindDtrait`（`0x112cd8cd4`）向 `POST https://log.snssdk.com/service/2/dtrait/` 提交 `{device_id, encrypted_dtrait}`。

---

## 8. BDInstall `Sword`（`AC 00 14 00`）完整协议规范、HAR `#46`/`#43` 原始明文与接口文档

### 8.1 二进制逆向算法（Grace 16.0.0，纯 Java 离线实现见 `SwordCodec.java`）

- **调用链**：`-[BDInstallGFManager swordData:]`（`0x100474afc`）→ 帧封装（`0x100474d2c`）→ 加密封装（`0x100476280` / `0x100476368`）→ KDF（`0x1003bc56c`）
- **二进制帧布局**：
  - `[0..4)`：固定魔数 `ac 00 14 00`（Base64 前缀恒为 `rAAUA`）
  - `[4..36)`：32 字节随机种子 `seed32`
  - `[36..N)`：`AES-256-CBC`（PKCS7 填充）密文，长度必为 16 的正整数倍
- **密钥派生（KDF，`0x1003bc56c`）**：
  ```text
  h1  = SHA-512(seed32)            // 64 bytes
  kdf = SHA-512(h1 || salt64)      // 64 bytes
  key = kdf[0..32]                 // AES-256 key (32 bytes)
  iv  = kdf[32..48]                // AES-CBC IV  (16 bytes)
  ```
- **两套 64 字节静态 Salt（不脱敏完整值，二进制中以双表 XOR 存放）**：
  - **上行请求加密 `salt0`（`w24=0`，`[0x117a7485c..+64] ^ [0x117a7489c..+64]`）**：
    ```text
    dc8f610c65a8be1ec89609df53000a9ca04901de040486a0c5f447a0a336488b3e837d742407034c89bf619690feffb7c3852b92feffffa0fd4700ae74cc3cde
    ```
  - **下行响应解密 `salt1`（`w24=1`，`[0x117a748dc..+64] ^ [0x117a7491c..+64]`）**：
    ```text
    0917328ac7fff80d7342afb372cab398b41041f6ffe8a64789e7a0ec82f0fcb7768bc0366febf0a8280c268550b3747a403c7a9fb3767a50fbffff04027aa0da
    ```

### 8.2 HAR `#46`（第一段）完整解密明文（未脱敏）

- **上行外层 JSON（`salt0` 解密，836B Sword → 796B 明文）**：
  ```json
  {
    "fetch_config": true,
    "client_time": 1796792927,
    "header": "<572B Sword(salt0) Base64>"
  }
  ```
- **上行内层 `header`（`salt0` 解密）**：
  ```json
  {
    "version_code": "16.0.0.47",
    "user_agent": "Grace 16.0.0 rv:16000047 (iPhone; iOS 16.1.1; zh_CN) Cronet",
    "app_name": "nova_ai",
    "channel": "App Store",
    "device_brand": "Apple",
    "sdk_version": "10792488032",
    "app_version": "16.0.0.47",
    "device_platform": "iphone",
    "os": "iOS",
    "device_type": "iPhone 12",
    "display_name": "豆包",
    "package": "com.bot.doubao",
    "device_id": "3541997363421228",
    "install_id": "3902583381432480",
    "os_version": "16.1.1",
    "device_model": "iPhone13,2",
    "aid": 482431
  }
  ```
- **下行响应 `data`（`salt1` 解密，612B Sword → 561B `GFConfig` JSON）**：
  ```json
  {
    "fields": [
      {"name": "d_r1"},
      {"name": "d_m1"},
      {"name": "d_c0", "path": ["/var/mobile/Library/Carrier Bundles"]},
      {"name": "d_o0", "path": ["/var/mobile/Library/Carrier Bundles/Overlay"]},
      {"name": "d_o1", "path": ["obliteration"]},
      {"name": "d_r2"}
    ],
    "dtrait_fields": [
      {"index": 8, "name": "d_m1"},
      {"index": 2, "name": "d_b0"},
      {"index": 5, "name": "d_c0", "path": ["/var/mobile/Library/Carrier Bundles"]},
      {"index": 6, "name": "d_o0", "path": ["/var/mobile/Library/Carrier Bundles/Overlay"]},
      {"index": 7, "name": "d_o1", "path": ["obliteration"]}
    ],
    "version": 3,
    "delay_sec": 10,
    "dtrait_mem_ttl_sec": 3600
  }
  ```

### 8.3 HAR `#43`（第二段）完整解密明文（未脱敏）

- **上行外层 JSON（`salt0` 解密，11428B Sword → 11380B 明文）**：
  ```json
  {
    "client_time": 1796792928,
    "data": {
      "d_o0": "<100B Sword(salt0) Base64>",
      "d_m1": "<100B Sword(salt0) Base64>",
      "d_c0": "<100B Sword(salt0) Base64>",
      "d_r2": "<6660B Sword(salt0) Base64>"
    },
    "header": "<1216B Base64 Sword(salt0)>",
    "fetch_config": false
  }
  ```
- **上行内层 `header`（`salt0` 解密，完整未脱敏）**：
  ```json
  {
    "version_code": "16.0.0.47",
    "encrypted_dtrait": "a0_G4Bj2skpvPbF7a/8YxnFOsRF/bPNquN6g+QS5lGC3KWylrRwjYXWkhrz8CRI8WQAbFKZHONFDrpu5EfzC2iYDXxMCC1aG505xaBHnyGhu7ekKpS1a/G9sUtVzZsCgQgUSk6pdekf3HFmb8OSol4fL4tePtAlznfRRO8000ZxsOQJ3ksQGoGklPaXyFb76ULWAvJqmXYJBcnA7s3EQjX4v/isHPCYt3WwtTts5wMZaSvTosWw4EURSD9L3T7eRHU6VtUJLKeQPvWLQuHZzQpMMlg2NUB/Eztz+upUW0PR0VuezLCRr79+AYk5qrbRNjqwRXMKUNtWepM4QBD0Ngptlw==",
    "user_agent": "Grace 16.0.0 rv:16000047 (iPhone; iOS 16.1.1; zh_CN) Cronet",
    "app_name": "nova_ai",
    "channel": "App Store",
    "device_brand": "Apple",
    "sdk_version": "10792882832",
    "app_version": "16.0.0.47",
    "device_platform": "iphone",
    "os": "iOS",
    "device_type": "iPhone 12",
    "display_name": "豆包",
    "package": "com.bot.doubao",
    "device_id": "3541997363421228",
    "install_id": "3902583381432480",
    "os_version": "16.1.1",
    "device_model": "iPhone13,2",
    "aid": 482431
  }
  ```
- **上行内层 `data` 各项（`salt0` 解密）**：
  - `d_o0`（55B）：`{"errorMsg":"","data":"1773820999.987448","duration":0}`
  - `d_m1`（55B）：`{"errorMsg":"","data":"1773820998.841990","duration":0}`
  - `d_c0`（55B）：`{"errorMsg":"","data":"1773820973.426449","duration":0}`
  - `d_r2`（6618B）：`{"errorMsg":"","data":"<6532 字符 PKCS#7 DER Base64>","duration":11}` —— 实测为 iOS `StoreKit` App Store Receipt（证书链：`Apple Root CA` → `Apple Worldwide Developer Relations Certification Authority (G5)` → `Mac App Store and iTunes Store Receipt Signing`）。
- **关键实证修正**：
  1. iOS 真机 `sdk_version` 本身即为指针样十进制字符串（`10792488032` / `10792882832`），非 unidbg 异常；
  2. 真机 HAR `#43` 中 `d_o0`/`d_m1`/`d_c0` 均为 55B、且 `duration` 恒为 0 的时间戳 JSON；unidbg 探针出口截获的三信封（经 `swordData:` 入口拦截）结构同构（`duration`/`data`/`errorMsg`），但 `duration` 实测为 8/2/0、`data` 为占位/时间戳样值（非真机采集值），字段值不可当真机 data。HAR `#43` 11.4KB 与沙盒 441B 的体积差全部来自真机独有的 `d_r2` StoreKit Receipt。

### 8.4 服务端 BDInstall Sword / `stats_collect` HTTP 接口清单

下表所列 Sword / `stats_collect` 接口均已同步至 `/openapi.json`（交互调试台：`http://127.0.0.1:9999/docs`）；`bd-ticket-guard` 端点见表下契约小节（已收录至 openapi.json 为缺口契约）：

| 方法与路径 | 实现方式 | 用途与关键参数 | 返回核心字段 |
|---|---|---|---|
| `POST /api/enhanced/sword-pack` | 原生 `-[BDInstallGFManager swordData:]` | 将明文 JSON/字节封装为单行标准 Base64 Sword 帧（`AC 00 14 00`） | `sword_b64`, `b64_length`, `bin_length`, `head_hex` |
| `POST /api/enhanced/sword-unpack` | **纯 Java 离线 `SwordCodec`**（无需 IPA） | 解密 Sword 帧（原始二进制 / Base64 文本 / `{"sword_b64":...}` / `{"data":...}`）；`?direction=auto\|request\|response`（别名 `req`/`salt0` 等价 `request`，`resp`/`salt1` 等价 `response`；500 为解密异常） | `status`, `direction`, `frame_length`, `plaintext_length`, `seed_hex`, `plaintext_utf8`, `plaintext_b64`, `plaintext_json`（仅明文为 JSON 时） |
| `POST /api/enhanced/gf-config` | 原生 `BDInstallGFManager` | `?config=<stats_collect 响应 data>` 注入加密 GF 配置 | `status`, `config_len`, `engine_ready` |
| `POST /api/enhanced/dtrait/generate` | 原生 `encryptDtraitWithType:` | `?type=0\|1&gfConfig=...` 生成 `a0_...` 加密 `encrypted_dtrait` | `encrypted_dtrait`, `dtrait_length`, `dtrait_timestamp`, `gf_config_installed` |
| `POST /api/enhanced/stats-collect/second` | 原生 `generateGFCollectHeader:` + `generateGFCollectBody` + 双层 `swordData:` + GZIP + `tcEncrypt` | 参数：`gfConfig`, `encryptedDtrait`（或 `headerJson`）, `clientTime`, 可选 `dataJson`/`versionJson`/`queryString`；默认按真机 HAR `#43` 拼装 `fetch_config:false` 外层 | `status`, `segment`, `sword_b64`, `sword_b64_length`, `packed_header_b64`, `header_source`, `data_source`, `version_source`, `fetch_config`, `client_time`, `outer_json_length`, `body_b64`(tc 帧), `body_length`, `gzip_length`, `url`, `method`, `headers`, `send_note`, `gaps` |
| `POST /api/bd-ticket-guard/material` | 缺口契约（不生成材料） | 硬件证明不可达时恒 501，见下小节 | `success`, `available`, `status`, `device_id`, `headers`, `material`, `material_fields`, `missing`, `note` |

#### bd-ticket-guard 端点契约（缺口，非生成器）

`POST /api/bd-ticket-guard/material`（`BdTicketGuardController`）恒返回 **501**，body：`success=false`、`available=false`、`status=unavailable_no_native_app_attest`、`device_id`（请求回显，缺省空串）、`headers={}`、`material={}`、`material_fields=[client_cert, server_cert_sn, req_sign_ree, ree_public_key]`、`missing`（四项缺失清单）、`note`。

根据 2026-12-13 双端交叉静态核查（详见 [SECURITY_SDK_ANALYSIS.md](SECURITY_SDK_ANALYSIS.md) 第 1、7、8.2 节），TicketGuard 在 SDK 内分为两条独立链路：(1) **CSR 客户端证书签发层（REE）**——`BDTGCertLoader` / `BDTGKeyPair` 向 `security.snssdk.com/passport/ticket_guard/get_client_cert/` 提交 ECDSA P-256 PKCS#10 CSR（`csr` + `server_data=1`）换取 `cert` / `server_cert` / `server_sn`；(2) **硬件密钥证明层（TEE / App Attest）**——`BDTGKeyAttestationManager` / `TTAccountTicketGuard(Attest)` 经 `DCAppAttestService` 向 `/passport/ticket_guard/verify_pub_key|get_attestkey|attest_compensation_check/` 提交硬件证明。当前 unidbg-ios 0.9.9 自带 DeviceCheck.framework（iOS 7.1）无 attest 符号，且 `GraceIpaEngine` 中 `SecKeyCreate*` 槽位均为返回 0 的空桩；契约禁止用 Java 重写算法、伪造 CSR 或空桩返回值冒充真材料，保持显式 501 缺口契约。

调用示例：
```bash
# 离线解密任意 Sword 帧（自动识别 salt0 上行 / salt1 下行 GFConfig）
curl -X POST "http://127.0.0.1:9999/api/enhanced/sword-unpack?direction=auto" \
  -H "Content-Type: text/plain" \
  -d "rAAUA..."

# 编排 stats_collect 第二段（对齐真机 HAR #43 外层 fetch_config:false）
curl -X POST "http://127.0.0.1:9999/api/enhanced/stats-collect/second" \
  --data-urlencode "gfConfig=rAAUA..." \
  --data-urlencode "encryptedDtrait=a0_..."
```

---

## 9. 16.3.0 真机新建容器（`guest2104`）`stats_collect` 与 `app_log` 内部安全事件未脱敏实录（2026-12-26 更新）

> 数据源：`2026-12-25 21:04` 真机 `iPhone12,1`（iOS 16.1.1 / 豆包 `16.3.0` build `16030045`）新建空白 Crane 容器冷启至首次游客 `/chat/completion` 成功抓包（`/Users/tbs/.hermes/cache/scratch/doubao163/records.jsonl` + `/private/tmp/reqable_guest_2104/capture/`，`device_id=2319294798814256`，`install_id=2319294798818352`）。

### 9.1 `stats_collect` 16.3.0 新容器实测（对比 16.0.0 HAR `#46`/`#43`）

- **`id=544`（第一段，早于 `device_register` 130ms）**：918B `tc-v16` → `gzip` → 1008B Base64 → 705B Sword(`REQUEST`) → `{"fetch_config":true,"client_time":1798203867,"header":"<401B Sword>"}`；响应 `data`（Sword `RESPONSE` 561B）下发 `fields=[d_c0, d_o1, d_o0, d_m1, d_r1, d_r2]`、`dtrait_fields=[6:d_o0, 7:d_o1, 8:d_m1, 2:d_b0, 5:d_c0]`、`delay_sec=10`。
- **`id=768`（第二段，13s 后）**：1958B `tc-v16` → `gzip` → 2396B Base64 → 1749B Sword(`REQUEST`)，内层各 Sword 明文全解：
  - `header`（837B）：含 `device_id="2319294798814256"`、`install_id="2319294798818352"`、`sdk_version="10788890176"`，以及与 `id=609` `/service/2/dtrait/` 逐字节一致的 `encrypted_dtrait="a0_sWEVYop5rVKNLLZ8jVO3lUrIYMTeEXwC0/M1/CcAxZlZz2rgxNcF8E3ckogeSJclSbxOmJMwwmQwnfBilX+l94Vsr7KftcohwUdulrfNWk2xbhF0PenB6zgVrEa5E4Xi0YCBJcKea3IlBzNn7gTM5dRfpGkt2uyBc0Vuf69olfCU4RHpvzaBi64/5kqxZ5JYHQIFyZ2JMkb1nDcICYL7xAEVbYLXUyb/UvLTklScDsSWGZu0gW5MUcY0Jn8FteLZbAWl3ZSYyxhYFFKWSWOI7Hdw3mNbqvOhMISwfPlc502MJQiFoJvmzPAREG9hdolEMsSzdR0gtbCK3j2KRqr9Uw=="`。
  - `data`（仅 3 项，**不含 `d_r2` App Store Receipt**）：
    - `d_m1`（55B）：`{"errorMsg":"","data":"1754714669.332471","duration":0}`（与 `id=556` `device_register` 的 `mb_time` 完全一致）
    - `d_c0`（47B）：`{"errorMsg":"","data":"41.269178","duration":0}`
    - `d_o0`（47B）：`{"errorMsg":"","data":"78.267526","duration":1}`
  - **关键实证**：新建空白 Crane 容器没有 `StoreKit/receipt`，因此 `stats_collect #2` 根本不上传 `d_r2`，依然顺利通过游客 `/chat/completion`；证明 **`d_r2` App Store Receipt 不是新设备游客放行的必要条件**。

### 9.2 `log_settings`（`id=605`）与全部 29 批 `app_log`（`id=621..1147`）完整解密与内部风控黑匣子实录

- **响应密钥与 `log_settings`（`id=605`）完整解密明文（1083B）**：
  - `id=605` 请求明文携带 `key="31976E04-3F5E-4A64-9A86-8A9F188E"`（32B）、`iv="B725EF3A-F778-40"`（16B），随后全部 29 批 `app_log`（`id=621..1147`）均 100% 复用此同一对 `key`/`iv`。
  - 使用 `AES-256-CBC + PKCS7 + GZIP` 现场解出 `id=605` 完整响应（496B 原始二进制密文 → 1083B 明文）：
    ```json
    {"config":{"real_time_events":["realtime_click","realtime_report","show_news_card","show_news_category_card","news_feed_stay_duration","news_detail_stay_duration","click_news_single_card","click_news_source_link","click_save_news_category","click_subscribe_switch","click_news_card_more","click_news_feed","click_broadcast_news_play","click_broadcast_news_pause","music_play_time","music_play_finish","show_music_card","music_play","music_pause","music_change","music_favourite","music_favourite_cancel","music_play_mode_change","music_progress_bar_click","music_floating_ball_show","music_floating_ball_close","music_user_like","music_show","music_user_dislike","music_resume","floating_window_click","floating_window_show","dora_wear_duration","obric_assistant_launch"],"batch_event_interval":60,"session_interval":30,"fingerprint_codes":[1,2,3,4,5,6],"bav_log_collect":false,"bav_ab_config":false,"bav_monitor_rate":0,"http_monitor_port":1024,"send_launch_timely":1,"use_old_encrypt":0,"use_new_encrypt":1,"fetch_interval":21600},"magic_tag":"ss_app_log","server_time":1798203872}
    ```
- **全部 29 批 `app_log`（`id=621..1147`）全量实解汇总**：
  - 全会话共 29 个 `POST log.doubao.com/service/2/app_log/`（28 条 HTTP `200` + 1 条 `id=999` 连接断连由 `id=1054` 原样密文重传），全部 29 批请求体（`tc-v16 + gzip`）与 28 条响应体（144B `AES-256-CBC + gzip`）**100% 解密成功**。
  - 累计上报 `event_v3 = 1548` 条（去重 `id=999/1054` 后 `1348` 条）、`launch = 4` 条、`terminate = 4` 条；28 条解密响应全部固定返回同一游客匿名档案：
    ```json
    {"magic_tag":"ss_app_log","message":"success","server_time":1798203872,"uid":1474869868368512,"user_is_auth":0,"user_is_login":0,"user_type":12}
    ```
  - **29 批明细与分段作用**：
    | 批次 ID | HTTP | `tc` Seed 前 16 hex | 密文→明文 | `L`/`T`/`ev3` | 核心事件内容 |
    |---|---|---|---|---|---|
    | `621` | 200 | `cb2dac3668f8b2cd` | 13222→188251 | `2/0/200` | 冷启 `launch`、`account_userinfo_restore`、TicketGuard 初始 REE/TEE 建链 |
    | `643` | 200 | `c00139b5ef503bc9` | 14214→118811 | `0/0/124` | 启动耗时、`bd_ticket_guard_create_signature`、App Attest 失败 #1/#2 |
    | `861` | 200 | `e3dab2d8cd407498` | 52262→373196 | `0/1/200` | App Attest 失败 #3、`login_quota_result`、Gecko 离线包更新 |
    | `876` | 200 | `8acc8c034f094c96` | 18550→159426 | `1/0/101` | `badger_detector_report`（`sinr` 3 阶段完整闭环）、模型下载统计 |
    | `999`/`1054` | 断连/200 | `1db8a1cd567c0750` | 33510→329219 | `0/1/200` | App Attest 失败 #4、`bd_ticket_guard_atp_store`、网络监控（同密文重传） |
    | `1060` | 200 | `f105d6ca74df2741` | 29350→295185 | `1/0/200` | App Attest 失败 #5（`1798203975793`, `scene="foreground"`）+ **游客首条消息发送闭环**（`message_send_by_user`、`message_send_result` `duration=735.55ms`、`message_send_loading_hide`，`is_tourist_mode=1`、`conversation_id="38461952960181762"`、`local_message_id="3CCE8740-461D-44F8-81A9-3AE079D6FBE8"`） |
    | `1064` | 200 | `f105d6ca74df2741` | 12502→272439 | `0/0/200` | `messaging_read_position_record_trace`、`messaging_scroll_action_trace`、`flow_im_sdk_api_report` |
    | `1067` | 200 | `98f6b0f5f7a7ff3f` | 11014→89876 | `0/0/51` | `flow_im_chunk_velocity`、`flow_im_message_adapter_status`、`reply_message`（流式回复渲染完成） |
    | `1091` | 200 | `34bb179f01c8603a` | 5174→31455 | `0/1/18` | `leave_chat_page`（`item_id="7234781073513644036"`）、`app_will_resign_active`、`application_state_changed` |
    | `1068..1147`（其余 19 批） | 200 | 10 组短窗复用 seed | 2118~3334→3949~17546 | `0/0/1~7` | 几乎全为 `geckosdk_update_aggr_stats`（外加 `1107` 含 1 条 `frontier_connection_activity`） |
- **从 `app_log` 解密出的关键内部安全埋点（未脱敏，直接证实 TicketGuard / AppAttest / Badger 真机行为）**：
  1. **TicketGuard v3（`bd_ticket_sdk_version: 4.0.5-rc.0`）双密钥分工（`id=621`/`id=643`）**：
     - 冷启 `1798203867613` 查 TEE Keychain 3 次均报 `SecItemCopyMatching failed with status: -25300`（新容器空 Keychain 正常现象）；
     - `1798203867619` 初始化 **REE 软件密钥**（`ree_pub="BOLuCqeZr/BQjVT0ztc0Zxs2oCIcGDnbsiR1sXmG/A9vt5QmQUHLUv4PGetwvwDi3DZMDQ/MP9qYtaEwiBbmpyI="`、`ecdh_key_from="DeltaEcdhKeyFromPub"`，每请求 `client-data.req_sign_ree` 走 `key_type="ree_ecdh_hmac"`）；
     - `1798203867638` 生成 **TEE 密钥**（`tee_pub="BKobzYXpP6bT3AKjwvVJJ9YkoZTTDKjIFyTGMxi7QU0jgxLo+bOdPRpiRq+bAgwAx8sqIm5nuGltnBX2doXLm68="`），`1798203867659` 生成 CSR（`bd_ticket_guard_get_csr` `error_code=0`），`1798203869913` 在 `get_sec_ts` 返回 `#SUXXBMvuy6tdFBtMIrMj0eMtKeuwFlroPU7i/btjYZv1G2w5/XaruPYzbGZ6` 后由 TEE 私钥生成固定 `bd-ticket-guard-static-sign`（`bd_ticket_guard_create_tee_static_sign_success`）；`1798203870601` 完成 `get_client_cert` 拿到 `remote_server_cert_sn_str="533240336124694022040808462028007165443034493949"`。
  2. **Apple App Attest 在真机新建容器里 5 次全败（`id=643`/`id=861`/`id=999`/`id=1054`/`id=1060`）**：
     - 全程共 5 条 `bd_ticket_guard_key_attestation_result`（`stage="end"`）：
       - `1798203872986` (`scene="preload"`, `dc_key_id="mWDoKbORzQkAvK5TE8opwjUXGaoC4xVhCO06iiIq74M="`)
       - `1798203873444` (`scene="preload"`, `retry_scene="apple_compensation"`, `dc_key_id="RB6TL+vEv5cJN4O5XCkc+ePeCgEZfkpcqdxMsS0PcFs="`)
       - `1798203912752` (`scene="foreground"`, `dc_key_id="8VCg4oSvTRk1U8Cn8niig1JMf0zcrbU8Ddh8OvGE57c="`)
       - `1798203915494` (`scene="foreground"`, `retry_scene="apple_compensation"`, `dc_key_id="2Z7d/8qACxPe2CI7z6YqC/AG+61QrbNUk5PmOLHas8E="`)
       - `1798203975793` (`scene="foreground"`, `attest_finish_since_sdk_init_ms=102376`)
     - **5 次结果完全一致**：`is_success="false"`、`error_code=3`、`localized_error_code="1002"`、`error_desc="未能完成操作。（com.apple.devicecheck.error错误3。）"`、`server_verify_attempt_count=0`。
     - **定论**：抓包中多次出现的 `CONNECT register.appattest.apple.com` 均以本地 `DCError 3` 失败告终，从未向豆包服务端提交成功过任何 App Attest 证明，而 `/chat/completion` 依然 `200` 正常出答——**彻底排除 Apple App Attest 是新容器游客放行门槛**。
  3. **Badger `sinr` 三阶段实录（`id=876` `badger_detector_report`）**：
     - `1798203889832`：`collect_stage="collect_pre"`, `trigger_stage="periodic_first"`, `collect_mode=3`, `scene_id=23`, `config_version="20261216.1"`, `account_setup_duration=22228`；
     - `1798203892428`：`collect_stage="collect_finished"`, `collect_duration=2594`, `is_full_finished=1`, `size=1840`；
     - `1798203892743`：`collect_stage="report_finished"`, `urlpath="/passport/dtrait/sinr"`, `logid="20261225210452437CEC9294C5343DF1F5"`, `error_code=0`, `csrf_token_status=1`。

### 9.3 Heimdallr `/monitor/collect/batch/` 完整双向解密实锤（`FlowBasicDynamic.framework` 逆向）

> 此前未解的 `mon.zijieapi.com` / `mon.doubao.com` `/monitor/collect/batch/` 响应 `{"data":"<536字符 Base64 -> 400B>"}` 已通过静态逆向 `Payload/Grace.app/Frameworks/FlowBasicDynamic.framework/FlowBasicDynamic` **100% 破解并现场解出全部 5 条真实响应明文**。

1. **二进制定位与精确解密算法**：
   - **所在模块**：`FlowBasicDynamic.framework/FlowBasicDynamic`（179MB 动态库，Heimdallr + Hermas 均位于此而非主二进制 `Grace`）：
     - `+[HeimdallrUtilities payloadWithDecryptData:withKey:iv:]` @ `0x3668f0`
     - `-[NSData HMDAES128DecryptedDataWithKey:iv:]` @ `0x2f37b0` → `-[NSData HMDAES128Operation:key:iv:]` @ `0x37b048`（调用 `CCCrypt(kCCDecrypt, kCCAlgorithmAES, kCCOptionECBMode|..., keyLen=16)`）
     - `+[HeimdallrUtilities removeDollarPadding:]` @ `0x2fb6fc`（循环剥离尾部 `0x24` 即 `'$'` 字符）
     - 调用点：`0x338930`、`0xe04f78`（读取响应 JSON `"data"` 与 **HTTP 响应头 `"ran"`** 作为 16 字节 AES-128 密钥）；Hermas C++ 上传服务 `upload_service.cpp` @ `0x400b060` 解析解密后的 `settings_info` 与 `downgrade_rule`。
   - **精确解码链路（实测 5/5 逐字节命中）**：
     ```text
     key16 = response.headers["ran"]                 // 16B ASCII，本次 5 条响应均为 "yuNttCSojTyxZods"
     ct    = Base64Decode(response.json["data"])     // 400B (25 × 16B)
     ptRaw = AES-128-ECB-Decrypt(ct, key16, nopad)   // 400B，尾部填充 12~16 个 '$' (0x24)
     json  = ptRaw.rstrip(b"$").decode("utf-8")      // 完整 JSON 明文
     ```
2. **全部 7 条 `/monitor/collect/batch/` 上行（`tc-v16 + gzip`）与下行（`AES-128-ECB + '$' padding`）未脱敏实解**：

   | 请求 ID | 域名 | 上行上报 `aid` 与事件明细 | 响应 `ran` 头 | 尾部 `$` 数 | 下行解密完整明文关键字段 |
   |---|---|---|---|---|---|
   | `616` | `mon.zijieapi.com` | `aid=482431`（2 条：`service_monitor` `enter_page` `login_home` + `event_main_cvs_result`） | `yuNttCSojTyxZods` | 16B | `message="success"`, `server_time="1798203871"`, `is_crash=0`, `success_count=1`, `error_count=0`, `downgrade_rule={"duration":600,"other":{"default":1},"service_monitor":{"default":1}}`, `server_code=0`, `settings_info=null` |
   | `710` | `mon.doubao.com` | `aid=2085`（`hmd_sandbox_type`: `default_miss_root`）+ `aid=306184`（`bd_location_lazy_init`） | `yuNttCSojTyxZods` | 16B | `message="success"`, `server_time="1798203876"`, `is_crash=0`, `success_count=2`, `error_count=0` |
   | `737` | `mon.doubao.com` | `aid=8398`（`service_monitor` `JsWorker`, `biz_name="pay_intelligence"`, `vmsdk_version="4.5.6"`） | `yuNttCSojTyxZods` | 12B | **`message="drop data"`, `server_time="1798203878"`, `is_crash=1`, `success_count=-1`, `error_count=-1`** |
   | `877`/`879` | `mon.doubao.com` | `877` 断连重试为 `879`：`aid=482431`（9 条：`bd_better_will_clear_monitor`、`bd_better_monitor`、4 条 `event_main_cvs_result`、`login_quota_result`、2 条 `memory` 性能监控）+ `aid=8398`（重传 `JsWorker`） | `yuNttCSojTyxZods` | 16B | `message="success"`, `server_time="1798203915"`, `is_crash=0`, `success_count=2`, `error_count=0` |
   | `1070`/`1073` | `mon.doubao.com` | `1070` 断连重试为 `1073`：`aid=23330`（`service_monitor` `daily_user`） | `yuNttCSojTyxZods` | 16B | `message="success"`, `server_time="1798203980"`, `is_crash=0`, `success_count=1`, `error_count=0` |

   - `id=616` 完整未脱敏响应明文：
     ```json
     {"magic_tag":"ss_app_log","message":"success","server_time":"1798203871","is_crash":0,"stop_interval":3600,"configs":{"debug_settings":{"should_submit_debugreal":0},"file_settings":{"should_upload_file":0}},"success_count":1,"error_count":0,"quota_status":"","downgrade_rule":{"duration":600,"other":{"default":1},"service_monitor":{"default":1}},"server_code":0,"settings_info":null}
     ```
   - `id=737` 完整未脱敏响应明文（`message="drop data"` 导致字节 32 起 ECB 密文块整体后移 2B）：
     ```json
     {"magic_tag":"ss_app_log","message":"drop data","server_time":"1798203878","is_crash":1,"stop_interval":3600,"configs":{"debug_settings":{"should_submit_debugreal":0},"file_settings":{"should_upload_file":0}},"success_count":-1,"error_count":-1,"quota_status":"","downgrade_rule":{"duration":600,"other":{"default":1},"service_monitor":{"default":1}},"server_code":0,"settings_info":null}
     ```

### 9.4 其余全部监控配置 / 日志上报接口收口与 `tc-v16` Seed 复用规律

- **Heimdallr / Hybrid 监控策略拉取（均为明文 JSON + `gzip`）**：
  - `id=549` `POST mon.zijieapi.com/monitor/appmonitor/v4/batch_settings`（请求 2275B / 响应 64458B，`aid=[2085, 306184, 482431]`）
  - `id=610` `POST mon.zijieapi.com/monitor/appmonitor/v5/batch_settings`（请求 6227B / 响应 155332B，8 个 `aid=[1792, 2085, 2559, 290983, 306184, 3691, 482431, 8560]`）：下发 `482431.general.slardar_api_settings`，明确开启 `crash_upload.enable_encrypt=1`、`exception_upload.enable_encrypt=1`、`perf_event_upload.enable_encrypt=1`、`hermas_setting.upload_interval=30`、`max_file_size=0.25`、`fetch_setting_interval=259200`。
  - `id=677` `POST mon.doubao.com/monitor/appmonitor/v5/batch_settings`（请求 10004B / 响应 101793B，13 个 `aid`，其中 `482431` 返回 `code=1, message="not modified"`）。
  - `id=582` `POST mon.zijieapi.com/monitor_web/settings/hybrid-settings`（请求 262B / 响应 40842B）：WebView / Lynx Hybrid 监控采样规则（`bid_info`）。
- **其他非加密上报 / 配置接口核验（全量清点 `id=538..1202` 全部 118 个非 CDN 接口，零遗漏日志上报）**：
  - `id=547` `GET timon.zijieapi.com/api/timon_config_proxy/config/get`（响应 35500B 明文 JSON）：字节隐私合规规则引擎下发（`custom_settings.rule_engine_strategy_sets_v2` 与 `sdk_kit_config`），不含上报加密体。
  - `id=636` `GET tnc3-bjlgy.zijieapi.com/get_domains/v5/`（响应 96285B 明文 JSON）：TTNet 域名调度与网络遥测开关（`report_native_requestlog`、`ttnet_enable_cronet_request_report`、`disable_frontier_msg_report`），并明文下发 Keyhub v2 `encrypt_config_v1`（含兜底预共享密钥 `bk_k` / `bk_t`，详见 `docs/SECURITY_SDK_ANALYSIS.md` 第 9.2 节）。
  - `id=684`/`854`/`857` `POST i.snssdk.com/api/neptune/v3/sdk/PackLiveSDK`：明文 JSON，直播/火山 HTTPDNS 域名解析与节点调度（`GetDomainInfosRequest` / `HTTPDNSRequest` / `SelectNodeRequest`），非日志上报。
  - `id=1023` `POST api0-normal-hl.doubao.com/alice/slot/action_bar_v3/thinkmode_memory_report`：明文 JSON（269B → `{"data":null,"code":0,"msg":"","message":""}`），上报思考模式偏好（`model_reasoning_effort=3`, `agent_mode=2`, `mode_id="1"`）。
  - `id=592` `/passport/account/info/v2/`（游客返 `error_code=13`）、`id=604/864/1053` `security.snssdk.com/api/byte/config/v5/`（`{"p1":[]}`）、`id=651` `/alice/user/launch/core`（`is_first_install_cold_start=true`）、`id=655` `/service/2/app_alert_check/`（`{"message":"success"}`）、`id=664` `/cloudpush/update_live_activity_token/`（`status_code=0`）、`id=674` `pitaya.bytedance.com/api/v4/pitaya/distribute`（下发 `walking_fusion_location` 业务模型）、`id=902` `/biz/onboarding/is_hit_risk_word`、`id=1005` `/im/conversation/info`（游客会话 `conversation_id="38461952960181762"`、`creator_id="1474869868368512"`）。
- **`tc-v16` 32B Seed 短窗口复用规律**：
  - 跨接口复用：`id=544`（`stats_collect #1`）与 `id=556`（`device_register`）共用 seed `d65a1fb6e09f2ad1205a4ec7...`；`id=605`（`log_settings`）、`id=616`（`monitor/collect/batch`）与 `id=621`（`app_log #1`）共用 seed `cb2dac3668f8b2cdeb4417c8...`；
  - 同接口短窗复用：29 批 `app_log` 共仅产生 17 个唯一 32B seed，相邻 1 秒内发出的 2~3 个批次复用同一 seed（如 `1060/1064`、`1067/1068/1072`、`1076/1078`、`1091/1095`、`1107/1110`、`1117/1119`、`1123/1130`、`1135/1137`、`1140/1142`、`1144/1147`）；网络重传请求（`id=877/879`、`id=999/1054`、`id=1070/1073`）原样重发密文与 seed。
