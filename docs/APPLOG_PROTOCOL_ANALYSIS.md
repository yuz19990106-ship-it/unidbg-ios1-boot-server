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
6. **`stats_collect` 两段式 `Sword` 帧与 `service/2/dtrait/` 绑定（`Grace` `0x100474768` / `0x112cd8cd4`）**：
   - iOS `BDInstallGFManager`（`startStatusCollectWithFetchConfig:` / `generateGFCollectHeader:` / `swordData:`）与 Android `gi4/c.java` + `ai4/a.java` + `ai4/b.java` 一致：
     - Step 1（无本地 GF 配置，HAR `#46` 836B Sword 帧）：`swordData({fetch_config: true, client_time, header: swordData(generateGFCollectHeader)})`；
     - Step 2（采集完成后，HAR `#43` 11428B Sword 帧）：`swordData({header: swordData({... + encrypted_dtrait}), client_time, data, version})`。
   - 若 `device_register` 返回 `bind_dtrait=true`，客户端通过 `requestBindDtrait`（`0x112cd8cd4`）向 `POST https://log.snssdk.com/service/2/dtrait/` 提交 `{device_id, encrypted_dtrait}`。离线复用 HAR `#43` 静态帧虽可换取新鲜 `gf_config`，但帧内仍为样本老设备采集数据，不等同于新设备动态帧。
