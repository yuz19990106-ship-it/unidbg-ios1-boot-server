# 豆包 iOS 16.3.0 新容器冷启动到对话接口完整环境检测分析

> 采集时间：`2026-12-25 21:04:17 ~ 21:06:55`（Reqable 全量明文抓包） & `2026-12-29 09:35 ~ 09:48`（Frida 17 本地系统探测实测）
> 采集设备：`10.10.10.2`（`iPhone 11` / `iPhone12,1` / iOS `16.1.1` build `20B101` / UDID `00008030-0004393A363B802E` / Dopamine-RootHide）
> 目标应用：`com.bot.doubao`（`Grace.app` `16.3.0` build `16030045`），全新空白 Crane 容器 `guest_reqable_20261225_2104`（`3B2E9ACB-56C6-4B65-A5FA-D827B44402AD`）
> 身份与进程：单进程 `flow_process_id=45427` 全程无重启；新注册 `device_id=2319294798814256`，`install_id=2319294798818352`；首次游客 `POST /chat/completion`（`id=1022`）返回 `HTTP 200` 并正常流式出字。
> 原始来源：设备 `/var/mobile/Containers/Data/Application/9157D730-EABD-425E-9584-354C2A05C55A/Library/Application Support/box/data.mdb`（按记录 `uid`/`id` 严格去重后 `id=538..1022` 共 **485** 条唯一请求）。

---

## 1. 结论速览（冷启动 → `/chat/completion` 发出前）

- **核心环境检测 / 硬件证明 / 加密握手**：**16 个接口，共 29 次**（对话发出后 `+0.39s` 与 `+6.21s` 另有 2 次断连重发：`keyhub/handshake` #4 与 `security.snssdk.com/api/byte/config/v5/` #4）。
- **配套遥测与日志监控**：**4 个接口，共 11 次**（对话期间及之后 `app_log` 与 `mon.doubao.com` 持续上报）。
- **合计**：到首次 `/chat/completion`（`T+100.74s`）发出前，共 **20 个接口、40 次**环境与监控相关网络调用。
- **隐私同意前零网络上报**：新建空白容器在未点击「欢迎使用 豆包 → 同意」之前，MetaSec / Badger / TicketGuard / App Attest 均为 **0 次**，但进程启动早期已执行本地系统特征探测（详见第 4 节）。

### 1.1 按接口汇总表（`id=538..1022`，严格去重）

| 分类 | 方法 | 接口 | 冷启动30s内 | 到对话前总计 | 触发时点与状态 | 作用说明 |
|---|---|---|---:|---:|---|---|
| 设备注册与激活 | `POST` | `api-normal.doubao.com/service/2/device_register/` | 1 | **1** | `T+0.14s`(200) | 上报硬件/系统特征，下发 `device_id`、`install_id`、`dtrait_pk1`/`pk2`、`klink_egdi` |
| 设备注册与激活 | `POST` | `api-normal.doubao.com/service/2/app_alert_check/` | 1 | **1** | `T+5.67s`(200) | 设备激活状态校验 |
| Badger / Dtrait 环境特征 | `POST` | `log.snssdk.com/service/3/device_sdk/stats_collect/` | 2 | **2** | `T+0.00s`(200), `T+13.18s`(200) | 第 1 次拉取 GF 采集配置（918B→694B）；第 2 次上报 4 采集器与设备特征（1958B→693B） |
| Badger / Dtrait 环境特征 | `POST` | `log.snssdk.com/service/2/dtrait/` | 1 | **1** | `T+3.21s`(200) | 上报 `encrypted_dtrait`（`a0_...` 30B 加密设备指纹，405B→21B） |
| Badger / Dtrait 环境特征 | `POST` | `api0-normal-hl.doubao.com/passport/dtrait/sinr/` | 1 | **1** | `T+24.78s`(200) | 上报 Badger 完整环境特征信封（`badger_payload_data`，2032B→69B） |
| MetaSec(MSSDK) 体检与令牌 | `POST` | `mssdk.bytedance.com/sdi/get_token` | 2 | **2** | `T+4.91s`(200), `T+5.45s`(200) | MetaSec 采集换取 token（各 1076B→76B），回包解密落盘 `Library/.iphonems/mssdk/ml/` |
| MetaSec(MSSDK) 体检与令牌 | `POST` | `mssdk.doubao.com/ri/report` | 1 | **1** | `T+7.36s`(200) | MetaSec 全量设备/环境/传感器/系统信息深度采集上报（5330B→56B） |
| TicketGuard v3 + App Attest | `POST` | `api-normal.doubao.com/passport/ticket_guard/get_client_cert/` | 1 | **1** | `T+1.10s`(200) | 提交 502B CSR 换取 TicketGuard 客户端/服务端证书（1543B） |
| TicketGuard v3 + App Attest | `CONNECT` | `register.appattest.apple.com/` | 2 | **6** | `T+1.57s`(200), `T+3.77s`(200), `T+43.58s`(200), `T+46.04s`(200), `T+97.82s`(200), `T+100.77s`(200) | Apple App Attest 硬件完整性证明连接（TLS 透传） |
| TicketGuard v3 + App Attest | `POST` | `api-normal.doubao.com/passport/user_info/get_sec_ts/` | 1 | **1** | `T+1.89s`(200) | 获取 `bd-ticket-guard-sec-ts` 与 `static-sign` |
| 策略配置 / 规则同步 | `GET` | `timon.zijieapi.com/api/timon_config_proxy/config/get` | 1 | **1** | `T+1.67s`(200) | Timon 策略配置拉取（6002B） |
| 策略配置 / 规则同步 | `POST` | `security.snssdk.com/api/byte/config/v5/` | 1 | **3** | `T+3.13s`(200), `T+42.55s`(200), `T+96.95s`(None) | 规则配置同步（请求 `{"p1":[]}` → 响应 `{"data":{"p1":[]},"message":"success"}`） |
| 策略配置 / 规则同步 | `POST` | `pitaya.bytedance.com/api/v4/pitaya/distribute` | 1 | **1** | `T+6.59s`(200) | 端侧策略分发（随后拉取引擎 bridge/handler 与 `mobile.bytenn` 模型包） |
| 策略配置 / 规则同步 | `POST` | `api0-normal-hl.doubao.com/biz/onboarding/is_hit_risk_word` | 0 | **1** | `T+61.61s`(200) | 新手引导期词表检查（1908B→711B） |
| 信道协商与位置环境 | `POST` | `keyhub.zijieapi.com/handshake` | 0 | **3** | `T+42.95s`(200), `T+60.46s`(200), `T+100.74s`(None) | ECDH (`secp256r1`, cipher_suite 4097) 端到端加密握手，下发 `x-tt-e-t` ticket |
| 信道协商与位置环境 | `POST` | `api0-normal-hl.doubao.com/location/info/` | 1 | **3** | `T+8.90s`(200), `T+42.59s`(200), `T+97.02s`(200) | 位置与网络环境上报（810~820B→211B） |
| 遥测与日志监控 | `POST` | `log.doubao.com/service/2/log_settings/` | 1 | **1** | `T+3.17s`(200) | AppLog 采集配置 |
| 遥测与日志监控 | `POST` | `log.doubao.com/service/2/app_log/` | 2 | **5** | `T+4.03s`(200), `T+5.37s`(200), `T+42.52s`(200), `T+44.10s`(200), `T+96.95s`(None) | 启动与行为日志批量上报 |
| 遥测与日志监控 | `POST` | `mon.zijieapi.com/monitor/collect/batch/` | 1 | **1** | `T+3.72s`(200) | Slardar / APM 监控批量上报（zijieapi 域） |
| 遥测与日志监控 | `POST` | `mon.doubao.com/monitor/collect/batch/` | 2 | **4** | `T+8.90s`(200), `T+10.46s`(200), `T+45.86s`(None), `T+46.31s`(200) | Slardar / APM 监控批量上报（doubao 域） |

---

## 2. 四阶段状态机演进（按 `x-medusa` 长度与加密头变化）

| 阶段 | 时间窗 | `x-medusa` 长度 | `bd-ticket-guard` | 端到端加密 (`x-tt-e-*`) | 触发的关键环境检测链 |
|---|---|---|---|---|---|
| **阶段 0：隐私同意前** | 同意弹窗停留期 | 无网络请求 | 无 | 无 | 本地 `NSFileManager` 测 `_TrollStore`(×2)、`sysctl 1.14.1.<pid>`(×6)、`sysctlbyname`(×30)、`SecItemCopyMatching`(×18)、`canOpenURL:`(×6) |
| **阶段 1：冷启未注册期** | `T+0.00s ~ T+2.10s` | `596 chars` (`445B`) | v3 基础头（拿证书前无 `sec-ts`/`static-sign`） | 无 | `stats_collect #1` → `device_register` → `ticket_guard/get_client_cert` → `appattest #1` → `timon/config/get` → `get_sec_ts` |
| **阶段 2：注册与 MetaSec 激活期** | `T+3.13s ~ T+5.67s` | `616 chars` (`461B`)；MSSDK 端点 `852 chars` | v3 完整头（带 `sec-ts` + `static-sign`） | 无 | `security.snssdk.com #1` → `log_settings` → `/service/2/dtrait/` → `mon.zijieapi.com` → `appattest #2` → `app_log #1/#2` → `mssdk/sdi/get_token` ×2（落盘 `.iphonems`）→ `app_alert_check` |
| **阶段 3：MetaSec 稳态深度体检期** | `T+6.59s ~ T+24.78s` | `660 chars` (`493B`)；`/ri/report` 为 `892 chars` | v3 完整头 | 无 | `pitaya/distribute` → `mssdk/ri/report` (5330B) → `location/info #1` → `mon.doubao.com` ×2 → `stats_collect #2` (1958B) → `passport/dtrait/sinr/` (2032B) |
| **阶段 4：进入对话 & E2E 握手期** | `T+42.52s ~ T+100.74s` | `660 chars` (`493B`) | v3 全链路携带（含 `/chat/completion`） | `keyhub/handshake` 后开启 `x-tt-e-b/p/t` | `security.snssdk.com` #2/#3、`location/info` #2/#3、`appattest` #3/#4/#5/#6、`keyhub/handshake` #1/#2/#3、`is_hit_risk_word` #1 → **`POST /chat/completion` (`HTTP 200`)** |

---

## 3. 逐条完整时间线与原始请求/响应元数据

> 以下列出从冷启动首包（`id=544`, `2026-12-25 21:04:27.653`）到首次对话（`id=1022`, `21:06:08.394`）及紧随其后的 2 条补发记录（`id=1025`, `id=1053`），所有 URL、Query、签名头、TicketGuard 头、Cookie 与响应头均**原样保留**。

### 3.1 时间线总表

| # | `id` | 时间 | 相对时点 | Method | 状态 | Req / Res (B) | `x-medusa` | `btg` | `e2e` | Host + Path |
|---:|---:|---|---:|---|---|---|---:|---:|---:|---|
| 1 | `544` | `21:04:27.653` | `+0.00s` | `POST` | `200` | `918` / `694` | 596 | 1 | 0 | `log.snssdk.com/service/3/device_sdk/stats_collect/` |
| 2 | `556` | `21:04:27.789` | `+0.14s` | `POST` | `200` | `886` / `1169` | 596 | 1 | 0 | `api-normal.doubao.com/service/2/device_register/` |
| 3 | `574` | `21:04:28.758` | `+1.10s` | `POST` | `200` | `502` / `1543` | 596 | 1 | 0 | `api-normal.doubao.com/passport/ticket_guard/get_client_cert/` |
| 4 | `578` | `21:04:29.223` | `+1.57s` | `CONNECT` | `200` | `0` / `0` | 0 | 0 | 0 | `register.appattest.apple.com/` |
| 5 | `547` | `21:04:29.320` | `+1.67s` | `GET` | `200` | `0` / `6002` | 0 | 0 | 0 | `timon.zijieapi.com/api/timon_config_proxy/config/get` |
| 6 | `589` | `21:04:29.544` | `+1.89s` | `POST` | `200` | `0` / `33` | 596 | 0 | 0 | `api-normal.doubao.com/passport/user_info/get_sec_ts/` |
| 7 | `604` | `21:04:30.787` | `+3.13s` | `POST` | `200` | `9` / `38` | 616 | 1 | 0 | `security.snssdk.com/api/byte/config/v5/` |
| 8 | `605` | `21:04:30.826` | `+3.17s` | `POST` | `200` | `1126` / `526` | 616 | 1 | 0 | `log.doubao.com/service/2/log_settings/` |
| 9 | `609` | `21:04:30.863` | `+3.21s` | `POST` | `200` | `405` / `21` | 616 | 1 | 0 | `log.snssdk.com/service/2/dtrait/` |
| 10 | `616` | `21:04:31.369` | `+3.72s` | `POST` | `200` | `1494` / `478` | 616 | 1 | 0 | `mon.zijieapi.com/monitor/collect/batch/` |
| 11 | `615` | `21:04:31.418` | `+3.77s` | `CONNECT` | `200` | `0` / `0` | 0 | 0 | 0 | `register.appattest.apple.com/` |
| 12 | `621` | `21:04:31.683` | `+4.03s` | `POST` | `200` | `13222` / `144` | 616 | 1 | 0 | `log.doubao.com/service/2/app_log/` |
| 13 | `635` | `21:04:32.564` | `+4.91s` | `POST` | `200` | `1076` / `76` | 852 | 1 | 0 | `mssdk.bytedance.com/sdi/get_token` |
| 14 | `643` | `21:04:33.027` | `+5.37s` | `POST` | `200` | `14214` / `144` | 616 | 1 | 0 | `log.doubao.com/service/2/app_log/` |
| 15 | `646` | `21:04:33.098` | `+5.45s` | `POST` | `200` | `1076` / `76` | 852 | 1 | 0 | `mssdk.bytedance.com/sdi/get_token` |
| 16 | `655` | `21:04:33.327` | `+5.67s` | `POST` | `200` | `0` / `21` | 616 | 1 | 0 | `api-normal.doubao.com/service/2/app_alert_check/` |
| 17 | `674` | `21:04:34.247` | `+6.59s` | `POST` | `200` | `681` / `785` | 660 | 1 | 0 | `pitaya.bytedance.com/api/v4/pitaya/distribute` |
| 18 | `687` | `21:04:35.015` | `+7.36s` | `POST` | `200` | `5330` / `56` | 892 | 1 | 0 | `mssdk.doubao.com/ri/report` |
| 19 | `709` | `21:04:36.553` | `+8.90s` | `POST` | `200` | `820` / `211` | 660 | 1 | 0 | `api0-normal-hl.doubao.com/location/info/` |
| 20 | `710` | `21:04:36.554` | `+8.90s` | `POST` | `200` | `1542` / `477` | 660 | 1 | 0 | `mon.doubao.com/monitor/collect/batch/` |
| 21 | `737` | `21:04:38.117` | `+10.46s` | `POST` | `200` | `1398` / `478` | 660 | 1 | 0 | `mon.doubao.com/monitor/collect/batch/` |
| 22 | `768` | `21:04:40.831` | `+13.18s` | `POST` | `200` | `1958` / `693` | 660 | 1 | 0 | `log.snssdk.com/service/3/device_sdk/stats_collect/` |
| 23 | `839` | `21:04:52.434` | `+24.78s` | `POST` | `200` | `2032` / `69` | 660 | 1 | 0 | `api0-normal-hl.doubao.com/passport/dtrait/sinr/` |
| 24 | `861` | `21:05:10.176` | `+42.52s` | `POST` | `200` | `52262` / `144` | 660 | 1 | 0 | `log.doubao.com/service/2/app_log/` |
| 25 | `864` | `21:05:10.201` | `+42.55s` | `POST` | `200` | `9` / `38` | 660 | 1 | 0 | `security.snssdk.com/api/byte/config/v5/` |
| 26 | `869` | `21:05:10.247` | `+42.59s` | `POST` | `200` | `810` / `211` | 660 | 1 | 0 | `api0-normal-hl.doubao.com/location/info/` |
| 27 | `872` | `21:05:10.602` | `+42.95s` | `POST` | `200` | `272` / `1042` | 0 | 0 | 0 | `keyhub.zijieapi.com/handshake` |
| 28 | `874` | `21:05:11.231` | `+43.58s` | `CONNECT` | `200` | `0` / `0` | 0 | 0 | 0 | `register.appattest.apple.com/` |
| 29 | `876` | `21:05:11.750` | `+44.10s` | `POST` | `200` | `18550` / `144` | 660 | 1 | 0 | `log.doubao.com/service/2/app_log/` |
| 30 | `877` | `21:05:13.510` | `+45.86s` | `POST` | `None` | `2230` / `0` | 660 | 1 | 0 | `mon.doubao.com/monitor/collect/batch/` |
| 31 | `878` | `21:05:13.693` | `+46.04s` | `CONNECT` | `200` | `0` / `0` | 0 | 0 | 0 | `register.appattest.apple.com/` |
| 32 | `879` | `21:05:13.962` | `+46.31s` | `POST` | `200` | `2230` / `478` | 660 | 1 | 0 | `mon.doubao.com/monitor/collect/batch/` |
| 33 | `884` | `21:05:28.111` | `+60.46s` | `POST` | `200` | `272` / `1048` | 0 | 0 | 0 | `keyhub.zijieapi.com/handshake` |
| 34 | `902` | `21:05:29.267` | `+61.61s` | `POST` | `200` | `1908` / `711` | 660 | 1 | 0 | `api0-normal-hl.doubao.com/biz/onboarding/is_hit_risk_word` |
| 35 | `1000` | `21:06:04.604` | `+96.95s` | `POST` | `None` | `9` / `0` | 660 | 1 | 0 | `security.snssdk.com/api/byte/config/v5/` |
| 36 | `999` | `21:06:04.607` | `+96.95s` | `POST` | `None` | `33510` / `0` | 660 | 1 | 0 | `log.doubao.com/service/2/app_log/` |
| 37 | `1004` | `21:06:04.673` | `+97.02s` | `POST` | `200` | `810` / `211` | 660 | 1 | 0 | `api0-normal-hl.doubao.com/location/info/` |
| 38 | `1012` | `21:06:05.476` | `+97.82s` | `CONNECT` | `200` | `0` / `0` | 0 | 0 | 0 | `register.appattest.apple.com/` |
| 39 | `1021` | `21:06:08.394` | `+100.74s` | `POST` | `None` | `272` / `0` | 0 | 0 | 0 | `keyhub.zijieapi.com/handshake` |
| 40 | `1022` | `21:06:08.394` | `+100.74s` | `POST` | `200` | `4730` / `9406` | 660 | 1 | 1 | `api0-normal-hl.doubao.com/chat/completion` **(对话接口)** |
| 41 | `1020` | `21:06:08.420` | `+100.77s` | `CONNECT` | `200` | `0` / `0` | 0 | 0 | 0 | `register.appattest.apple.com/` |
| 42 | `1025` | `21:06:08.780` | `+101.13s` | `POST` | `200` | `272` / `1042` | 0 | 0 | 0 | `keyhub.zijieapi.com/handshake` *(对话后补发)* |
| 43 | `1053` | `21:06:14.605` | `+106.95s` | `POST` | `200` | `9` / `38` | 660 | 1 | 0 | `security.snssdk.com/api/byte/config/v5/` *(对话后补发)* |

### 3.2 核心环境检测接口与 `/chat/completion` 原始详情

*(为避免日志接口冗余刷屏，此处逐条展开全部 29 次核心环境检测与握手请求 + 2 次补发 + `/chat/completion`，共 32 条原始明细；完整 485 条记录位于设备 Reqable `data.mdb`)*

#### #1 `id=544`  `POST https://log.snssdk.com/service/3/device_sdk/stats_collect/`

- **时间**：`2026-12-25 21:04:27.653`（`T+0.00s`） | **状态**：`200` | **包体**：req=`918 B`, res=`694 B` | **连接文件前缀**：`1798203867653620-312`
- **完整 URL**：
```text
https://log.snssdk.com/service/3/device_sdk/stats_collect/?webcast_appid=482431&system_language_detail=zh-CN&device_platform=iphone&flow_process_name=Grace&flow_process_id=45427&mcc_mnc=&version_code=16.3.0&app_version=16.3.0&screen_height=896.0&ttnet_heartbeat_interval=15&dora_status=0&sim_region=&app_language=zh&flow_git_commit_id=cbebe980312827637edb9246c93c7ac90f08136d&flow_build_job_id=1026699840&build_number=16030045&flow_build_branch=release/261214&doubao_device_brand=iPhone&webcast_sdk_version=3731&region=CN&ac=WIFI&device_type=iPhone12,1&doubao_device_type=iPhone12,1&webcast_language=zh&aid=482431&live_request_from_jsb=1&screen_width=414.0&ecom_sdk_version=45900&doubao_update_version_code=16030045&doubao_device_platform=iphone&channel=App%20Store&tz_name=Asia/Shanghai&cellularProvider=App%20Store&webcast_app_id=482431&is_dora_user=0&user_is_login=0&flow_app_variant=doubao&doubao_os_version=16.1.1&language=zh&device_brand=iPhone&carrier_region=&need_personal_recommend=1&carrier=&app_name=nova_ai&version_name=16.3.0&use-olympus-account=1&uid=&os_version=16.1.1&enterprise_mode=0&live_sdk_version=12010001&pkg_type=release_version&webcast_gps_access=2&gamecp_sdk_version=3730&openudid=&update_version_code=16030045&ttnet_timeout_millis=15000
```
- **请求头**：
```http
host: log.snssdk.com
content-length: 918
bd-ticket-guard-version: 3
passport-sdk-settings: device_transfer_s_0,device_transfer_ab_0
bd-ticket-guard-iteration-version: 3
bd-ticket-guard-client-data: eyJyZXFfY29udGVudCI6InRpY2tldCxwYXRoLHRpbWVzdGFtcCIsInJlcV9zaWduX3JlZSI6IjU4TkxKdE4yYmJrUnJIQ3NQVTd0UEZDeXZQT3Y3UmE4NUJlRjZpNHBRbU09IiwidGltZXN0YW1wIjoxNzk4MjAzODY3fQ==
sdk-version: 2
content-type: application/octet-stream;tt-data=a
user-agent: Grace 16.3.0 rv:16030045 (iPhone; iOS 16.1.1; zh_CN) Cronet
tt-request-time: 1798203867587
x-vc-bdturing-sdk-version: 4.0.2
passport-sdk-version: 5.19.0
bd-ticket-guard-ree-public-key: BOLuCqeZr/BQjVT0ztc0Zxs2oCIcGDnbsiR1sXmG/A9vt5QmQUHLUv4PGetwvwDi3DZMDQ/MP9qYtaEwiBbmpyI=
accept: application/json
x-tt-request-tag: t=0;n=1;s=0
x-ss-stub: FF4A6960BB81291E1CC7B855A4F7CF79
x-tt-trace-id: 00-ad4d838d01093c85cc0fadb14b175c7f-ad4d838d01093c85-01
accept-encoding: gzip, deflate
x-argus: 22kuaw==
x-gorgon: 8404004800000fa01aee1b714ddb0c76483d0d28f811d83b7359
x-helios: ILpEaDp7o4KzVbAAEDwYL6VkXyu6vnRYnADiRbTyECbpquLT
x-khronos: 1798203867
x-ladon: AAAAAA==
x-medusa: 3mkua/YiYaGSHCMo5NyAR/kE4j1OkgEC77sOx0/4aBGjHRlKURt9ABGH25/xd2l6QQoww6AUMeEMahcsYMJG4vsOjZuxKDUjhWc/eY6XspMa0F1XI8s4KCoUz1RkdQwGnKIoAlHOzLPd0Dj2twKn1sp3iZn7oVOoaVVrE6cPSYT815wbhDtXIZCn7V8PRQkcFmSa4GWr5qeVwC+3yWHKmroa7QfdYThGkxzccc8ngMd193Xz5HE7ZrJPiEf1XgBCiCEK+1KlLBHE++Rofl+O80YjvsrpvBoGJZ0T/gM7Ggpp+0RlQx2VtY2XD9dxwAMPOEzGo5LtH7I0F0yIrZlDLIWkoeB3XXtD6lFYk+vPNDDsKD5mTBSyvo03XtxT9MQdamKC+lddugR+Gh9r6887X4rCtbd8Rf/E8iJ35PYMLAFOXFP/0QWpDVbSWhHW9ah3BNT0PvDYF/Ud3T1F51ucXHIjTxCIqT3ecOo9uc1UQlATLFKnmaGZc9FryI5hkmXQ6sCKGFIl7T+6BkoO8EmDAPzN3Uf5FNxQAbGedk+lcUjELQ7IWNxK2OlyESVGCFmWG1uN//1X9//9V/dVXw==
x-neptune: -11|50:51:59
```
- **响应头**：
```http
server: Tengine
content-type: application/json; charset=utf-8
date: Fri, 25 Dec 2026 13:04:29 GMT
vary: Accept-Encoding
x-tt-logid: 20261225210429B49128D4D207B4B75189
tt-idc-switch: 10000@20261225013115
server-timing: inner; dur=11
x-tt-trace-host: 010cee85d791c1dcc3c099d2ae995df9c0026636e9859c86e6fde16a06d7e5a456c390669b6e21865bf7c4d9a96804840330826586f0a2718bcb0a2c8982efe8fc2cabe736f1ad3a9890c1ee444073d58d7e5e5d8d82f917b22f34caa6e7f66016a88924cc4cb01cb0c28ce8734a27558e
x-tt-trace-tag: id=03;cdn-cache=miss;type=dyn
x-tt-trace-id: 00-ad4d838d01093c85cc0fadb14b175c7f-ad4d838d01093c85-01
content-encoding: gzip
server-timing: cdn-cache;desc=MISS,edge;dur=0,origin;dur=49
via: dynamic7.cn6400[49,0]
timing-allow-origin: *
eagleid: 75959b9b17982038690156546e
```

#### #2 `id=556`  `POST https://api-normal.doubao.com/service/2/device_register/`

- **时间**：`2026-12-25 21:04:27.789`（`T+0.14s`） | **状态**：`200` | **包体**：req=`886 B`, res=`1169 B` | **连接文件前缀**：`1798203867789121-325`
- **完整 URL**：
```text
https://api-normal.doubao.com/service/2/device_register/?device_id=&is_activated=0&aid=482431&tt_data=a&pkg_type=release_version&doubao_device_type=iPhone12,1&channel=App%20Store&flow_build_branch=release/261214&device_type=iPhone12,1&flow_process_id=45427&use-olympus-account=1&aid=482431&ttnet_timeout_millis=15000&carrier_region=&flow_process_name=Grace&region=CN&dora_status=0&device_platform=iphone&mcc_mnc=&doubao_device_brand=iPhone&screen_width=414.0&app_version=16.3.0&update_version_code=16030045&version_name=16.3.0&flow_git_commit_id=cbebe980312827637edb9246c93c7ac90f08136d&ac=WIFI&version_code=16.3.0&carrier=&system_language_detail=zh-CN&cellularProvider=App%20Store&sim_region=&doubao_device_platform=iphone&os_version=16.1.1&flow_app_variant=doubao&doubao_os_version=16.1.1&app_name=nova_ai&enterprise_mode=0&flow_build_job_id=1026699840&tz_name=Asia/Shanghai&language=zh&ttnet_heartbeat_interval=15&app_language=zh&user_is_login=0&device_brand=iPhone&uid=&build_number=16030045&openudid=&is_dora_user=0&doubao_update_version_code=16030045&screen_height=896.0
```
- **请求头**：
```http
host: api-normal.doubao.com
content-length: 886
aid: 482431
bd-ticket-guard-version: 3
bd-ticket-guard-iteration-version: 3
bd-ticket-guard-client-data: eyJyZXFfY29udGVudCI6InRpY2tldCxwYXRoLHRpbWVzdGFtcCIsInJlcV9zaWduX3JlZSI6Ind1TTZYNG1XUmZ5TTJ5THNYZjlNV1VsQWtQdzVCZHJnNTZEWUliVTk4Vlk9IiwidGltZXN0YW1wIjoxNzk4MjAzODY3fQ==
sdk-version: 2
passport-sdk-settings: device_transfer_s_0,device_transfer_ab_0
content-type: application/octet-stream;tt-data=a
user-agent: Grace 16.3.0 rv:16030045 (iPhone; iOS 16.1.1; zh_CN) Cronet
tt-request-time: 1798203867600
x-vc-bdturing-sdk-version: 4.0.2
passport-sdk-version: 5.19.0
bd-ticket-guard-ree-public-key: BOLuCqeZr/BQjVT0ztc0Zxs2oCIcGDnbsiR1sXmG/A9vt5QmQUHLUv4PGetwvwDi3DZMDQ/MP9qYtaEwiBbmpyI=
accept: application/json
x-tt-request-tag: t=0;n=1;s=0
x-ss-stub: D4B312168B66317BB3B563FF5D5BA667
x-tt-trace-id: 00-ad4d838d010a404f4b863d6947475c7f-ad4d838d010a404f-01
accept-encoding: gzip, deflate
x-argus: 22kuaw==
x-gorgon: 8404c04c000014fd39f78edfacd6285919d4e1d562325a26a28f
x-helios: rqhyXHa9WNAh4zWBGMa/LXBNGemqQEifemMhSy5QLl76TEtU
x-khronos: 1798203867
x-ladon: AAAAAA==
x-medusa: 3mkua/YiYaGSHCMo5NyAR/kE4j0nRwEC4sgPhYpCAhGcFxnY02Br4V3yoAzFpR1OwVB2kHG2XzlQoEKW9SH7tlmjxoMC7Ju8AtPPw5tk7uz1obaFaFJYNIDAXFBkvM9rI+pRam7oSHo0lhjOOizegp6mcSatAq0lUhgECrWPcE6crnHtxQg5fA3lR4hEQD+7jP3uSdL4X5zvDTwST8V3qV56jz+rFZCHAd/jxL19/rbod8DMlVSf+/Kv+L7+Rl8+balmEr1bt4ipNJ/NvTVozM6JcjkNID/7v9tVWVPYNG57kx6BDcdz6dIwu260W+V9OrxT+XRrhJbZQan2ya1+SWEJRqvtt/qcuAwaPI3n0l7LvH0jVCbvsMFlCH98E3l5TvsZsc22X41fkurEjef9CAmz6t4LoFME0YglWujRaOtS8qz3mwK5m226r180FIeTtyFcAzbgdhW0Q1icMJNnC9B0be7GKD+5tMZvz56n7XH+y8m28oUMhtGRMZ5pkcO8CidtMqJLLLMy/GLF6NM+ZPbGWRKMwgXx56FevkIYlxrc7pn5b9NT1dEYkX6QA5Y6vXIl//nXU//511PFbw==
x-neptune: -11|50:51:59
```
- **响应头**：
```http
server: volc-dcdn
content-type: application/json
date: Fri, 25 Dec 2026 13:04:30 GMT
vary: Accept-Encoding
x-tt-logid: 202612252104293293E19238EFC7AA3EEE
set-cookie: odin_tt=c29ba727c62c26b7e370b910961805326e7bf9b0eae8bf0d691aa65f315422e1d2f7e450545acaa2095cb39b89c3cceffee6f8491942436c23fffadc2b38f774; Path=/; Domain=doubao.com; Max-Age=31536000; HttpOnly
set-cookie: odin_tt_v2=cc8c4224e842fb6dd8cf4b11538b2d2f445607134af7dc65c9366d6b286fb7c954a9fb062ab4784e3c890a9f1dc0c8a105537f19f3e62311ebade5dd16eeb5f24a7356989bdfb9d9d7de9d342cfa74065a085565f89e76eac7255c1508885c4723f164b479c68db90b6498e61e9092db; Path=/; Domain=doubao.com; Max-Age=31536000; HttpOnly
set-cookie: install_id=2319294798818352; Path=/; Domain=doubao.com; Max-Age=157680000
set-cookie: ttreq=1$367efd3143c7a7497f1c28b319da6e96bdb7f6e4; Path=/; Domain=doubao.com; Max-Age=63071999
tt-idc-switch: 10000@20261225013115
server-timing: inner; dur=213, cdn-cache;desc=MISS, origin;dur=1168, edge;dur=0
x-tt-trace-host: 010cee85d791c1dcc3c099d2ae995df9c058e3b066e0eb00447679e658940bd70d3b70baafb6236764cdd56bc5519b0b6b93837191e5484e8268007e51b88f7c2f7d99e29e6d63db6b8b1e1520510ed14be75ba6853a41ed3ee584eea48662cf9082c574991b16be43b2a77bfb5e54bc64
x-tt-trace-tag: id=5
x-tt-trace-id: 00-ad4d838d010a404f4b863d6947475c7f-ad4d838d010a404f-01
x-tt-timestamp: 1798203870.151
content-encoding: gzip
via: n63-244-134.zjhuzhou-mp01-cm.Creative
x-request-ip: 120.0.24.176
x-dsa-trace-id: 17982038696f2f73215bfafd4a7b3a2a6c5fd1d4f2
x-dsa-origin-status: 200
```

#### #3 `id=574`  `POST https://api-normal.doubao.com/passport/ticket_guard/get_client_cert/`

- **时间**：`2026-12-25 21:04:28.758`（`T+1.10s`） | **状态**：`200` | **包体**：req=`502 B`, res=`1543 B` | **连接文件前缀**：`1798203867789121-325`
- **完整 URL**：
```text
https://api-normal.doubao.com/passport/ticket_guard/get_client_cert/?is_dora_user=0&aid=482431&flow_build_job_id=1026699840&flow_process_name=Grace&ac=WIFI&app_name=nova_ai&doubao_update_version_code=16030045&os_version=16.1.1&update_version_code=16030045&app_version=16.3.0&version_name=16.3.0&screen_width=414.0&user_is_login=0&use_new_token_expire_rule=1&app_version_in_dbact_sdk=16.3.0.45&doubao_account_sdk_version=0.0.2&flow_build_branch=release/261214&device_id=&device_brand=iPhone&resolution=828*1792&os_type=5&app_language=zh&flow_app_variant=doubao&system_language_detail=zh-CN&passport_support_flow=flow_ban&tz_name=Asia/Shanghai&region=CN&dora_status=0&pkg_type=release_version&passport-sdk-version=5.19.0&ssmix=a&carrier=&mcc_mnc=&channel=App%20Store&flow_git_commit_id=cbebe980312827637edb9246c93c7ac90f08136d&openudid=&disable_dynamic_renewal=0&carrier_region=&is_from_ttaccountsdk=1&screen_height=896.0&doubao_device_type=iPhone12,1&version_code=16.3.0&doubao_device_brand=iPhone&uid=&cellularProvider=App%20Store&device_type=iPhone12,1&build_number=16030045&enterprise_mode=0&device_platform=iphone&use-olympus-account=1&terminal_type=4&language=zh&flow_process_id=45427&doubao_device_platform=iphone&sim_region=&multi_login=1&identity_token_client_request=1&doubao_os_version=16.1.1&pkg_type=release_version&screen_height=896.0&sim_region=&update_version_code=16030045&app_version=16.3.0&cellularProvider=App%20Store&device_type=iPhone12,1&carrier=&user_is_login=0&openudid=&uid=&doubao_os_version=16.1.1&version_name=16.3.0&flow_git_commit_id=cbebe980312827637edb9246c93c7ac90f08136d&flow_build_branch=release/261214&flow_process_name=Grace&app_language=zh&doubao_update_version_code=16030045&doubao_device_platform=iphone&version_code=16.3.0&aid=482431&tz_name=Asia/Shanghai&ttnet_timeout_millis=15000&is_dora_user=0&ttnet_heartbeat_interval=15&app_name=nova_ai&doubao_device_brand=iPhone&use-olympus-account=1&mcc_mnc=&flow_app_variant=doubao&os_version=16.1.1&ac=WIFI&language=zh&system_language_detail=zh-CN&enterprise_mode=0&device_platform=iphone&carrier_region=&flow_build_job_id=1026699840&device_brand=iPhone&doubao_device_type=iPhone12,1&screen_width=414.0&region=CN&channel=App%20Store&flow_process_id=45427&dora_status=0&build_number=16030045
```
- **请求头**：
```http
host: api-normal.doubao.com
content-length: 502
bd-ticket-guard-version: 3
bd-ticket-guard-client-cert: cHViLkJLb2J6WVhwUDZiVDNBS2p3dlZKSjlZa29aVFRES2pJRnlUR014aTdRVTBqZ3hMbytiT2RQUnBpUnErYkFnd0F4OHNxSW01bnVHbHRuQlgyZG9YTG02OD0=
bd-ticket-guard-iteration-version: 3
bd-ticket-guard-client-data: eyJyZXFfY29udGVudCI6InRpY2tldCxwYXRoLHRpbWVzdGFtcCIsInJlcV9zaWduX3JlZSI6IjVXVVFsekc0WXFqaGkwUk1HaXR6ZkFVSkZpTVp5cEt1cGR6ZmtsVFVMakE9IiwidGltZXN0YW1wIjoxNzk4MjAzODY3fQ==
sdk-version: 2
content-type: application/x-www-form-urlencoded
bd-ticket-guard-server-cert-sn: 5d6752dadce64a87b00967ca17289632b26ab3fd
user-agent: Grace 16.3.0 rv:16030045 (iPhone; iOS 16.1.1; zh_CN) Cronet
x-vc-bdturing-sdk-version: 4.0.2
tt-request-time: 1798203867669
passport-sdk-version: 5.19.0
bd-ticket-guard-ree-public-key: BOLuCqeZr/BQjVT0ztc0Zxs2oCIcGDnbsiR1sXmG/A9vt5QmQUHLUv4PGetwvwDi3DZMDQ/MP9qYtaEwiBbmpyI=
passport-sdk-sign: x-tt-token,sec_user_id
x-tt-request-tag: t=0;n=1;s=0
passport-sdk-settings: device_transfer_s_0,device_transfer_ab_0,x-tt-token,sec_user_id
x-ss-stub: 00529A558287C23387BFFAC71F10069C
x-tt-trace-id: 00-ad4d83ca0102ad116276c67287275c7f-ad4d83ca0102ad11-01
accept-encoding: gzip, deflate
x-argus: 22kuaw==
x-gorgon: 840480d5000094421408929dbe2bc31d9c9e602f87412a6bfd6e
x-helios: LMtpMUiu2zkoMWxEd1vxHe6KX3HCgCcaR7z0YQ6OdmFlwR2E
x-khronos: 1798203867
x-ladon: AAAAAA==
x-medusa: 3mkua/YiYaGSHCMo5NyAR/kE4j1yKQECwf0O5yj5WhEDGBnqDwZxdfrjV4koHHDmVTAi/9dkh3EbyPygMXQknTM7g8pDI2EpJMntdKf6pIM+syhIumv2HkvrpyOepjBfQP49Q4fVekS9Bsl6OKjwThIVA8liuG2gFLchY0SnUP8MtLz8uutQBk5Rs6pv75pAhsfrlT1SEM7xoq9DQ1mowYIvHQXFL/dDGLaYhCx1kBcha6WzwAofUwwi7tYlkkEbTDXaavfj/J+Zn57ujC1xI5Iffq6foHJqCyi8y6f1YEUxnvMRFJnbvVpYk7FmXugf2DLLqk2KjIMVC9U4e6ow9BVEl2NMT/PeRBtvKhTQyPCsN2MQxEtLit7k1fge67BFKhl0+UxPgQMyRaISFNDCv2pJykaDCYIZPSxn/cIW4EdVx0Hy709dg/pIygq76h2cMJVn+NWjfkm43R4TQRadczJsnrm4FX9ehhQsj3VtIx9vsAoeNtZXATajJEnDXDqZVk3R0xYdP6juXH+2FbfSxABfDCDgUrXgrrX/S6QacGLI1aMRXD19JAz7AO4NSoGXB+TA//i/Cf/4vwnoGQ==
x-neptune: -11|50:51:59
```
- **响应头**：
```http
server: volc-dcdn
content-type: application/json
content-length: 1543
date: Fri, 25 Dec 2026 13:04:30 GMT
content-encoding: gzip
bd-tt-error-code: 0
vary: Accept-Encoding,Origin
x-tt-logid: 20261225210429618D818E03F16EADB6F7
bd-ticket-guard-sign-res-static-sign: 1104
bd-ticket-guard-key-sign-result: 3
x-ms-token: Ui89IRshdST_r85MeYhxvjaxVr1w3OISXxGUz8ETIPI377cr4ab1eXBOGZ0SQ7pLrb9U1hZhguszLQinsnBe7ZXkcW08ao-AHBWWnxo=
bd-ticket-guard-sign-res-static-ts-sign: 1103
set-cookie: passport_csrf_token=4038ee9316338899fa9320dce4d259e4; Path=/; Domain=doubao.com; Max-Age=5184000; Secure; SameSite=None
set-cookie: passport_csrf_token_default=4038ee9316338899fa9320dce4d259e4; Path=/; Domain=doubao.com; Max-Age=5184000
set-cookie: reg-store-region=; Path=/; Domain=doubao.com; Max-Age=0; HttpOnly; Secure
tt-idc-switch: 10000@20261225013115
server-timing: inner; dur=78, cdn-cache;desc=MISS, origin;dur=976, edge;dur=0
x-tt-trace-host: 010cee85d791c1dcc3c099d2ae995df9c058e3b066e0eb00447679e658940bd70d3b70baafb6236764cdd56bc5519b0b6bc4ee8e33356c1c7d1a6bc056e39c55bd90de4e450938764fca2b7255d0032b491dbfaba73880d139e01b1d9a2011d0480aa4e72ef67e0128421217a970897f11
x-tt-trace-tag: id=5
x-tt-trace-id: 00-ad4d83ca0102ad116276c67287275c7f-ad4d83ca0102ad11-01
x-tt-timestamp: 1798203870.056
via: n63-244-134.zjhuzhou-mp01-cm.Creative
x-request-ip: 120.0.24.176
x-dsa-trace-id: 179820386911edc840aaee88dbea9005d682314527
x-dsa-origin-status: 200
```

#### #4 `id=578`  `CONNECT https://register.appattest.apple.com/`

- **时间**：`2026-12-25 21:04:29.223`（`T+1.57s`） | **状态**：`200` | **包体**：req=`0 B`, res=`0 B` | **连接文件前缀**：`1798203869223539-344`
- **完整 URL**：
```text
https://register.appattest.apple.com/
```
- **请求头**：
```http
Host: register.appattest.apple.com
Proxy-Connection: keep-alive
Connection: keep-alive
```

#### #5 `id=547`  `GET https://timon.zijieapi.com/api/timon_config_proxy/config/get`

- **时间**：`2026-12-25 21:04:29.320`（`T+1.67s`） | **状态**：`200` | **包体**：req=`0 B`, res=`6002 B` | **连接文件前缀**：`1798203867670957-316`
- **完整 URL**：
```text
https://timon.zijieapi.com/api/timon_config_proxy/config/get?app_id=482431&channel=App%20Store&client_version=16030045&did=0&platform=iphone&uid=0&os_version=16.1.1&device_type=iPhone12%2C1&device_brand=iPhone
```
- **请求头**：
```http
Host: timon.zijieapi.com
Connection: keep-alive
x-tt-request-tag: t=0;n=1;s=0
x-tt-trace-id: 00-ad4d838c010ab836b836f5c207f75c7f-ad4d838c010ab836-01
User-Agent: Mozilla/5.0 (iPhone; CPU iPhone OS 16_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Cronet Mobile/15E148 Safari/604.1
Accept-Encoding: gzip, deflate
X-Neptune: -11|50:51:59
```
- **响应头**：
```http
Server: volc-dcdn
Content-Type: application/json; charset=utf-8
Transfer-Encoding: chunked
Connection: keep-alive
Date: Fri, 25 Dec 2026 13:04:29 GMT
Vary: Accept-Encoding
X-Tt-Logid: 2026122521042948B084DF4D13ABD024FB
server-timing: inner; dur=9, cdn-cache;desc=MISS, origin;dur=51, edge;dur=0
x-tt-trace-host: 017a1c8f2fe8440b1d6a01e5133f249dbe4ec1ed7c5a3e1679b6d3f765677bac9fea08d9cea12bf1c67e47e6dfa6dd2fdf364aafc224318e8a05ad536ad129f2d2b4425672e738ff24fb029a970c5b8b1fe1afcc3f7d6753d120cec8d48e2a331d7b53b21e3f857cf16d7c19a53b42dd09
x-tt-trace-tag: id=5
x-tt-trace-id: 00-ad4d838c010ab836b836f5c207f75c7f-ad4d838c010ab836-01
Content-Encoding: gzip
via: n63-008-156.zjwenzhou-mp01-cm.Creative
x-request-ip: 120.0.24.176
x-dsa-trace-id: 1798203869fd7256dc3c2003f9daa7e06db710b6f0
X-Dsa-Origin-Status: 200
```

#### #6 `id=589`  `POST https://api-normal.doubao.com/passport/user_info/get_sec_ts/`

- **时间**：`2026-12-25 21:04:29.544`（`T+1.89s`） | **状态**：`200` | **包体**：req=`0 B`, res=`33 B` | **连接文件前缀**：`1798203867789121-325`
- **完整 URL**：
```text
https://api-normal.doubao.com/passport/user_info/get_sec_ts/?is_dora_user=0&aid=482431&flow_build_job_id=1026699840&flow_process_name=Grace&ac=WIFI&app_name=nova_ai&doubao_update_version_code=16030045&os_version=16.1.1&update_version_code=16030045&app_version=16.3.0&version_name=16.3.0&screen_width=414.0&user_is_login=0&app_version_in_dbact_sdk=16.3.0.45&doubao_account_sdk_version=0.0.2&flow_build_branch=release/261214&device_id=&device_brand=iPhone&resolution=828*1792&os_type=5&app_language=zh&flow_app_variant=doubao&system_language_detail=zh-CN&passport_support_flow=flow_ban&tz_name=Asia/Shanghai&region=CN&dora_status=0&pkg_type=release_version&passport-sdk-version=5.19.0&ssmix=a&carrier=&mcc_mnc=&channel=App%20Store&flow_git_commit_id=cbebe980312827637edb9246c93c7ac90f08136d&openudid=&disable_dynamic_renewal=0&carrier_region=&is_from_ttaccountsdk=1&screen_height=896.0&doubao_device_type=iPhone12,1&version_code=16.3.0&doubao_device_brand=iPhone&uid=&cellularProvider=App%20Store&device_type=iPhone12,1&build_number=16030045&enterprise_mode=0&device_platform=iphone&use-olympus-account=1&terminal_type=4&language=zh&flow_process_id=45427&doubao_device_platform=iphone&sim_region=&multi_login=1&identity_token_client_request=1&doubao_os_version=16.1.1&update_version_code=16030045&os_version=16.1.1&user_is_login=0&dora_status=0&screen_width=414.0&version_code=16.3.0&flow_build_job_id=1026699840&tz_name=Asia/Shanghai&app_name=nova_ai&flow_app_variant=doubao&build_number=16030045&pkg_type=release_version&system_language_detail=zh-CN&flow_process_name=Grace&doubao_os_version=16.1.1&channel=App%20Store&version_name=16.3.0&language=zh&flow_git_commit_id=cbebe980312827637edb9246c93c7ac90f08136d&openudid=&is_dora_user=0&carrier=&ttnet_heartbeat_interval=15&carrier_region=&enterprise_mode=0&device_type=iPhone12,1&ac=WIFI&mcc_mnc=&app_version=16.3.0&device_brand=iPhone&app_language=zh&sim_region=&doubao_device_type=iPhone12,1&aid=482431&doubao_update_version_code=16030045&uid=&ttnet_timeout_millis=15000&screen_height=896.0&region=CN&device_platform=iphone&flow_process_id=45427&flow_build_branch=release/261214&use-olympus-account=1&doubao_device_platform=iphone&doubao_device_brand=iPhone&cellularProvider=App%20Store
```
- **请求头**：
```http
host: api-normal.doubao.com
content-length: 0
scene: 5
x-tt-request-tag: t=0;n=1;s=0
x-vc-bdturing-sdk-version: 4.0.2
content-type: application/x-www-form-urlencoded
tt-request-time: 1798203867612
user-agent: Grace 16.3.0 rv:16030045 (iPhone; iOS 16.1.1; zh_CN) Cronet
sdk-version: 2
passport-sdk-settings: device_transfer_s_0,device_transfer_ab_0
passport-sdk-version: 5.19.0
x-ss-stub: D41D8CD98F00B204E9800998ECF8427E
x-tt-trace-id: 00-ad4d838e010d01612714012f0e975c7f-ad4d838e010d0161-01
accept-encoding: gzip, deflate
x-argus: 22kuaw==
x-gorgon: 8404207300000c6c31fcdb3fad01d43822a62dfdf42f272f0857
x-helios: 5oskZC3QXl3yPgrd2kJg39GWEmXEqsTncv8jrGJjw2rnJ8/L
x-khronos: 1798203867
x-ladon: AAAAAA==
x-medusa: 3mkua/YiYaGSHCMo5NyAR/kE4j05/AECL24OHToOfgG/HRmuw3R1Otb6xZbI2Pfytn0MiMzjKUado/dujpSyef5JiUrYUsz18bAeNrDYazobZMK/0+lZGT1IgRsNDfCb3SW2nQ28Hwjrg/Q9PTS5giEPQRqlBOzyLEOXHzF3UDBrYLfX0DqPRFHEbBM9PBKRADOKLha1roBKG4P75Hc9HbHUlg2F00edQSBhPVmO0l/nx0/7tcmaBAgdeUt3dhXf+EgRtoQJYWUDEQRkeAZuaFAkNdbi1IUPo5YYv84soYzCRBh2V2xSAc01TNEwID+ViVvfk0oIoEYT8c2ALFl+pZ4eN1lKbR4JRbyNnVoYQrxdGYuvE7EdNdLEH978avud4lOSA0rtbbmN1mdlWhhA5Ua1rCjE5j+lw6Z/P2ZjPoIl0Tq15bqElegLLqcJvo1aE/RztkM3NPy/cMNOjqoD2sacIq0tzInaPUF3t6rTe8b/bUN/qBzKN39dhILULORdpTH6ACOtZWQ8xQQMhe6enHLDZTLrFgxLhFBw1sr/rs8qhxxcD0D0rlZ4qCc7sRwLFKqU//u3H//7tx+JbQ==
x-neptune: -11|50:51:59
```
- **响应头**：
```http
server: volc-dcdn
content-type: application/json; charset=utf-8
content-length: 33
date: Fri, 25 Dec 2026 13:04:29 GMT
bd-ticket-guard-sec-ts: #SUXXBMvuy6tdFBtMIrMj0eMtKeuwFlroPU7i/btjYZv1G2w5/XaruPYzbGZ6
bd-ticket-guard-ts: 1798203869
x-tt-logid: 2026122521042907271701A6B9013E9287
bd-ticket-guard-sign-res-static-ts-sign: 1102
bd-ticket-guard-sign-res-static-sign: 1102
bd-ticket-guard-key-sign-result: 2
tt-idc-switch: 10000@20261225013115
server-timing: inner; dur=5, cdn-cache;desc=MISS, origin;dur=37, edge;dur=0
x-tt-trace-host: 010cee85d791c1dcc3c099d2ae995df9c058e3b066e0eb00447679e658940bd70d3b70baafb6236764cdd56bc5519b0b6b34d6cff933d609c102e22e44191b69a7ea23e203241170d921ff5329f03eaa33fa70c31e3e12cc9ae08a2402df31946f4338c31f0c200b02939ec09df9a1117d
x-tt-trace-tag: id=5
x-tt-trace-id: 00-ad4d838e010d01612714012f0e975c7f-ad4d838e010d0161-01
x-tt-timestamp: 1798203869.893
via: n63-244-134.zjhuzhou-mp01-cm.Creative
x-request-ip: 120.0.24.176
x-dsa-trace-id: 1798203869ddc5ad09ab9ad4ef90ec98ddb6f6dc40
x-dsa-origin-status: 200
```

#### #7 `id=604`  `POST https://security.snssdk.com/api/byte/config/v5/`

- **时间**：`2026-12-25 21:04:30.787`（`T+3.13s`） | **状态**：`200` | **包体**：req=`9 B`, res=`38 B` | **连接文件前缀**：`1798203870787594-353`
- **完整 URL**：
```text
https://security.snssdk.com/api/byte/config/v5/?is_dora_user=0&aid=482431&flow_build_job_id=1026699840&flow_process_name=Grace&ac=WIFI&app_name=com.bot.doubao&doubao_update_version_code=16030045&os_version=16.1.1&update_version_code=16030045&app_version=16.3.0&device_model=iPhone12%2C1&version_name=16.3.0&et=0&screen_width=414.0&user_is_login=0&klink_egdi=AAJIctfuKz556wM4YXzpSBLXK38V-ZOvrZLpjs8M9Comi91nXXvcDVHa&flow_build_branch=release%2F261214&device_id=2319294798814256&device_brand=iPhone&app_language=zh&flow_app_variant=doubao&system_language_detail=zh-CN&uvc=16030045&locale_identifier=zh_CN&tz_name=Asia%2FShanghai&region=CN&pkg_type=release_version&dora_status=0&country=CN&carrier=&mcc_mnc=&channel=App%20Store&flow_git_commit_id=cbebe980312827637edb9246c93c7ac90f08136d&openudid=&carrier_region=&screen_height=896.0&doubao_device_type=iPhone12%2C1&version_code=16030045&doubao_device_brand=iPhone&uid=&cellularProvider=App%20Store&dht=iPhone12%2C1&device_type=iPhone12%2C1&build_number=16030045&enterprise_mode=0&device_platform=iphone&use-olympus-account=1&language=zh-Hans-CN&flow_process_id=45427&doubao_device_platform=iphone&sim_region=&aa=Axe_6&doubao_os_version=16.1.1&webcast_app_id=482431&gamecp_sdk_version=3730&need_personal_recommend=1&aid=482431&webcast_sdk_version=3731&webcast_gps_access=2&ecom_sdk_version=45900&live_request_from_jsb=1&webcast_appid=482431&webcast_language=zh&live_sdk_version=12010001
```
- **请求头**：
```http
host: security.snssdk.com
content-length: 9
bd-ticket-guard-version: 3
bd-ticket-guard-sec-ts: #SUXXBMvuy6tdFBtMIrMj0eMtKeuwFlroPU7i/btjYZv1G2w5/XaruPYzbGZ6
bd-ticket-guard-iteration-version: 3
bd-ticket-guard-client-data: eyJyZXFfY29udGVudCI6InRpY2tldCxwYXRoLHRpbWVzdGFtcCIsInJlcV9zaWduX3JlZSI6IndzZFMxUE5vNm9TUFVDZFJ3RDdFSTdicGJsVkpBN3Q0TjhwcEI4M2Q0OGM9IiwidGltZXN0YW1wIjoxNzk4MjAzODcwfQ==
sdk-version: 2
content-type: application/json
bd-ticket-guard-static-sign: MEUCIH8QiKufJ/2lG2SyPP9QH2gxMJ6tLVjzlKE9A0rHvtPvAiEA/jVOEVDL1APw3aVVcXKMxeRHX6mSjWKS08ITJXYiIA0=
user-agent: Grace 16.3.0 rv:16030045 (iPhone; iOS 16.1.1; zh_CN) Cronet
x-vc-bdturing-sdk-version: 4.0.2
tt-request-time: 1798203870689
passport-sdk-version: 5.19.0
bd-ticket-guard-ree-public-key: BOLuCqeZr/BQjVT0ztc0Zxs2oCIcGDnbsiR1sXmG/A9vt5QmQUHLUv4PGetwvwDi3DZMDQ/MP9qYtaEwiBbmpyI=
x-tt-request-tag: t=0;n=1;s=0
passport-sdk-settings: device_transfer_s_0,device_transfer_ab_0
x-ss-stub: 47C115CFD46F9F1A32A829530F31EC29
x-tt-trace-id: 00-ad4d8fc20106f2ac8e46aac286075c7f-ad4d8fc20106f2ac-01
accept-encoding: gzip, deflate
x-argus: 3mkuaw==
x-gorgon: 8404c04f0000a600617115c52e942d873c5a9877f77fad7efae6
x-helios: LSZbWERArBwI8VIqHPtrKN4xiuvcBe3zpj3mC4q8IT7uptDy
x-khronos: 1798203870
x-ladon: AAAAAA==
x-medusa: 22kua/MiYaGXHCMo4dyAR/wE4j2kEwECoAPOEo9OHhEKHBmPMjOY1lSkfLjzeczTMTcHY41JGMtkaUcP5xt/j9D97GIv0VjsF34TMVBridZGWji/6BXe1/+FepFhU8q3VRLwQy6QoinPuH81NUkR57PGtE5BZ1ILgCdIm7T5QHwKmfqRvNI0qSIb9YfvmAEslanKZk7t3FyeWt8ekvOLo1q8cKnyzn2bKlrrEof2a18HByErQhReBJ8P5HLJ7o1ZGYrsvz7gNJ9lZj3jjWhJBtJvzLfxyDq3TVGKCIRmZb/1+2s8/BiIEMuesELsGmGWovCO87nXaNLMnChtKKsyN/ex80I9Hbpgj7RAwqpL4kUnPVQM7XW3tBXC2MYzzCfhSDHbZoHWWCSwHMoZtJWZMpS6+QfLcrD35hTFjY2egPcOX+XJGdmh2oWQ/je6xD875dckCe4NNSXt4AmwIrnTi9JYHb6k2iaW55aZTyqS+M6mtbgJQG6Id6Z/rmnTh7LamTXV2/5IE+qz8Y8/Z/JXoes+Yfoc9uD3ktI6A836yH5vkrX7h/qcjYHke9Di5AplpzL6kvbrRDhvweiYx40z52Bt2v/+Z77//me+M3M=
```
- **响应头**：
```http
server: Tengine
content-type: text/plain; charset=utf-8
content-length: 38
date: Fri, 25 Dec 2026 13:04:32 GMT
x-tt-logid: 2026122521043266D9D47F3D380D3E8E61
to-env: 
x-agw-info: OB-REvy5irLkdZdCiRW6ta6LAKuYGANRzkJzMS_VvtIGFiFE3lE0Owlf8U8enWcMLL85SjnAgjgpFQpfpUkNljcIdsAA6WYKNKcv026ygLwiKLAHrPKIiZxSs6nVVxvuEZWb3Xkd1bzJJu5T9ozLaZhTj10e-AX4TB-bgDwhJVmISQnjlbcsaVijxUZ-eg==
server-timing: inner; dur=12,tt_agw; dur=8
strict-transport-security: max-age=31536000; includeSubDomains
tt-idc-switch: 10000@20261225013115
x-tt-trace-host: 017a1c8f2fe8440b1d6a01e5133f249dbec7ad1305fafdaa68a32802a972b63789e3502488de8366f92e06bd9edc2052aa3b84a973d2959b3f042b3f464161276c5e9a8b707755bed9921b67b3a8f46433a232de85a779c0b35de3f691ef703b9b
x-tt-trace-tag: id=03;cdn-cache=miss;type=dyn
x-tt-trace-id: 00-ad4d8fc20106f2ac8e46aac286075c7f-ad4d8fc20106f2ac-01
server-timing: cdn-cache;desc=MISS,edge;dur=0,origin;dur=45
via: dynamic14.cn6400[45,0]
timing-allow-origin: *
eagleid: 75959ba217982038727337501e
```

#### #9 `id=609`  `POST https://log.snssdk.com/service/2/dtrait/`

- **时间**：`2026-12-25 21:04:30.863`（`T+3.21s`） | **状态**：`200` | **包体**：req=`405 B`, res=`21 B` | **连接文件前缀**：`1798203867653620-312`
- **完整 URL**：
```text
https://log.snssdk.com/service/2/dtrait/?doubao_device_brand=iPhone&doubao_device_platform=iphone&live_sdk_version=12010001&version_code=16.3.0&app_version=16.3.0&pkg_type=release_version&flow_build_job_id=1026699840&webcast_sdk_version=3731&webcast_app_id=482431&doubao_update_version_code=16030045&gamecp_sdk_version=3730&uid=&ac=WIFI&carrier=&screen_height=896.0&device_platform=iphone&sim_region=&ttnet_heartbeat_interval=15&dora_status=0&live_request_from_jsb=1&doubao_os_version=16.1.1&device_type=iPhone12,1&doubao_device_type=iPhone12,1&version_name=16.3.0&region=CN&need_personal_recommend=1&flow_process_name=Grace&klink_egdi=AAJIctfuKz556wM4YXzpSBLXK38V-ZOvrZLpjs8M9Comi91nXXvcDVHa&channel=App%20Store&system_language_detail=zh-CN&tz_name=Asia/Shanghai&aid=482431&cellularProvider=App%20Store&webcast_appid=482431&webcast_gps_access=2&is_dora_user=0&ttnet_timeout_millis=15000&mcc_mnc=&build_number=16030045&flow_process_id=45427&flow_build_branch=release/261214&update_version_code=16030045&app_language=zh&device_id=2319294798814256&language=zh&screen_width=414.0&webcast_language=zh&ecom_sdk_version=45900&flow_app_variant=doubao&openudid=&user_is_login=0&app_name=nova_ai&flow_git_commit_id=cbebe980312827637edb9246c93c7ac90f08136d&os_version=16.1.1&device_brand=iPhone&use-olympus-account=1&carrier_region=&enterprise_mode=0
```
- **请求头**：
```http
host: log.snssdk.com
content-length: 405
bd-ticket-guard-version: 3
passport-sdk-settings: device_transfer_s_0,device_transfer_ab_0
bd-ticket-guard-iteration-version: 3
bd-ticket-guard-client-data: eyJyZXFfY29udGVudCI6InRpY2tldCxwYXRoLHRpbWVzdGFtcCIsInJlcV9zaWduX3JlZSI6Imkybk5PcHZseUdcL3BIdHNBWEtDN3lmWjRvTEZZNnppbUh1bjRsdkJzSkVJPSIsInRpbWVzdGFtcCI6MTc5ODIwMzg3MH0=
sdk-version: 2
bd-ticket-guard-sec-ts: #SUXXBMvuy6tdFBtMIrMj0eMtKeuwFlroPU7i/btjYZv1G2w5/XaruPYzbGZ6
content-type: application/json; encoding=utf-8
bd-ticket-guard-static-sign: MEUCIH8QiKufJ/2lG2SyPP9QH2gxMJ6tLVjzlKE9A0rHvtPvAiEA/jVOEVDL1APw3aVVcXKMxeRHX6mSjWKS08ITJXYiIA0=
user-agent: Grace 16.3.0 rv:16030045 (iPhone; iOS 16.1.1; zh_CN) Cronet
tt-request-time: 1798203870687
x-vc-bdturing-sdk-version: 4.0.2
passport-sdk-version: 5.19.0
bd-ticket-guard-ree-public-key: BOLuCqeZr/BQjVT0ztc0Zxs2oCIcGDnbsiR1sXmG/A9vt5QmQUHLUv4PGetwvwDi3DZMDQ/MP9qYtaEwiBbmpyI=
accept: application/json
x-tt-request-tag: t=0;n=1;s=0
x-ss-stub: E104B1D403AA6B3DEDA3D7B9D911895C
x-tt-trace-id: 00-ad4d8fc30106dec76a285b7ff7275c7f-ad4d8fc30106dec7-01
accept-encoding: gzip, deflate
x-argus: 3mkuaw==
x-gorgon: 8404401000003cd825b4d551ac59951c9cbee3b13b33ba3ba226
x-helios: pBMzc6ZsLNK/69BDjNhyuzNO9N2WbCLVqMjBHzqVkRha3Upr
x-khronos: 1798203870
x-ladon: AAAAAA==
x-medusa: 22kua/MiYaGXHCMo4dyAR/wE4j1J1gECIUjOVVPFWhGPHxhoC0Vg6lKkaDSwnQ5rsvBEb/9yDvyxu/ZE3afy0THY7o6Ki1XitFSo8zC3coW17el13K5h9GVZrV/7XNJx81FNp0Slu9G/y0526gXtDadbO8RztazmTMTTU5/1Y0UsDIWXziD1DGL4IBDxTWLBGqJHkgy/AM/JTE6WmRvDLQgLWHqX4YYjICl/QGrojN+ossfg/B/uw+xQJxbSGDE++Ykh+TmoI17Ko3RW+fhNvyLq1z8XTR9myrz0whRKqno9gNinor2vwXpCBfzpgpZ9uUEDBmqfNKg1sZ1xur84wNBU7iv0Q/L7Ma3NT3TNPJQRwslYWjgoRU98mEa1/m1YUhmqNUZODUD0i1k5dQtr3Bus9r/vtyLxdBpKA2xBjSS6THIAtQ6r+rUWR8z1Vssk/mRCLaS3pgwLOYG0uLtA+5kTlL1aN4uHPwQB3Lij/W21Ubx0/QT+KPtiwwo2F6VT+tHNmvOkE0drX/UuXeL4/qjYnvTB0GBb4zQpIRfjdy+Umcr4XaXmxuVsGGOKhLzxShTAWMKIzDnRBdm7VRAYSH+Ls//5xwH/+ccBxz8=
```
- **响应头**：
```http
server: Tengine
content-type: application/json
content-length: 21
date: Fri, 25 Dec 2026 13:04:31 GMT
x-tt-logid: 2026122521043116617AB350AC293EA03A
tt-idc-switch: 10000@20261225013115
server-timing: inner; dur=27
x-tt-trace-host: 010cee85d791c1dcc3c099d2ae995df9c0026636e9859c86e6fde16a06d7e5a456c390669b6e21865bf7c4d9a968048403f5fa567662fa1fa1d006e39d188d0089a1e6519ba8ea8dafd52732a25d58ebe0aaffaf33a5b5ec9703fe9ded2cae0e9b5a7df36d24d20dc6455bc3b213f1838bb84931180ae4fdd3c10f027a8e6b1fc0
x-tt-trace-tag: id=03;cdn-cache=miss;type=dyn
x-tt-trace-id: 00-ad4d8fc30106dec76a285b7ff7275c7f-ad4d8fc30106dec7-01
server-timing: cdn-cache;desc=MISS,edge;dur=0,origin;dur=435
via: dynamic7.cn6400[435,0]
timing-allow-origin: *
eagleid: 75959b9b17982038712134581e
```

#### #11 `id=615`  `CONNECT https://register.appattest.apple.com/`

- **时间**：`2026-12-25 21:04:31.418`（`T+3.77s`） | **状态**：`200` | **包体**：req=`0 B`, res=`0 B` | **连接文件前缀**：`1798203871418442-357`
- **完整 URL**：
```text
https://register.appattest.apple.com/
```
- **请求头**：
```http
Host: register.appattest.apple.com
Proxy-Connection: keep-alive
Connection: keep-alive
```

#### #13 `id=635`  `POST https://mssdk.bytedance.com/sdi/get_token`

- **时间**：`2026-12-25 21:04:32.564`（`T+4.91s`） | **状态**：`200` | **包体**：req=`1076 B`, res=`76 B` | **连接文件前缀**：`1798203872564244-367`
- **完整 URL**：
```text
https://mssdk.bytedance.com/sdi/get_token?lc_id=183875662&platform=iOS&device_platform=ios&sdk_ver=v04.10.05-ml-iOS&sdk_ver_code=67765505&app_ver=16.3.0&version_code=16030045&aid=482431&sdkid=&subaid=&iid=2319294798818352&did=2319294798814256&device_id=2319294798814256&bd_did=&client_type=inhouse&region_type=ml&mode=2&full_update_version_code=16030045
```
- **请求头**：
```http
host: mssdk.bytedance.com
content-length: 1076
bd-ticket-guard-version: 3
passport-sdk-settings: device_transfer_s_0,device_transfer_ab_0
bd-ticket-guard-iteration-version: 3
bd-ticket-guard-client-data: eyJyZXFfY29udGVudCI6InRpY2tldCxwYXRoLHRpbWVzdGFtcCIsInJlcV9zaWduX3JlZSI6Ilh5QkFVOEJ3bkxEVWlLVnpDY2RTbFRmWkN1OGE3TFVTVDN3aUVrN3pJaUE9IiwidGltZXN0YW1wIjoxNzk4MjAzODcyfQ==
sdk-version: 2
bd-ticket-guard-sec-ts: #SUXXBMvuy6tdFBtMIrMj0eMtKeuwFlroPU7i/btjYZv1G2w5/XaruPYzbGZ6
content-type: application/octet-stream
bd-ticket-guard-static-sign: MEUCIH8QiKufJ/2lG2SyPP9QH2gxMJ6tLVjzlKE9A0rHvtPvAiEA/jVOEVDL1APw3aVVcXKMxeRHX6mSjWKS08ITJXYiIA0=
user-agent: ByteDance-MSSDK
sdk_aid: 3019
cookie: sessionid=
tt-request-time: 1798203872559
x-vc-bdturing-sdk-version: 4.0.2
bd-ticket-guard-ree-public-key: BOLuCqeZr/BQjVT0ztc0Zxs2oCIcGDnbsiR1sXmG/A9vt5QmQUHLUv4PGetwvwDi3DZMDQ/MP9qYtaEwiBbmpyI=
passport-sdk-version: 5.19.0
accept: */*
x-tt-request-tag: t=1;n=1;s=0
x-ss-stub: 61126B1370D09BDE6D28849C0AE103C1
x-tt-trace-id: 00-ad4d96d3010631d0dea3211899375c7f-ad4d96d3010631d0-01
accept-encoding: gzip, deflate
x-argus: 4Gkuaw==
x-gorgon: 840420340000b393e2373a3f0d6062db192f778c611df43ff1ef
x-helios: 40WpFpDILj5CnXkHNK0LuKuDELrBUAPovM0vMC/tMWHhxmxl
x-khronos: 1798203872
x-ladon: AAAAAA==
x-medusa: 5Wkua80iYaGpHCMo39yAR8IE4j3fTgECN/zPMTpVFBEoGxgFU44GPA3MiTbUS514oUYp4zQyVKJDnvdqUEKxQpuZCtT/1fUDcFaMKJcuyaV5iIXwGkGzaohjQooJ3h6HQwyq5fvKQA8Hm1umCS/IMYSMj21YIYSi19WO3JU7p371WjTk6hl0Ae6ZMV+l7JaE51IsrON+gQZ+YTFIb88z28eCtUMb/4ZmB0BAfiFmBbwpu0XYllAgosVDlm/OqBwr5BfdoZnAFmt58/EjkylW+QNNuQm+mF/4ovzT5wh0VxN6ag+fcn/ygYMdOmMRCDT0lzvkxqXR5+oKxo/9hYF2iKL2yKadGMqg3ZWQcl5yE7Anrs7A1dYZI3yo28gPKDSY0J6rvx+TnmgJ1rDQX+yG5IxrCs3oVF4Jwt0uwcNqiylubEFVmsOFZmsUQxXYlUWUupyngNYQg9sIS2JzCksbuVf5CekkXL2nsuT9Cr3TUNATgt6Eh27lNnVJ5WBOaqDfq/Q5oZNdCbT+iq0IktFd2nTKePzH8pQ77tlXPf9IvDebRKeF8akZib4e0jecdWnOVa5aXEPs7sgaFP7r08YnU9GWy7h9YMyWRKMqh0oRSWlJp9ledd0FGAyFI4bioMYp0kLMC1aaVnGZ2i0956hPm2BOCNI7VbTJ83XagoEz4Dh2XTVC2vmlfjRoBLOIvNWIZnu60KUDtpM1+26TJna+QAUlPeeHxrAi72uQlVxPMHJmrnbckWRGVlD7aSLNik0ffaU3cC8Zw3eNI/dvSOMetSnpNxZ/mVPpwZGawjZpziJ3L9/dplClwppRfnryiOlh7Pj6//iXWP/4l1jtTQ==
```
- **响应头**：
```http
server: Tengine
content-type: text/plain; charset=utf-8
content-length: 76
date: Fri, 25 Dec 2026 13:04:33 GMT
x-tt-logid: 2026122521043375D909C61EE012A1ED5E
tt-idc-switch: 10000@20261225013115
server-timing: inner; dur=62
x-tt-trace-host: 017a1c8f2fe8440b1d6a01e5133f249dbe6004b51502cbc51d761565aa1b085e6d8b38d7587d7fc249aa10dbb1f3be3d8bbb572b3d0f4dac504a29bc82557690179d19f75039dc75d09399965adda15c9d79982883be798000d43ecc346424fe27
x-tt-trace-tag: id=03;cdn-cache=miss;type=dyn
x-tt-trace-id: 00-ad4d96d3010631d0dea3211899375c7f-ad4d96d3010631d0-01
x-tt-timestamp: 1798203873.591
via: dynamic1.cn5356[195,0]
timing-allow-origin: *
eagleid: 6f03584717982038734187001e
```

#### #15 `id=646`  `POST https://mssdk.bytedance.com/sdi/get_token`

- **时间**：`2026-12-25 21:04:33.098`（`T+5.45s`） | **状态**：`200` | **包体**：req=`1076 B`, res=`76 B` | **连接文件前缀**：`1798203872564244-367`
- **完整 URL**：
```text
https://mssdk.bytedance.com/sdi/get_token?lc_id=183875662&platform=iOS&device_platform=ios&sdk_ver=v04.10.05-ml-iOS&sdk_ver_code=67765505&app_ver=16.3.0&version_code=16030045&aid=482431&sdkid=&subaid=&iid=2319294798818352&did=2319294798814256&device_id=2319294798814256&bd_did=&client_type=inhouse&region_type=ml&mode=2&full_update_version_code=16030045
```
- **请求头**：
```http
host: mssdk.bytedance.com
content-length: 1076
bd-ticket-guard-version: 3
passport-sdk-settings: device_transfer_s_0,device_transfer_ab_0
bd-ticket-guard-iteration-version: 3
bd-ticket-guard-client-data: eyJyZXFfY29udGVudCI6InRpY2tldCxwYXRoLHRpbWVzdGFtcCIsInJlcV9zaWduX3JlZSI6Ilh5QkFVOEJ3bkxEVWlLVnpDY2RTbFRmWkN1OGE3TFVTVDN3aUVrN3pJaUE9IiwidGltZXN0YW1wIjoxNzk4MjAzODcyfQ==
sdk-version: 2
bd-ticket-guard-sec-ts: #SUXXBMvuy6tdFBtMIrMj0eMtKeuwFlroPU7i/btjYZv1G2w5/XaruPYzbGZ6
content-type: application/octet-stream
bd-ticket-guard-static-sign: MEUCIH8QiKufJ/2lG2SyPP9QH2gxMJ6tLVjzlKE9A0rHvtPvAiEA/jVOEVDL1APw3aVVcXKMxeRHX6mSjWKS08ITJXYiIA0=
user-agent: ByteDance-MSSDK
sdk_aid: 3019
cookie: sessionid=
tt-request-time: 1798203872559
x-vc-bdturing-sdk-version: 4.0.2
bd-ticket-guard-ree-public-key: BOLuCqeZr/BQjVT0ztc0Zxs2oCIcGDnbsiR1sXmG/A9vt5QmQUHLUv4PGetwvwDi3DZMDQ/MP9qYtaEwiBbmpyI=
passport-sdk-version: 5.19.0
accept: */*
x-tt-request-tag: t=1;n=1;s=0
x-ss-stub: AA8B281E153EAF780C7F853EC7A278B8
x-tt-trace-id: 00-ad4d96d30103fcfd354bcebddba75c7f-ad4d96d30103fcfd-01
accept-encoding: gzip, deflate
x-argus: 4Gkuaw==
x-gorgon: 8404002a0000b5b3174a3a99de39aaf6349e1627001dbd714587
x-helios: bdzvCBDRg7RfT9PO5rt6doemUKlBgjwDJ+dAqqoH49lgciEi
x-khronos: 1798203872
x-ladon: AAAAAA==
x-medusa: 5Wkua80iYaGpHCMo39yAR8IE4j1MJQECcBXPteyWNgEnGxhmElXZPAyRmGHhQooy58q9M14SJs7HybUZu4p9Frww7Nrk/6oUqi23dfwo9JO150+M7Hg3pGt+5f8yZXrr/opPcehZhQZLL1dFbx6UhGxuBwVckllQ7KsyV9MvxrPU/DcdWA9k19Pv6usWHSmogxCyjE/e/xvXlaBK1FlGZ3XPsnZXcMnqobclpCutooDl1kgGfX7bNZKNVAARQ6p+bx8KdXwBN1upp7EEQO0PXv6BNE0tbvFhF/tivltl9ClMlhrUpzhXEQiXIiFwgS5KmXi5vdgrcnJFEYBLr1DC4sqm8f0w/aE2zjNaWTLNltPARsGa14vrH7bKpChmfGYKP3BnF9N4N8Uj7EjTrTCn0e6Nwz7TRWlj9ErZTjZe/rlWJkkpZ2QrXmunkcOUoOcGHgZwNRkW7XjIVKpvZuFf3zfanuIL5Kd6afad8sDHN8Sbur0/guBiY9Yr8vITQ/cvfxt3KMKdgPChfpQd7V4ixQxsaUfkwDXn1o+0UgQVB3e/SXw1HDjE5yyqICHXnmZ46UbER7OfWkuYBuMkYEOT0aemgzTUOJ5u2hH2wEyZ3tCdYZD/ywH0n0TX5eHyqgarneiK1ZjW4YRPEe4w9+0DNB4eq91EN0BxvSuoOphTK47SmjEtIqk+qFxPWTh58KKM1ny4biDMUsgQoidw0SynbMhZxHxr9Ch/dX2KjqdYj0AKJGv8Xt9B31fVzaBiTxJ7bM+qXeze1T+HRTikF5+7qY8uLvyuLr7e+NueSw38F2rR4j4abzMDIVNi9iGP5qxBxNzG//+vo///r6MKVg==
```
- **响应头**：
```http
server: Tengine
content-type: text/plain; charset=utf-8
content-length: 76
date: Fri, 25 Dec 2026 13:04:33 GMT
x-tt-logid: 2026122521043397259372FE1DA21DDF83
tt-idc-switch: 10000@20261225013115
server-timing: inner; dur=107
x-tt-trace-host: 017a1c8f2fe8440b1d6a01e5133f249dbe42c41f5de21ccd8e8c7c5eee560a8d7e5fc42e65fe07d851365060b547d7f0b7935efdb83c9588e360c33d7619fd3fa01bf1ba54cd82ce17d8405e3c53460aa78a793138f1c61a008a26bba2053e7231
x-tt-trace-tag: id=03;cdn-cache=miss;type=dyn
x-tt-trace-id: 00-ad4d96d30103fcfd354bcebddba75c7f-ad4d96d30103fcfd-01
x-tt-timestamp: 1798203873.621
via: dynamic1.cn5356[200,0]
timing-allow-origin: *
eagleid: 6f03584717982038734357228e
```

#### #16 `id=655`  `POST https://api-normal.doubao.com/service/2/app_alert_check/`

- **时间**：`2026-12-25 21:04:33.327`（`T+5.67s`） | **状态**：`200` | **包体**：req=`0 B`, res=`21 B` | **连接文件前缀**：`1798203867789121-325`
- **完整 URL**：
```text
https://api-normal.doubao.com/service/2/app_alert_check/?iid=2319294798818352&ac=WIFI&app_name=nova_ai&channel=App%20Store&device_platform=iphone&idfa=00000000-0000-0000-0000-000000000000&vid=3B2E9ACB-56C6-4B65-A5FA-D827B44402AD&device_token=AAAVEFY6HRKVRKPXFEHUCKPJHL5YX7SP5AMAM43BV35IUYVPQO2XYFJBP7N6YHMOSZWU7TULUKJD5CM42OWW4VL7I6QVP7A535B3F4UXOOO7I733VOJOHPBOPEWYG&is_upgrade_user=0&version_code=16.3.0.45&device_id=2319294798814256&timezone=8&os_version=16.1.1&aid=482431&is_activated=0
```
- **请求头**：
```http
host: api-normal.doubao.com
content-length: 0
bd-ticket-guard-version: 3
bd-ticket-guard-sec-ts: #SUXXBMvuy6tdFBtMIrMj0eMtKeuwFlroPU7i/btjYZv1G2w5/XaruPYzbGZ6
bd-ticket-guard-iteration-version: 3
x-ss-cookie: install_id=2319294798818352; odin_tt=c29ba727c62c26b7e370b910961805326e7bf9b0eae8bf0d691aa65f315422e1d2f7e450545acaa2095cb39b89c3cceffee6f8491942436c23fffadc2b38f774; odin_tt_v2=cc8c4224e842fb6dd8cf4b11538b2d2f445607134af7dc65c9366d6b286fb7c954a9fb062ab4784e3c890a9f1dc0c8a105537f19f3e62311ebade5dd16eeb5f24a7356989bdfb9d9d7de9d342cfa74065a085565f89e76eac7255c1508885c4723f164b479c68db90b6498e61e9092db; passport_csrf_token=4038ee9316338899fa9320dce4d259e4; passport_csrf_token_default=4038ee9316338899fa9320dce4d259e4; ttreq=1$367efd3143c7a7497f1c28b319da6e96bdb7f6e4
bd-ticket-guard-client-data: eyJyZXFfY29udGVudCI6InRpY2tldCxwYXRoLHRpbWVzdGFtcCIsInJlcV9zaWduX3JlZSI6IlVsODFLNmNEM25xS1N1UjZCMERGallzbXVhTW5zbmY1XC9hMkpvUHlmQXhBPSIsInRpbWVzdGFtcCI6MTc5ODIwMzg3MH0=
sdk-version: 2
content-type: application/x-www-form-urlencoded
bd-ticket-guard-static-sign: MEUCIH8QiKufJ/2lG2SyPP9QH2gxMJ6tLVjzlKE9A0rHvtPvAiEA/jVOEVDL1APw3aVVcXKMxeRHX6mSjWKS08ITJXYiIA0=
user-agent: Grace 16.3.0 rv:16030045 (iPhone; iOS 16.1.1; zh_CN) Cronet
tt-request-time: 1798203870728
cookie: passport_csrf_token=4038ee9316338899fa9320dce4d259e4
cookie: passport_csrf_token_default=4038ee9316338899fa9320dce4d259e4
cookie: odin_tt=c29ba727c62c26b7e370b910961805326e7bf9b0eae8bf0d691aa65f315422e1d2f7e450545acaa2095cb39b89c3cceffee6f8491942436c23fffadc2b38f774
cookie: odin_tt_v2=cc8c4224e842fb6dd8cf4b11538b2d2f445607134af7dc65c9366d6b286fb7c954a9fb062ab4784e3c890a9f1dc0c8a105537f19f3e62311ebade5dd16eeb5f24a7356989bdfb9d9d7de9d342cfa74065a085565f89e76eac7255c1508885c4723f164b479c68db90b6498e61e9092db
cookie: install_id=2319294798818352
cookie: ttreq=1$367efd3143c7a7497f1c28b319da6e96bdb7f6e4
x-vc-bdturing-sdk-version: 4.0.2
bd-ticket-guard-ree-public-key: BOLuCqeZr/BQjVT0ztc0Zxs2oCIcGDnbsiR1sXmG/A9vt5QmQUHLUv4PGetwvwDi3DZMDQ/MP9qYtaEwiBbmpyI=
passport-sdk-version: 5.19.0
x-tt-request-tag: t=0;n=1;s=0
passport-sdk-settings: device_transfer_s_0,device_transfer_ab_0
x-ss-stub: D41D8CD98F00B204E9800998ECF8427E
x-tt-trace-id: 00-ad4d8fd10108c60a5e8e0450a9675c7f-ad4d8fd10108c60a-01
accept-encoding: gzip, deflate
x-argus: 3mkuaw==
x-gorgon: 8404c0380000017afe3aa01ec7c6afb9a8bdbd3332125d77406e
x-helios: AfmzdPGFny6Trmw84vzJgHqjRyp1dM9ct5vHPFwsE2/86pdN
x-khronos: 1798203870
x-ladon: AAAAAA==
x-medusa: 22kua/MiYaGXHCMo4dyAR/wE4j2ydQECpEjOwA9ADQEMEhiZfHr6SibhDSBrkX7qfTwISSvG6Ru5En6TtzTFo3vl4FD/+vkTtLF3JHFcdosx7rZF9G+2MVYiPaWqKA/n7KIHlXTrFaiYPYXhXJtFYjpWKl9BZ+bR0wZ9h4m+CddJGw669iKj9ZM09eRn/VBSn+P53QhXtmwycRkCKuQzm0j2d1riO70QfuoMUxVvq9pefoisyKgGA1iy0yRzBkrDnExz8QYfVd8NNG/krrhGrbotdWnmH5p8bswB/BcdvTfRQvSb3gdGMGBDH+DWjtkkATQhbGAbJYTSUWdEAPOQZBR2D9JohQcTg2fnoHkPI8klsllkzrHkKZtTt/Y/Al3jq5pVH02Ycs44IaN/Z8YNOG1ghvECFEWE0lEttDOC8Iam/hRy9fzxsd5ItuEyoGhHSum4zRbGa6eM1msgG9TNnhT0nOu1YjM1TXVg6Nd75z50tL/3UivkVgc5057uGUXaHCjaN9HVHBiqjJzai46wqQsrhLTMqTOuBVEHlEBb/yJydlwSsmL76EXMImbFOi1wKeL7U9uKBqsvJgwuI++UI6LPCP//x5L//8eSB2o=
```
- **响应头**：
```http
server: volc-dcdn
content-type: application/json
content-length: 21
date: Fri, 25 Dec 2026 13:04:33 GMT
x-tt-logid: 20261225210433863DD507D52CFB081585
tt-idc-switch: 10000@20261225013115
server-timing: inner; dur=23, cdn-cache;desc=MISS, origin;dur=73, edge;dur=0
x-tt-trace-host: 010cee85d791c1dcc3c099d2ae995df9c058e3b066e0eb00447679e658940bd70d10ef8be3ef27db2e27febf68b6602289a155905103e2cade10df3fd2ba3185ee991759059f733c2118592b8a15e4a56f71aaecce9af22746d029af78e54e70fe7b0db6eefb31e3dfc7d4d268404a108e
x-tt-trace-tag: id=5
x-tt-trace-id: 00-ad4d8fd10108c60a5e8e0450a9675c7f-ad4d8fd10108c60a-01
x-tt-timestamp: 1798203873.645
via: n63-244-134.zjhuzhou-mp01-cm.Creative
x-request-ip: 120.0.24.176
x-dsa-trace-id: 17982038738eb7c89eb32573963880d216712f7a90
x-dsa-origin-status: 200
```

#### #17 `id=674`  `POST https://pitaya.bytedance.com/api/v4/pitaya/distribute`

- **时间**：`2026-12-25 21:04:34.247`（`T+6.59s`） | **状态**：`200` | **包体**：req=`681 B`, res=`785 B` | **连接文件前缀**：`1798203874247064-369`
- **完整 URL**：
```text
https://pitaya.bytedance.com/api/v4/pitaya/distribute?aid=482431&device_id=2319294798814256
```
- **请求头**：
```http
host: pitaya.bytedance.com
content-length: 681
bd-ticket-guard-version: 3
passport-sdk-settings: device_transfer_s_0,device_transfer_ab_0
bd-ticket-guard-iteration-version: 3
bd-ticket-guard-sec-ts: #SUXXBMvuy6tdFBtMIrMj0eMtKeuwFlroPU7i/btjYZv1G2w5/XaruPYzbGZ6
bd-ticket-guard-client-data: eyJyZXFfY29udGVudCI6InRpY2tldCxwYXRoLHRpbWVzdGFtcCIsInJlcV9zaWduX3JlZSI6IlV6Vnl2UDVVNzNDcDRLV2lqRDlBMm15aUpqUklaZkZndWdqRWp1NjlLOXM9IiwidGltZXN0YW1wIjoxNzk4MjAzODczfQ==
sdk-version: 2
content-type: application/json; encoding=utf-8
bd-ticket-guard-static-sign: MEUCIH8QiKufJ/2lG2SyPP9QH2gxMJ6tLVjzlKE9A0rHvtPvAiEA/jVOEVDL1APw3aVVcXKMxeRHX6mSjWKS08ITJXYiIA0=
user-agent: Grace 16.3.0 rv:16030045 (iPhone; iOS 16.1.1; zh_CN) Cronet
x-vc-bdturing-sdk-version: 4.0.2
tt-request-time: 1798203874241
passport-sdk-version: 5.19.0
bd-ticket-guard-ree-public-key: BOLuCqeZr/BQjVT0ztc0Zxs2oCIcGDnbsiR1sXmG/A9vt5QmQUHLUv4PGetwvwDi3DZMDQ/MP9qYtaEwiBbmpyI=
accept: application/json
x-tt-request-tag: t=0;n=1;s=0
x-ss-stub: 2F036FF61B8C91F51729017F7135D652
x-tt-trace-id: 00-ad4d9d670d83d62e69cdc302c0275c7f-ad4d9d670d83d62e-01
accept-encoding: gzip, deflate
x-argus: 4mkuaw==
x-gorgon: 8404c0520800c752f1b6f5696e48bca625d3da7f01c08efd16d7
x-helios: 5myyVW7Ed2i2InlUz99DbjPYYGUxh3v5uW2wzolNZmM4pMqB
x-khronos: 1798203874
x-ladon: AAAAAA==
x-medusa: 52kua88iYaGrHCMo3dyAR8AE4j3nWwECoe7OM4ETXAFZHxhV/ltDUSEHp8CZ6KdS7iti5q9sAb71NbbyOEd5L2CaYdc6sP9iTe4mJO/5P/ekWmH8IadXmyvu+oD+q2WT3CebJ1hHYsGVF0uGOXEtY7MIVtu4JQrLoBMssmG0mkCf+jHOnqwvVAkh1Q5QhFZxF2ydsMTuzndbQBsCXbIUtmnpT+yULnYCEtCSsyO89eLAXzDNsr79rrYbN59FBC7j52m2yrniPQGiuo53WKNu54e2NLJGNMm3NvJwuHHExXoKZofmqnapifkyeApKEM515IMqsOtPD2OAiB6Rg5KPUl2juDqges75kQSlVVswfQ8s6tvsB1KebOd9xgozNnYfGgnEtx2V0p7/7e1IfQtuLQI93e3Pndm4dbqUUmXadjZbu1nYdE5IDE5GKFvmW8XKqHTpGxpYU1IlefefYL6HcP9KKKGre2wBlmE52Hu48iyYlvJjvNgHa2qbGrtQ++Q6iMqOZ4yzyWLgAJRpGJHSm0ouHr23CnWqEQp0UuP1z5S8ReuG6XmPZq3tKB2LFZphxqkwITuFw6Kr9Zc5hQBle80CzDARrKwYtxmnGHM8rxyCWO5ohKrY8r6hUx36q3u1nsyk//6P3f/+j9UuDQ==
```
- **响应头**：
```http
server: volc-dcdn
content-type: application/json; charset=utf-8
date: Fri, 25 Dec 2026 13:04:36 GMT
vary: Accept-Encoding
x-tt-logid: 20261225210436FBD473397ADB7E1DE761
tt-idc-switch: 10000@20261225013115
server-timing: inner; dur=18, cdn-cache;desc=MISS,  origin;dur=55, edge;dur=11,  cdn-cache;desc=MISS
x-tt-trace-host: 01af1834560a1740dbf8d86efb2089e731dbc17631a7532a1e26568726c684caefb36cdb93d0f963a0d909ab341f267a7a72c1c23d80ea61ac2c15713711eda50634b1cd73ba2edc249a8077577ecfa304cfce1fe827d4e346aaaa2bb99c3a97107cdb46a007b8f6ced76daba0408186b1e4276456d5585f5e7175917e904db25056bdc8c62ae313ffef4d7087d7ffe2a9
x-tt-trace-tag: id=5
x-tt-trace-id: 00-ad4d9d670d83d62e69cdc302c0275c7f-ad4d9d670d83d62e-01
x-tt-timestamp: 1798203876.869
content-encoding: gzip
via: n172-053-022.jswxmp-agg.Creative,n63-008-151.zjwenzhou-mp01-cm.Creative
x-request-ip: 120.0.24.176
x-dsa-trace-id: 1798203876aac2b562d5175458907b0a891cf91203
x-dsa-origin-status: 200
```

#### #18 `id=687`  `POST https://mssdk.doubao.com/ri/report`

- **时间**：`2026-12-25 21:04:35.015`（`T+7.36s`） | **状态**：`200` | **包体**：req=`5330 B`, res=`56 B` | **连接文件前缀**：`1798203875015292-380`
- **完整 URL**：
```text
https://mssdk.doubao.com/ri/report?lc_id=183875662&platform=iOS&device_platform=ios&sdk_ver=v04.10.05-ml-iOS&sdk_ver_code=67765505&app_ver=16.3.0&version_code=16030045&aid=482431&sdkid=&subaid=&iid=2319294798818352&did=2319294798814256&device_id=2319294798814256&bd_did=&client_type=inhouse&region_type=ml&mode=3&full_update_version_code=16030045
```
- **请求头**：
```http
host: mssdk.doubao.com
content-length: 5330
bd-ticket-guard-version: 3
passport-sdk-settings: device_transfer_s_0,device_transfer_ab_0
bd-ticket-guard-iteration-version: 3
bd-ticket-guard-client-data: eyJyZXFfY29udGVudCI6InRpY2tldCxwYXRoLHRpbWVzdGFtcCIsInJlcV9zaWduX3JlZSI6ImtrbmNNOEVUUFB0RXF6ejhWankwVWlhWWl6aHUxbXhaemxENytndFAwS3c9IiwidGltZXN0YW1wIjoxNzk4MjAzODc0fQ==
sdk-version: 2
bd-ticket-guard-sec-ts: #SUXXBMvuy6tdFBtMIrMj0eMtKeuwFlroPU7i/btjYZv1G2w5/XaruPYzbGZ6
content-type: application/octet-stream
bd-ticket-guard-static-sign: MEUCIH8QiKufJ/2lG2SyPP9QH2gxMJ6tLVjzlKE9A0rHvtPvAiEA/jVOEVDL1APw3aVVcXKMxeRHX6mSjWKS08ITJXYiIA0=
user-agent: ByteDance-MSSDK
sdk_aid: 3019
cookie: passport_csrf_token=4038ee9316338899fa9320dce4d259e4
cookie: passport_csrf_token_default=4038ee9316338899fa9320dce4d259e4
cookie: odin_tt_v2=cc8c4224e842fb6dd8cf4b11538b2d2f445607134af7dc65c9366d6b286fb7c954a9fb062ab4784e3c890a9f1dc0c8a105537f19f3e62311ebade5dd16eeb5f24a7356989bdfb9d9d7de9d342cfa74065a085565f89e76eac7255c1508885c4723f164b479c68db90b6498e61e9092db
cookie: install_id=2319294798818352
cookie: ttreq=1$367efd3143c7a7497f1c28b319da6e96bdb7f6e4
cookie: odin_tt=ed433f8947912c625f191da1a74a9adab788ccfd2eab4e315e8b442d1083354f245abf18f118e3b9b83df4fef084dc992a72225f2315b20abcfcc3d59594767bb87f4ce525ae235daa4f75d4c919ebe4
tt-request-time: 1798203875012
x-vc-bdturing-sdk-version: 4.0.2
bd-ticket-guard-ree-public-key: BOLuCqeZr/BQjVT0ztc0Zxs2oCIcGDnbsiR1sXmG/A9vt5QmQUHLUv4PGetwvwDi3DZMDQ/MP9qYtaEwiBbmpyI=
passport-sdk-version: 5.19.0
accept: */*
x-tt-request-tag: t=1;n=1;s=0
x-ss-stub: 2DAF08565BCBF5958612BEBA4A070944
x-ss-dp: 482431
x-tt-trace-id: 00-ad4da0670d83d62e69cdc304bdf75c7f-ad4da0670d83d62e-01
accept-encoding: gzip, deflate
x-argus: 42kuaw==
x-gorgon: 840400c90800101888f105dd95d9baf3487aeb03709ec64f7689
x-helios: yTIAT9VRP9cMS0Fxzsa4qRnMW13COGIeqE/4aXVRCnOEeNsm
x-khronos: 1798203875
x-ladon: AAAAAA==
x-medusa: 5mkua84iYaGqHCMo3NyAR8EE4j1HmAEC6JrPL5uqABGIFBhz0ojvfYcHgrhgWnkPQwvMug9BPrUuq2gRMtf+BzQ2h/B4Lwol1YDpPty6krEHNE5KLRDvZ76FIKCD61ByPVPT5q0GnwSj12GfCaKJF/D46v7DBlTbTQv1rEQXEDk6vzatSWJxQXewyUWrHeT+KKQV79TP2Jfx2a4ASndzhHrDGABBtZQ+4XJ4LiyJ5DkJ5yPRj8eywvh/kWh9ERKMjezvuwyC+4K7czY/L0bCefgHkU8p3ujfdxmItRbNUvr1oU8cIEWsWdcWiRUNKRp/3zZ7Kb0TYQP44fFhlusgH1S/07MYJvpkv4Dyz2izwz+QqZCzW1HEcN2jA6+UEZjNPaA9fGx1YnAA5H54cnsn9o/uZ+eQ1Ao/nktjlAi5RJsFrtH4dETrTpK2kdrzS7oPN1flQedRXfGPAJ/Z4P6bqk2hTU4CStzA8o0jE4SwV7eb8QHXjT7hcAk1dtTL3lV8yiqPxDxJSMva3SkokWRMmVY4n5yjxc0FXqUxYaIMxb6uofLdY8wbFruObCc8IE6lfLER9m6EamcSfcukOZnPFKwdzASFwMC0B+8PC8xnin7s3PjN8VGW0EqtAUC+A5/ec5/9uspDENo2YPwDoeNaso2hup74kBMR5dSNig9k4Fd0rlCUxXkAXizZ4vEMDkGhP3d+o7gxSqK5yx8lsFxkkLmq0zVeWVvoHjEil47N1ugsaEBOKMvHMzVj6zA9LLdKXazJzcyp0h73Og3XBWdLvY6sDa36A5PfOHwOAFSzb9jhKzdDTgWNV/QN+0wYYjp8ePgvK7ZVAA5K2yiLB61x5+ztTSIyYqOectranfUVSmn7bmP//yed//8nlRt5
```
- **响应头**：
```http
server: Tengine
content-type: text/plain; charset=utf-8
content-length: 56
date: Fri, 25 Dec 2026 13:04:36 GMT
x-tt-logid: 20261225210436BD8157689CAA0503E3E0
strict-transport-security: max-age=31536000; includeSubDomains
tt-idc-switch: 10000@20261225013115
server-timing: inner; dur=37
x-tt-trace-host: 010cee85d791c1dcc3c099d2ae995df9c0e922cd512fe98c96fdff285264b44b7523b39403c1793fddce22a58b92528ec2f322a4ad513319319e9ded6b7da2f7c6628a1320f0179f22166ea855b58681a9144c065c407622298d7aafa0a1082b52133408a4a1d54fa3172a74118d546bff
x-tt-trace-tag: id=03;cdn-cache=miss;type=dyn
x-tt-trace-id: 00-ad4da0670d83d62e69cdc304bdf75c7f-ad4da0670d83d62e-01
x-tt-timestamp: 1798203876.723
server-timing: cdn-cache;desc=MISS,edge;dur=0,origin;dur=88
via: ens-dynamic5.cn9700[88,0]
timing-allow-origin: *
eagleid: 7595f62717982038766487075e
```

#### #19 `id=709`  `POST https://api0-normal-hl.doubao.com/location/info/`

- **时间**：`2026-12-25 21:04:36.553`（`T+8.90s`） | **状态**：`200` | **包体**：req=`820 B`, res=`211 B` | **连接文件前缀**：`1798203874335383-370`
- **完整 URL**：
```text
https://api0-normal-hl.doubao.com/location/info/?app_id=482431&sdk_version=2.20.6&openudid=&dora_status=0&carrier=&screen_height=896.0&region=CN&doubao_device_brand=iPhone&device_type=iPhone12,1&channel=App%20Store&flow_app_variant=doubao&carrier_region=&flow_build_branch=release/261214&update_version_code=16030045&iid=2319294798818352&doubao_device_platform=iphone&pkg_type=release_version&system_language_detail=zh-CN&build_number=16030045&aid=482431&device_id=2319294798814256&doubao_device_type=iPhone12,1&sim_region=&uid=&language=zh&doubao_update_version_code=16030045&app_name=nova_ai&mcc_mnc=&version_name=16.3.0&app_language=zh&flow_git_commit_id=cbebe980312827637edb9246c93c7ac90f08136d&enterprise_mode=0&flow_process_name=Grace&user_is_login=0&ttnet_timeout_millis=15000&is_dora_user=0&device_platform=iphone&ttnet_heartbeat_interval=15&klink_egdi=AAJIctfuKz556wM4YXzpSBLXK38V-ZOvrZLpjs8M9Comi91nXXvcDVHa&app_version=16.3.0&flow_process_id=45427&device_brand=iPhone&doubao_os_version=16.1.1&flow_build_job_id=1026699840&use-olympus-account=1&version_code=16.3.0&os_version=16.1.1&screen_width=414.0&tz_name=Asia/Shanghai&ac=WIFI&cellularProvider=App%20Store
```
- **请求头**：
```http
host: api0-normal-hl.doubao.com
content-length: 820
bd-ticket-guard-version: 3
bd-ticket-guard-sec-ts: #SUXXBMvuy6tdFBtMIrMj0eMtKeuwFlroPU7i/btjYZv1G2w5/XaruPYzbGZ6
bd-ticket-guard-iteration-version: 3
bd-ticket-guard-client-data: eyJyZXFfY29udGVudCI6InRpY2tldCxwYXRoLHRpbWVzdGFtcCIsInJlcV9zaWduX3JlZSI6IndjWUgySXB5ZVJzdGpOUHNhSlladnhuaTVBT1I2ZUNZMFlHNjBWTUtYZEk9IiwidGltZXN0YW1wIjoxNzk4MjAzODc1fQ==
sdk-version: 2
content-type: application/x-www-form-urlencoded
bd-ticket-guard-static-sign: MEUCIH8QiKufJ/2lG2SyPP9QH2gxMJ6tLVjzlKE9A0rHvtPvAiEA/jVOEVDL1APw3aVVcXKMxeRHX6mSjWKS08ITJXYiIA0=
user-agent: Grace 16.3.0 rv:16030045 (iPhone; iOS 16.1.1; zh_CN) Cronet
x-vc-bdturing-sdk-version: 4.0.2
tt-request-time: 1798203875745
passport-sdk-version: 5.19.0
bd-ticket-guard-ree-public-key: BOLuCqeZr/BQjVT0ztc0Zxs2oCIcGDnbsiR1sXmG/A9vt5QmQUHLUv4PGetwvwDi3DZMDQ/MP9qYtaEwiBbmpyI=
x-tt-request-tag: t=0;n=1;s=0
passport-sdk-settings: device_transfer_s_0,device_transfer_ab_0
x-ss-stub: F6F00B11B2F3EC7191666344EEA294D9
x-ss-dp: 482431
x-tt-trace-id: 00-ad4da3440d83d62e69cdc30a9ad75c7f-ad4da3440d83d62e-01
accept-encoding: gzip, deflate
cookie: passport_csrf_token=4038ee9316338899fa9320dce4d259e4
cookie: passport_csrf_token_default=4038ee9316338899fa9320dce4d259e4
cookie: odin_tt_v2=cc8c4224e842fb6dd8cf4b11538b2d2f445607134af7dc65c9366d6b286fb7c954a9fb062ab4784e3c890a9f1dc0c8a105537f19f3e62311ebade5dd16eeb5f24a7356989bdfb9d9d7de9d342cfa74065a085565f89e76eac7255c1508885c4723f164b479c68db90b6498e61e9092db
cookie: install_id=2319294798818352
cookie: ttreq=1$367efd3143c7a7497f1c28b319da6e96bdb7f6e4
cookie: odin_tt=ed433f8947912c625f191da1a74a9adab788ccfd2eab4e315e8b442d1083354f245abf18f118e3b9b83df4fef084dc992a72225f2315b20abcfcc3d59594767bb87f4ce525ae235daa4f75d4c919ebe4
x-argus: 42kuaw==
x-gorgon: 840400bf0800d6dfa417afa056e24813efb99e8e05d49e69fa28
x-helios: +3XtIf3o4p8dPqptuszgnLEP2JCtyg2NXNoznp+2KDavu4nd
x-khronos: 1798203875
x-ladon: AAAAAA==
x-medusa: 5mkua84iYaGqHCMo3NyAR8EE4j2rZgECw9bPjm2dXwFNEhhLgTp4zf41lA/npQLOzIkxJs31oKTJLfCwkJ636enstW3xLEFRUT1JUZ5oydCs1yotLZhbJQayrdxmgQAbvFqnmh14yqsbMW7xBfs0K9wysHNnkbcgqsZaTomIcp7aB2aS0D0Skm5M2aQGN75GE0nL0XgZbDPn20teAe6+cUugnypSG8NzVmGgu5cAMOn7vEmAj7CafYDdSs8VAs/lIUQr5Ovv95jC5TXgYUv2KaW33jqI61QPb3u/eJ4mceoiqlGw6ZdFpK0eQj7pZVV1gw+NRDvW575QoYXcTARFnR5fVk9WzK68f3nGGIsqQ8QL7jHBXZVrn3iiRhDicWWdUUZ8vJhX07+guJ3ZebjHtWhUjmQZCi/UCAaxDBwjbci+eHCXNwKArvkdJlRNBwArrb8xUUKZr5B6dMSwsqpw1vJ5OuQtwtQ1gAvzfXoce+tOKUogOykXXEzsEneT6sPBUR7AVv7u3J0wIRgP00wLUYkKgNsLkBm7sMZBLwsm7f+TsDPjXLPxdEV75c1n87C2wZJHb8Wqe7Ztbbd1816OHR29O2RQ4j3UteOZhjwZRsiNN8gHX8tO3KMXigCvNdxNUIzH//uHZf/7h22PEQ==
```
- **响应头**：
```http
date: Fri, 25 Dec 2026 13:04:37 GMT
content-type: application/json; charset=utf-8
vary: Accept-Encoding
x-tt-logid: 20261225210436437CEC9294C5343DEDB0
to-env: 
x-tt-agw-login: 0
x-agw-info: a_nOVsab-W1wxMNGgTA9lx8yuhJOJ2ZKtUoKHry7L8t7gKjICluj4lnkVwtedF6SW1X25RywUW9l8QPa11MQhzLmjzTEMgu0ZqIypnI6CNgZo53NfVNGz7gMz5gPnLBcb2LwEpivtBeCftMfXNS7SH-q5XFYax9cdKVgjtDaT2Mbft67nQ==
server-timing: inner; dur=25,tt_agw; dur=21
tt-idc-switch: 10000@20261225013115
x-tt-trace-host: 01b7c609297b06af7fa416a5c51ebb66b143f407934ffe904ff505b6049aea2614012f6614361e0321200066e3d6556a3d3bbfffc70e5188c08a9d38829125b707bc69dd4db2e75754d03236e4093104c2
x-tt-trace-tag: id=00;cdn-cache=miss
x-tt-trace-id: 00-ad4da3440d83d62e69cdc30a9ad75c7f-ad4da3440d83d62e-01
server: TLB
x-tt-timestamp: 1798203877.008
content-encoding: gzip
```

#### #22 `id=768`  `POST https://log.snssdk.com/service/3/device_sdk/stats_collect/`

- **时间**：`2026-12-25 21:04:40.831`（`T+13.18s`） | **状态**：`200` | **包体**：req=`1958 B`, res=`693 B` | **连接文件前缀**：`1798203880831033-394`
- **完整 URL**：
```text
https://log.snssdk.com/service/3/device_sdk/stats_collect/?webcast_gps_access=2&flow_process_name=Grace&app_version=16.3.0&system_language_detail=zh-CN&channel=App%20Store&device_brand=iPhone&webcast_sdk_version=3731&need_personal_recommend=1&cellularProvider=App%20Store&pkg_type=release_version&device_id=2319294798814256&app_name=nova_ai&dora_status=0&app_language=zh&gamecp_sdk_version=3730&doubao_update_version_code=16030045&flow_build_job_id=1026699840&doubao_os_version=16.1.1&ttnet_timeout_millis=15000&flow_app_variant=doubao&tz_name=Asia/Shanghai&ecom_sdk_version=45900&build_number=16030045&is_dora_user=0&enterprise_mode=0&live_request_from_jsb=1&doubao_device_type=iPhone12,1&region=CN&flow_process_id=45427&device_type=iPhone12,1&user_is_login=0&openudid=&use-olympus-account=1&klink_egdi=AAJIctfuKz556wM4YXzpSBLXK38V-ZOvrZLpjs8M9Comi91nXXvcDVHa&flow_git_commit_id=cbebe980312827637edb9246c93c7ac90f08136d&uid=&doubao_device_brand=iPhone&screen_width=414.0&screen_height=896.0&aid=482431&flow_build_branch=release/261214&ttnet_heartbeat_interval=15&version_name=16.3.0&version_code=16.3.0&doubao_device_platform=iphone&device_platform=iphone&language=zh&os_version=16.1.1&sim_region=&iid=2319294798818352&ac=WIFI&carrier_region=&carrier=&webcast_app_id=482431&update_version_code=16030045&webcast_language=zh&webcast_appid=482431&mcc_mnc=&live_sdk_version=12010001
```
- **请求头**：
```http
host: log.snssdk.com
content-length: 1958
passport-sdk-settings: device_transfer_s_0,device_transfer_ab_0
bd-ticket-guard-sec-ts: #SUXXBMvuy6tdFBtMIrMj0eMtKeuwFlroPU7i/btjYZv1G2w5/XaruPYzbGZ6
sdk-version: 2
content-type: application/octet-stream;tt-data=a
bd-ticket-guard-static-sign: MEUCIH8QiKufJ/2lG2SyPP9QH2gxMJ6tLVjzlKE9A0rHvtPvAiEA/jVOEVDL1APw3aVVcXKMxeRHX6mSjWKS08ITJXYiIA0=
user-agent: Grace 16.3.0 rv:16030045 (iPhone; iOS 16.1.1; zh_CN) Cronet
tt-request-time: 1798203880827
x-vc-bdturing-sdk-version: 4.0.2
passport-sdk-version: 5.19.0
accept: application/json
x-tt-request-tag: t=0;n=1;s=0
x-ss-stub: A021B2F2E3A70A8D1B469F2C3AA468AC
x-tt-trace-id: 00-ad4db71e0d83d62e69cdc30a15275c7f-ad4db71e0d83d62e-01
accept-encoding: gzip, deflate
cookie: passport_csrf_token=4038ee9316338899fa9320dce4d259e4
cookie: passport_csrf_token_default=4038ee9316338899fa9320dce4d259e4
cookie: odin_tt_v2=cc8c4224e842fb6dd8cf4b11538b2d2f445607134af7dc65c9366d6b286fb7c954a9fb062ab4784e3c890a9f1dc0c8a105537f19f3e62311ebade5dd16eeb5f24a7356989bdfb9d9d7de9d342cfa74065a085565f89e76eac7255c1508885c4723f164b479c68db90b6498e61e9092db
cookie: install_id=2319294798818352
cookie: ttreq=1$367efd3143c7a7497f1c28b319da6e96bdb7f6e4
cookie: odin_tt=ed433f8947912c625f191da1a74a9adab788ccfd2eab4e315e8b442d1083354f245abf18f118e3b9b83df4fef084dc992a72225f2315b20abcfcc3d59594767bb87f4ce525ae235daa4f75d4c919ebe4
x-argus: 6Gkuaw==
x-gorgon: 840440a8080087c8085f2cb903530287c219a8bd34bfb66bef37
x-helios: d6wjQ3vZIebLqYfzMMFXtaEowDRYMxEl1iyczTG4MEUXU4Ny
x-khronos: 1798203880
x-ladon: AAAAAA==
x-medusa: 7Wkua8UiYaGhHCMo19yAR8oE4j0kJgECfnvOoj1pfAELERj6I1I+TX4ESYZ5sZPOWeR+Q1LW2Ij03SoVv70haLKN62jvTLBmuJN2zV4zLTwtxTLD9ZpODLTBPjMWQhTtJdRQwAUejDESG7y7JpDbJ/KNeE5j7/rQwae61Zj4BSJVdbu14Q4vrOYwEgggulx4rqK/+BFG7G9XBAMiVBFN9lhTzFZxaeiLiAdCGKKwRp26LUPcasYTSs9lTBVk2ct0c75tIekYVl+uUCFnskJQvhLEe4SGsr5+iZZIP8jtT1ndkR4RTXQ9taJnTeINqaICccRl+d4Ok9bKHcpydfezKNjB+v4nlxkCv8MWlvw/xtN+sKmOSRjBV22X70JiY4oHDt8q+SSYsJNAIOKconYsgnGmfOxfd//0PsO8Y1grhyPrpQz/xkDI0ioiEL9KWDGjZ9fWqGP+2G/nInIQLc0pWywbMsnhhanQ0Ihhtaz9rrtl5SByX7M8CWJgiC1W2g3VvrXTsF7G+0u/L+ZLWEtgQ0uxOb9rd4NdbAHssqoYiDl2vojkiRwzmTqyDxYvuJVaeTOupto7jZsb2luIvFX84Br1rpke3JMPPvpkGoUXYPuzlYfTSWCJ7LeMTju7LjNr70fv//hHYv/4R2r3bQ==
```
- **响应头**：
```http
server: Tengine
content-type: application/json; charset=utf-8
date: Fri, 25 Dec 2026 13:04:41 GMT
vary: Accept-Encoding
x-tt-logid: 20261225210441107A9ADA00C770066BA3
tt-idc-switch: 10000@20261225013115
server-timing: inner; dur=22
x-tt-trace-host: 010cee85d791c1dcc3c099d2ae995df9c0026636e9859c86e6fde16a06d7e5a456e5db038c882472e51acde6a22a3ab853f7aba20b2bec0a31f7ae34116f9a8667052a149edf8d746ce7a66fb04ce5f1adc8051ad7c0dd5d49852b4df484654111c62702f7efb00458e10daa643d0f10cbdcb9f66eda28a75cfe12e7d890915683
x-tt-trace-tag: id=03;cdn-cache=miss;type=dyn
x-tt-trace-id: 00-ad4db71e0d83d62e69cdc30a15275c7f-ad4db71e0d83d62e-01
content-encoding: gzip
server-timing: cdn-cache;desc=MISS,edge;dur=0,origin;dur=68
via: dynamic15.cn6400[68,0]
timing-allow-origin: *
eagleid: 75959ba317982038815761027e
```

#### #23 `id=839`  `POST https://api0-normal-hl.doubao.com/passport/dtrait/sinr/`

- **时间**：`2026-12-25 21:04:52.434`（`T+24.78s`） | **状态**：`200` | **包体**：req=`2032 B`, res=`69 B` | **连接文件前缀**：`1798203874335383-370`
- **完整 URL**：
```text
https://api0-normal-hl.doubao.com/passport/dtrait/sinr/?is_dora_user=0&aid=482431&flow_build_job_id=1026699840&flow_process_name=Grace&ac=WIFI&app_name=nova_ai&doubao_update_version_code=16030045&os_version=16.1.1&iid=2319294798818352&update_version_code=16030045&app_version=16.3.0&version_name=16.3.0&screen_width=414.0&user_is_login=0&use_new_token_expire_rule=1&klink_egdi=AAJIctfuKz556wM4YXzpSBLXK38V-ZOvrZLpjs8M9Comi91nXXvcDVHa&app_version_in_dbact_sdk=16.3.0.45&doubao_account_sdk_version=0.0.2&flow_build_branch=release/261214&device_id=2319294798814256&device_brand=iPhone&resolution=828*1792&os_type=5&app_language=zh&flow_app_variant=doubao&system_language_detail=zh-CN&passport_support_flow=flow_ban,verify&tz_name=Asia/Shanghai&region=CN&pkg_type=release_version&dora_status=0&passport-sdk-version=5.19.0&ssmix=a&carrier=&mcc_mnc=&channel=App%20Store&flow_git_commit_id=cbebe980312827637edb9246c93c7ac90f08136d&install_id=2319294798818352&openudid=&disable_dynamic_renewal=0&carrier_region=&is_from_ttaccountsdk=1&screen_height=896.0&doubao_device_type=iPhone12,1&version_code=16.3.0&doubao_device_brand=iPhone&uid=&cellularProvider=App%20Store&device_type=iPhone12,1&build_number=16030045&enterprise_mode=0&device_platform=iphone&use-olympus-account=1&terminal_type=4&language=zh&flow_process_id=45427&doubao_device_platform=iphone&sim_region=&multi_login=1&identity_token_client_request=1&doubao_os_version=16.1.1&klink_egdi=AAJIctfuKz556wM4YXzpSBLXK38V-ZOvrZLpjs8M9Comi91nXXvcDVHa&doubao_os_version=16.1.1&build_number=16030045&mcc_mnc=&is_dora_user=0&flow_build_job_id=1026699840&region=CN&app_language=zh&flow_process_id=45427&user_is_login=0&doubao_update_version_code=16030045&uid=&dora_status=0&ttnet_heartbeat_interval=15&openudid=&cellularProvider=App%20Store&carrier_region=&flow_build_branch=release/261214&carrier=&pkg_type=release_version&flow_app_variant=doubao&language=zh&version_name=16.3.0&app_version=16.3.0&app_name=nova_ai&screen_height=896.0&system_language_detail=zh-CN&device_id=2319294798814256&flow_git_commit_id=cbebe980312827637edb9246c93c7ac90f08136d&version_code=16.3.0&update_version_code=16030045&device_type=iPhone12,1&channel=App%20Store&screen_width=414.0&device_brand=iPhone&os_version=16.1.1&tz_name=Asia/Shanghai&aid=482431&doubao_device_brand=iPhone&ttnet_timeout_millis=15000&doubao_device_platform=iphone&iid=2319294798818352&ac=WIFI&sim_region=&enterprise_mode=0&doubao_device_type=iPhone12,1&use-olympus-account=1&flow_process_name=Grace&device_platform=iphone
```
- **请求头**：
```http
host: api0-normal-hl.doubao.com
content-length: 2032
bd-ticket-guard-version: 3
bd-ticket-guard-client-cert: cHViLkJLb2J6WVhwUDZiVDNBS2p3dlZKSjlZa29aVFRES2pJRnlUR014aTdRVTBqZ3hMbytiT2RQUnBpUnErYkFnd0F4OHNxSW01bnVHbHRuQlgyZG9YTG02OD0=
bd-ticket-guard-iteration-version: 3
bd-ticket-guard-sec-ts: #SUXXBMvuy6tdFBtMIrMj0eMtKeuwFlroPU7i/btjYZv1G2w5/XaruPYzbGZ6
bd-ticket-guard-client-data: eyJyZXFfY29udGVudCI6InRpY2tldCxwYXRoLHRpbWVzdGFtcCIsInJlcV9zaWduX3JlZSI6IldWNklnanRjVDhldVZONW9yQnFhMUJlNjBidUlrUUJ1dTFVWHRPZTRlSlU9IiwidGltZXN0YW1wIjoxNzk4MjAzODkyfQ==
sdk-version: 2
content-type: application/x-www-form-urlencoded
bd-ticket-guard-static-sign: MEUCIH8QiKufJ/2lG2SyPP9QH2gxMJ6tLVjzlKE9A0rHvtPvAiEA/jVOEVDL1APw3aVVcXKMxeRHX6mSjWKS08ITJXYiIA0=
bd-ticket-guard-server-cert-sn: 533240336124694022040808462028007165443034493949
user-agent: Grace 16.3.0 rv:16030045 (iPhone; iOS 16.1.1; zh_CN) Cronet
x-vc-bdturing-sdk-version: 4.0.2
tt-request-time: 1798203892430
x-tt-passport-csrf-token: 4038ee9316338899fa9320dce4d259e4
bd-ticket-guard-ree-public-key: BOLuCqeZr/BQjVT0ztc0Zxs2oCIcGDnbsiR1sXmG/A9vt5QmQUHLUv4PGetwvwDi3DZMDQ/MP9qYtaEwiBbmpyI=
passport-sdk-version: 5.19.0
passport-sdk-sign: x-tt-token
x-tt-request-tag: t=0;n=1;s=0
passport-sdk-settings: device_transfer_s_0,device_transfer_ab_0,x-tt-token
x-ss-stub: 6A75DA39171F97F1C3ADACCFF5C892CF
x-ss-dp: 482431
x-tt-trace-id: 00-ad4de4720d83d62e69cdc3057e575c7f-ad4de4720d83d62e-01
accept-encoding: gzip, deflate
cookie: passport_csrf_token=4038ee9316338899fa9320dce4d259e4
cookie: passport_csrf_token_default=4038ee9316338899fa9320dce4d259e4
cookie: odin_tt_v2=cc8c4224e842fb6dd8cf4b11538b2d2f445607134af7dc65c9366d6b286fb7c954a9fb062ab4784e3c890a9f1dc0c8a105537f19f3e62311ebade5dd16eeb5f24a7356989bdfb9d9d7de9d342cfa74065a085565f89e76eac7255c1508885c4723f164b479c68db90b6498e61e9092db
cookie: install_id=2319294798818352
cookie: ttreq=1$367efd3143c7a7497f1c28b319da6e96bdb7f6e4
cookie: odin_tt=ed433f8947912c625f191da1a74a9adab788ccfd2eab4e315e8b442d1083354f245abf18f118e3b9b83df4fef084dc992a72225f2315b20abcfcc3d59594767bb87f4ce525ae235daa4f75d4c919ebe4
x-argus: 82kuaw==
x-gorgon: 8404205e08000266b67c95f5a8eab48ff31e36edc2e8e9028164
x-helios: TFqLPO0Hp7iW/uzoMdmTny0xzIhak9dOPKQb1WYdbJWxSr0q
x-khronos: 1798203891
x-ladon: AAAAAA==
x-medusa: 9mkua94iYaG6HCMozNyAR9EE4j2x+QECEibOYv9dLAG2HRnkYYvxCDKbT5FT918c1Si6K+k0F9f8dTLj12FfqWlJ6Vp+CvXCqzzP65cXG8Irv8TGdzqaxxW+WOys1PtKIAoWD/0KL2zmYocsco/Osxt7JZh4rUXnIWea0qwvvVrXW5pHB3CuML4g6qOryzUUOK0aRawhmu47r2CE6DbfNFoM0vauo7C3NmxlD4/Hq/ij7KTVNjF0APoqt/qwHho1YgA2PKi8A6es5/YFrxjq5R8/pvGyjr7hZAVQGJ8gazcuFQQZKias+5KC6hGyl0t/e8iOqyUIbsshCF/xalaDg+VsOW59PC6HTftvxUmKAtWN8X/ae0zh9l/kwqDZIHtNE+heDy4BMvKWol3ofRUk5EXqSt6n2Qxu+K3pedQgl18nLN0bYizCENk/Gw1sbwW9p/9tfym/YI1u+8ph7fEFwNZkgws+yJJblIFvaemCQefotbibfjy8sJYrbgKgv4OTM10k2L1ePG+Keg7JdmNwAe3LukPWncrNWvTDVC4R+K4qxGzxIHhWFtfzxP2n5ywnSUqzt3OVeB6xa4AuG+9/UXblS0DS7M9pLDOdMZypQpmew1N9gVn/hHoxKi0XG6UcqzcY//7niP/+54AjVQ==
```
- **响应头**：
```http
date: Fri, 25 Dec 2026 13:04:52 GMT
content-type: application/json; charset=utf-8
content-length: 69
x-tt-logid: 20261225210452437CEC9294C5343DF1F5
tt-idc-switch: 10000@20261225013115
server-timing: inner; dur=17
x-tt-trace-host: 01b7c609297b06af7fa416a5c51ebb66b143f407934ffe904ff505b6049aea2614012f6614361e0321200066e3d6556a3d5d04efe3ee2446a0a8da9a3cd62045833e1f047008f34535138573c0f05ad4ac
x-tt-trace-tag: id=00;cdn-cache=miss
x-tt-trace-id: 00-ad4de4720d83d62e69cdc3057e575c7f-ad4de4720d83d62e-01
server: TLB
x-tt-timestamp: 1798203892.792
```

#### #25 `id=864`  `POST https://security.snssdk.com/api/byte/config/v5/`

- **时间**：`2026-12-25 21:05:10.201`（`T+42.55s`） | **状态**：`200` | **包体**：req=`9 B`, res=`38 B` | **连接文件前缀**：`1798203910201152-404`
- **完整 URL**：
```text
https://security.snssdk.com/api/byte/config/v5/?is_dora_user=0&aid=482431&flow_build_job_id=1026699840&flow_process_name=Grace&ac=WIFI&app_name=com.bot.doubao&doubao_update_version_code=16030045&os_version=16.1.1&iid=2319294798818352&update_version_code=16030045&app_version=16.3.0&device_model=iPhone12%2C1&version_name=16.3.0&et=0&screen_width=414.0&user_is_login=0&klink_egdi=AAJIctfuKz556wM4YXzpSBLXK38V-ZOvrZLpjs8M9Comi91nXXvcDVHa&flow_build_branch=release%2F261214&device_id=2319294798814256&device_brand=iPhone&app_language=zh&flow_app_variant=doubao&system_language_detail=zh-CN&uvc=16030045&locale_identifier=zh_CN&tz_name=Asia%2FShanghai&region=CN&dora_status=0&pkg_type=release_version&country=CN&carrier=&mcc_mnc=&channel=App%20Store&flow_git_commit_id=cbebe980312827637edb9246c93c7ac90f08136d&openudid=&carrier_region=&screen_height=896.0&doubao_device_type=iPhone12%2C1&version_code=16030045&doubao_device_brand=iPhone&uid=&cellularProvider=App%20Store&dht=iPhone12%2C1&device_type=iPhone12%2C1&build_number=16030045&enterprise_mode=0&device_platform=iphone&use-olympus-account=1&language=zh-Hans-CN&flow_process_id=45427&doubao_device_platform=iphone&sim_region=&aa=Axe_6&doubao_os_version=16.1.1&webcast_app_id=482431&live_sdk_version=12010001&gamecp_sdk_version=3730&webcast_appid=482431&live_request_from_jsb=1&aid=482431&webcast_gps_access=2&ecom_sdk_version=45900&need_personal_recommend=1&webcast_language=zh&webcast_sdk_version=3731
```
- **请求头**：
```http
host: security.snssdk.com
content-length: 9
bd-ticket-guard-static-sign: MEUCIH8QiKufJ/2lG2SyPP9QH2gxMJ6tLVjzlKE9A0rHvtPvAiEA/jVOEVDL1APw3aVVcXKMxeRHX6mSjWKS08ITJXYiIA0=
x-tt-request-tag: t=0;n=1;s=1
x-vc-bdturing-sdk-version: 4.0.2
content-type: application/json
tt-request-time: 1798203910150
user-agent: Grace 16.3.0 rv:16030045 (iPhone; iOS 16.1.1; zh_CN) Cronet
bd-ticket-guard-sec-ts: #SUXXBMvuy6tdFBtMIrMj0eMtKeuwFlroPU7i/btjYZv1G2w5/XaruPYzbGZ6
sdk-version: 2
passport-sdk-settings: device_transfer_s_0,device_transfer_ab_0
passport-sdk-version: 5.19.0
x-ss-stub: 47C115CFD46F9F1A32A829530F31EC29
x-tt-trace-id: 00-ad4e29ca0d83d62e69cdc30427475c7f-ad4e29ca0d83d62e-01
accept-encoding: gzip, deflate
cookie: passport_csrf_token=4038ee9316338899fa9320dce4d259e4
cookie: passport_csrf_token_default=4038ee9316338899fa9320dce4d259e4
cookie: odin_tt_v2=cc8c4224e842fb6dd8cf4b11538b2d2f445607134af7dc65c9366d6b286fb7c954a9fb062ab4784e3c890a9f1dc0c8a105537f19f3e62311ebade5dd16eeb5f24a7356989bdfb9d9d7de9d342cfa74065a085565f89e76eac7255c1508885c4723f164b479c68db90b6498e61e9092db
cookie: install_id=2319294798818352
cookie: ttreq=1$367efd3143c7a7497f1c28b319da6e96bdb7f6e4
cookie: odin_tt=ed433f8947912c625f191da1a74a9adab788ccfd2eab4e315e8b442d1083354f245abf18f118e3b9b83df4fef084dc992a72225f2315b20abcfcc3d59594767bb87f4ce525ae235daa4f75d4c919ebe4
x-argus: BWouaw==
x-gorgon: 840440670800d34b2b109252ccb03058d00c40a735bd0c6c2f9d
x-helios: SxRGDy4GCz/E9Lm+Pp49bOm6WsekXDTTO5shilWaVWwMDGYy
x-khronos: 1798203909
x-ladon: AAAAAA==
x-medusa: AGouayghYaFMHyMoOt+ARycH4j1WawECsPbPnDExNwGGFhh4cPyZ1BhSUYR6tyEaWmM+rI11xZDWFM62sHa38RSu2TkuZmU265oXgjjgsbC25fB8Iar24yi74EvOnJBszBbjrwRXp5WItC4uQXLJJcRZzR5n+VJ4ZC5akeG7sfMihUmFbDnRVWh0LbvNuOY0oVnFyNcQyK3TwxxFDR8ra0fytuVO91LkbTXidKIz8hvqOfjGKkptFqL+zBDlTgx9Epdr/Y91J4/xPDjvMZf+OrLe8zU5VLYFP8ioX9bq8auwHGw/Kdiq37I1D8E171T41qFqHPaaEjcbgeOzK8x2YXGhcB1HMJoND6Y+1QB3XLVGxiKra8bY01Wqw2qj6OGrmzGhcV3Kifp3FhSUBNtNBTw5NF25GwKYQJosH17PK0vRLYlrJVCZ/hdFO59+nF7ncvat3TTvF8LkruRXTPlwVNcHU9tEwZ15mh2zpSDpJQoTgiooIQkpzjFjk6Ds5+7zeqdtHBtMoMhAMZkowBh+nzDBt5bsL3u6uPpMdXN5XHz6yjCZWaoCW53eQ9Eoj8A1vFjY89OtbAzpt3HebZ9PuT/xFWBbdkl4B43aKoT7rjE49HEhRY3yrVDpZRwb78++vMNU//3P0f/9z9lGag==
```
- **响应头**：
```http
server: Tengine
content-type: text/plain; charset=utf-8
content-length: 38
date: Fri, 25 Dec 2026 13:05:11 GMT
x-tt-logid: 2026122521051175828BB3550F78331B39
to-env: 
x-agw-info: VdKh2lPv23ZP8PEK0rBVLkHuNXyWg5x_lUZ4RCQnmAYKba-iKtbHzM9MiCRvxuCiFqWeEqyIHi6SyUpo2iSovPZlIjD2sdUJk-xByW0w8olCFNvuabnpycycmi3b6FAaEOsU_q114Q2VyTG96nC1q63aYKq6kXQB6NKpVK0pXVzkTSDEzlCTBNLaS3G9DA==
server-timing: inner; dur=9,tt_agw; dur=5
strict-transport-security: max-age=31536000; includeSubDomains
tt-idc-switch: 10000@20261225013115
x-tt-trace-host: 017a1c8f2fe8440b1d6a01e5133f249dbec870fae6f04b17653b38665818bdc50cc0df1571c145c64142ec1c35f8a4155d970c92e1ba3140f36b4b141a6fecae153fabb8a8150a25380ada7ac48f9cd1505626cf867471f68de6a0a639c1b7130afc0a1320550011464af6c6fda145d1cd
x-tt-trace-tag: id=03;cdn-cache=miss;type=dyn
x-tt-trace-id: 00-ad4e29ca0d83d62e69cdc30427475c7f-ad4e29ca0d83d62e-01
server-timing: cdn-cache;desc=MISS,edge;dur=0,origin;dur=42
via: dynamic10.cn6400[42,0]
timing-allow-origin: *
eagleid: 75959b9e17982039114825789e
```

#### #26 `id=869`  `POST https://api0-normal-hl.doubao.com/location/info/`

- **时间**：`2026-12-25 21:05:10.247`（`T+42.59s`） | **状态**：`200` | **包体**：req=`810 B`, res=`211 B` | **连接文件前缀**：`1798203874335383-370`
- **完整 URL**：
```text
https://api0-normal-hl.doubao.com/location/info/?app_id=482431&sdk_version=2.20.6&device_type=iPhone12,1&use-olympus-account=1&doubao_update_version_code=16030045&iid=2319294798818352&sim_region=&build_number=16030045&doubao_device_type=iPhone12,1&app_name=nova_ai&language=zh&cellularProvider=App%20Store&doubao_os_version=16.1.1&screen_width=414.0&klink_egdi=AAJIctfuKz556wM4YXzpSBLXK38V-ZOvrZLpjs8M9Comi91nXXvcDVHa&version_name=16.3.0&flow_app_variant=doubao&doubao_device_platform=iphone&flow_git_commit_id=cbebe980312827637edb9246c93c7ac90f08136d&flow_build_job_id=1026699840&flow_process_name=Grace&openudid=&channel=App%20Store&carrier=&app_language=zh&os_version=16.1.1&ac=WIFI&screen_height=896.0&ttnet_timeout_millis=15000&user_is_login=0&doubao_device_brand=iPhone&flow_process_id=45427&system_language_detail=zh-CN&ttnet_heartbeat_interval=15&device_id=2319294798814256&uid=&app_version=16.3.0&region=CN&dora_status=0&carrier_region=&flow_build_branch=release/261214&version_code=16.3.0&is_dora_user=0&device_brand=iPhone&device_platform=iphone&aid=482431&pkg_type=release_version&mcc_mnc=&update_version_code=16030045&enterprise_mode=0&tz_name=Asia/Shanghai
```
- **请求头**：
```http
host: api0-normal-hl.doubao.com
content-length: 810
bd-ticket-guard-version: 3
bd-ticket-guard-sec-ts: #SUXXBMvuy6tdFBtMIrMj0eMtKeuwFlroPU7i/btjYZv1G2w5/XaruPYzbGZ6
bd-ticket-guard-iteration-version: 3
bd-ticket-guard-client-data: eyJyZXFfY29udGVudCI6InRpY2tldCxwYXRoLHRpbWVzdGFtcCIsInJlcV9zaWduX3JlZSI6IlRQTEZkUDZLNDZpb0RUdVBhRHM4MjdZMHdOYktaYW5GQmt6dStaamZUakU9IiwidGltZXN0YW1wIjoxNzk4MjAzOTA5fQ==
sdk-version: 2
content-type: application/x-www-form-urlencoded
bd-ticket-guard-static-sign: MEUCIH8QiKufJ/2lG2SyPP9QH2gxMJ6tLVjzlKE9A0rHvtPvAiEA/jVOEVDL1APw3aVVcXKMxeRHX6mSjWKS08ITJXYiIA0=
user-agent: Grace 16.3.0 rv:16030045 (iPhone; iOS 16.1.1; zh_CN) Cronet
x-vc-bdturing-sdk-version: 4.0.2
tt-request-time: 1798203910152
passport-sdk-version: 5.19.0
bd-ticket-guard-ree-public-key: BOLuCqeZr/BQjVT0ztc0Zxs2oCIcGDnbsiR1sXmG/A9vt5QmQUHLUv4PGetwvwDi3DZMDQ/MP9qYtaEwiBbmpyI=
x-tt-request-tag: t=0;n=1;s=1
passport-sdk-settings: device_transfer_s_0,device_transfer_ab_0
x-ss-stub: 44BCE306199B79B1F8DBCE54B1A68C96
x-ss-dp: 482431
x-tt-trace-id: 00-ad4e29ca0d83d62e69cdc30bcf675c7f-ad4e29ca0d83d62e-01
accept-encoding: gzip, deflate
cookie: passport_csrf_token=4038ee9316338899fa9320dce4d259e4
cookie: passport_csrf_token_default=4038ee9316338899fa9320dce4d259e4
cookie: odin_tt_v2=cc8c4224e842fb6dd8cf4b11538b2d2f445607134af7dc65c9366d6b286fb7c954a9fb062ab4784e3c890a9f1dc0c8a105537f19f3e62311ebade5dd16eeb5f24a7356989bdfb9d9d7de9d342cfa74065a085565f89e76eac7255c1508885c4723f164b479c68db90b6498e61e9092db
cookie: install_id=2319294798818352
cookie: ttreq=1$367efd3143c7a7497f1c28b319da6e96bdb7f6e4
cookie: odin_tt=ed433f8947912c625f191da1a74a9adab788ccfd2eab4e315e8b442d1083354f245abf18f118e3b9b83df4fef084dc992a72225f2315b20abcfcc3d59594767bb87f4ce525ae235daa4f75d4c919ebe4
x-argus: BWouaw==
x-gorgon: 8404006f080044549dc070ae5c4d63274fa9bf0ebce0029cfcb0
x-helios: dEZJMa7Jv8LhJD2XaPt0G5zj2s6/08y19/ASjZ0GdbM0F6O/
x-khronos: 1798203909
x-ladon: AAAAAA==
x-medusa: AGouayghYaFMHyMoOt+ARycH4j02QQECSvTPPFYcBgGOFBgq74TuS8mt+UGMRoz6Ei26W5nUgxJVHQk5LpE8Av9zWgL0jCa/Nix1F4mXC4a6DHZ1/f3uor9bIjOZqC4OoisqfXHH6WoEa6xQFCJpyoLAx9q6ii/gUDu2EXAGOxmY6EnUWpWvhNZ77qB7FT5XERHqPQ6QRh3/3bc4nP+ojZGKJlqMAP9e6s7LKdJOfKIVVGj11LRzlKexO7VUs4+O64u/RrSC/DcJ+9Ufo6J05bODRdG8UleczKVXg02VD1qwJ6ck1qC5obEFiuE2ZtxIler7TSYPTw5AXmLkuprpS2DXEW9rKRTRHsH00phY3g/FtmzfGvXIjkq8c3Y9GFNqr9Lxi613UQy3lRQryhz3dwp5JOFO9jEdjT77J02a3/pklitS2Aq/L0Y8PN9tNczaXqgcxifMUfvE7xmtxLd1lhzmHSQeF0NpYFetPCEUpd6igte8EXxvIjRUByFQGGsA1/1pboColUUq4I4VDeLmZhvIOSUdr+xPy5NrqMLUzoZZeZGeMKpXIN5DsLeSckuB80LTd9/vnotWFoDS5/PFSvNme3ie9uD8kSVV3XB1ZsLNe61P1j2CDljD+0/oSlVE5qfq//zXsv/817plKw==
```
- **响应头**：
```http
date: Fri, 25 Dec 2026 13:05:10 GMT
content-type: application/json; charset=utf-8
vary: Accept-Encoding
x-tt-logid: 20261225210510437CEC9294C5343DF833
to-env: 
x-tt-agw-login: 0
x-agw-info: xrF6kJuZh0qJwEKr1dHH4WVspOlx7vS4TGoRaxurPqnRP1DUy8mUBYsw2UJagnu3De0vxBgB1Q2tuS7rjpOUnG1PB2UTfApmfnV1s82Fy94sBqqW6quRe91QNrlGQ2r74-i7X0qnUn7Vuj_7t5vdNtjIcNjQeVZnr-c0zw3FzY6_9UzS-dg=
server-timing: inner; dur=29,tt_agw; dur=24
tt-idc-switch: 10000@20261225013115
x-tt-trace-host: 01b7c609297b06af7fa416a5c51ebb66b143f407934ffe904ff505b6049aea2614012f6614361e0321200066e3d6556a3d1a5a4e2ac9397bf7c4c5852453b0909743c29a20d579bdf14e46c029ed945372
x-tt-trace-tag: id=00;cdn-cache=miss
x-tt-trace-id: 00-ad4e29ca0d83d62e69cdc30bcf675c7f-ad4e29ca0d83d62e-01
server: TLB
x-tt-timestamp: 1798203910.790
content-encoding: gzip
```

#### #27 `id=872`  `POST https://keyhub.zijieapi.com/handshake`

- **时间**：`2026-12-25 21:05:10.602`（`T+42.95s`） | **状态**：`200` | **包体**：req=`272 B`, res=`1042 B` | **连接文件前缀**：`1798203910602156-406`
- **完整 URL**：
```text
https://keyhub.zijieapi.com/handshake
```
- **请求头**：
```http
host: keyhub.zijieapi.com
content-length: 272
x-tt-s-sign: MEUCIADLwS0yw8Y9CpH9lS0c+/OmSef1GpHQFapK9FnMa3NNAiEA+ScwayZytxaWR4oFGAAnLeVUcBaeaoDvxtTPXDdsrT4=
content-type: application/json
x-tt-request-tag: s=1
x-tt-trace-id: 00-ad4e2b6a0d83d62e69cdc309db275c7f-ad4e2b6a0d83d62e-01
user-agent: Mozilla/5.0 (iPhone; CPU iPhone OS 16_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Cronet Mobile/15E148 Safari/604.1
accept-encoding: gzip, deflate
cookie: passport_csrf_token=4038ee9316338899fa9320dce4d259e4
cookie: passport_csrf_token_default=4038ee9316338899fa9320dce4d259e4
cookie: odin_tt_v2=cc8c4224e842fb6dd8cf4b11538b2d2f445607134af7dc65c9366d6b286fb7c954a9fb062ab4784e3c890a9f1dc0c8a105537f19f3e62311ebade5dd16eeb5f24a7356989bdfb9d9d7de9d342cfa74065a085565f89e76eac7255c1508885c4723f164b479c68db90b6498e61e9092db
cookie: install_id=2319294798818352
cookie: ttreq=1$367efd3143c7a7497f1c28b319da6e96bdb7f6e4
cookie: odin_tt=ed433f8947912c625f191da1a74a9adab788ccfd2eab4e315e8b442d1083354f245abf18f118e3b9b83df4fef084dc992a72225f2315b20abcfcc3d59594767bb87f4ce525ae235daa4f75d4c919ebe4
x-neptune: -8|50:51:59:10:11:30:40:47:49:39:12:19:17
```
- **响应头**：
```http
server: Tengine
content-type: application/json
date: Fri, 25 Dec 2026 13:05:11 GMT
vary: Accept-Encoding
x-tt-logid: 202612252105110E6D9F241BE2E4A60D87
x-tt-s-cert-sign: MEUCIGbyqdVV8tvCdaEQFCxvINKmJ4AYdfD4hqN8qXAE/soHAiEAvrmQlsbCaQ5yi4fE2e22CRMqClZrb+ZKXK6MjDeb178=
x-tt-s-sign: MEUCIQDZSGl4wMCFgtdoYbMcYEsqa6YZ7MtFuAneBaWsx3XhoAIgJSjoSFhtFBWwP909y+uX7L/nFTXuPLQmL6tPs+P8KUM=
strict-transport-security: max-age=31536000; includeSubDomains
server-timing: inner; dur=9
x-tt-trace-host: 017a1c8f2fe8440b1d6a01e5133f249dbe903a9557dff5d27896f396f138c134b9e9d5f484571643e28cfc7bd9455f953f77e59f85406d9930691ae5486d1e06d249a3c32ac95cee643e2843e11606b24c5e301c21feb17f7275723914f6a527f09f83c8ca62c2a7c9a32b2e4363674eeb
x-tt-trace-tag: id=03;cdn-cache=miss;type=dyn
x-tt-trace-id: 00-ad4e2b6a0d83d62e69cdc309db275c7f-ad4e2b6a0d83d62e-01
x-tt-timestamp: 1798203911.885
content-encoding: gzip
server-timing: cdn-cache;desc=MISS,edge;dur=0,origin;dur=50
via: dynamic4.cn3532[50,0]
timing-allow-origin: *
eagleid: 6f01a82c17982039118584923e
```

#### #28 `id=874`  `CONNECT https://register.appattest.apple.com/`

- **时间**：`2026-12-25 21:05:11.231`（`T+43.58s`） | **状态**：`200` | **包体**：req=`0 B`, res=`0 B` | **连接文件前缀**：`1798203911231088-407`
- **完整 URL**：
```text
https://register.appattest.apple.com/
```
- **请求头**：
```http
Host: register.appattest.apple.com
Proxy-Connection: keep-alive
Connection: keep-alive
```

#### #31 `id=878`  `CONNECT https://register.appattest.apple.com/`

- **时间**：`2026-12-25 21:05:13.693`（`T+46.04s`） | **状态**：`200` | **包体**：req=`0 B`, res=`0 B` | **连接文件前缀**：`1798203913693958-408`
- **完整 URL**：
```text
https://register.appattest.apple.com/
```
- **请求头**：
```http
Host: register.appattest.apple.com
Proxy-Connection: keep-alive
Connection: keep-alive
```

#### #33 `id=884`  `POST https://keyhub.zijieapi.com/handshake`

- **时间**：`2026-12-25 21:05:28.111`（`T+60.46s`） | **状态**：`200` | **包体**：req=`272 B`, res=`1048 B` | **连接文件前缀**：`1798203910602156-406`
- **完整 URL**：
```text
https://keyhub.zijieapi.com/handshake
```
- **请求头**：
```http
host: keyhub.zijieapi.com
content-length: 272
x-tt-s-sign: MEUCIQDx2vJBU92W1mmpAB2HEXLVv8vUwS5UJEEO+9Pi9hbX/AIgdgZg/OOJmX/6OPKHSHK9kFXbkv6t91rUOi2i8u5YlDo=
content-type: application/json
x-tt-request-tag: s=1
x-tt-trace-id: 00-ad4e6fcd0d83d62e69cdc30b1b775c7f-ad4e6fcd0d83d62e-01
user-agent: Mozilla/5.0 (iPhone; CPU iPhone OS 16_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Cronet Mobile/15E148 Safari/604.1
accept-encoding: gzip, deflate
cookie: passport_csrf_token=4038ee9316338899fa9320dce4d259e4
cookie: passport_csrf_token_default=4038ee9316338899fa9320dce4d259e4
cookie: odin_tt_v2=cc8c4224e842fb6dd8cf4b11538b2d2f445607134af7dc65c9366d6b286fb7c954a9fb062ab4784e3c890a9f1dc0c8a105537f19f3e62311ebade5dd16eeb5f24a7356989bdfb9d9d7de9d342cfa74065a085565f89e76eac7255c1508885c4723f164b479c68db90b6498e61e9092db
cookie: install_id=2319294798818352
cookie: ttreq=1$367efd3143c7a7497f1c28b319da6e96bdb7f6e4
cookie: odin_tt=ed433f8947912c625f191da1a74a9adab788ccfd2eab4e315e8b442d1083354f245abf18f118e3b9b83df4fef084dc992a72225f2315b20abcfcc3d59594767bb87f4ce525ae235daa4f75d4c919ebe4
x-neptune: -8|50:51:59:10:11:30:40:47:49:39:12:19:17
```
- **响应头**：
```http
server: Tengine
content-type: application/json
date: Fri, 25 Dec 2026 13:05:28 GMT
vary: Accept-Encoding
x-tt-logid: 2026122521052867FE393DD29C28A39083
x-tt-s-cert-sign: MEYCIQDbM9/xTMu6B386HNyW4MUtevSHNv7x1z9Ipmv61iv4tAIhAIe6eydQ9wj7cZgS5jKPlI+GRFuL3kdY0seKP/Mr2NXH
x-tt-s-sign: MEUCICY4ouOln6VQX9CHFzVP3U/798jCn0T+L2UfbUjMSGYsAiEAwtOSM6xBkdtV7lpk2biEfP+i5caXq1Pn4Lwc2DW++zM=
strict-transport-security: max-age=31536000; includeSubDomains
server-timing: inner; dur=9
x-tt-trace-host: 017a1c8f2fe8440b1d6a01e5133f249dbe903a9557dff5d27896f396f138c134b9144e0f2c750bf602f122a99800c20387c37d980a03171c064e57a391cf2d3284c43c3698d9d067498f22b596c8d92811c13e2942789d664066672fe6637253fd
x-tt-trace-tag: id=03;cdn-cache=miss;type=dyn
x-tt-trace-id: 00-ad4e6fcd0d83d62e69cdc30b1b775c7f-ad4e6fcd0d83d62e-01
x-tt-timestamp: 1798203928.446
content-encoding: gzip
server-timing: cdn-cache;desc=MISS,edge;dur=0,origin;dur=97
via: dynamic4.cn3532[97,0]
timing-allow-origin: *
eagleid: 6f01a82c17982039283734542e
```

#### #34 `id=902`  `POST https://api0-normal-hl.doubao.com/biz/onboarding/is_hit_risk_word`

- **时间**：`2026-12-25 21:05:29.267`（`T+61.61s`） | **状态**：`200` | **包体**：req=`1908 B`, res=`711 B` | **连接文件前缀**：`1798203874335383-370`
- **完整 URL**：
```text
https://api0-normal-hl.doubao.com/biz/onboarding/is_hit_risk_word?device_type=iPhone12,1&language=zh&device_platform=iphone&screen_height=896.0&doubao_os_version=16.1.1&os_version=16.1.1&is_dora_user=0&region=CN&app_language=zh&flow_git_commit_id=cbebe980312827637edb9246c93c7ac90f08136d&carrier=&enterprise_mode=0&ttnet_heartbeat_interval=15&doubao_device_brand=iPhone&pkg_type=release_version&screen_width=414.0&device_brand=iPhone&klink_egdi=AAJIctfuKz556wM4YXzpSBLXK38V-ZOvrZLpjs8M9Comi91nXXvcDVHa&device_id=2319294798814256&build_number=16030045&app_version=16.3.0&doubao_device_platform=iphone&uid=&flow_build_branch=release/261214&dora_status=0&use-olympus-account=1&carrier_region=&app_name=nova_ai&flow_process_name=Grace&iid=2319294798818352&mcc_mnc=&openudid=&system_language_detail=zh-CN&flow_app_variant=doubao&aid=482431&doubao_device_type=iPhone12,1&cellularProvider=App%20Store&flow_process_id=45427&version_code=16.3.0&ac=WIFI&channel=App%20Store&sim_region=&flow_build_job_id=1026699840&update_version_code=16030045&doubao_update_version_code=16030045&version_name=16.3.0&ttnet_timeout_millis=15000&user_is_login=0&tz_name=Asia/Shanghai
```
- **请求头**：
```http
host: api0-normal-hl.doubao.com
content-length: 1908
x-vc-bdturing-sdk-version: 4.0.2
bd-ticket-guard-ree-public-key: BOLuCqeZr/BQjVT0ztc0Zxs2oCIcGDnbsiR1sXmG/A9vt5QmQUHLUv4PGetwvwDi3DZMDQ/MP9qYtaEwiBbmpyI=
doubao_device_platform: iphone
x-tt-request-tag: t=0;n=1;s=1
passport-sdk-version: 5.19.0
bd-ticket-guard-version: 3
doubao_os_version: 16.1.1
user-agent: Grace 16.3.0 rv:16030045 (iPhone; iOS 16.1.1; zh_CN) Cronet
passport-sdk-settings: device_transfer_s_0,device_transfer_ab_0
bd-ticket-guard-client-data: eyJyZXFfY29udGVudCI6InRpY2tldCxwYXRoLHRpbWVzdGFtcCIsInJlcV9zaWduX3JlZSI6InhiUEZHYVZwaGNnQmFDOTRUVVNUQ3dtVzFYXC9KT0hPWjVHMXZ6NFgyV2hrPSIsInRpbWVzdGFtcCI6MTc5ODIwMzkyOH0=
content-type: application/json; encoding=utf-8
doubao_device_brand: iPhone
bd-ticket-guard-iteration-version: 3
accept: application/json
sdk-version: 2
tt-request-time: 1798203929257
bd-ticket-guard-static-sign: MEUCIH8QiKufJ/2lG2SyPP9QH2gxMJ6tLVjzlKE9A0rHvtPvAiEA/jVOEVDL1APw3aVVcXKMxeRHX6mSjWKS08ITJXYiIA0=
doubao_update_version_code: 16030045
bd-ticket-guard-sec-ts: #SUXXBMvuy6tdFBtMIrMj0eMtKeuwFlroPU7i/btjYZv1G2w5/XaruPYzbGZ6
doubao_device_type: iPhone12,1
x-ss-stub: 0B59DC0E3B3242A962966F72B08E6DF4
x-ss-dp: 482431
x-tt-trace-id: 00-ad4e744d0d83d62e69cdc3026e575c7f-ad4e744d0d83d62e-01
accept-encoding: gzip, deflate
cookie: passport_csrf_token=4038ee9316338899fa9320dce4d259e4
cookie: passport_csrf_token_default=4038ee9316338899fa9320dce4d259e4
cookie: odin_tt_v2=cc8c4224e842fb6dd8cf4b11538b2d2f445607134af7dc65c9366d6b286fb7c954a9fb062ab4784e3c890a9f1dc0c8a105537f19f3e62311ebade5dd16eeb5f24a7356989bdfb9d9d7de9d342cfa74065a085565f89e76eac7255c1508885c4723f164b479c68db90b6498e61e9092db
cookie: install_id=2319294798818352
cookie: ttreq=1$367efd3143c7a7497f1c28b319da6e96bdb7f6e4
cookie: odin_tt=ed433f8947912c625f191da1a74a9adab788ccfd2eab4e315e8b442d1083354f245abf18f118e3b9b83df4fef084dc992a72225f2315b20abcfcc3d59594767bb87f4ce525ae235daa4f75d4c919ebe4
x-argus: GGouaw==
x-gorgon: 8404e0b108007c776a16d720dc4007039e3c4859ea2b39f00a64
x-helios: MmCvCcT5wMga66wMGStzxRYT+LHcvd3e/0ApavOL/jE/PC7U
x-khronos: 1798203928
x-ladon: AAAAAA==
x-medusa: HWouazUhYaFRHyMoJ9+ARzoH4j3CBAECZIHOF5DZFRFcFBniGqq6M7H7K7OpiiOwe0yZuLvsIC4CCyMmvmH2sQzGyg0YfjjXtAEQKRDiD2+HGfJ20VH1DytMSySfP6MWV9iKNf0IkYNqGp2Ctfl4tA6XxRM+seiMIOk8hDyc5E8t//h/WF2ZDckMdHy4GVHJUn2DX/iDQGXDnhurEQm6vY9xGTH/wHQ9P5Mm57//hY6Bk+wtQ5xA5BwGFVrCKJ9EubYkdY9wL66aeUgmwz2jVvdShjljbOt1I/8ubwLj8w5FCRTkyjLeMKClfaicmuB+SxHDfHAkudpP2GVaEZ+PO5BypGki9Jq8vb9jvic9b7Hyv67bL/Uk4w/lumNwkm4vIbPhxpdUNO6xKvL/MJ+eiVeF5Uio+51c2renTvqKYzp84ev1T/ztLcwkl7dTn5Tj/kCl+OjkUN61Pvo2dvTmPLQyLXUY1kNOjcUrJ45U+cI1K1GX9XvQz/YQOQkE0hAe7/FWKi+C4LFmX0VpXq6O453WqqbLQAt6NkG8jO1fBivU1LeQdD7ZXmOudUsMTWtemlcDPPDjYEYuTAaWyZAw+seG1ynJmJGKw7/cyuR7LrjLcFnzEUNksM4cNya5OAHANHM4//hHa//4R2P3ZA==
```
- **响应头**：
```http
date: Fri, 25 Dec 2026 13:05:29 GMT
content-type: application/json
vary: Accept-Encoding
x-tt-agw-login: 0
x-tt-logid: 20261225210529437CEC9294C5343DFEF5
server-timing: inner; dur=73,tt_agw; dur=66
x-envoy-response-flags: -
tt-idc-switch: 10000@20261225013115
x-tt-trace-host: 01b7c609297b06af7fa416a5c51ebb66b143f407934ffe904ff505b6049aea2614012f6614361e0321200066e3d6556a3d27048e518ce30faaece8ce897f85fd5164101b9c089dc0f234b578d9abe83adf
x-tt-trace-tag: id=00;cdn-cache=miss
x-tt-trace-id: 00-ad4e744d0d83d62e69cdc3026e575c7f-ad4e744d0d83d62e-01
server: TLB
x-tt-timestamp: 1798203929.649
content-encoding: gzip
```

#### #35 `id=1000`  `POST https://security.snssdk.com/api/byte/config/v5/`

- **时间**：`2026-12-25 21:06:04.604`（`T+96.95s`） | **状态**：`None` | **包体**：req=`9 B`, res=`0 B` | **连接文件前缀**：`1798203910201152-404`
- **完整 URL**：
```text
https://security.snssdk.com/api/byte/config/v5/?is_dora_user=0&aid=482431&flow_build_job_id=1026699840&flow_process_name=Grace&ac=WIFI&app_name=com.bot.doubao&doubao_update_version_code=16030045&os_version=16.1.1&iid=2319294798818352&update_version_code=16030045&app_version=16.3.0&device_model=iPhone12%2C1&version_name=16.3.0&et=0&screen_width=414.0&user_is_login=0&klink_egdi=AAJIctfuKz556wM4YXzpSBLXK38V-ZOvrZLpjs8M9Comi91nXXvcDVHa&flow_build_branch=release%2F261214&device_id=2319294798814256&device_brand=iPhone&app_language=zh&flow_app_variant=doubao&system_language_detail=zh-CN&uvc=16030045&locale_identifier=zh_CN&tz_name=Asia%2FShanghai&region=CN&pkg_type=release_version&dora_status=0&country=CN&carrier=&mcc_mnc=&channel=App%20Store&flow_git_commit_id=cbebe980312827637edb9246c93c7ac90f08136d&openudid=&carrier_region=&screen_height=896.0&doubao_device_type=iPhone12%2C1&version_code=16030045&doubao_device_brand=iPhone&uid=&cellularProvider=App%20Store&dht=iPhone12%2C1&device_type=iPhone12%2C1&build_number=16030045&enterprise_mode=0&device_platform=iphone&use-olympus-account=1&language=zh-Hans-CN&flow_process_id=45427&doubao_device_platform=iphone&sim_region=&aa=Axe_6&doubao_os_version=16.1.1&webcast_app_id=482431&webcast_appid=482431&aid=482431&live_request_from_jsb=1&webcast_sdk_version=3731&webcast_language=zh&webcast_gps_access=2&gamecp_sdk_version=3730&need_personal_recommend=1&live_sdk_version=12010001&ecom_sdk_version=45900
```
- **请求头**：
```http
host: security.snssdk.com
content-length: 9
bd-ticket-guard-static-sign: MEUCIH8QiKufJ/2lG2SyPP9QH2gxMJ6tLVjzlKE9A0rHvtPvAiEA/jVOEVDL1APw3aVVcXKMxeRHX6mSjWKS08ITJXYiIA0=
x-tt-request-tag: t=0;n=1;s=1
x-vc-bdturing-sdk-version: 4.0.2
content-type: application/json
tt-request-time: 1798203964550
user-agent: Grace 16.3.0 rv:16030045 (iPhone; iOS 16.1.1; zh_CN) Cronet
bd-ticket-guard-sec-ts: #SUXXBMvuy6tdFBtMIrMj0eMtKeuwFlroPU7i/btjYZv1G2w5/XaruPYzbGZ6
sdk-version: 2
passport-sdk-settings: device_transfer_s_0,device_transfer_ab_0
passport-sdk-version: 5.19.0
x-ss-stub: 47C115CFD46F9F1A32A829530F31EC29
x-tt-trace-id: 00-ad4efe3c0d83d62e69cdc307aa575c7f-ad4efe3c0d83d62e-01
accept-encoding: gzip, deflate
cookie: passport_csrf_token=4038ee9316338899fa9320dce4d259e4
cookie: passport_csrf_token_default=4038ee9316338899fa9320dce4d259e4
cookie: odin_tt_v2=cc8c4224e842fb6dd8cf4b11538b2d2f445607134af7dc65c9366d6b286fb7c954a9fb062ab4784e3c890a9f1dc0c8a105537f19f3e62311ebade5dd16eeb5f24a7356989bdfb9d9d7de9d342cfa74065a085565f89e76eac7255c1508885c4723f164b479c68db90b6498e61e9092db
cookie: install_id=2319294798818352
cookie: ttreq=1$367efd3143c7a7497f1c28b319da6e96bdb7f6e4
cookie: odin_tt=ed433f8947912c625f191da1a74a9adab788ccfd2eab4e315e8b442d1083354f245abf18f118e3b9b83df4fef084dc992a72225f2315b20abcfcc3d59594767bb87f4ce525ae235daa4f75d4c919ebe4
x-argus: O2ouaw==
x-gorgon: 8404a0b20800947c5cd277c627ef363636b64d51154c167a8f13
x-helios: m/bxPxXBuS4Ihq2Zcu2mHDa0/k0aop5HzgcowzxfpFOUwKKX
x-khronos: 1798203963
x-ladon: AAAAAA==
x-medusa: PmouaxYhYaFyHyMoBN+ARxkH4j24igECVAHP30hoXAF1HhgQ39OUZuS07a9BIr/y9tDKMr8G3s1iYcYjNelscXXHThfLAVPuv3d1SGstopNCKIzHIocKs/QDNLaUs/1RiCkpWCBHE3GyPI2onKV6OAMY2phd7Zk6O7HTkSumKXjwhLzsPoRkt778JH/dqHjiQvNkPBqUdm0dY0CvXuuB1ldU+FvOQZ0FuCFEZsachKDl1dpmiUOQbXOi3i8UpSSsDt9S/E2G7PgnMUEUoV7pZrcXjeb6V4F35qmqy7tDHoIZZTdVuja8y8U40bljnjlNgudmGweFuOyL1A3CI105btXmQv2FeMP9aP1R7X/xf1VOI+eIKiqKjGYw+ZCucOkJYny7UcSLPSSp/r4ENszOGxf4Vkt5W9bJBa8IpWQcJGpkPXRhd781QS15Sh1J5HF62vOwVoK0MZMsXvlfgQrMWF+nzgOqcXN1+6FZx0fyiqwIdg669nWGtDWEfdHL+YxN0X3YtVnTYkdGgar7gw3QjYaJl0iSWK0//EbZbgQveqnaBr6AXB56/ZOi/NicOJcs9QL3YPM6BkM+sokE0K3c/RZB96I+ByZVsrcae6Jbs0vuAeove/c1MrfN1HjuGQGv5jyR//rnO//65zOjYg==
```

#### #37 `id=1004`  `POST https://api0-normal-hl.doubao.com/location/info/`

- **时间**：`2026-12-25 21:06:04.673`（`T+97.02s`） | **状态**：`200` | **包体**：req=`810 B`, res=`211 B` | **连接文件前缀**：`1798203874335383-370`
- **完整 URL**：
```text
https://api0-normal-hl.doubao.com/location/info/?app_id=482431&sdk_version=2.20.6&ttnet_heartbeat_interval=15&doubao_device_brand=iPhone&use-olympus-account=1&tz_name=Asia/Shanghai&sim_region=&flow_process_name=Grace&build_number=16030045&device_id=2319294798814256&aid=482431&screen_width=414.0&version_code=16.3.0&channel=App%20Store&system_language_detail=zh-CN&flow_process_id=45427&flow_app_variant=doubao&user_is_login=0&app_name=nova_ai&doubao_device_type=iPhone12,1&is_dora_user=0&carrier_region=&app_language=zh&region=CN&cellularProvider=App%20Store&version_name=16.3.0&flow_git_commit_id=cbebe980312827637edb9246c93c7ac90f08136d&device_type=iPhone12,1&update_version_code=16030045&app_version=16.3.0&device_brand=iPhone&screen_height=896.0&device_platform=iphone&openudid=&os_version=16.1.1&doubao_os_version=16.1.1&uid=&doubao_update_version_code=16030045&enterprise_mode=0&dora_status=0&language=zh&flow_build_branch=release/261214&iid=2319294798818352&flow_build_job_id=1026699840&carrier=&klink_egdi=AAJIctfuKz556wM4YXzpSBLXK38V-ZOvrZLpjs8M9Comi91nXXvcDVHa&ttnet_timeout_millis=15000&ac=WIFI&pkg_type=release_version&mcc_mnc=&doubao_device_platform=iphone
```
- **请求头**：
```http
host: api0-normal-hl.doubao.com
content-length: 810
bd-ticket-guard-version: 3
bd-ticket-guard-sec-ts: #SUXXBMvuy6tdFBtMIrMj0eMtKeuwFlroPU7i/btjYZv1G2w5/XaruPYzbGZ6
bd-ticket-guard-iteration-version: 3
bd-ticket-guard-client-data: eyJyZXFfY29udGVudCI6InRpY2tldCxwYXRoLHRpbWVzdGFtcCIsInJlcV9zaWduX3JlZSI6InRJM1IxWlc3QzYrSjkwbnJFUElGcTN4b0M5dllneWRcL0JBQkFkeVZQKys0PSIsInRpbWVzdGFtcCI6MTc5ODIwMzk2NH0=
sdk-version: 2
content-type: application/x-www-form-urlencoded
bd-ticket-guard-static-sign: MEUCIH8QiKufJ/2lG2SyPP9QH2gxMJ6tLVjzlKE9A0rHvtPvAiEA/jVOEVDL1APw3aVVcXKMxeRHX6mSjWKS08ITJXYiIA0=
user-agent: Grace 16.3.0 rv:16030045 (iPhone; iOS 16.1.1; zh_CN) Cronet
x-vc-bdturing-sdk-version: 4.0.2
tt-request-time: 1798203964552
passport-sdk-version: 5.19.0
bd-ticket-guard-ree-public-key: BOLuCqeZr/BQjVT0ztc0Zxs2oCIcGDnbsiR1sXmG/A9vt5QmQUHLUv4PGetwvwDi3DZMDQ/MP9qYtaEwiBbmpyI=
x-tt-request-tag: t=0;n=1;s=1
passport-sdk-settings: device_transfer_s_0,device_transfer_ab_0
x-ss-stub: BADF91B136A6A423BEE99B222FB3F416
x-ss-dp: 482431
x-tt-trace-id: 00-ad4efe3d0d83d62e69cdc306dbd75c7f-ad4efe3d0d83d62e-01
accept-encoding: gzip, deflate
cookie: passport_csrf_token=4038ee9316338899fa9320dce4d259e4
cookie: passport_csrf_token_default=4038ee9316338899fa9320dce4d259e4
cookie: odin_tt_v2=cc8c4224e842fb6dd8cf4b11538b2d2f445607134af7dc65c9366d6b286fb7c954a9fb062ab4784e3c890a9f1dc0c8a105537f19f3e62311ebade5dd16eeb5f24a7356989bdfb9d9d7de9d342cfa74065a085565f89e76eac7255c1508885c4723f164b479c68db90b6498e61e9092db
cookie: install_id=2319294798818352
cookie: ttreq=1$367efd3143c7a7497f1c28b319da6e96bdb7f6e4
cookie: odin_tt=ed433f8947912c625f191da1a74a9adab788ccfd2eab4e315e8b442d1083354f245abf18f118e3b9b83df4fef084dc992a72225f2315b20abcfcc3d59594767bb87f4ce525ae235daa4f75d4c919ebe4
x-argus: O2ouaw==
x-gorgon: 8404006c0800d3416de3e95b0f946c3e58118e553a0742f9eb17
x-helios: KQlue8qJYULZ7s4mYWeYOQ9XiyqNfFtXgdl3nmTVOUg8Lti3
x-khronos: 1798203963
x-ladon: AAAAAA==
x-medusa: PmouaxYhYaFyHyMoBN+ARxkH4j2LPwEC3rHO3tT/VRFyHhlTQqP8/8MAgxRSmuoxaj0eaJFDl/5heqN3VNbdW8BPClaZXOo1SqwQkoQDq6Tzd8p5BnyRC0Lq03LWfecC4WRZ7LHoNrXMiC+vDSKtp/KqNuZhCWMHfjv2ObK1LrvjWcq9queVKkLtTiFTHh79mIKEBpGLZdGoG0T6l1baaYVQHkjWxKgoZA2ThjKUDTf2ryd8NCeiHwaR3NvzfgkaPC089VknH9EwaKND/03jtUpBy2y/wH0dPpP2MnscOBY7t7s9+JHvt3apEQGEQRWeWNqmDKPQThmRY/FhRlIbePlZrAju/JqkZmxN1riuKBayb85OoIiUcQObqwRITDE6YrNtUQGdewHrnhODiPGawMV2JoyVJgbOIlHn8Z9Dc3hHPnhUlV3RTd5DOxXfnjNR/fM4xtnbX7ovjNjSDT+hiF9EmE2/FYTBooeVzl+NffV2vPCsnZP30euvT7ow39hX6NeoxgWRrrqx7nzEakzbRnTj6d5uFNDrZ7U4eeNzw3YEanpCNkDqFnSk+ibqBxc7SmKuKGTBMbAAgxKyuBvA/mzzMqTIzlZwv1bjoB9jFFnTBFrZUJM79BSOh8EJcfB5v4LO//6fu//+n7MsaQ==
```
- **响应头**：
```http
date: Fri, 25 Dec 2026 13:06:05 GMT
content-type: application/json; charset=utf-8
vary: Accept-Encoding
x-tt-logid: 20261225210604437CEC9294C5343E0973
to-env: 
x-tt-agw-login: 0
x-agw-info: aiuHTMHJXD5uPtNqQhH1SNkEMQwrsIavDqOjV3dv4v8zom_mfaerc5OaM3Y81Qb1d9rlkgK3DNiQQ_VF_Ja_3Rj72AXbl0NQ9SoZCcx73G2dpYhm-qZ5x8X6FKjYqYU_0BxtDJIOPOpWDyIblaDhyq1YCMfV3B7JvSI71qAFzRRFQ9-faNM=
server-timing: inner; dur=26,tt_agw; dur=22
tt-idc-switch: 10000@20261225013115
x-tt-trace-host: 01b7c609297b06af7fa416a5c51ebb66b143f407934ffe904ff505b6049aea2614012f6614361e0321200066e3d6556a3dcde146127014994ed71ddaaad4b3e3711234df7b512ecaf9829e1305ae786b63
x-tt-trace-tag: id=00;cdn-cache=miss
x-tt-trace-id: 00-ad4efe3d0d83d62e69cdc306dbd75c7f-ad4efe3d0d83d62e-01
server: TLB
x-tt-timestamp: 1798203965.042
content-encoding: gzip
```

#### #38 `id=1012`  `CONNECT https://register.appattest.apple.com/`

- **时间**：`2026-12-25 21:06:05.476`（`T+97.82s`） | **状态**：`200` | **包体**：req=`0 B`, res=`0 B` | **连接文件前缀**：`1798203965476682-421`
- **完整 URL**：
```text
https://register.appattest.apple.com/
```
- **请求头**：
```http
Host: register.appattest.apple.com
Proxy-Connection: keep-alive
Connection: keep-alive
```

#### #39 `id=1021`  `POST https://keyhub.zijieapi.com/handshake`

- **时间**：`2026-12-25 21:06:08.394`（`T+100.74s`） | **状态**：`None` | **包体**：req=`272 B`, res=`0 B` | **连接文件前缀**：`1798203910602156-406`
- **完整 URL**：
```text
https://keyhub.zijieapi.com/handshake
```
- **请求头**：
```http
host: keyhub.zijieapi.com
content-length: 272
x-tt-s-sign: MEUCIHOaUsLUp1t3wzv7uwUKXbEn9f3ZNvJZxmv1lMCIRoL5AiEA36wWRBIpwdWFcNWByKiWV2LOv31YrdSlslubqP53YoI=
content-type: application/json
x-tt-request-tag: s=1
x-tt-trace-id: 00-ad4f0d290d83d62e69cdc30efbe75c7f-ad4f0d290d83d62e-01
user-agent: Mozilla/5.0 (iPhone; CPU iPhone OS 16_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Cronet Mobile/15E148 Safari/604.1
accept-encoding: gzip, deflate
cookie: passport_csrf_token=4038ee9316338899fa9320dce4d259e4
cookie: passport_csrf_token_default=4038ee9316338899fa9320dce4d259e4
cookie: odin_tt_v2=cc8c4224e842fb6dd8cf4b11538b2d2f445607134af7dc65c9366d6b286fb7c954a9fb062ab4784e3c890a9f1dc0c8a105537f19f3e62311ebade5dd16eeb5f24a7356989bdfb9d9d7de9d342cfa74065a085565f89e76eac7255c1508885c4723f164b479c68db90b6498e61e9092db
cookie: install_id=2319294798818352
cookie: ttreq=1$367efd3143c7a7497f1c28b319da6e96bdb7f6e4
cookie: odin_tt=ed433f8947912c625f191da1a74a9adab788ccfd2eab4e315e8b442d1083354f245abf18f118e3b9b83df4fef084dc992a72225f2315b20abcfcc3d59594767bb87f4ce525ae235daa4f75d4c919ebe4
x-neptune: -8|50:51:59:10:11:30:40:47:49:39:12:19:17
```

#### #40 `id=1022` 【目标对话接口】 `POST https://api0-normal-hl.doubao.com/chat/completion`

- **时间**：`2026-12-25 21:06:08.394`（`T+100.74s`） | **状态**：`200` | **包体**：req=`4730 B`, res=`9406 B` | **连接文件前缀**：`1798203874335383-370`
- **完整 URL**：
```text
https://api0-normal-hl.doubao.com/chat/completion?build_number=16030045&enterprise_mode=0&cellularProvider=App%20Store&carrier_region=&version_code=16.3.0&device_platform=iphone&uid=&flow_build_job_id=1026699840&pkg_type=release_version&device_brand=iPhone&flow_git_commit_id=cbebe980312827637edb9246c93c7ac90f08136d&flow_process_name=Grace&use-olympus-account=1&carrier=&sim_region=&user_is_login=0&flow_process_id=45427&doubao_device_type=iPhone12,1&tz_name=Asia/Shanghai&dora_status=0&version_name=16.3.0&flow_app_variant=doubao&region=CN&is_dora_user=0&channel=App%20Store&openudid=&mcc_mnc=&device_id=2319294798814256&klink_egdi=AAJIctfuKz556wM4YXzpSBLXK38V-ZOvrZLpjs8M9Comi91nXXvcDVHa&device_type=iPhone12,1&ac=WIFI&screen_width=414.0&system_language_detail=zh-CN&iid=2319294798818352&doubao_device_brand=iPhone&flow_build_branch=release/261214&app_name=nova_ai&doubao_device_platform=iphone&update_version_code=16030045&aid=482431&language=zh&os_version=16.1.1&doubao_os_version=16.1.1&app_language=zh&app_version=16.3.0&doubao_update_version_code=16030045&screen_height=896.0&is_retry=0&flow_im_arch=v2&flow_build_job_id=1026699840&app_version=16.3.0&use-olympus-account=1&ac=WIFI&flow_build_branch=release/261214&iid=2319294798818352&uid=&is_dora_user=0&doubao_update_version_code=16030045&flow_git_commit_id=cbebe980312827637edb9246c93c7ac90f08136d&ttnet_timeout_millis=15000&doubao_os_version=16.1.1&tz_name=Asia/Shanghai&carrier_region=&flow_process_id=45427&sim_region=&user_is_login=0&flow_process_name=Grace&screen_height=896.0&carrier=&device_platform=iphone&language=zh&cellularProvider=App%20Store&device_brand=iPhone&doubao_device_type=iPhone12,1&channel=App%20Store&flow_app_variant=doubao&os_version=16.1.1&version_code=16.3.0&doubao_device_brand=iPhone&version_name=16.3.0&klink_egdi=AAJIctfuKz556wM4YXzpSBLXK38V-ZOvrZLpjs8M9Comi91nXXvcDVHa&build_number=16030045&enterprise_mode=0&openudid=&device_type=iPhone12,1&screen_width=414.0&app_name=nova_ai&dora_status=0&mcc_mnc=&update_version_code=16030045&pkg_type=release_version&app_language=zh&region=CN&device_id=2319294798814256&system_language_detail=zh-CN&ttnet_heartbeat_interval=15&doubao_device_platform=iphone&aid=482431
```
- **请求头**：
```http
host: api0-normal-hl.doubao.com
content-length: 4730
bd-ticket-guard-ree-public-key: BOLuCqeZr/BQjVT0ztc0Zxs2oCIcGDnbsiR1sXmG/A9vt5QmQUHLUv4PGetwvwDi3DZMDQ/MP9qYtaEwiBbmpyI=
x-vc-bdturing-sdk-version: 4.0.2
x-tt-e-b: 1
doubao_device_platform: iphone
x-tt-request-tag: t=1;n=1;s=1
passport-sdk-version: 5.19.0
bd-ticket-guard-version: 3
doubao_os_version: 16.1.1
user-agent: Grace 16.3.0 rv:16030045 (iPhone; iOS 16.1.1; zh_CN) Cronet
content-type: application/json; encoding=utf-8
doubao_device_brand: iPhone
imsdk_is_auto: 0
bd-ticket-guard-client-data: eyJyZXFfY29udGVudCI6InRpY2tldCxwYXRoLHRpbWVzdGFtcCIsInJlcV9zaWduX3JlZSI6Im1RbVlzeWthVDZLU1ZYXC95KzVjUE9tNmZ0bEEzaE5WYWE5NjNUakIzUkJFPSIsInRpbWVzdGFtcCI6MTc5ODIwMzk2N30=
passport-sdk-settings: device_transfer_s_0,device_transfer_ab_0
accept: application/json
bd-ticket-guard-iteration-version: 3
x-omni-request: 1
sdk-version: 2
tt-request-time: 1798203968388
bd-ticket-guard-static-sign: MEUCIH8QiKufJ/2lG2SyPP9QH2gxMJ6tLVjzlKE9A0rHvtPvAiEA/jVOEVDL1APw3aVVcXKMxeRHX6mSjWKS08ITJXYiIA0=
doubao_update_version_code: 16030045
bd-ticket-guard-sec-ts: #SUXXBMvuy6tdFBtMIrMj0eMtKeuwFlroPU7i/btjYZv1G2w5/XaruPYzbGZ6
doubao_device_type: iPhone12,1
x-ss-stub: DC65A2DD77376048CD9AAAC0D7D1A9F9
x-tt-e-t: MIGMEwZkb3ViYW8CBGsyXpgTEGEzZTMzMTdkNjMzYmY5YjQEDEQqxlGqgqAZv06NeAICEAEEMP+v9zWaROLpM2FCmiPY8gC5+5+UMeqpJif5+6gmgts7bMAGtbdMOBoFjBpp1ycYLgQgdYmU6U++0ykHrxgfP3h5CyWFK6Y+VzVECmg8LdVMPZICBGsuahg=
x-tt-e-p: pNJPZzL3nz45Ifzs
x-tt-cmcdv2: pi=3
x-ss-dp: 482431
x-tt-trace-id: 00-ad4f0d290d83d62e69cdc30cb1075c7f-ad4f0d290d83d62e-01
accept-encoding: gzip, deflate
cookie: passport_csrf_token=4038ee9316338899fa9320dce4d259e4
cookie: passport_csrf_token_default=4038ee9316338899fa9320dce4d259e4
cookie: odin_tt_v2=cc8c4224e842fb6dd8cf4b11538b2d2f445607134af7dc65c9366d6b286fb7c954a9fb062ab4784e3c890a9f1dc0c8a105537f19f3e62311ebade5dd16eeb5f24a7356989bdfb9d9d7de9d342cfa74065a085565f89e76eac7255c1508885c4723f164b479c68db90b6498e61e9092db
cookie: install_id=2319294798818352
cookie: ttreq=1$367efd3143c7a7497f1c28b319da6e96bdb7f6e4
cookie: odin_tt=ed433f8947912c625f191da1a74a9adab788ccfd2eab4e315e8b442d1083354f245abf18f118e3b9b83df4fef084dc992a72225f2315b20abcfcc3d59594767bb87f4ce525ae235daa4f75d4c919ebe4
x-argus: P2ouaw==
x-gorgon: 8404c0e80800ce244f2feb70fdf38db1e435c05924486d584a21
x-helios: YQMtSEHX6wTD11CmVoXZ67snbDOHDLKuAYTyenLS9sfGGYB9
x-khronos: 1798203967
x-ladon: AAAAAA==
x-medusa: OmouaxIhYaF2HyMoAN+ARx0H4j07lQECl8/Pk11NbQFsHRmnO4cOJ5p7f1wWfHgPQOHcZJgdvSjsZfdQN29tSNKOTJ46SCOs1aVIJML5nQLYXbx/XkRJUgwdWwuiptlNln92drwQp4yiBY/kqvTCzKONrjI117ZYHx0xiX3/sSZrKMFU4Bn9xb3aJCOzbpVFGveni6ekXYVdj5IEuBCa9L8mVTHSGn5NJ8rKqjCJMYSiW3Ud1IlfJg5SJnb7fRIan2SzBvLkjb6RmyNIkbjYqzzsBm+RPRavbwvsYxRpBIjNQPOFx1/BCmaaDAq1YOoMEJ2ujh08dY3OsnMzsez4ia2A4z4lyShn6p2esZDODEneS52EqPQZ/eg58K2WWXkdQBK7whVgg/mnyDz+41S7SmD5UnF4eoLo7RFl/ZWbLy/oGHbRDRofpRp3NyjT+BCNcpqiDLWPU1sk7OWvYUGJX0RUPIFk2hGQ5byMlazQ9MfKlspOxbJEqdAqHDxuF8oRd9CyTyHQg/1u9G0iAEsAbcyRhd5NSfqV+4UGME+wyoaksG6/Ky7Auh9Hqhjg4x+Tk9rTPokETpJ6C4Ji5KYe8GaaHhM1kwIQHkfTReOAEkgdYveEh+gQO/dvvoCrVWjyGFwe//o/U//6P1u4EQ==
```
- **响应头**：
```http
date: Fri, 25 Dec 2026 13:06:08 GMT
content-type: text/event-stream
cache-control: no-cache
x-tt-agw-login: 0
x-tt-logid: 20261225210608437CEC9294C5343E0ABA
server-timing: inner; dur=43,tt_agw; dur=33
x-ms-token: ACB_k14dLMA1iRvJKtwJEjrnigVMpfry9U46f7XwasjiFJsU2qSmUJwgzkR7Tg0LyJtymI0RaSzsXCibLHEsmzMGs9X2DTn3l5LyeGs=
tt-idc-switch: 10000@20261225013115
x-tt-trace-host: 01b7c609297b06af7fa416a5c51ebb66b143f407934ffe904ff505b6049aea2614012f6614361e0321200066e3d6556a3d4651e39214e6c7c7e2e3594f92c2a9b11ac929cf38cecf5ce60ba0f3fafe60e0
x-tt-trace-tag: id=00;cdn-cache=miss
x-tt-trace-id: 00-ad4f0d290d83d62e69cdc30cb1075c7f-ad4f0d290d83d62e-01
server: TLB
x-tt-timestamp: 1798203968.942
x-tt-e-b: 1
x-tt-e-p: oGinHxLM5JVULk66
```

#### #41 `id=1020`  `CONNECT https://register.appattest.apple.com/`

- **时间**：`2026-12-25 21:06:08.420`（`T+100.77s`） | **状态**：`200` | **包体**：req=`0 B`, res=`0 B` | **连接文件前缀**：`1798203968420011-423`
- **完整 URL**：
```text
https://register.appattest.apple.com/
```
- **请求头**：
```http
Host: register.appattest.apple.com
Proxy-Connection: keep-alive
Connection: keep-alive
```

#### #42 `id=1025` 【对话后补发】 `POST https://keyhub.zijieapi.com/handshake`

- **时间**：`2026-12-25 21:06:08.780`（`T+101.13s`） | **状态**：`200` | **包体**：req=`272 B`, res=`1042 B` | **连接文件前缀**：`1798203968780657-424`
- **完整 URL**：
```text
https://keyhub.zijieapi.com/handshake
```
- **请求头**：
```http
host: keyhub.zijieapi.com
content-length: 272
x-tt-s-sign: MEUCIHOaUsLUp1t3wzv7uwUKXbEn9f3ZNvJZxmv1lMCIRoL5AiEA36wWRBIpwdWFcNWByKiWV2LOv31YrdSlslubqP53YoI=
content-type: application/json
x-tt-request-tag: s=1;ir-nerr=-100;ir-h2err=-1
x-tt-trace-id: 00-ad4f0d290d83d62e69cdc30efbe75c7f-ad4f0d290d83d62e-01
user-agent: Mozilla/5.0 (iPhone; CPU iPhone OS 16_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Cronet Mobile/15E148 Safari/604.1
accept-encoding: gzip, deflate
cookie: passport_csrf_token=4038ee9316338899fa9320dce4d259e4
cookie: passport_csrf_token_default=4038ee9316338899fa9320dce4d259e4
cookie: odin_tt_v2=cc8c4224e842fb6dd8cf4b11538b2d2f445607134af7dc65c9366d6b286fb7c954a9fb062ab4784e3c890a9f1dc0c8a105537f19f3e62311ebade5dd16eeb5f24a7356989bdfb9d9d7de9d342cfa74065a085565f89e76eac7255c1508885c4723f164b479c68db90b6498e61e9092db
cookie: install_id=2319294798818352
cookie: ttreq=1$367efd3143c7a7497f1c28b319da6e96bdb7f6e4
cookie: odin_tt=ed433f8947912c625f191da1a74a9adab788ccfd2eab4e315e8b442d1083354f245abf18f118e3b9b83df4fef084dc992a72225f2315b20abcfcc3d59594767bb87f4ce525ae235daa4f75d4c919ebe4
x-neptune: -8|50:51:59:10:11:30:40:47:49:39:12:19:17
```
- **响应头**：
```http
server: Tengine
content-type: application/json
date: Fri, 25 Dec 2026 13:06:09 GMT
vary: Accept-Encoding
x-tt-logid: 20261225210609A0F09630851EFAC0E677
x-tt-s-cert-sign: MEUCIQC8D0Aoo70yxx0s44RAp0vSBiscXo5eHD5gmswKfSS/DQIgFwEEiPYgBP51+b6ufJuPqk2JsJ+ceO5b764oGwQIQK4=
x-tt-s-sign: MEQCIH+EZwTkWfxDSM61QU0uRlAZxwV7h3pWUne3aePLhjM6AiASYpUT4yuCfyYHdtHWEIp9y5DBLjsCKy4RoG+epqmJIg==
strict-transport-security: max-age=31536000; includeSubDomains
server-timing: inner; dur=11
x-tt-trace-host: 018172c6f282d09dcb44cc8f2d704267dc97e270a0b32f03e0f074cd17806d0bc48ce14f00b704c253c3bf6d410e1aa87253103d89975030996243403485cbf11168bb6f95def8db2b42a022635bda75ff9ba4ca4ab0f98e90da1c0485c58336b7
x-tt-trace-tag: id=03;cdn-cache=miss;type=dyn
x-tt-trace-id: 00-ad4f0d290d83d62e69cdc30efbe75c7f-ad4f0d290d83d62e-01
x-tt-timestamp: 1798203969.661
content-encoding: gzip
server-timing: cdn-cache;desc=MISS,edge;dur=0,origin;dur=154
via: ens-dynamic4.cn9374[154,0]
timing-allow-origin: *
eagleid: 27b9f63a17982039695282231e
```

#### #43 `id=1053` 【对话后补发】 `POST https://security.snssdk.com/api/byte/config/v5/`

- **时间**：`2026-12-25 21:06:14.605`（`T+106.95s`） | **状态**：`200` | **包体**：req=`9 B`, res=`38 B` | **连接文件前缀**：`1798203974605030-425`
- **完整 URL**：
```text
https://security.snssdk.com/api/byte/config/v5/?is_dora_user=0&aid=482431&flow_build_job_id=1026699840&flow_process_name=Grace&ac=WIFI&app_name=com.bot.doubao&doubao_update_version_code=16030045&os_version=16.1.1&iid=2319294798818352&update_version_code=16030045&app_version=16.3.0&device_model=iPhone12%2C1&version_name=16.3.0&et=0&screen_width=414.0&user_is_login=0&klink_egdi=AAJIctfuKz556wM4YXzpSBLXK38V-ZOvrZLpjs8M9Comi91nXXvcDVHa&flow_build_branch=release%2F261214&device_id=2319294798814256&device_brand=iPhone&app_language=zh&flow_app_variant=doubao&system_language_detail=zh-CN&uvc=16030045&locale_identifier=zh_CN&tz_name=Asia%2FShanghai&region=CN&pkg_type=release_version&dora_status=0&country=CN&carrier=&mcc_mnc=&channel=App%20Store&flow_git_commit_id=cbebe980312827637edb9246c93c7ac90f08136d&openudid=&carrier_region=&screen_height=896.0&doubao_device_type=iPhone12%2C1&version_code=16030045&doubao_device_brand=iPhone&uid=&cellularProvider=App%20Store&dht=iPhone12%2C1&device_type=iPhone12%2C1&build_number=16030045&enterprise_mode=0&device_platform=iphone&use-olympus-account=1&language=zh-Hans-CN&flow_process_id=45427&doubao_device_platform=iphone&sim_region=&aa=Axe_6&doubao_os_version=16.1.1&webcast_app_id=482431&webcast_appid=482431&aid=482431&live_request_from_jsb=1&webcast_sdk_version=3731&webcast_language=zh&webcast_gps_access=2&gamecp_sdk_version=3730&need_personal_recommend=1&live_sdk_version=12010001&ecom_sdk_version=45900
```
- **请求头**：
```http
host: security.snssdk.com
content-length: 9
bd-ticket-guard-static-sign: MEUCIH8QiKufJ/2lG2SyPP9QH2gxMJ6tLVjzlKE9A0rHvtPvAiEA/jVOEVDL1APw3aVVcXKMxeRHX6mSjWKS08ITJXYiIA0=
x-tt-request-tag: t=0;n=1;s=1;ir-nerr=-352;ir-h2err=-1
x-vc-bdturing-sdk-version: 4.0.2
content-type: application/json
tt-request-time: 1798203964550
user-agent: Grace 16.3.0 rv:16030045 (iPhone; iOS 16.1.1; zh_CN) Cronet
bd-ticket-guard-sec-ts: #SUXXBMvuy6tdFBtMIrMj0eMtKeuwFlroPU7i/btjYZv1G2w5/XaruPYzbGZ6
sdk-version: 2
passport-sdk-settings: device_transfer_s_0,device_transfer_ab_0
passport-sdk-version: 5.19.0
x-ss-stub: 47C115CFD46F9F1A32A829530F31EC29
x-tt-trace-id: 00-ad4efe3c0d83d62e69cdc307aa575c7f-ad4efe3c0d83d62e-01
accept-encoding: gzip, deflate
cookie: passport_csrf_token=4038ee9316338899fa9320dce4d259e4
cookie: passport_csrf_token_default=4038ee9316338899fa9320dce4d259e4
cookie: odin_tt_v2=cc8c4224e842fb6dd8cf4b11538b2d2f445607134af7dc65c9366d6b286fb7c954a9fb062ab4784e3c890a9f1dc0c8a105537f19f3e62311ebade5dd16eeb5f24a7356989bdfb9d9d7de9d342cfa74065a085565f89e76eac7255c1508885c4723f164b479c68db90b6498e61e9092db
cookie: install_id=2319294798818352
cookie: ttreq=1$367efd3143c7a7497f1c28b319da6e96bdb7f6e4
cookie: odin_tt=ed433f8947912c625f191da1a74a9adab788ccfd2eab4e315e8b442d1083354f245abf18f118e3b9b83df4fef084dc992a72225f2315b20abcfcc3d59594767bb87f4ce525ae235daa4f75d4c919ebe4
x-argus: O2ouaw==
x-gorgon: 8404a0b20800947c5cd277c627ef363636b64d51154c167a8f13
x-helios: m/bxPxXBuS4Ihq2Zcu2mHDa0/k0aop5HzgcowzxfpFOUwKKX
x-khronos: 1798203963
x-ladon: AAAAAA==
x-medusa: PmouaxYhYaFyHyMoBN+ARxkH4j24igECVAHP30hoXAF1HhgQ39OUZuS07a9BIr/y9tDKMr8G3s1iYcYjNelscXXHThfLAVPuv3d1SGstopNCKIzHIocKs/QDNLaUs/1RiCkpWCBHE3GyPI2onKV6OAMY2phd7Zk6O7HTkSumKXjwhLzsPoRkt778JH/dqHjiQvNkPBqUdm0dY0CvXuuB1ldU+FvOQZ0FuCFEZsachKDl1dpmiUOQbXOi3i8UpSSsDt9S/E2G7PgnMUEUoV7pZrcXjeb6V4F35qmqy7tDHoIZZTdVuja8y8U40bljnjlNgudmGweFuOyL1A3CI105btXmQv2FeMP9aP1R7X/xf1VOI+eIKiqKjGYw+ZCucOkJYny7UcSLPSSp/r4ENszOGxf4Vkt5W9bJBa8IpWQcJGpkPXRhd781QS15Sh1J5HF62vOwVoK0MZMsXvlfgQrMWF+nzgOqcXN1+6FZx0fyiqwIdg669nWGtDWEfdHL+YxN0X3YtVnTYkdGgar7gw3QjYaJl0iSWK0//EbZbgQveqnaBr6AXB56/ZOi/NicOJcs9QL3YPM6BkM+sokE0K3c/RZB96I+ByZVsrcae6Jbs0vuAeove/c1MrfN1HjuGQGv5jyR//rnO//65zOjYg==
```
- **响应头**：
```http
server: Tengine
content-type: text/plain; charset=utf-8
content-length: 38
date: Fri, 25 Dec 2026 13:06:15 GMT
x-tt-logid: 20261225210615364677AF96456744F805
to-env: 
x-agw-info: fJHl-hqTdEoJngXHF0DI1UgGfTb6DcgmCHs35HFjJUnDbWGnxqTeeZPExX6fpM-z37p5VmKeWWau-ZwySeo0VSsoOA5f8lFYOZqhDLzNgoL6SMWE9vGDAFMjNeGbMoI0stH_nJ2kjOrOPhUx3yluFreMhVmSTvNBBcASGnJY-ccYosLz7k2nSwl64lxwHQ==
server-timing: inner; dur=8,tt_agw; dur=4
strict-transport-security: max-age=31536000; includeSubDomains
tt-idc-switch: 10000@20261225013115
x-tt-trace-host: 018172c6f282d09dcb44cc8f2d704267dc72a446c81ef778e4368f8458be408e47d3467e501f05485711155d1b03253e76bb431a4e8effd924441293ab0e50c545cee352422e8f47a1a6d1758efd144102b0e81602cc81396031d0d683a76e6d04
x-tt-trace-tag: id=03;cdn-cache=miss;type=dyn
x-tt-trace-id: 00-ad4efe3c0d83d62e69cdc307aa575c7f-ad4efe3c0d83d62e-01
server-timing: cdn-cache;desc=MISS,edge;dur=0,origin;dur=36
via: ens-dynamic1.cn9372[36,0]
timing-allow-origin: *
eagleid: 27aeba2f17982039757158425e
```

---

## 4. 本地进程内环境探测实测（Frida 17，新空白容器，隐私同意前）

> 实测方式：在 `10.10.10.2:28191` 新建空白 Crane 容器，通过 Frida 17 spawn `com.bot.doubao` 连续观测 30s（测完已切回原容器并删除临时容器）。

| 探测 API / 类 | 调用次数 | 具体探测内容与返回值 |
|---|---:|---|
| `NSFileManager - fileExistsAtPath:` | `118`（安装标记 `2`） | `/private/var/containers/Bundle/Application/1C6BA848-252C-4122-BB56-D5612AEC4F9B/_TrollStore` → `ret=0`（2 次） |
| `sysctl`（MIB `1.14.1.<pid>`） | `6` | `CTL_KERN.KERN_PROC.KERN_PROC_PID` 查询当前进程 `kinfo_proc`（`P_TRACED` 状态读取） |
| `sysctl`（硬件/内核 MIB） | `379` | `6.3` (`HW_NCPU`, 369)、`6.1` (`HW_MACHINE`, 2)、`6.25` (`HW_MEMSIZE`, 1)、`1.1`/`1.2`/`1.4`/`1.10`/`1.29`（内核类型/版本/主机名/osversion，共 7） |
| `sysctlbyname` | `30` | `hw.machine`(11)、`kern.osversion`(4)、`kern.osproductversion`(3)、`hw.ncpu`(3)、`security.mac.sandbox.sentinel`(2)、`kern.secure_kernel`(1)、`hw.optional.arm.FEAT_SHA512`(1)、`hw.cpufamily`(1)、`hw.cputype`(1)、`hw.cpusubtype`(1)、`hw.memsize`(1)、`hw.logicalcpu_max`(1)、`hw.physicalcpu_max`(1)、`hw.product`(1) |
| `SecItemCopyMatching` | `18` | 读取 Keychain 持久化设备标识与凭据 |
| `UIApplication - canOpenURL:` | `6` | `x-feishu://`(2, `ret=0`)、`x-lark://`(2, `ret=0`)、`lark://`(2, `ret=0`) |
| `fork` / `ptrace` / `CFNetworkCopySystemProxySettings` | `0` | 隐私弹窗同意前未触发 |
| `MSManagerML` / `BDInstallDtraitBizUtil` / `BDInstallGFManager` / `DCAppAttestService` / `DCDevice` | `0` | 隐私弹窗同意前未初始化，点击同意后才触发第 1~3 节的全部网络与硬件检测 |

### 4.1 进程内发现的相关 SDK 类（共 90 个）

```text
BDTicketGuard, TTAccountTicketGuardTokenConfig, TTAccountTicketGuardSettings,
TTAccountTicketGuardSecUidConfig, TTAccountTicketGuardAttestConfig, TTAccountBadgerInput,
MSManagerML, BDInstallDtraitBizUtil, BDInstallGFManager, CJPayISecEngimaImpl, CJPaySafeManager,
BDTuring, BDTuringService, BDTuringServiceCenter, BDTuringSensorManager, BDTuringSandBoxHelper,
BDTuringDeviceHelper, BDTuringNoCaptchaService, BDTuringLiveDetect, BDTuringSlidePictureVerifyModel, ...
```

---

## 5. 新游客设备 `/chat/completion` (`710022002`) 多维度隔离实验与根因边界（2026-12-29 实测）

为精确隔离本地全新游客设备在 `/chat/completion` 命中 `STREAM_ERROR 710022002`（“当前服务访问频繁，请稍后重试”）的根因，在真机 `10.10.10.2`（iPhone 11 / iOS 16.1.1 / 豆包 `16.3.0`）与本地签名服之间完成了四组严格控制变量实验（所有临时 Crane 容器测完均已删除并恢复至原容器 `3B2E9ACB-56C6-4B65-A5FA-D827B44402AD`）。

### 5.1 同 `device_id` `.iphonems` A/B/C 隔离实验（基线 `2495217916988715`）

在 `10.10.10.2` 新建空白容器完成冷启、游客首页进入及 1 条真机对话后，提取 `plist` + `Cookies.binarycookies` + `Library/.iphonems`（`device_id=2495217916988715`、`install_id=2495217916992811`），固定同一 `device_id` 与本地实时签发 BTG 证书，仅替换签名服加载的 `.iphonems`：

| 实验组 | 凭据来源 | 签名服加载 `.iphonems` | `/chat/completion` 结果 | 报告文件 |
|---|---|---|---|---|
| **EXP-A** | 真机全新游客 | 真机原始（`ml/` 12 文件） | **PASS**（HTTP 200，完整 SSE + 分享链接） | `reports/new-device-chain-20261229-102913.json` |
| **EXP-B** | 同上真机游客 | **本地对同 `device_id` 全新生成**（`fresh_seed=True`，`/ri/report` 4,546 B，`ml/` 9 文件，无 3 个 `.msfs_*`） | **PASS**（HTTP 200，完整 SSE + 分享链接） | `reports/new-device-chain-20261229-103007.json` |
| **EXP-C** | 同上真机游客 | 回滚真机原始（`ml/` 12 文件） | **PASS**（HTTP 200，完整 SSE + 分享链接） | `reports/new-device-chain-20261229-103032.json` |

同 `device_id` 下的 `Library/.iphonems/mssdk/ml/` 文件大小对照：

| 文件名 | 真机原始 (B) | 本地同 `device_id` 生成 (B) |
|---|---:|---:|
| `.msf3_6f4fb7ed16c15845cf81aa808617b0857120b46b` | 8 | 8 |
| `.msf3_90799c9de989025217dc6711cc3b638f8787394c` | 32 | 32 |
| `.msf3_d270e330f74551dd945fdcc89324fa5922bccfb8` | **12** | **24** |
| `.msf3_dbbb89b204134a1cfdf05fa9b4a681c06052ae21` | 16 | 16 |
| `.msf3_f6a46f2eb2f109889ecf8b844ffbec8300bc452e` | 40 | 40 |
| `.msfs_75610f50c9b2a9b44faebe93db38164294346517` | **96** | 缺失 |
| `.msfs_9893091c6eb67fa4460195bc94948f551762e3ff` | **96** | 缺失 |
| `.msfs_eaf803ae5ba6661956cfaa13d1bb4e39c3d66415` | **80** | 缺失 |
| `.msp_092fde7a53a0274594af0984c7830fc0c13dc8bd` | **156** | **165** |
| `.msp_589c22335a381f122d129225f5c0ba3056ed5811` | 63 | 63 |
| `.mss_2fc7f1452374b6e341d67717f032abbe0da0f4a6` | 65 | 65 |
| `.mss_64750e04a9a148327d6c1be46d348587266888df` | 168 | 168 |

**结论**：EXP-B 证明本地生成的 9 文件 `.iphonems`、本地签名服实时签名与本地 BTG 证书在对话期均可稳定通过，缺失 3 个 `.msfs_*` 文件并非对话期直接卡点。

### 5.2 同 `device_id`「仅冷启动不发消息 vs 真机首聊后」两阶段实验（基线 `2671139781899528`）

在 `10.10.10.2` 新建空白容器 `3DBEC218-C479-495E-B013-0ECE2956E5D7`，点击同意并跳过登录进入游客首页，静置 44 秒，按时间线实测：

| 阶段 | 时间 | 真机状态 | 客户端本地状态 diff | 本地 `--chat-only` 结果 | 报告文件 |
|---|---|---|---|---|---|
| **Stage 1** | `10:43:00` | 真机仅冷启进游客首页，**未在真机发送任何消息** | `device_id=2671139781899528`，6 Cookie 齐全，`ml/` 9 文件，`conversation_id=38462507201402626` | **FAIL**（`710022002`） | `reports/new-device-chain-20261229-104300.json` |
| **真机首聊** | `10:43:01` | 1 秒后真机点击推荐问「黄金现在多少钱一克?」 | 真机立刻流式回复成功 | 真机 **PASS** | — |
| **Stage 2** | `10:43:41` | 同一容器重拉状态复测完全相同的 `--chat-only` | **6 个 Cookie 值 0 变化；10 个 `.iphonems` 文件 SHA-256 逐字节完全一致** | **PASS**（HTTP 200，完整 SSE + 分享链接） | `reports/new-device-chain-20261229-104341.json` |

**结论**：即使 100% 由真机完成冷启动、真机原生注册并静置 44 秒，在真机发出第 1 条消息之前本地 `/chat/completion` 依然会命中 `710022002`；真机完成首聊后，客户端凭据与 `.iphonems` 无任何字节变化，同一 `device_id` + 同一 `conversation_id` 立即永久翻转为 **PASS**。

### 5.3 本地失败新设备多变量排查矩阵（`296194658837240`）

| 用例 | 变量覆盖 | `/chat/completion` 结果 |
|---|---|---|
| `odin_tt_v2` 长度核对 | 核查真机 `device_guest2104` / Seg 3（均为 224 位）与 `real_oracle_20261229`（192 位） | 排除（正常 AES 块长浮动） |
| **Case 2A** | 基线明文 `/chat/completion`（`3,170 B`） | `710022002` |
| **Case 2B** | 先调 `/alice/basic/launch` + `/alice/im/launch` + `/biz/onboarding/is_hit_risk_word` + `DOUBAO_CHAT_ONBOARDING_SCENE=1` | `710022002` |
| **Case 2C** | 切换域名 `api0-normal-hl.doubao.com` | `710022002` |
| **Case 2D** | `GET tnc3-bjlgy.zijieapi.com/get_domains/v5/` | HTTP 200（`64,859 B`），下发完整 `encrypt_config_v1`（17 字段） |
| **Case 2E** | `api0-normal-hl` + 全量 6 Cookie 头 + `imsdk_is_auto=0` + `x-tt-request-tag=t=1;n=1;s=1` + `x-tt-cmcdv2=pi=3` | `710022002` |
| **Case 2F** | 从 `/im/conversation/main` 与 `/im/chain/single` 提取并回填 `client_meta.last_section_id=38462507020015874`（同时已修复写入 `scripts/doubao_chat_complete.py`） | `710022002` |
| **Case 3** | **HTTP/2（macOS `curl --http2` / SecureTransport TLS）** + `16.3.0 / 16030045` + `api0-normal-hl` + 全量 6 Cookie + `last_section_id` + `onboarding_first_met` | HTTP/2 200（响应头带 `x-tt-e-b: 1`），仍返 `710022002` |
| **Case IP-1 / IP-2** | 切换本机出口至真机同款 `socks5h://123.184.20.249:9229`，复测 `296194658837240` 及全程同出口全新注册本地设备 `1809122675678080` | 均仍返 `710022002`（`reports/new-device-chain-20261229-112216.json`、`112412.json`） |
| **Case P10-S1（真机同出口冷启）** | `10.10.10.10` 真机全新容器仅冷启 0 消息（`device_id=1105435259832651`，全 6 Cookie + 9 `.iphonems` + `last_section_id`），本地走**完全相同代理 `socks5h://123.184.20.249:9464`** 调 `/chat/completion` | 仍返 `710022002`（`reports/new-device-chain-20261229-130620.json`） |
| **Case KEYHUB-T3** | 在 `1105435259832651`（真机冷启 + 同出口 `9464`）上启用 **Keyhub v2 ChaCha20 双向 Body 加密**（`get_domains/v5` 下发 `bk_k`/`bk_t`，请求头带 `x-tt-e-b: 1` / `x-tt-e-t` / `x-tt-e-p`） | `/im/chain/recent_conv` 与 `/chat/completion` 双向加解密 100% 校验通过（服务端回 `HTTP 200` + `x-tt-e-b: 1` + `x-tt-e-p`），解密后 SSE 仍返 `710022002` |

### 5.4 首聊窗口与请求体逐字段对照总结

1. **HAR #14 vs 本地 `/chat/completion` JSON 请求体**：顶层 6 键与全部嵌套键 100% 一致（HAR #14 格式化后 `4,755 B`，紧凑 JSON `3,402 B`，与本地 `3,170 B` 同量级），仅缺失 `client_meta.last_section_id` 回填（已修复）。
2. **签名与 BTG 头长度全量核对**：`x-argus`(8)、`x-ladon`(8)、`x-gorgon`(52)、`x-khronos`(10)、`x-helios`(48)、`x-medusa`(660)、`x-ss-stub`(32) 及 4 个 `bd-ticket-guard-*` 头（168/96/61/88）与真机 `id=1022` **100% 逐字节长度一致**。
3. **Reqable Seg 3 首聊 10 秒增量窗口（`id=1005..1065`）**：点击首条消息瞬间（`+3.68s`）无额外隐藏业务前置接口，直接并发触发 `id=1020 CONNECT register.appattest.apple.com`、`id=1021 POST keyhub.zijieapi.com/handshake`、`id=1022 POST /chat/completion (x-tt-e-b: 1)`、`id=1023 thinkmode_memory_report`。
4. **最终根因定案与工程建议**：
   - 以上 10+ 组控制变量实验（含真机冷启 + 同出口 + 全 6 Cookie + 真机 `.iphonems` + `last_section_id` + Keyhub v2 `x-tt-e-b: 1` 双向加解密 + HTTP/2）已排除全部纯协议/冷启/IP/签名/Body 加密因素；
   - **唯一剩余差异**聚焦于真机首聊瞬间客户端底层传输与运行态上下文（Cronet BoringSSL HTTP/2 栈 / ECDH 握手 `ticket_long` / iOS 真机运行态与首聊硬件上下文）；
   - **工程可行闭环（已由 EXP-B 与 Stage 2 100% 实证）**：只要设备在真机完成 1 次首聊解开服务端状态，后续即可脱离真机 `.iphonems` 依赖，直接由本地签名服（含本地生成 9 文件 `.iphonems` 与本地 BTG 证书）通过普通明文 `/chat/completion` 稳定高并发复跑且 100% PASS。

### 5.5 扩大样本 10 轮连续稳定性复测矩阵（4 台独立设备，2026-12-29 13:18–13:21 实测）

为排除单设备偶然性，对 **4 台独立设备样本**（2 台真机首聊预热设备换用本地全新生成 `.iphonems` + 2 台 0 首聊对照组设备）连续执行 **10 轮**不同问法实测，结果 **100% 复现上述规律**：

| 分组 | `device_id` | 条件 | 轮次 | 问法 | 结果 | 分享链接 / 错误 | 报告文件 |
|---|---|---|---:|---|---|---|---|
| **A1** | `2495217916988715` | 真机预热 + **本地生成 `.iphonems`**（9 文件） | #1 | 用一句话介绍地球 | **PASS** | `https://www.doubao.com/thread/xlmlO61hyTasjE6aY` | `reports/new-device-chain-20261229-131840.json` |
| **A1** | `2495217916988715` | 同上 | #2 | 1+1等于几？简短回答 | **PASS** | `https://www.doubao.com/thread/xhmvyvx5dHMyMs2qM` | `reports/new-device-chain-20261229-131847.json` |
| **A1** | `2495217916988715` | 同上 | #3 | 推荐一本入门编程书 | **PASS** | `https://www.doubao.com/thread/xai5mExXOqScajyLA` | `reports/new-device-chain-20261229-131856.json` |
| **A2** | `2671139781899528` | 真机预热 + **现场 `fresh_seed` 本地新生成 `.iphonems`**（`/ri/report` 4,546 B，9 文件） | #1 | 太阳为什么东升西落？一句话 | **PASS** | `https://www.doubao.com/thread/xlv3cWZu434VEMuer` | `reports/new-device-chain-20261229-132013.json` |
| **A2** | `2671139781899528` | 同上 | #2 | 北京的简称是什么？ | **PASS** | `https://www.doubao.com/thread/x0TwQ3JWrAMgQNzF5` | `reports/new-device-chain-20261229-132020.json` |
| **A2** | `2671139781899528` | 同上 | #3 | 给我讲个一句话冷笑话 | **PASS** | `https://www.doubao.com/thread/xWqtNInj35PuomZmS` | `reports/new-device-chain-20261229-132024.json` |
| **B** | `1105435259832651` | `10.10.10.10` 真机冷启 0 首聊 + 真机 `.iphonems` + 同出口 `9464` | #1 | 你好，介绍一下自己 | **FAIL** | `710022002` | `reports/new-device-chain-20261229-132050.json` |
| **B** | `1105435259832651` | 同上 | #2 | 今天适合做什么运动？ | **FAIL** | `710022002` | `reports/new-device-chain-20261229-132056.json` |
| **C** | `1809122675678080` | 本地冷注册 0 首聊 + 本地 `.iphonems` + 同出口 `9229` | #1 | 你好，介绍一下自己 | **FAIL** | `710022002` | `reports/new-device-chain-20261229-132128.json` |
| **C** | `1809122675678080` | 同上 | #2 | 水的化学式是什么？ | **FAIL** | `710022002` | `reports/new-device-chain-20261229-132136.json` |

**统计结果**：
- **Group A（2 台独立真机预热设备 × 本地全新生成 9 文件 `.iphonems`）**：**6/6 PASS（100%）**，每轮均返回完整 SSE 回复与有效分享链接；
- **Group B + C（2 台独立 0 首聊设备 × 同出口代理）**：**4/4 稳定命中 `710022002`（100%）**。

### 5.6 `x-medusa` / `x-gorgon` 内部差异、首聊请求逐字段核对与 BTG 密钥绑定复核（2026-12-29）

1. **`x-gorgon` `0800` 与 `x-medusa` 尾部 `w1 ^ w2 == 0x08` 根因定案（`Grace 16.0.0` / `16.3.0` 同源反汇编）**：
   - 核对本地 `Grace 16.0.0` 与 `豆包-16.3.0.ipa` 内 `Grace`：两版内嵌的 MetaSec SDK 均为 `v04.10.05-ml-iOS`，逻辑指令完全一致（仅整体基址平移 `+0x1665000`，如 VMP 解释器 `0x1133f8e6c` → `0x114a5de6c`、`x-medusa` 常量表 `0x117c13680` → `0x118cbef40`）。
   - `0x1133e7658` → `0x1133bdf74` 调用 `__dyld_get_image_header(0)`（stub `0x115ebba94`），遍历 `LC_ENCRYPTION_INFO_64`（`0x2c`）检查 `cryptid`（`+0x10`）；当 `cryptid == 0` 时在 `0x1133be058` 置位 `sec_flags` 的 **bit 3 (`0x08`)**，同步写入 `x-gorgon[4..5]`（小端 `0800`）与 `x-medusa[-10:-2]`（`w1 ^ w2 == 0x00000008`）。
   - 多份抓包印证：App Store 原包 `16.0.0 HAR` 109/109 条恒为 `0000` / `0x00`；`cryptid=0` 的 `16.3.0`（`real_10_2_pass2.jsonl`）在 `/sdi/get_token` 完成后已有 53 条 `493B` 请求仍为 `0000`，直到后台线程执行完 `0x1133bdf74` 才在 `seq=114`（`/ri/report` 之前）永久翻为 `0800`。因此 `0800` 是 `cryptid==0` 标记位，并非「MetaSec 激活态」；本地 unidbg 产出 `0000` 反而与 App Store 原包一致。
   - `x-medusa`（`493B`）外层帧对照：前 20B（5 组 `le32(khronos) ^ const`）、2B nonce、`01 02` 标志、中间 `459B`（由 MetaSec 第二套 VMP `0x1134fb4cc` 生成，实测 `UNIDBG_MS_DUMP_F4=1` 挂 `0x1133f5604` 跑 `GraceIpaEngineTest#testNativeMsManagerHeaders` 命中 0 次）、以及末 10B（`w1` 掩码 + `w2 = w1 ^ sec_flags` + 2B 校验字 `((~w1) << 5) >> 16`）在本地 unidbg 与真机间算法与长度完全一致。
2. **首聊 `/chat/completion` 逐字段递归 diff（`16.0.0 HAR #15` / `16.3.0 id=1022 & seq=122` vs `scripts/doubao_chat_complete.py`）**：
   - **JSON Body**：在 `DOUBAO_CHAT_ONBOARDING_SCENE=1` 下，递归对比全部嵌套键与取值，除 5 个动态字段（`ext.create_time_ms`、`option.create_time_ms`、`block_id`、`local_message_id`、`unique_key`）外 **0 差异**；默认 `ONBOARDING=0` 仅 5 个场景值不同（`send_message_scene` / `source` / `recommend_from` / `is_douyin_installed` / `tts`），且 `ONBOARDING=1` 实测已排除。
   - **Query**：51 个唯一键集合 100% 一致（`flow_im_arch=v2`、`is_retry=0`、`ttnet_heartbeat_interval=15`、`ttnet_timeout_millis=15000` 均对齐）；真机客户端在 URL 拼接时会把 47 个公共参数重复拼两次。
   - **Headers**：核心 31 头逐项对齐；仅 16.3.0 新增头（`imsdk_is_auto=0`、`x-tt-cmcdv2=pi=3`、`x-tt-request-tag=t=1;n=1;s=0|1`、`x-tt-e-*`）已在 Case 2E / Case 3 / KEYHUB-T3 中实测排除。
3. **BTG (`bd-ticket-guard-*`) 密码学公式与全链路密钥绑定复核**：
   - **离线验签实锤**：用真机 `reqable_2104` `id=839` 的 `bd-ticket-guard-client-cert`（`pub.BKobzYXpP6bT3AKj...`）公钥离线验证 `id=839`/`id=1022` 的 `bd-ticket-guard-static-sign`，确认真机严格采用 **ECDSA-P256-SHA256(SHA256(`"sec_ts=" + sec_ts`))**（双 SHA256），与 `scripts/doubao_device_manager.py` 现有实现逐比特一致；内置服务器证书与 `get_client_cert` 返回证书公钥相同，序列号均为 `533240336124694022040808462028007165443034493949`（hex `5d6752dadce64a87b00967ca17289632b26ab3fd`）。
   - **密钥一致性排查**：
     - 全本地冷注册设备 `1809122675678080`（`data/devices/device_chain_20261229112234.json`）在 `device_register` → `get_client_cert`（已成功下发真实服务端签发 X.509 证书）→ `get_sec_ts` → `sinr`（`error_code=0`）→ `/chat/completion` 全程使用**同一套持久双密钥对**，且与真机 `reqable_2104` 的 `bd-ticket-guard-client-data` 结构完全一致，仍返回 `710022002`；
     - 且真机 `16.0.0 HAR #15`（无任何 BTG 头）及 `16.3.0 real_10_2_cold12`/`pass2`（`/chat/completion` 仅带 4 头，无 `sec-ts`/`static-sign`）均可直接通过首聊；
     - 唯一细微差异是首次调用 `/passport/ticket_guard/get_client_cert/` 时真机带了内置证书的 40 位 hex `bd-ticket-guard-server-cert-sn: 5d6752da...`，而本地首次因 `device_info` 尚空省略了该头（服务端仍正常 200 签发了 `server_cert`/`server_sn`/`cert`）。因此 BTG 密钥绑定并非 `710022002` 根因。
4. **首聊并发握手（`keyhub /handshake`）与 `register.appattest.apple.com` 排除结论**：
   - 核查两份真机首聊成功抓包 `real_10_2_pass2.jsonl`（`seq=122`）与 `real_10_2_cold12.jsonl`（`seq=196`）：
     - `real_10_2_pass2.jsonl` 全程 **0 次** `keyhub.zijieapi.com/handshake`、**0 次** `register.appattest.apple.com`；
     - `real_10_2_cold12.jsonl` 全程 **0 次** `register.appattest.apple.com`；
     - 两份成功首聊请求的 `x-tt-e-t` 头均为 `MIGOEwdkZWZhdWx0AgUAoTaX0RMQZmFsbGJhY2tmNzY4ZDQ2YQQMPTc7sO+1...`，ASN.1 解码包含 `"default"` + `"fallbackf768d46a"`，直接复用 `get_domains/v5/` 下发的 `bk_t` fallback 票据（与我们 Case KEYHUB-T3 已验证通过的加密路径完全一致），并非必须经 `keyhub /handshake` 换取 `ticket_long`。
   - 静态定位 `x-medusa` / `x-helios` / `x-argus` / `x-gorgon` 在 `Grace` 内的头生成总控位于 `0x11347d874..0x11347df98`，分别调度 `0x1134ba6b0`（`VMP2_1`，内部经 `0x1134a0d5c` 压缩 + `0x1133c71bc` + `0x1134a0648` Base64）、`0x1134dafd8`（`VMP2_2`，内部经 `0x1134026b0` + `0x1133c8824` + `0x1134a1554` + `0x1134a0648`）、`0x11342f11c` 与 `0x1133cb050`。至此，可公开/协议层核对的差异项已全部排除。

## 6. 2026-12-30 Reqable 全链路被动抓包 + 差异头补齐实测（路线 A 收口）

> 抓包容器 `diag_reqable_chat_01`（`37204A6B-6553-4EF6-8835-B715508EB35C`），新签发 `device_id=2301704263199705` / `install_id=2301704263203801`，真机 16.3.0 / `16030045`。Reqable 后台被 iOS 挂起导致 `127.0.0.1:9000` 返回 `000`、日志停在 `11:41`，切前台唤醒后恢复 `200`。本轮共 411 条记录 / 127 条非静态 API / 531 个 `.reqable` body 文件。

### 6.1 首聊瞬间无隐蔽旁路请求（排除假说）

`12:58:52.816` → `12:59:11.026` 之间 **0 条额外请求**；点击首聊瞬间直接 `POST https://api0-normal-gl.doubao.com/chat/completion`（HTTP/2，`x-tt-logid: 20261230125911D0169960C6BC30F7B330`，`200 text/event-stream`），同毫秒仅一条异步 `keyhub/handshake`（尚未返回时 `/chat/completion` 已拿到 200），随后 `thinkmode_memory_report` 与 `mark_conv_read`。**彻底排除「首聊瞬间有未抓到的隐藏旁路校验接口」。**

冷启段 2 次 `CONNECT register.appattest.apple.com`（`12:57:48.892`、`12:57:52.873`）在越狱设备上均以本地 `DCError 3` 失败。

### 6.2 真机 vs 本地脚本的 4 处差异（本轮实锤）

1. **BTG v3 双密钥**：`get_client_cert` 的 CSR 公钥与 `/chat/completion` 的 `bd-ticket-guard-ree-public-key` **不是同一把**（`SAME KEY = False`）；同时附带 `bd-ticket-guard-client-data`（`req_content: "ticket,path,timestamp"`）、`bd-ticket-guard-static-sign`、`bd-ticket-guard-sec-ts`。
2. **缺失头与 Cookie**：真机多 `imsdk_is_auto: 0`、`x-tt-cmcdv2: pi=3`、`x-tt-sse-monitor: cap=gw-ts_v1,kind_v1;event-level_v1=50,50,500,200;parser-ver=doubao-v2;v=1`，以及 Keyhub v2 加密头 `x-tt-e-b: 1` / `x-tt-e-t` / `x-tt-e-p`；Cookie 共 6 项（HTTP/2 分 6 条 `cookie:` 头）：`odin_tt`、`odin_tt_v2`、`install_id`、`ttreq`、`passport_csrf_token`、`passport_csrf_token_default`。
3. **16.3.0 基线与双份 Query**：`16.3.0 / 16030045`、`flow_build_branch=release/261214`、`flow_build_job_id=1026699840`、`flow_git_commit_id=cbebe980...`、`flow_im_arch=v2`；`/chat/completion`、`im/conversation/main`、`im/chain/single`、`dtrait/sinr` 的 47 个公共参数在 TTNet 层重复拼接 2 份（98 KV / 51 唯一键）。
4. **额外协议通道**：`v2/bytesync/api/pipeline`（4 次）、`keyhub.zijieapi.com/handshake`（6 次）、`tnc0-aliec2`/`tnc3-bjlgy /get_domains/v5/`、`creativity/new_user_landing`、`alice/bot/action_cards` 等本地未调用。

### 6.3 差异补齐后的实测结论（3 轮全新设备，全部仍 FAIL）

`scripts/doubao_device_manager.py` 新增 `DOUBAO_APP_PROFILE=16.3.0` profile（`DouBaoDevice.__init__` 时生效）：`V16_3_BUILD_META` 覆盖构建基线、`V16_3_EXTRA_HEADERS` 附加 3 个新头、游客态 `/chat/completion` 改发全 6 Cookie、`build_url_with_params(duplicate=True)` 复现双份 Query。

| 轮次 | `device_id` | 实测上线内容 | 结果 |
|---|---|---|---|
| #1 | `4483135345840746` | 3 新头已带，但 profile 未自动生效 → UA/Query 仍 16.0.0 | **FAIL** `710022002` |
| #2 | `4008146323127132` | UA `Grace 16.3.0 rv:16030045`、6 Cookie 齐全、Query 16.3.0（45 KV） | **FAIL** `710022002` |
| #3 | `2055413673234720` | 同上 + 双份 Query（90 KV / 45 唯一键） | **FAIL** `710022002` |

**已补齐项（经 `DOUBAO_DUMP_REQ` 逐条核验上线内容）**：3 个 16.3.0 新头、全 6 Cookie、16.3.0 版本基线与 Query、双份 Query 拼接。

**未补齐项（本结论的边界，勿读作 exhaustive）**：
- **Keyhub v2 Body 加密完全没测**：3 轮 `/chat/completion` 的 `x-tt-e-b` / `x-tt-e-t` / `x-tt-e-p` 均为 `None`，发出的仍是明文 JSON，而非真机的 Keyhub 加密体（真机请求体 4,727–4,730 B 为密文）。
- **第 4 项额外协议通道完全没补**：`v2/bytesync/api/pipeline`、`tnc3-bjlgy /get_domains/v5/`、`creativity/new_user_landing`、`alice/bot/action_cards` 全未调用。
- **3 轮均未走代理**：`test_new_device_full_chain.py` 未带 `--proxy auto`，全走 Mac 本机直连出口。

**结论（修正版）**：在「头 / Cookie / Query / 版本基线」这四类差异补齐后仍 100% 命中 `710022002`，说明这四类不是根因；但 **Keyhub Body 加密、额外协议通道、出口 IP 三个维度本轮未覆盖**，故不能宣称应用层差异已 exhaustive 排除。根因候选仍为：Keyhub 加密体、额外协议通道、TTNet Cronet BoringSSL HTTP/2 传输层指纹、真机首聊硬件运行态上下文。

### 6.4 整包重放（路线 A 断点截停实验的 Mac 侧）

新增 `scripts/reqable_replay_chat.py`：用 `curl_cffi`（impersonate=chrome）把 Reqable 记录的 43 个头 + 4,730 B 加密 Body 原样打出。实测 `HTTP 200 text/event-stream` + `x-tt-e-b: 1` + `x-tt-logid: 20261230135359ED6A4F1AF68293FCF412`。

**判据修正（重要）**：豆包 `/chat/completion` 即使命中 `710022002`（或 `x-khronos` 过期拒签），HTTP 状态码照样是 `200 text/event-stream`，错误藏在 Keyhub 加密 SSE 帧里。因此**「HTTP 200」不是有效判据**，本脚本当时未解密响应体、也未查会话是否真出 AI 回复，故「Mac 侧已通 / 重放 PASS」的结论无效。正确判据应为：重放后立刻查该 `device_id` 的 `/im/chain/single`（明文返回会话消息链）看 AI 回复原文，或用该 `device_id` 补发 1 条明文本地 `/chat/completion`——首聊过关则设备瞬间获得 24h 放行态，可 100% 绕开 Keyhub SSE 解密盲区。

另：该重放包取自 `12:59:11` 的旧抓包，`x-khronos=1798606750` 距重放时刻已约 1 小时，存在过期拒签风险；判别性重放须秒级导出、秒级重放。

**局限**：该设备已在真机完成首聊（处于 24h 放行态），故即便重放真出字也不能判别根因。判别性实验仍需「0 首聊容器 + Reqable 阻断规则 + Mac 重放 + `/im/chain/single` 验真」。

### 6.5 设备侧连通性更正

先前误判「设备不可达」有误：错在 ping/ssh 了旧文档里的 `192.168.3.72`、`10.10.10.2`、`xxt-189`，并把手机本机的 Reqable 端口 `127.0.0.1:9000` 直接在 Mac 本地 curl。实际采集设备为 **`10.10.10.10`**（网络与 SSH 一直在线，`root`/`alpine` 可登录；`22`/`9000`/`28191`/`62078` 均 OPEN）。Reqable 进程 `com.reqable.ios` 在跑但后台被 iOS 挂起，故 `9000` 对 HTTP 探测返回 `000`（该端口是捕获代理口，非管理 API），需切前台唤醒。

### 6.6 2026-12-30 真机 0 首聊截停重放 + 纯挂机对照实验（颠覆性突破）

在 `10.10.10.10` 上配置 Reqable 二级代理指向 Mac TLS 记录级阻断网关（`192.168.50.113:18899`，`upstream_gate_proxy.py`），在两个全新干净容器上完成了完整控制变量实验：

| 容器 / `device_id` | 真机操作与网关拦截状态 | Mac 侧测试 | 结果 |
|---|---|---|---|
| **`diag_replay_01`** / `2547994888532528` | 冷启 + 进游客首页并停留约 1 分钟 → 开启 `/tmp/pause_doubao_upstream` → 点击推荐问 → **真机 4 条 `/chat/completion` 100% 拦死**（`id=586/648/651/661` 均 `resp_is_none=True, resp_hdrs=0`，0 字节触达服务端） | ① Mac `curl_cffi` 原样重放 `id=661`（`delta=90s`）返回 `HTTP 200` + `356B`（`/im/chain/single` 消息数仍为 `1`）；<br>② **保持手机阻断下**，Mac 直接走本地 Unidbg 签名服 + 普通明文 HTTP/1.1 发送 `/chat/completion`（无 Keyhub、无 `dtrait/sinr`、`static_sign=False`） | **PASS！直接出字 `2`**（`model_id=38`，`last_message_index=7`，`logid=202612301429300212E661A273AF049ECE`） |
| **`diag_no_chat_01`（阶段 A：刚进首页即切走）** / `4201660379041920` | 冷启 10s + 点「不登录直接使用」10s（此时顶部仍显示「连接中...」，0 次点击首聊） | ① Mac 本地明文发问（2 次，含完整 `iid=4201660379046016`）；<br>② 截停 5 条真机首聊（均 `resp_is_none=True`）后由 Mac `delta=10s` 超新鲜重放 `id=1340`（`221B`）+ 再测 Mac 明文发问 | **全部 FAIL `710022002`**（3 次失败合计占掉 15 个槽位） |
| **`diag_no_chat_01`（阶段 B：纯挂机 25 秒、0 首聊）** / `4201660379041920` | 解除阻断，重启豆包进入游客首页 **纯挂机 25 秒（0 次点击首聊、`/chat/completion_ok=0`，历史消息数仍为 `1`）**，期间自然完成 74 条延迟后台初始化请求 | Mac 立刻用**普通明文 HTTP/1.1 + 本地 Unidbg 签名服**发问 `"4+4等于几？只回答数字"` | **当场翻盘 PASS！直接出字 `8`**（`model_id=38`，`last_message_index=22`） |

#### 核心颠覆性定案

1. **彻底推翻「必须真机完成首聊」与「TTNet Cronet 传输层拦截」假说**：
   - 两台全新设备（`2547994888532528`、`4201660379041920`）在**真机 0 次成功 `/chat/completion`** 的前提下，全部仅凭本地普通 HTTP/1.1 + Unidbg 明文 `/chat/completion`（甚至未带 `dtrait/sinr`、未用 Keyhub 加密、`static_sign=False`）直接通过并正常流式出字。
2. **真正写入服务端 24 小时游客放行态的触发点，不在 `/chat/completion` 本身，而在进游客首页后延迟完成的后台初始化链路**：
   - 精确对比 `2547994888532528`（解锁）与 `4201660379041920`（阶段 A 未解锁 → 阶段 B 挂机 25 秒解锁）的完成请求差集，两台设备解锁时**共同新出现、且本地脚本尚未覆盖**的核心候选接口已收敛为极小集合：
     - **`wss5-normal-*.doubao.com/ws/v2`（Frontier IM WebSocket 长连接建连）** — 两台设备在“顶部显示「连接中...」未建连前”均返回 `710022002`，一旦建连完成即刻放行，为第一嫌疑项；
     - **`api0-normal-lf.doubao.com/alice/user/launch/core`**、**`abtest.doubao.com/common`**、**`pitaya.bytedance.com/api/v4/pitaya/distribute`**、**`timon.zijieapi.com/api/timon_config_proxy/config/get`**、**`frontier5-audio-ws-*.doubao.com/api/v2/sami/voicegenie`**；
     - 延迟二次触发的 **`mssdk.doubao.com/sdi/get_token`** / **`/ri/report`**、**`/service/2/device_register/`**、**`/passport/account/info/v2/`**、**`/service/2/app_alert_check/`**。
   - **下一步路线 A 纯本地攻坚方向已 100% 明确**：不再折腾 `/chat/completion` 请求头或 Cronet 传输指纹，直接对上述差集（首推 **`wss5-normal-*.doubao.com/ws/v2` Frontier 长连接握手** 与 **`/alice/user/launch/core`**）做纯本地协议补齐与二分实测。

### 6.7 2026-12-30 纯本地二分实测（Frontier `/ws/v2` + 差集 HTTP 接口 + 时间窗核验）

为验证上述候选接口是否为纯本地冷注册的决定性开关，在纯本地冷注册设备 `2055413673234720`（注册后已满 45 分钟，基线复测返 `710022002`）上依次执行了两组纯本地二分实测，并回溯核对了 `2547994888532528` 与 `4201660379041920` 的精确时间轴：

1. **实验 1（纯本地打通 Frontier WebSocket `/ws/v2`）**：
   - 从 `Grace` 二进制还原并由 3 组实机抓包交叉验证通过 Frontier 握手参数：`fpid=1289`、`app_key=3fc6ca748b6839a54d5c1922169fea56`，`access_key = md5("1289" + app_key + device_id + "f8a69f1719916z")`；
   - 在 `2055413673234720` 上纯本地连接 `wss://wss5-normal-hl.doubao.com/ws/v2`，一次性握手成功（`HTTP/1.1 101 Switching Protocols`、`Handshake-Msg: OK`、`Handshake-Status: 0`、`Sec-Websocket-Protocol: pbbp2`）；
   - 长连接保活状态下立即发起 `/chat/completion` → **仍返回 `710022002`**。
2. **实验 2（批量补齐差集 10 个 HTTP 接口）**：
   - 在 `2055413673234720` 上补调 `/alice/user/launch/core`、`abtest.doubao.com/common`、`/service/2/app_alert_check/`、`/passport/account/info/v2/`、`/im/message/send_rate_limit`、`/alice/profile/self_brief`、`/biz/onboarding/is_hit_risk_word`、`/biz/suggested_action/get`、`/biz/activity/get_pop_window`、`timon.zijieapi.com/api/timon_config_proxy/config/get`（全部 `HTTP 200`）；
   - 紧接发起 `/chat/completion` → **仍返回 `710022002`**。
3. **时间轴回溯核验（锁定真实机制 = 设备冷启画像质量 + 约 3–4 分钟异步生效延迟）**：
   - 严格按 `2547994888532528` 在 **`14:29:30` 成功出字之前** 与 `4201660379041920` 在 **`14:35:45` 失败之前** 对齐抓包时间窗：
     - `2547` 是在 `14:30:43–14:30:55` 才触发第二轮启动与 `/ws/v2`（**晚于它 `14:29:30` 出字 73 秒**）；
     - `2547` 在 `14:29:30` 解锁前发过的业务接口集合与 `4201` 在 `14:35:45` 失败前发过的集合几乎 100% 相同（仅多出 `mon.doubao.com/monitor/appmonitor/v5/batch_settings` 和 `mssdk.doubao.com/mscc/common_setting` 两项配置拉取）；
     - 唯一系统性差异在于**距真机首次 `/ri/report` 完成的时间**：`2547` 经过 **`6 分 47 秒`** 后首次发问直接 PASS；`4201` 在 **`+1m06s`、`+1m56s`、`+2m45s`** 均 FAIL，到 **`+4m13s`** 直接 PASS；
     - 而纯本地冷注册设备 `2055413673234720` 即使等待超过 45 分钟仍 FAIL。
   - **最终收敛结论**：
     - 游客 24 小时放行态并非由 `/chat/completion`、`/ws/v2` 或单个业务 HTTP 接口触发，而是服务端根据**冷启阶段上报的设备画像体（首推 `mssdk /ri/report`：真机 `5,186–5,394 B` vs 本地 Unidbg `4,546 B` 缺约 `640–850 B`，以及 `app_log` / `stats_collect` / `device_register` 内的真机运行时特征）**经 **~3–4 分钟异步评估** 后写入。
     - **直接工程收益**：
       - **路线 B（游客池）大幅简化**：真机冷启容器**根本不需要在手机上点首聊**，冷启完成等待 ~4 分钟即可直接交由本地 Unidbg 明文并发对话 24 小时；
       - **路线 A（纯本地冷注册）下一步唯一核心靶点**：不再排查业务接口或传输指纹，聚焦补齐本地 Unidbg 环境下 `mssdk /ri/report`（`4,546 B → ~5,200 B`）及冷启 `app_log` / `stats_collect` 相比真机的具体缺失字段（真机 `16,154 B` vs 本地 `11,195 B` 明文 `ByteBuffer` 逐字段对照与 11 项精确差异已整理在 `docs/MSSDK_PROTOBUF_ANALYSIS.md` 第 7 节）；
       - **路线 C（短信登录）**：完全不受游客冷启画像门控限制，仍为当前最稳定的零真机方案。

### 6.8 2026-12-30 `/ri/report` 15 项字段拉平与 `16.3.0 + 代理` 4.5–11 分钟对照实测

在 `GraceIpaEngine.java` 中对照真机 16.3.0 样本（`real163-03-ch0-mode0-len16154.bin`）完成全部 15 项 `/ri/report` 明文差异修复与单测覆盖（`DeviceTimingTest` 13/13 通过）：

1. **修复项与体积核验（`UNIDBG_MS_FILL_MODE2=1 UNIDBG_MS_FILL_814=1`）**：
   - 修复 `top.10`：`fc` 嵌套转义 JSON 匹配、撤回 `d20/d21` 与 `opps/cpps` 及 `libobjc` 反向补丁、`d26/d27` 对齐 `/sdi/get_token` `1.140/1.141` zigzag 解码值（兼容 `.0` 与科学计数法）、`tf_i` 与 `dyn_feature.2003/2004` 补全（`2002.dylibs/regionfns` 刻意保持 `!empty!` 不抄越狱库）、`s100..s102=-1/-1/1`、`s111="45"`、`a105` 当前秒；
   - 修复 `top.8`：`SYS_getppid(39)` 返回 `1`（`8.8=2`）、移除 `8.13/8.73`、归一化 `8.69` 证书 Subject；并核实 `top.8` 剩余 `490 B` 差额全部来自测试机 Crane 容器环境变量（`8.47 +178B`）、TrollStore entitlement（`8.14 +124B / 8.70 +120B`）与路径双拼（`8.61 +96B`）；
   - 修复 `top.4` / `top.6`：补齐 `4.15` 豆包官方 Apple Team ID（`b64-OTZMNzhINkxNSA==` = `96L78H6LMH`）、`6.3=zh-Hans-CN`、`6.6`（`kern.bootsessionuuid`）、`6.8=ARM64E`，并将 `6.18 / 6.2002` 改为按设备派生的 `CLOCK_UPTIME_RAW` 活跃时长（严格 `< d18/1000`）与非零微秒位；
   - **最终落包体积**：`/ri/report` 明文由 `11,195 B` 提升至 **`13,969 B`**（扣除真机 `1,610 B` RootHide 越狱库 + `490 B` Crane/TrollStore 痕迹后与真机 `16,154 B` 仅差 `~85 B`），线上压缩密文 POST 体积达 **`5,026 B`**（真机 `5,186 B`）。
2. **三组纯本地全链路 + 延迟等待实测结果**：
   - `1228581022733956`（`16.0.0` + 直连 + `4,994 B /ri/report` + `+270s` 重试）：`710022002`（报告 `reports/new-device-chain-20261230202910_483_7f81d3.json`）；
   - `366563918647380`（`DOUBAO_APP_PROFILE=16.3.0` + `--proxy auto` 住宅代理 + `5,026 B /ri/report` + 完整 `alice/launch` / `app_log` / `stats_collect` / `dtrait/sinr` + `+270s` 重试）：`710022002`（报告 `reports/new-device-chain-20261230211449_402_dc5833.json`）；
   - `2987799638233264`（`DOUBAO_APP_PROFILE=16.3.0` + `--proxy auto` + 首次 `5,026 B` 上报后延迟 **`+11 分钟`** 复测并再次完成 `5,842 B` 上报）：`710022002`（报告 `reports/new-device-chain-20261230211703_793_d8da96.json`）。
3. **阶段性定案**：
   - 至此已基本排除 `/ri/report` 明文 Protobuf 字段缺口、`/chat/completion` 头/加密体、Frontier `/ws/v2`、`16.3.0` 协议版本、代理出口 IP 以及 4.5–11 分钟等待窗口；
   - 路线 A 剩余可能因素已收窄到更底层的非 `/ri/report` 信号（如本地 Unidbg 加载的是 `16.0.0` IPA 导致 `4.7=16.0.0/4.24=16000047` 与外层 `16.3.0` 不一致、冷启 `app_log` / `stats_collect` Sword 采集体、或 `x-argus`/`x-ladon`/`x-gorgon` 原生环境标记）；
   - **生产落地推荐**：当前优先采用已 100% 实证跑通的 **路线 B（真机新容器 0 首聊挂机 ~4 分钟 → 交由本地 Unidbg 并发跑 24 小时）** 或 **路线 C（短信登录）**。

### 6.9 2026-12-30 路线 B 游客池落地与双机（`10.10.10.10` / `10.10.10.3`）11 组实测规律复盘

落地零 Reqable / 零 Frida 游客池管理器 `scripts/doubao_route_b_pool.py` 及离线单测 `scripts/test_doubao_route_b_pool.py`（6/6 通过，兼容 RootHide 与 rootless Dopamine），在 `10.10.10.10`（珠海电信）与 `10.10.10.3`（郑州移动）完成 11 组对照实测，修正并锁定以下规律：

1. **已证实的硬规律**：
   - **零抓包直提完整凭证可行**：单次 SSH 直接从 Crane 容器磁盘读取 4 个 `<20 KB` 文件（`ttinstall_ids.plist`、`Cookies.binarycookies`、`kBDInstallGFManagerDtraitConfigFilePath`、`tt_net_config.config`）即可组装完整 `DouBaoDevice` JSON（rootless 环境需前置 `/var/jb/usr/bin` 绕过 TrollStoreRemoteHelper `base64` 权限受限）。
   - **一旦放行，24h 游客态极稳且不绑 IP**：中午/下午放行的 `2301704263199705`（12:57）、`2547994888532528`（14:22）、`4201660379041920`（14:32）在 **8.5–10.5 小时后**（22:53–23:38）仅凭 `{device_id, install_id}` + 本地 Unidbg 明文 HTTP/1.1 复测**全部 100% 出字**（`9`/`5`/`10`），且 `4201` 在北京联通 `114.242.35.6` 与珠海电信 `113.74.113.166` 双出口均通。
   - **单台物理真机存在单日上限**：`10.10.10.10` 当天累计建至第 8–12 个容器后，即使换干净住宅代理（`183.131.59.194`）或北京出口（`114.242.35.6`），真机屏幕上直接点推荐问也发不出回复，第 12 个容器直接复用旧 `did=612854552113760`；而近 3 天未造号的 `10.10.10.3` 点击推荐问瞬间正常出字（`周大福 1071`）。
2. **被今晚 `10.10.10.3` 对照实验证伪的旧假设（重要纠偏）**：
   - **单靠「0 首聊挂机 4 分钟」并不稳定**：在完全干净的 `10.10.10.3` 上，`1246173254395200`（0 首聊挂机 25s，等待 12 分钟）与 `2002637257727712`（0 首聊前台挂机 150s，等待 6 分钟）均仍返 `710022002`；
   - **单靠「真机首聊后立刻强杀（40s）」也不够**：`1897084139351148` 在 `10.10.10.3` 上真机亲口完成首聊出字，但第 40 秒被强杀清理容器后，在 `+20s`、`+4m35s`（含同郑州 IP 隧道）、`+13m` 均返 `710022002`；
   - **3 台成功组（`2301` / `2547` / `4201`）与今晚 8 台失败组的交集条件已在 `10.10.10.3` 上由完整 2×2 控制变量矩阵 100% 实锤**：
     - `1246173254395200`（无首聊 + 46s 强杀）→ FAIL；
     - `1897084139351148`（**有真机首聊** + 40s 强杀）→ FAIL（+13m 仍败）；
     - `2002637257727712`（无首聊 + **前台保活 150s**）→ FAIL（+6m 仍败）；
     - **`3709079307443120`（有真机首聊 + 前台保活 150s，0 Reqable，0 Frida，郑州注册 → 北京 Mac Unidbg 明文直连）→ 第 165 秒一次 PASS 出字 `15`（`model_id=38`，0 报错）！**
   - **路线 B 最终定型配方（已设为 `scripts/doubao_route_b_pool.py` 默认策略）**：
     1. 干净物理真机新建 Crane 容器（单机每日控量 `≤4` 个，多机 `--ios-hosts` 轮转，零 Reqable / 零 Frida）；
     2. 冷启点「同意」→「不登录直接使用」→ 同容器二次拉起退出 `连接中.` → 点击首页推荐问气泡完成 1 次真机首聊 → **保持豆包前台存活 `125s`（总时长约 2 分 45 秒，越过 2 个 60s `app_log` 上报周期）** → 直提容器内 4 个文件并清理临时容器；
     3. 提取结束即刻放行（无需额外干等 4 分钟），交由本地 Unidbg 明文并发复用 24 小时，且不绑定出口 IP。

### 6.10 2026-12-31 跨零点七维度扩大样本与压测结论

在 2026-12-31 `00:05–00:12` 补做跨零点、保活下界、多机型复现、模式矩阵、跨代理 IP、单号突刺与并发 7 维对照实测，全部结果如下：

1. **跨 `00:00` 自然日寿命（4/4 存活）**：12-30 `12:57`（`2301`，+11.1h）、`14:22`（`2547`，+9.7h）、`14:32`（`4201`，+9.5h）、`23:55`（`3709`，+10m）在 12-31 `00:06` 复测 **100% 出字**——24h 放行态为滑动 24h 窗口，**不随 `00:00` 清空**。
2. **跨 `00:00` 物理机日配额重置 + 跨机型复现（`10.10.10.10` PASS）**：12-30 晚间彻底触顶熔断的 RootHide `10.10.10.10`（珠海电信 `113.74.113.166`）在 12-31 `00:08` 用黄金配方造号 `964698288455520` **一次 PASS（出字 `2`）**——证实单机日配额在自然日 `00:00` 自动重置，且黄金配方在 RootHide + rootless Dopamine 双平台、双省双运营商 100% 可复现。
3. **保活时长下界二分（`75s` 即 100% 放行）**：在 `10.10.10.3`（郑州移动）将首聊后前台保活压至 **`75s`**（总耗时 ~115s，刚好越过首个 `60s` `app_log` 批量上报周期），新号 `3779448055015312` **一次 PASS（出字 `2`）**。`doubao_route_b_pool.py` 默认 `DEFAULT_STAY_SEC` 已优化为 **`80s`**（兼顾吞吐与安全余量，单号全程约 2 分钟）。
4. **模式能力边界**：同一游客号 `3709079307443120` 实测 `fast` 正常（`model_id=38, downgraded=False, 6.5s`）；`deep`（深度思考，`6.9s`）与 `expert`（专家模式，`14.6s`）均被服务端自动降级为 `model_id=38`（`downgraded=True`，仍正常出字但不输出真思考链）。需要真深度思考/专家模式时需走路线 C 短信登录账号。
5. **跨代理 IP 自由复用**：`3709079307443120` 连续切换 2 个不同巨量住宅代理 IP（`auto#1` / `auto#2`）均 `ok=True`（`7.0s / 8.4s`）。
6. **单号突刺与并发防串话约束**：
   - `2547` 连续 5 轮 0 间隔串行突刺 **5/5 通过**（`4.18–5.14s/轮`，无频控）；
   - `4201` 同号 3 路同时并发虽 3/3 返回 `ok=True`，但因共用默认 `conversation_id` 导致 SSE 帧跨请求**串话**（回复混为 `6\n2`、`6\n2\n4`）。因此 `GuestPoolStore.acquire(--lease-sec)` 与 `release()` 已新增**单设备单飞租约锁**，生产高并发严格遵守「1 设备同时仅 1 路在途请求，靠多号池水平扩容」。

### 6.11 2026-12-31 路线 A 突破：Unidbg 引擎升级 16.3.0 + 交互 `app_log` 13 项事件闭环（纯本地零真机 5/5 过 `710022002`）

基于 `2301`、`2547`、`4201` 三组真机 16.3.0 Reqable 抓包时间轴与 21 份 `tc v16` 解密载荷的严格前后差集，锁定纯本地冷注册此前仍受 `710022002` 门控的 3 项协议与底包缺口，并在本仓端到端完成升级与实测闭环：

1. **Unidbg 本地引擎升级至 `16.3.0 (16030045)`（兼容 `16.0.0`）**：
   - 新增 `MachOChainedFixupsIndex.java`：自动解析 64 位 Mach-O 段表与 `LC_DYLD_CHAINED_FIXUPS`（含本地 3 KB 缓存，二次启动 1–4 ms），动态解析全部 60 个 GOT/系统符号/常量槽位；
   - 新增 `GraceBinaryProfile.java`：集中声明 `16000047 (16.0.0)` 与 `16030045 (16.3.0)` 的少量非符号函数/BSS 偏移（MetaSec 整体 `+0x1665000`、dtrait BSS 整体 `+0x169b400`、Badger 派发表精确对齐；Sword 与 `FlowBasicDynamic` `tc` 64B 盐确认与 16.0.0 完全一致）；
   - 修复 16.3.0 运行时三项适配问题：将动态库路径字符串迁至堆只读内存池并合并 `btd_*ValueForKey:` 桩解决 64 KB `SvcMemory` 耗尽、自动修补 `___NSArray0__struct` / `___NSDictionary0__struct` / `___kCFBoolean*` 零槽位、补齐 `NSConstantDictionary` 转发；
   - 制作精简底包 `research/doubao-16.3.0-slim.ipa` 并切换默认配置至 `16.3.0`（保留 `16.0.0` 兼容）。
2. **`16.3.0 app_log` 字段与 13 项交互 `event_v3`（`request_from=2`）对齐**：
   - `scripts/doubao_full_flow.py` 随 `DOUBAO_APP_PROFILE` 动态输出 `app_version="16.3.0.45"`、`app_version_minor="16030045"` 及 `custom.dora_link_state` 等 16.3.0 字段；
   - 新增 `step_interaction_app_log_batch()`，按真机三样本交集构造并发送 `request_from=2` 批次及全部 13 项 `event_v3`（`click_onboarding_card`、`flow_chat_prequery_send`、`flow_im_message_sent_start`、`flow_query_resource_start`、`flow_trace_message`、`message(event_type="send_start")`、`message_send_by_user`、`message_send_by_user_shown`、`message_sent_start_to_sdk`、`mode_menu_report_result`、`mode_menu_send_audit`、`permission_utils_first_send_cache_status`、`send_message`）；
   - 支持 `--interaction-before-chat`（首聊前发送并等待 `--interaction-wait`）与 `--interaction-app-log`（首聊遇 `710022002` 后补发复测）。
3. **纯本地零真机 5 设备实测矩阵（直连 + 4 组住宅代理出口）**：

| 序号 | 设备 `device_id` | 出口模式 | 交互埋点时机 & 等待 | 是否首聊一次过 (`710022002`) | `/chat/completion` & `/share/save` 结果 | 报告 |
| --- | --- | --- | --- | --- | --- | --- |
| #0 | `2776693465156160` | 直连 | 遇 `710022002` 后补发 + `25s` | 补发后 PASS | PASS（出字 `2`，`share_url=xbpST05PJV9WiIQXb`） | `new-device-chain-20261231011159_649_f6f213.json` |
| #1 | `4201660538181328` | 住宅代理 `auto`（`222.216.120.142`） | 前置 + `20s` | **无 `710022002`**（建会话成功） | 分享 PASS（`share_url=xrMe0jrM6dYN1tikW`）；SSE 中段因 50s 短效代理过期触发 `Response ended prematurely` | `new-device-chain-20261231012342_376_51310f.json` |
| #2 | `3673894957629292` | 住宅代理 `auto`（`175.6.31.222` → `218.65.97.76`） | 前置 + `10s` | **首聊一次 PASS** | PASS（出字 `7`，`share_url=xHFztxL7m1RoKlRQf`） | `new-device-chain-20261231012544_656_42571d.json` |
| #3 | `1316542028213068` | 住宅代理 `auto`（`150.139.247.170` → `117.68.1.238`） | 前置 + `5s` | **首聊一次 PASS** | PASS（出字 `9`，`share_url=x0nauMo6nznXW6Ybm`） | `new-device-chain-20261231012758_662_128a01.json` |
| #4 | `2266520075636922` | 住宅代理 `auto`（`175.6.31.207` → `150.139.247.183`） | 前置 + `15s` | **首聊一次 PASS** | PASS（出字 `11`，`share_url=xxYLq3FxFdGE94bsj`） | `new-device-chain-20261231013007_581_c9ef98.json` |

4. **结论**：
   - **路线 A（纯本地零真机冷注册直聊）已正式跑通**：5/5（100%）新冷注册设备在 `16.3.0 Unidbg + 16.3.0 app_log 13 项交互事件 (request_from=2)` 组合下全部跳过 `710022002`；
   - **前置化显著优于后置重试**：将 13 项交互 `app_log` 直接前置到首次 `/chat/completion` 之前并等待 **`5–10s`**，即可做到**首聊一次过**（无需先撞一次 `710022002`），同时避免过长等待撞上短效代理 50s TTL 断连。

### 6.12 2026-12-31 下午扩大压测、单服务消融、20 小时寿命验证与路线 A 无真机游客池落地

在 `14:54–21:22` 继续完成多轮住宅代理新号压测、去 `--per-device-signer` 消融对照、20 小时/6 小时老号寿命与脏 IP 验证，以及路线 A 游客池工程化接入：

1. **8 轮新号压测 + 单服务消融（全部 8/8 首聊一次 PASS，0 次 `710022002`）**：
   - 标准组 6 轮（住宅代理 `auto` + 前置 13 项交互 `app_log` 等待 `6s` + `--per-device-signer`）：`1386910971411770`、`2829470228319252`、`2847062413573145`、`2530403065578714`、`612854787243788`、`3621118601358972` **6/6 全绿 PASS**（耗时 `104–149s`，聊天与分享 100% 成功）；
   - 单服务消融组 2 轮（**去掉 `--per-device-signer`**，共用单台常驻 16.3.0 Unidbg 签名服）：`1070251625442570`（107s）、`3832224834925548`（144s）**2/2 首聊一次 PASS**，证实生产环境无需为每台设备独立拉起 Phase-2 JVM；
   - 连同上批 5 台与池化端到端实测新号 `1035067344872617`，累计 **14/14（100%）纯本地零真机新设备全部绕过 `710022002`**。
2. **20 小时 / 6 小时寿命复测与「脏 IP 假失败」定位（5/5 全部存活）**：
   - 15:12 在短效住宅代理下曾出现 `1316`、`2266` 报 `710022002`（`3673` PASS）；21:16（距凌晨造号已近 **20 小时**）换干净直连出口复测上述 3 台 20h 老号（`1316542028213068`、`2266520075636922`、`3673894957629292`）与 2 台 6h 老号（`1386910971411770`、`2829470228319252`），**5/5 全部首问一次出字 `2`（0 次 `710022002`，无需任何补发复活）**；
   - **结论**：路线 A 纯本地号同样拥有 **~20–24 小时**长寿命；复用阶段偶发 `710022002` 往往来自短效代理池的单个脏 IP，换出口重试即可自愈。
3. **路线 A 落地接入游客池（与路线 B 共用 `GuestPoolStore`）**：
   - 扩展 `scripts/doubao_route_b_pool.py`：新增 `mint_route_a_local_device()`、`mint-local` / `daemon-local` 子命令；增强 `verify_guest_device()`，在动态代理遇 `710022002` 或瞬态断流时自动换新出口重试一次，并支持 `--revive` 补发 `request_from=2` 13 项交互埋点兜底；
   - 新增独立零真机 CLI 入口 `scripts/doubao_route_a_pool.py`（`mint / daemon / verify / status / acquire --lease-sec / release`），默认复用 `data/guest_pool`；
   - 已通过 68/68 Python 单测及真实 16.3.0 单服务端到端实测（`mint` 产出 `1035067344872617` 直接入 `ready` → `acquire --lease-sec 60` → 新住宅代理 `verify` PASS 出字 `2` → `release`）。

### 6.13 2026-12-31 线上 `119.91.9.125:9999` 16.3.0 升级与 1,000 条线上 Query 压测定容

将 16.3.0 引擎（Java 8 严格字节码编译）与 `doubao-16.3.0-slim.ipa` 部署至线上节点 `119.91.9.125:9999`（容器 `unidbg-ios16-server`），修复 Java 8 下 `MS-CAPTURE-WORKER` 默认 `-Xmx2g` 加载 571 MB `Grace 16.3.0` 的 `Java heap space`（调整为 `UNIDBG_MS_WORKER_XMX=3g`、`MEMORY_LIMIT=8G`、`UNIDBG_MS_FILL_MODE2=1`、`UNIDBG_MS_FILL_814=1`、`UNIDBG_MAX_REQUESTS=50000`，挂载 `./cache:/root/.unidbg-cache`，启动 23s 就绪，`/api/mssdk/capture` 返回 `captured_count=2, status=ok`），随后在服务器本机执行 1,000 条真实线上 `/chat/completion` Query 压测：

1. **压测结果（10 路并发、巨量住宅代理 `auto`、直连本机 `127.0.0.1:9999`）**：
   - **前 800 条（未触单号硬配额前）**：**`800 / 800 = 100.0%` 通过**（首试 `782/800 = 97.75%`，18 次短效代理断连换出口一次重试全过）；
   - **全量 1,000 条**：总耗时 `552.7s`（`1.81 QPS`，稳态 `~1.92 QPS`），`P50 = 4.35s`、`P90 = 5.90s`、`P95 = 7.26s`，最终通过 `942/1000`，**全程 `710022002` = 0 次**；
   - **线上单副本容器稳定性**：压测前内存 `3.501 GiB` → 压测后 `3.578 GiB / 8 GiB`（仅 `+77 MB`，无泄漏），压测峰值约 1.07 核（32 核主机），结束后 CPU 回落 `0.31%`，`/api/unified/ready` 持续 `ready`。
2. **单游客号硬配额上限实锤（`710022013` ≈ 95–100 条/设备）**：
   - 58 条失败全部为 `{"error_code": 710022013, "error_msg": "系统错误"}`，且 8 台触顶设备全部稳定落在 `92–97` 条 + 建号首聊 `1–3` 条 ≈ `100` 条；
   - 对触顶设备 `2847062413573145` 强制 `need_create_conversation=True` 新建全新会话复测，仍报 `710022013`，证实其为**单游客设备总对话硬配额**（非单会话上限）。
3. **游客池自动退役规则落地**：
   - 在 `scripts/doubao_route_b_pool.py` 与 `scripts/doubao_route_a_pool.py` 新增 `DEFAULT_MAX_USES = 90`（`--max-uses` 可配）、`exhausted` 状态、`mark_exhausted()` 与 `retire` 子命令：`acquire`/`release`/`refresh_states` 达上限自动置为 `exhausted`，`verify_guest_device`/`mark_verified`/`mark_cooldown` 遇 `710022013` 立即短路退役，由守护进程无缝补造新号。

### 6.14 2026-12-31 16.3.0 深度思考（专家模式）真机抓包拆解与纯本地游客 50 条实测

针对此前 `mode="deep"` 返回 `thinking_len=0, mode_downgraded=True` 的问题，在真机 `10.10.10.10`（16.3.0 + Reqable + Crane 容器 `5644`）抓包复现并对比协议层与 SSE 响应，随后在 `119.91.9.125:9999` 对大陆登录免费号与纯本地路线 A 游客号完成实测：

1. **16.3.0 深度思考解析与降级判据两处根因修复（已合入 `scripts/doubao_chat_complete.py`，86/86 单测通过）**：
   - **SSE 思考块层级变更**：16.3.0 中 `block_type=10040`（`thinking_block`）仅为父容器（携带 `block_id`），真实思考链文本落在 `parent_id == <10040_block_id>` 的子块 `block_type=10000`（`CHUNK_DELTA`）中；原解析器仅提取了顶层 `10040` 文本导致 `thinking` 恒为空；
   - **`is_pro="1"` 降级误判**：服务端在专家/深度模式**成功命中**时同样返回 `ext.mode_downgrade_reason="success"` + `ext.is_pro="1"`，原逻辑把所有非空 `mode_downgrade_reason` 一律判为 `mode_downgraded=True`；现已修正为 `is_pro == "1"` 且 `mode_downgrade_reason == "success"` 视为未降级，并对缺失 `parent_id` 子块递归归入 `thinking` 字段（与正文 `text` 严格分离）。
2. **大陆登录免费号对照（`5644`，`device_id=2033462516934032`）**：
   - 使用 `mode="expert"`（`model_item_key="3", need_deep_think=3, reasoning_effort=5`）连跑 20 条，前 **16/16 全部 `is_pro="1", dg=False`**（输出 70–466 字真实独立思考链），第 17–20 条触及登录免费号单日专家模式上限（约 20 条/日）并回落普通回答。
3. **纯本地路线 A 游客号深度思考 50 条实测（无需登录，零真机）**：
   - 虽然 App UI 对未登录游客展示 `need_login: true`，但后端 `/chat/completion` 对 `mode="expert"`（`key=3, ndt=3, effort=5`）**并未拦截游客身份**；
   - 在 `119.91.9.125:9999` 选取 2 台未触顶的 `mssdk_live_relay=True` 路线 A 游客号（`3673894957629292`、`2776693465156160`），并发各跑 25 条 `mode="expert", reasoning_effort=5`（巨量动态住宅代理 `--proxy auto`，总计 50 条，耗时 `711.2s`）：
     - **全量结果**：**`50 / 50 = 100.0%` 成功**、**`50 / 50 = 100.0%` `is_pro="1"`**、**`50 / 50 = 100.0%` 输出真实思考链**、**`0` 次降级**、**`0` 次 `710022002`**、**`0` 次 `710022013`**；
     - **思考链与延迟分布**：平均思考链长度 **`324.6 字`**（单条 `181–912 字`），**`P50 = 15.18s`**、**`P95 = 48.85s`**；
     - **配额对比**：单台游客号连续跑满 **26 条**（前期 1 条探针 + 25 条压测）仍 **未触发** 登录免费号的 ~20 条/日专家上限，说明游客专家模式未受该 20 条/日软上限约束（预计受设备总对话硬配额 `~95–100` 条 `710022013` 统控，且已复核 `710022013` 跨 `00:00` 自然日不重置）。
4. **游客解锁 `is_pro="1"` 的关键前置条件对照（新老号 / `mssdk_live_relay` A/B）**：
   - 4/4 台走完整 `mssdk_live_relay=True` 链路建号的老游客号（`1386`、`2266`、`3673`、`2776`）均返回 `is_pro="1"`；
   - 2/2 台跳过 MetaSec 真上报（`mssdk_live_relay=False`）新建的游客号（`2706325062571131`、`2477626645071737`）虽首聊普通对话全通且设备 JSON 核心字段（含 `ab_sdk_version`、`device_type`、`os_version`）与 `3673` 完全一致，但在建号后 **立即 / +4 分钟 / +16 分钟** 三次复测 `mode="expert"` 均持续返回 `is_pro="0", dg=True, think=0字`；
   - `scripts/doubao_route_b_pool.py` 的 `mint_route_a_local_device()`（及 `scripts/doubao_route_a_pool.py`）生产默认已开启 **`mssdk_live_relay=True, mssdk_fresh_seed=True`**，建议生产造号务必保持该默认配置（注：若需进一步区分 `mssdk_live_relay=True` 是即刻解锁还是另需 >16 分钟静置，可单测 1 台全新 `mssdk_live_relay=True` 游客号确认）。




