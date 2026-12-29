# 豆包 16.0.0 手机短信验证码登录（含 `+852` 香港等国际区号）分析与实现

本文档记录豆包 16.0.0（Android APK + iOS IPA 双端）手机短信登录链路逆向分析、服务端/脚本实现与真实香港手机号（`+852`）端到端实测结果。

---

## 1. 客户端（APK vs IPA）双端静态分析结论

| 维度 | Android（`豆包16.0.0.apk`） | iOS（`豆包-16.0.0.ipa`） |
|------|------|------|
| 主登录区号表 | `res/raw/larus_login_country_code.json`（216 项，39,298B，MD5 `cb61cea8...`） | `Payload/Grace.app/CountryCode.json`（与 APK 字节完全一致） |
| 香港区号条目 | `{"country_code":"HK","phone_code":"852","chinese_name":"中国香港","english_name":"Hongkong, China"}` | 完全一致 |
| 黑名单与限制 | 默认黑名单仅 `["IR","SY","KP","CU"]`（`CountryCodePickerActivity` 读 `phone_login_config.black_country_list`）；实抓 HAR `/service/settings/v3/` 无屏蔽 `HK` | `Grace` 二进制原生代码 0 处引用 `black_country_list` / `passport_login_mainland*` |
| 客户端号长校验 | 仅对 `CN`（11 位）和 `PH`（10 位）定长分段校验；选 `HK` 跳过定长限制 | 同套逻辑（`FlowLoginImpl.PhoneLoginViewController` / `CountryCodeSelectionViewController`） |
| 大陆限制文案 | `passport_login_mainland_only_title_cn` 仅预埋在资源包中（供 SaaS/H5 场景使用），客户端本地不对 `+852` 拦截 | 同上（位于 `FlowAccountLocalizationResources.bundle`） |

结论：**客户端原生支持 `+852` 等国际区号短信登录**，且仅走短信/语音验证码链路（运营商本机号一键登录仅支持大陆三大运营商）。

---

## 2. 协议细节（`api-normal.doubao.com`）

### 2.1 手机号与表单编码（`mix_mode=1`）

- 无独立 `country_code` 表单字段，直接拼成 `+<区号><号码>`（去空格/横杠，如 `+85270434108`）。
- 敏感字段走字节 `StringUtils.encryptWithXor`：UTF-8 逐字节异或 `0x05` 后转小写十六进制。
  - `xor_0x05("24") == "3731"`
  - `xor_0x05("0") == "35"`
  - `xor_0x05("+85270434108") == "2e3d3037323531363134353d"`

### 2.2 接口与参数

1. **发短信验证码**：`POST /passport/mobile/send_code/v1/`（语音验证码：`POST /passport/mobile/send_voice_code/`）
   - `Content-Type: application/x-www-form-urlencoded`
   - 表单字段：
     - `mobile = xor_0x05("+85270434108")`
     - `type = xor_0x05("24")`（`24`=短信登录，`8`=绑定，`28`=换绑校验旧号，`20`=换绑新号）
     - `unbind_exist = xor_0x05("0")`
     - `mix_mode = "1"`、`auto_read = "0"`、`is6Digits = "1"`、`app_name = "nova_ai"`
2. **短信登录**：`POST /passport/mobile/sms_login/`
   - 表单字段：
     - `mobile = xor_0x05("+85270434108")`
     - `code = xor_0x05("<6位验证码>")`
     - `mix_mode = "1"`、`auth_opposite = "1"`、`app_name = "nova_ai"`
     - 若返回 `1454`（关联飞书企业号/多账号发现），附带 `register_new_user=true`、`sms_code_key=xor_0x05(...)`、`sec_uid`、`mobile_ticket` 重提交。
3. **Passport 专属 Query（13 键）与 Header**
   - Query 扩展：`app_version_in_dbact_sdk=16.0.0.47`、`doubao_account_sdk_version=0.0.2`、`identity_token_client_request=1`、`install_id=<iid>`、`is_from_ttaccountsdk=1`、`multi_login=1`、`os_type=5`、`passport-sdk-version=5.19.0`、`passport_support_flow=flow_ban,verify`、`resolution=1170*2532`、`ssmix=a`、`terminal_type=4`、`use_new_token_expire_rule=1`（去掉 `flow_im_arch` / `is_retry`）。
   - Header 扩展：`x-tt-request-tag: t=0;n=0;s=1`、`passport-sdk-sign: x-tt-token`、`passport-sdk-settings: device_transfer_s_0,device_transfer_ab_0,x-tt-token`（去掉 `x-omni-request` 与 `doubao_device_*`）。

### 2.3 登录态 Cookie 与 `x-tt-token` 透传要点

- 登录成功响应下发：
  - `X-Tt-Token`（`3.0.4`）响应头；
  - 完整 Session Cookie：`sessionid`、`sessionid_ss`、`sid_tt`、`uid_tt`、`uid_tt_ss`、`sid_guard`、`d_ticket`、`multi_sids`、`n_mh`、`session_tlb_tag`、`passport_mfa_token`、`store-region=cn-hk`、`store-region-src=uid`（以及刷新后的 `odin_tt`）。
- 后续业务请求（尤其是 `/chat/completion`、`/im/conversation/main`、`/im/message/share/save`）：
  - **不得**按游客态把 `Cookie` 裁剪成四件套（`odin_tt_v2/install_id/ttreq/odin_tt`），必须完整保留登录态 Session Cookie 并用同一份 `Cookie` 参与 MetaSec 签名；
  - 请求头自动携带 `x-tt-token`；
  - Query 参数设置 `uid=<user_id>`、`user_is_login=1`。

---

## 3. 真实端到端实测记录（2026-12-24）

### 3.1 发码实测（两组香港号码均一次成功，无滑块、无大陆限制）

1. **`+852 57058308`**
   - 设备：`device_id=2336886602074684`（签名服 `119.91.9.125:9999`，代理 `socks5h://61.160.216.74:43947`）
   - 响应（HTTP 200）：`{"data":{"log_id":"202612241918368E771EEB3A0AFE1FA189","mobile":"+852******08","mobile_ticket":"mobile_ticket_BZ4AV7JYZ6NY9KWFNAU933RPRGGG6AUK","retry_time":60},"message":"success"}`
2. **`+852 70434108`**
   - 设备：`device_id=2231333484019308` / `install_id=2231333484285548`（代理 `socks5h://122.246.13.211:48558`）
   - 响应（HTTP 200）：`{"data":{"log_id":"2026122419280907BE3D7B670B6BD843B1","mobile":"+852******08","mobile_ticket":"mobile_ticket_372RPYJGM4PHA4PQD9BZQFMXSVPD72YK","retry_time":60},"message":"success"}`

### 3.2 短信登录 + 对话 + 分享全链路实测（`+852 70434108`）

| 步骤 | 接口 | 实测结果 |
|------|------|------|
| 短信登录 | `POST /passport/mobile/sms_login/`（验证码 `705167`） | HTTP 200 · `message=success` · `user_id=1730003550079772` · `sec_user_id=MS4wLjABAAAA5lhV3b-liJJwhfikf6UsoUxsnvMOnSNraY8G89UdFns_d5wc55XwBouNTBof-O4d` · `name=用户867999` · `store-region=cn-hk` · `sessionid=4a9e85d092e958b305e94ef061a9d77e` · 签发 `X-Tt-Token`（3.0.4） |
| 账号校验 | `GET /passport/account/info/v2/` | HTTP 200 · `message=success` · `user_id=1730003550079772` |
| 会话初始化 | `get_bot_list_v2` → `conversation/main` → `info` → `chain/single` → `action_bar_v3` → `enter_conversation` | 全部 HTTP 200 · `conversation_id=38449092354241538` |
| 特征上报 | `POST /passport/dtrait/sinr/` | HTTP 200 · `error_code=-2 (decode_fail)`（**不影响登录态对话**） |
| 流式对话 | `POST /chat/completion`（SSE） | HTTP 200 · `finished=True` · `error=None`（无 `710022002`） · `reply_message_id=64986935100381186` · 回复正文：`好，我是豆包，由字节跳动基于Seed大模型基座独立研发，能陪你聊天、解答问题、帮你创作和处理各类信息。` |
| 生成分享 | `POST /im/message/share/save` | HTTP 200 · `code=0` · `share_id=xVxaF1m8ZabWpbLVO` · `share_url=https://www.doubao.com/thread/xVxaF1m8ZabWpbLVO` · `qr_code_url=https://s.doubao.com/n1jENBuk3Gw/` |

关键结论：在完全相同的设备、签名服（`119.91.9.125:9999`）、代理与 `dtrait/sinr=-2` 条件下，登录 `+852` 账号后 `/chat/completion` 直接畅通，证实此前 `710022002` 针对游客态策略限制。

---

## 4. 使用方式

### 4.1 Python 脚本（`scripts/doubao_sms_login.py`）

```bash
# 1. 发送短信验证码（支持 +852 / +86 等区号）
python3 scripts/doubao_sms_login.py send_code \
  --mobile "+852 70434108" \
  --device-file data/devices/device_chain_20261224190138.json \
  --sign-service http://119.91.9.125:9999 \
  --proxy auto

# 2. 提交验证码登录，并把完整登录态另存为新设备文件
python3 scripts/doubao_sms_login.py sms_login \
  --mobile "+852 70434108" \
  --code 705167 \
  --device-file data/devices/device_chain_20261224190138.json \
  --output-device data/devices/device_hk_1730003550079772.json \
  --sign-service http://119.91.9.125:9999 \
  --proxy auto

# 3. 校验登录态 / 跑完整对话 + 分享
python3 scripts/doubao_sms_login.py account_info \
  --device-file data/devices/device_hk_1730003550079772.json \
  --sign-service http://119.91.9.125:9999 --proxy auto

python3 scripts/doubao_sms_login.py chat \
  --device-file data/devices/device_hk_1730003550079772.json \
  --sign-service http://119.91.9.125:9999 --proxy auto \
  --message "你好，请用一句话介绍一下你自己"
```

### 4.2 Redline 接码 + 香港短效代理全自动登录（`doubao_hk_providers.py` + `doubao_sms_login.py`）

已按线上 Cloud 协议接入 **Redline 接码**（`api.redline.fun` 主 / `api.gersi.net` 备，默认 `iid=2545`、`country=hkg`、`dockquy=hkg-2545-jnd8i8wywyfl1its`、`maxPrice=1`）与 **香港短效代理池**（优先级 `TrustSource(500)` → `MiyaIP(999)`）：

```bash
# 环境变量（任选其一或双源均配，TrustSource 优先、失败自动切 MiyaIP）
export REDLINE_API_TOKEN="<Redline 32-128位十六进制令牌>"

# 代理源 1：TrustSource 香港家宽 30 分钟（默认中转 socks5h://45.207.201.110:21090）
export TRUSTSOURCE_ENDPOINT="socks5h://45.207.201.110:21090"
export TRUSTSOURCE_USERNAME="<prefix>"
export TRUSTSOURCE_PASSWORD="<password>"

# 代理源 2：米亚 IP 香港 30 分钟（控制台预签 URL，原样保留 Crc）
export MIYAIP_URL="https://miyaip.com/api/ProxyLogic/Generate?...&GenType=socks5&SessionTime=30&Crc=..."

# 1. 只读自检 Redline 余额、豆包可用对接码与已配置香港代理源
python3 scripts/doubao_sms_login.py redline_check

# 2. 复用已有冷注册设备：香港短效代理 + Redline 取号 + 发码（异常最多换 5 轮代理）+ 轮询取码 + 登录 + 对话分享
python3 scripts/doubao_sms_login.py auto_login \
  --device-file data/devices/device_chain_20261229112234.json \
  --output-device data/devices/device_hk_auto.json \
  --sign-service http://119.91.9.125:9999 \
  --proxy hk \
  --register-new-user \
  --with-chat

# 3. 一条龙从零建号（无需已有设备文件）：纯本地冷注册新设备 → 香港代理 + Redline 自动注册登录 → 对话分享
python3 scripts/doubao_sms_login.py register_and_login \
  --output-device data/devices/device_hk_new.json \
  --sign-service http://119.91.9.125:9999 \
  --proxy hk \
  --register-new-user \
  --with-chat

# 等价入口（经 doubao_full_flow.py 统一编排）
python3 scripts/doubao_full_flow.py \
  --sign-service http://119.91.9.125:9999 \
  --proxy hk \
  --auto-hk-login \
  --register-new-user \
  --output-device data/devices/device_hk_new.json
```

说明：
- `--proxy` 在所有脚本中现均支持 `hk` / `hk:auto` / `hk:trustsource` / `hk:miyaip`；
- `auto_login` 在取号后任意环节失败或超时都会自动调用 Redline `act=setRel` 释放 `pkey`，避免余额冻结；
- 代理密码与 Redline token 仅在内存使用，不写入设备 JSON 或输出日志。

### 4.3 Java Spring Boot REST 接口

- `POST /api/unified/passport/send-code`：发短信/语音验证码（`{"mobile":"+852 70434108","proxy":"socks5h://...","send":true}`）
- `POST /api/unified/passport/sms-login`：验证码登录并自动回填当前设备档案的 `uid`、`sec_user_id`、`x-tt-token` 与 Session Cookie（`{"mobile":"+852 70434108","code":"705167","proxy":"socks5h://...","send":true}`）
- 登录完成后，直接调用 `POST /api/unified/conversation/main`、`POST /api/unified/chat/completion`、`POST /api/unified/share` 会自动带上 `uid`、`user_is_login=1`、完整 Session Cookie 与 `x-tt-token`。
