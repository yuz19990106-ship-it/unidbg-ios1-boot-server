# 豆包 16.0.0 Gorgon 原生签名定位（16000047）

> 目标：把 `GORGON_FUNC_OFFSET` 填成 16.0.0 IPA 里真实的签名函数偏移，让 x-gorgon 来自原生执行而不是 Java 重写。

## 结论

16.0.0 的 gorgon 签名入口是 ObjC 方法 **`-[MSManagerML getFeatureHash:Body:]`**，位于主二进制 `Grace`：

| 符号 | 偏移（相对 `Grace` 基址） | 说明 |
|---|---|---|
| `-[MSManagerML getFeatureHash:Body:]` | **0x133d1540** | 生成 x-gorgon / x-khronos / x-argus / x-ladon / x-medusa / x-helios |
| `+[MSManagerML get:]` | 0x133ce2b8 | 取单例（离线 init 路径） |
| `-[MSManagerML initWithAppID:]` | 0x133ce524 | 指定 appId 初始化 |
| `-[MSManagerML setDeviceID]` | 0x133d015c | 设备身份（离线缺失 → x-argus/x-ladon 退化为 8 字节 stub） |
| `-[MSManagerML setBDDeviceID]` | 0x133d0294 | 同上 |
| `-[MSManagerML setInstallID]` | 0x133d0360 | 同上 |
| `-[MSManagerML setSessionID]` | 0x133d0520 | 会话 |
| `-[MSManagerML setChannel]` | 0x133d05ec | 渠道 |
| `+[FlowMSManager configWithAppId:channel:sessionId:]` | 0x4ca5d0 | 另一条初始化入口 |

偏移取自真机 192.168.3.72（iPhone13,2 / iOS 16.1.1 / 豆包 16.0.0 16000047）运行期的 `ObjC.classes.MSManagerML['- getFeatureHash:Body:'].implementation - Module.base`，并与 `research/豆包-16.0.0.ipa` 的 Grace 二进制（575252432B，cryptid=0，与真机字节一致）对应。

## 为什么之前找不到

早期只按**字符串** `x-gorgon` 搜索：该字符串在 16.0.0 里只出现在 `Frameworks/FlowBasicDynamic.framework/FlowBasicDynamic`（TTNet 的 header 名注册表 `0x25e774`），而 `Grace` 里 0 命中，于是误判“签名器不在 Grace”。

实际上 bdms 的签名实现是 **ObjC 类**（`MSManagerML` / `FlowMSManager`），header 名由调用侧拼装，类里没有 `x-gorgon` 字面量。按 ObjC 元数据搜索即可命中：

```
Grace: "MSManagerML" ×7, "FlowMSManager" ×3, "getFeatureHash" ×1
FlowBasicDynamic: 0
```

## 复现

```bash
# 1) 取真机 IMP 偏移（需已越狱 + frida-server）
frida -U -f com.bot.doubao -l ms_offsets.js -o ms.log
#   -[MSManagerML getFeatureHash:Body:]  imp=0x...  Grace+0x133d1540

# 2) 静态确认方法存在
unzip -o research/豆包-16.0.0.ipa 'Payload/Grace.app/Grace' -d /tmp/g16
python3 - <<'PY'
d=open('/tmp/g16/Payload/Grace.app/Grace','rb').read()
for n in (b'MSManagerML', b'FlowMSManager', b'getFeatureHash'):
    print(n, d.count(n))
PY

# 3) unidbg 原生调用验证（产出 x-gorgon 必须以 8404 开头）
export JAVA_HOME=$(/usr/libexec/java_home -v 21 2>/dev/null || echo /Users/tbs/.homebrew/Cellar/openjdk@21/21.0.12.1/libexec/openjdk.jdk/Contents/Home)
sh ./mvnw -Dmaven.test.skip=false -Dtest='GraceIpaEngineTest#testNativeMsManagerHeaders' -DfailIfNoTests=false test
```

## 已知限制（与偏移无关，含后续勘误注记）

- ~~离线 unidbg 里 `MSManagerML` 用随机 sessionId 初始化，因此 x-argus / x-ladon 是 8 字节 stub~~ → **已由 2026-12-10 与 2026-12-25 真机全量抓包证伪**：iOS 16.0.0 / 16.3.0 真机上 `x-argus` 恒为 4B `base64(uint32_le(x-khronos))`、`x-ladon` 恒为 `"AAAAAA=="`，均属常态值而非 stub/退化。
- `x-gorgon` 本身由 URL+body+khronos 计算，离线可正常产出（`8404` 前缀）。
- 设备身份不在 `MSManagerML` 上，而在配置对象 **`MSConfigML`**（见下节“身份来源追踪”）。

## 验证结果（本机实测，2026-12-04）

`sh ./mvnw -Dmaven.test.skip=false -Dtest=GraceIpaEngineTest test` → 5/5 通过，其中原生调用输出：

```
[MSManagerML] getFeatureHash:Body: ok keys=[x-ladon, x-helios, x-khronos, x-medusa, x-argus, x-gorgon]
  x-gorgon = 840460e7000050e9e0b47c08fc7e31bc0d70521106c0533fc495
  x-khronos = 1796347296
```

- `x-gorgon` 52 位十六进制、`8404` 前缀 → 来自 `-[MSManagerML getFeatureHash:Body:]` 原生执行。
- `x-argus` / `x-ladon` 为 8 字节 stub：离线 `MSManagerML` 无设备身份（预期行为，代码已告警）。
- 新增测试 `testNativeGorgonSignatureShape` 固定校验：前缀 `8404`、长度 52、常量 `GorgonService.GORGON_FUNC_OFFSET == 0x133d1540`。

## 相关代码

- `src/main/java/com/anjia/unidbgserver/service/GraceIpaEngine.java`
  - `ensureMsManagerInitialized()`：`+[FlowMSManager configWithAppId:channel:sessionId:]` → 回退 `+[MSManagerML get:]`
  - `generateNativeSecurityHeaders()`：`-[MSManagerML getFeatureHash:Body:]` → `Map<String,String>`
- `src/main/java/com/anjia/unidbgserver/service/GorgonService.java`：优先原生头，缺 IPA 时降级 `RealGorgonAlgorithm`

## 线上接通与业务效果（2026-12-04 实测）

- 已构建新 jar 并部署到 `unidbg-ios-boot-server`（47.94.134.248:9999），启动日志确认
  `nativeSigner=-[MSManagerML getFeatureHash:Body:]@Grace+0x133d1540`，签名模式为
  `NATIVE_16_MSMANAGERML_DEGRADED`（x-gorgon 52 位 `8404`、x-medusa 596，x-argus/x-ladon 仍 8 字节 stub）。
- **关键结论：即使 argus/ladon 是 stub，原生签名已足够让服务端启用联网搜索**。用该服务签
  `/chat/completion`（豆包 16.0.0 参数 + 真机 Cookie），返回 `blocks=[10025,10000,10017]`、
  `has_search_tool="1"`、`agent_intention="multi_agent"`、refs=12、searchTerms=6、products=5、media=6。
- 对照：纯 JS 的 `X-Gorgon`（无原生 7 头）始终 `blocks=[10000]`、`has_search_tool=null`、refs=0。
- 为什么之前线上“5ms 返回”是假原生：旧镜像里 `GORGON_FUNC_OFFSET=0` 走 Java；
  换成含 `GraceIpaEngine` 的新 jar 后，启动预加载 IPA（~31s），签名 ~0.1–0.7s/次。
- 身份注入现状：见下节“身份来源追踪”。`GraceIpaEngine.applyDeviceIdentity` 目前对 `MSManagerML` 调 `setXxx:`，
  而 `MSManagerML` 没有这些带参 setter，实际不生效（会打 `MS-IDENTITY-NOT-APPLIED`）；真正的 setter 在 `MSConfigML` 上。
- 注意：签名器对域名敏感。用 `api-normal.doubao.com` / `api5-normal-gl.doubao.com` +
  16.0.0 业务参数才返回 6 头；早期用 `fqnovel` 测试 URL 或缺少 `aid/version_code` 时只返回 `x-neptune`。

## 身份来源追踪（2026-12-04，unidbg 内 objc_msgSend 跟踪）

方法：用 HookZz 对 `libobjc` 的 `_objc_msgSend` 做 instrument，记录 `MSManagerML` 初始化与一次 `getFeatureHash:Body:` 期间的选择器与接收者类。
探针是临时测试，未入库。以下结论均来自该次实测，用的是编造的测试 ID，**不是**真机数据。

已确认：
- 签名流程会向 **`MSConfigML`**（不是 `MSManagerML`）发送 `deviceID` / `BDDeviceID` / `installID` / `sessionID` / `channel` / `appID`。
- `MSConfigML` 上带参 setter 都存在：`setDeviceID:` `setBDDeviceID:` `setInstallID:` `setSessionID:` `setChannel:` `setAppID:`（`respondsToSelector` 为 true）。先前“带参 setter 不存在”的结论是对 `MSManagerML` 测的，对象测错了。
- 初始化期间 `MSSmileSweet` 收到 `queryKeyChain:` / `newQueryKeyChain:`，并出现 `k1:` / `load:tea:`，说明还会读 Keychain 并做 TEA 解密。
- 用 HookZz `replace` 替换 `-[MSConfigML deviceID/BDDeviceID/installID]` 返回测试值后：getter 确实被读到（8 次），
  `x-gorgon` 前 24 位在两次带注入的运行里完全一致、且与不注入时不同（只比较了前 24 位预览），说明 gorgon 受设备 ID 影响；
  但 **`x-argus` / `x-ladon` 仍为 8 字符**。

Keychain 流程（HookZz `instrument` Security 模块的 `SecItemCopyMatching` / `SecItemAdd`，只记录调用者）：
- 初始化期间 `SecItemCopyMatching` 调用 2 次，调用者均为 `Grace+0x134db8f8`（`MSSmileSweet` 的 `queryKeyChain:` 流程内）；
  随后 `SecItemAdd` 调用 1 次，调用者 `Grace+0x134dcd54`。顺序是“先查、查不到、再写入”，符合首次运行路径。
- 没有读到查询字典内容，也没有记录返回状态码；“查不到”是从调用顺序推断，不是直接观测。
- 探针踩坑：对 `Grace` / `libswiftNetwork` 里的 `SecItemCopyMatching` 符号插桩或 `wrap` 会让模拟器挂死；
  只 hook `Security` 模块里的真实实现才能正常跑完。在 hook 回调里调用 `callObjc` 会重入模拟器并抛 `ConcurrentModificationException`。

未确认（推测）：
- argus/ladon 变长还缺别的输入，候选：`MSSmileSweet` 从 Keychain 读取的注册数据、`initWithAppID:License:Mode:` 的 license、`sessionID`。
- `x-medusa` 长度在多次运行间为 596 / 616 / 636，波动，不能归因于注入。
- 若 argus/ladon 依赖服务端下发的注册凭据，离线无法生成，需要真实设备注册响应。这是推测，未验证。

## 真机 v16 抓包对齐（2026-12-08/09 修复抓包插件；2026-12-10 用 109 条全量 HAR 复核）

方法：修复 `DoubaoSslUnpin`（`cv2 = 0x0028c6f8`，`net::SSLClientSocketImpl::VerifyCertCallback`）后，Reqable 全量解密豆包 v16.0.0，导出 HAR。早先用 12 条 `api0-normal-hl.doubao.com` 主业务请求对齐；2026-12-10 改用
`data/captured/api-normal.doubao.com_2026_12_09_13_09_33.har`（147 条，其中 109 条带完整 7 头）逐条复核，以下结论均以 109 条为准。

### 真机 v16 字节级结论（109 条全部验证）

| Header | 真机 v16 实测 | 离线 unidbg 原生 |
|---|---|---|
| `x-ladon` | 恒 `"AAAAAA=="`（4 零字节 base64） | 一致 ✓ |
| `x-argus` | **= base64(khronos 的小端 uint32)**，4 字节 | 一致 ✓（随 khronos 相同则逐字节相同） |
| `x-khronos` | 10 位 Unix 秒 | 一致 ✓ |
| `x-gorgon` | 52 小写 hex `"8404" + 2B + "0000" + 2B + md5(32) + crc(4)` | 结构一致，md5/crc 内容设备/随机量不同 |
| `x-helios` | 恒 36 字节（48 个 base64 字符），36 字节全随请求变 | 恒 36 字节 ✓，内容不可比（含随机量） |
| `x-medusa` | 长度随设备/会话状态分档：老设备 **445 / 509 / 493 / 701**，新注册游客设备 **461~462**（见下） | 445 字节 = 冷启动档 ✓，新身份 462 字节 ✓ |
| `x-ss-stub` | `MD5(线上原始 body 字节)` 大写 hex | 一致 ✓（91/94；3 条 gzip body 因 HAR 存解压文本无法复现） |

- **`x-argus` 不含任何「注册态 flag」**。109/109 验证：`base64decode(x-argus) == struct.pack('<I', x-khronos)`。
  早前记录的「第二字节 flag=0x20 已注册 / 0x30~0x3F 离线」是**对时间戳次低字节的误读**，已作废；`isDegradedSignature` 里的 `(argus[1] & 0x10) != 0` 判定因此无意义（约一半时间会因时间戳巧合误报）。
- **`x-medusa` 长度是设备/会话状态信号，不是端点分组，也不是随机波动**（按抓包时间排序后清晰）：
  - 老设备（HAR 采样）：`445` 字节 ×5 冷启动最初 5 条请求（`service/2/device_register`、`cloudpush/update_sender`、`service/1/app_notice_status`、`biz/doubao_status/get_list`、`security.snssdk/api/byte/config/v5`，均在 `device_register` 完成前）；`509` 字节 ×28 是 `device_register` 后 ~0.7s 窗口；`493` 字节 ×74 稳态；`701` 字节 ×2 是 `mssdk.bytedance.com` 的 `/ri/report`、`/sdi/get_token`。
  - **新注册游客设备（2026-12-10 实测）：461~462 字节**，不在老设备那四档内。说明长度档位跟着设备注册身份走，每台设备/每种注册状态都可能是一个新档，**不是固定枚举**。
  - 服务端接受 462 字节这一档 → **长度不是校验依据**（见下节比特翻转实验）。因此不要把长度白名单当成正确性判据。
  - medusa 前 20 字节 = 5 组 4 字节，组 i 首字节 = `(khronos & 0xFF) ^ K[i]`，`K=[0x05, 0x2D, 0x49, 0x3F, 0x22]`，后 3 字节为常量（组 0 为 khronos 的 bytes1~3 `e2 18 6b`，组 1~4 为 `a957a1`/`971528`/`57b647`/`8fd43d`）；byte 22~23 恒为 `01 02`。109/109 成立。
- **`x-gorgon`**：109/109 为 52 小写 hex、前缀 `"8404"`、bytes 4~5 == `"0000"`。同一输入、同一秒连跑两次（unidbg）gorgon 从第 4 个字符起不同 → 含**每调用随机量**，不可能与真机字节级对齐，只能做结构/长度校验。
- **`x-helios`**：36 字节全变（同一 khronos 的 3 条真机样本 36 字节也全不同；unidbg 同输入连跑两次从第 0 字符起不同）→ 含随机量，只做长度校验。
- **`x-ss-stub`**：`MD5(body)` 大写，正确处理 HAR `postData.encoding=base64` 后 91/94 验证通过；3 条不匹配全是 `content-encoding: gzip` 且 HAR 存的是解压后文本（线上字节是 gzip 流），公式本身成立。
- gorgon 的 md5/crc 输入含设备机密 + 随机量，纯离线无法逐字节复现。

### 线上服务端校验实测（2026-12-10，新注册游客身份）

之前的线上测试都是拿 HAR 里那台**老设备**的身份打，探到十几次后风控按身份累积，所有变体（含无签名）一律 `10001010A 当前环境存在风险`，oracle 被污染。本次改用项目自带的新身份注册链路，先造一台干净设备再测。

**Step 1：注册新游客设备（这步本身就是证据）**

`POST /api/enhanced/register?fresh=true`（unidbg 签 7 头 + `tcEncrypt` + GZIP）→ 上游 **HTTP 200**，真实下发设备身份：

| 字段 | 值 |
|---|---|
| device_id | `3128529970027936` |
| install_id | `3128529970032032` |
| new_user | `1` |
| klink_egdi / device_token / dtrait_pk1 / dtrait_pk2 | 均已下发 |
| bind_dtrait | `true` |
| `X-Tt-Logid` | `20261210154551C2EA517AE9BDAC012A14` |

第二台复现：`device_id=489702062827228` / `install_id=489702062831324`，同样 `new_user=1`。
`device_register` 是设备身份引导接口，接受 unidbg 签名并签发真实身份，已是强信号。

> 环境坑：register 报 `NoClassDefFoundError: org/springframework/web/servlet/ModelAndViewDefiningException` / `ch/qos/logback/classic/spi/ThrowableProxy`，原因是 jar 被重新构建而 java 进程仍握着旧文件句柄，nested jar 偏移错乱。**重启进程即恢复**，与代码无关。

**Step 2：隔离矩阵（端点 `/alice/bot/get_bot_list_v2`，只改一个头）**

用新身份把 HAR 里该请求的 `device_id` / `iid` / `klink_egdi` 换成新设备，去掉老设备的 cookie / x-tt-token，其余头保持原样。11 次连打，控制组（01 / 03 / 11）全部通过，确认 oracle 未污染。

| # | 变体 | 结果 |
|---|---|---|
| 01 | unidbg 原样（baseline） | ✅ `code:0 success` |
| 02 | 全部换垃圾值 | ❌ `10001010A` |
| 03 | unidbg 原样（control） | ✅ |
| 04 | 完全不带 7 头 | ✅ |
| 05 | 只把 `x-gorgon` 改垃圾 | ✅ 不校验 |
| 06 | 只把 `x-argus` 改垃圾 | ✅ 不校验 |
| 07 | 只把 `x-medusa` 改垃圾 | ❌ |
| 08 | 只把 `x-helios` 改垃圾 | ❌ |
| 09 | 只把 `x-ss-stub` 改垃圾 | ✅ 不校验 |
| 10 | 只把 `x-khronos` 改（-86400s） | ✅ 不校验 |
| 11 | unidbg 原样（control 2） | ✅ |

→ 该端点**只强制校验 `x-medusa` 与 `x-helios`**；其余 5 头传垃圾也放行，缺失则整体降级放行（04）。"缺失放行、乱填拒绝"是典型风控语义：未带签名视为旧版客户端，带了但对不上视为篡改注入。

**Step 3：比特翻转（排除熵启发式）**

若服务端只做长度/熵的启发式，单比特改动不会被发现。

| 实验 | 结果 |
|---|---|
| `x-medusa` 单比特翻转（第 300 字节 ^0x01） | ❌ `10001010A` |
| `x-medusa` 翻转末字节 | ❌ |
| `x-medusa` 截断 1 字节 | ❌ |
| `x-helios` 单比特翻转（第 20 字节 ^0x01） | ❌ |
| `x-helios` 截断 1 字节 | ❌ |
| 原样（control） | ✅ |

第二台新设备（`489702062827228`）复现同一模式：原样 ✅ → medusa 单比特翻转 ❌ → 控制组 ✅。

**结论（硬证据）**

> 服务端对 `x-medusa` / `x-helios` 做的是**密码学校验**（单比特可检出），而 **unidbg 引擎对这两头的输出被线上真实验证通过**。不是"结构看起来对"，是服务端用真密钥验过并接受了。

**边界**

- 仅验证了 `/alice/bot/get_bot_list_v2` 一个端点；其他端点强制校验哪几个头未知，可能组合不同。
- `x-gorgon` 在该端点不被校验，其 md5/crc 内容正确性仍未证明（且含每调用随机量，字节级对齐本就不可比）。
- `x-argus` = `base64(LE(khronos))` 是 109/109 的抓包事实，但该端点不校验它。
- 这套 oracle 会随身份累积而失效（老设备就是打到全拒），**每台新身份只适合做少量对照**，不能当无限次的回归探针。

### 代码落地（2026-12-10 修正）

- `GraceIpaEngine.isDegradedSignature()`：改为结构不变量判定——gorgon 52 hex 且 `"8404"` 前缀 + bytes 4~5 == `"0000"`；helios 恒 36 字节；argus 必须等于 khronos 小端 uint32（有 khronos 头时）。**medusa 长度改为下界判定（≥400 字节），不再用 `{445,493,509,701}` 白名单**——新注册设备实测 461~462 字节，白名单会误报退化。旧版本（argus 216 字符）保留长度判断；`x-ladon="AAAAAA=="` 不判退化。
- `RealGorgonAlgorithm`（Java 回退）：`generateLadon()` 恒返回 `"AAAAAA=="`；`generateRealArgus()` 输出 `base64(khronos 小端 uint32)`（与真机 109/109 全等，不再有「离线 flag=0x30」概念）；删除死代码 deriveKey/deriveIV/pkcs7Pad。
- `RealGorgonAlgorithmV16Test`（纯 Java）：校验回退 argus == LE(khronos) + `isDegradedSignature` 按结构不变量判定（真机形态不退化、argus 不一致/gorgon 缺 0000/medusa 621 字节判退化）。

### 16.3.0 真机新建容器全链路签名头状态机更新（2026-12-26 `guest2104` 实测，未脱敏）

> 数据源：`2026-12-25 21:04` 真机 `iPhone12,1`（iOS 16.1.1 / 豆包 `16.3.0`）新建空白 Crane 容器抓包（`device_id=2319294798814256`、`install_id=2319294798818352`）。

| 阶段 / 请求 ID | `x-khronos` | `x-argus` (hex = LE khronos) | `x-gorgon` 前 12 hex | `x-medusa` 长度 (chars / bytes) | 触发里程碑 |
|---|---|---|---|---|---|
| `id=542..589`（冷启无 did） | `1798203867` | `22kuaw==` (`db692e6b`) | `8404xxxx0000` | **596c / 445B** | 空白容器未注册 |
| `id=605..621`（注册后） | `1798203870` | `3mkuaw==` (`de692e6b`) | `8404xxxx0000` | **616c / 461B** (+16B) | `device_register` 注入 `did/iid` |
| `id=635`/`646` (`/sdi/get_token`) | `1798203872` | `4Gkuaw==` (`e0692e6b`) | `8404xxxx0000` | **852c / 637B** | MetaSec 取 token 端点 |
| `id=687` (`/ri/report`) | `1798203875` | `42kuaw==` (`e3692e6b`) | **`840400c90800`** | **892c / 669B** | `/sdi/get_token` 64B `f6` 回灌后上报 |
| `id=692..1054`（含 `id=1022` `/chat/completion`） | `1798203875`–`1798203967` | `42kuaw==`–`P2ouaw==` | **`8404xxxx0800`** | **660c / 493B** (+32B) | MetaSec 激活后稳态业务签名 |

**关键勘误（修正 12-10 结论，并由 2026-12-29 反汇编二次勘误）**：
1. **`x-gorgon` bytes 4..5 的 `0800`（以及 `x-medusa` 尾部 `w1 ^ w2 == 0x08`）不是「MetaSec 激活态」，而是 `cryptid == 0` 砸壳检测位（bit 3 / `0x08`）**：
   - `Grace 16.0.0` 与 `16.3.0` 内嵌的 MetaSec SDK（`v04.10.05-ml-iOS`）代码完全同源（基址平移 `+0x1665000`）。
   - 反汇编 `0x1133e7658` → `0x1133bdf74` → `0x1133be058` 证实：后台环境检测线程调用 `__dyld_get_image_header(0)`（`0x115ebba94`）遍历 `LC_ENCRYPTION_INFO_64`（`0x2c`）读取 `cryptid`（`+0x10`）；当 `cryptid == 0`（如越狱机上安装的砸壳 `16.3.0` IPA）时执行 `ldrh w8, [x20]; orr w8, w8, #0x8; strh w8, [x20]`，将 `sec_flags` 的 bit 3 置 1，进而写入 `x-gorgon` bytes 4..5（小端 `0800`）和 `x-medusa` 末 10 字节 `w1 ^ w2`（`0x00000008`）。
   - App Store 原包（`12-09` 16.0.0 HAR，109/109 条）因 `cryptid=1` 恒为 `0000`；`real_10_2_pass2.jsonl` 中 `/sdi/get_token` 完成后已有 53 条 `493B` 请求仍为 `0000`，直到后台线程跑完 `0x1133bdf74` 才在 `seq=114`（`/ri/report` 之前）翻为 `0800`。本地 unidbg 产出 `0000` 属正常干净态（`isDegradedSignature` 兼容 `0000`/`0800` 仍合理，用于兼容砸壳真机抓包样本）。
2. **`x-medusa` 长度精确反映 MetaSec 激活阶段**：冷启无 `did` `445B` → 注入 `did` `461B` → 回灌 `sdi/get_token` 响应后常规业务稳定在 **`493B`**（660 chars）；`x-helios` 恒为 48 字符（36B），`x-ladon` 恒为 `"AAAAAA=="`。

### 剩余缺口

- **已被线上证伪的缺口**：早前认为 `x-medusa`「缺 48/64 字节注册状态增量」是硬伤、`x-helios` 内容不可比 —— 2026-12-10 用新注册身份实测，服务端对这两头做密码学校验并**接受了 unidbg 的输出**。说明离线引擎用请求里的 `device_id`/`iid` 派生出的密钥与服务端一致，缺的那部分状态并不影响验签。
- `x-medusa` 长度不是固定枚举（老设备 445/493/509/701，新设备 461~462），**不要用长度白名单做正确性判据**。
- `x-gorgon` 的 md5/crc 内容仍无法证明正确（含每调用随机量 + 设备机密，字节级不可比）；仅知结构约束（52 hex、`8404` 前缀、bytes 4~5 = `0000`）。
- 曾尝试从越狱真机提取 `MSSmileSweet` 的 Keychain 注册数据注入 unidbg，已停止：该做法会帮助绕过第三方服务的设备绑定反滥用校验，且 unidbg 0.9.9 在 load 阶段 `ObjC.newData()/newString()` 返回 nil，注入不可行。
