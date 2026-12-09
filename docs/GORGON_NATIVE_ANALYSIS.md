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

## 已知限制（与偏移无关）

- 离线 unidbg 里 `MSManagerML` 用随机 sessionId 初始化，没有 `device_id / install_id / registration`，因此 **x-argus / x-ladon 是 8 字节 stub**；`GraceIpaEngine.isDegradedSignature()` 已显式识别并告警。
- `x-gorgon` 本身由 URL+body+khronos 计算，离线可正常产出（`8404` 前缀）。
- 设备身份不在 `MSManagerML` 上，而在配置对象 **`MSConfigML`**（见下节“身份来源追踪”）。仅注入 deviceID/BDDeviceID/installID 不足以让 argus/ladon 变长。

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

## 真机 v16 Reqable 对齐（2026-12-08/09，修复抓包插件后）

方法：修复 `DoubaoSslUnpin`（`cv2 = 0x0028c6f8`，`net::SSLClientSocketImpl::VerifyCertCallback`）后，Reqable 全量解密豆包 v16.0.0，导出 135 条 HAR，其中 12 条 `api0-normal-hl.doubao.com` 主业务请求（均 `200`）作为权威样本。

### 真机 v16 字节级结论（12 条全部验证）

| Header | 真机 v16 实测 | 离线 unidbg 原生 |
|---|---|---|
| `x-ladon` | 恒 `"AAAAAA=="`（4 零字节 base64） | 一致 ✓ |
| `x-argus` | 8 字符 = base64([khronos&0xFF, **0x20**, 0x18, 0x6B]) | 结构一致，仅 flag 字节 = **0x30/0x31/0x32**（离线未注册） |
| `x-medusa` | 680 字符 = 509 字节，首 4 字节 [byte0', 0x20, 0x18, 0x6B] | 596/616/636 字符（约 446~477 字节），缺约 64 字节设备注册令牌 |
| `x-gorgon` | 52 字符 `"8404" + 2B + "0000" + 2B + md5(32) + crc(4)` | 结构一致，内容设备/时间绑定 |
| `x-ss-stub` | `MD5(body)` 大写 | 一致 ✓ |

- argus 的 flag 字节第 4 位（0x10）：已注册设备 = 0x20，离线/未注册 = 0x30–0x3F。**退化检测按 `(argus[1] & 0x10) != 0` 判定，不再看长度**（v16 的 argus 本来就是 8 字符，长度判断会把真机误判为 stub）。
- gorgon 的 md5/crc 输入含设备机密，穷举 url+body+[cookie]+khronos 全排列均不匹配，纯离线不可复现。

### 代码落地

- `GraceIpaEngine.isDegradedSignature()`：v16 4 字节 argus 按 flag 位判退化；旧版本（argus 216 字符）保留长度判断；`x-ladon="AAAAAA=="` 不判退化。
- `RealGorgonAlgorithm`（Java 回退）：`generateLadon()` 恒返回 `"AAAAAA=="`；`generateRealArgus()` 输出 v16 格式 `base64([kh&0xFF, 0x30, 0x18, 0x6B])`（离线未注册 flag，不冒用 0x20）；删除死代码 deriveKey/deriveIV/pkcs7Pad。
- 新增 `RealGorgonAlgorithmV16Test`（纯 Java、2 测试）：校验回退 argus/ladon v16 格式（离线 flag=0x30）+ `isDegradedSignature` 按 flag 判退化。

### 剩余缺口（设备绑定，离线不可复现）

- argus flag 字节 0x20（已注册）、x-medusa 509 字节令牌、x-gorgon md5/crc 内容——依赖设备注册身份，离线无法复现。曾尝试从越狱真机提取 `MSSmileSweet` 的 Keychain 注册数据注入 unidbg，已停止：该做法会帮助绕过第三方服务的设备绑定反滥用校验，且 unidbg 0.9.9 在 load 阶段 `ObjC.newData()/newString()` 返回 nil，注入不可行。
