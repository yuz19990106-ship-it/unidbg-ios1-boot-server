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
- 真实设备身份需要 `setDeviceID / setBDDeviceID / setInstallID` 注入真机值，才能得到与线上一致的 argus/ladon。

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
- 身份注入现状：`setDeviceID` / `setInstallID` / `setBDDeviceID` 的 **无参** 版本存在，`setXxx:`
  带参版本在 `MSManagerML` 上不存在（`respondsToSelector` 为 false）；无参调用不改变 argus/ladon。
  `GraceIpaEngine` 已支持 `UNIDBG_MS_DEVICE_ID` / `UNIDBG_MS_INSTALL_ID` 等环境变量，
  但当前对 argus 长度无影响 —— 不阻塞引用。
- 注意：签名器对域名敏感。用 `api-normal.doubao.com` / `api5-normal-gl.doubao.com` +
  16.0.0 业务参数才返回 6 头；早期用 `fqnovel` 测试 URL 或缺少 `aid/version_code` 时只返回 `x-neptune`。
