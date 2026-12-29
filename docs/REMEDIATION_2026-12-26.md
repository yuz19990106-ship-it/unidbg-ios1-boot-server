# 16.3.0 抓包对照修复计划（2026-12-26）

依据：`guest2104` 16.3.0 真机抓包分析与 16.0.0 IPA 静态核对结论，按 P0 → P1 → P2 修复。

## 跨端契约（Python ↔ Java）

### 设备时间上下文（按设备持久化到设备 JSON）

| 字段 | 类型 | 含义 |
|---|---|---|
| `mb_time` | string `"%.6f"` | MCMeta.plist 时间戳（d_m1 / fid=11），全链路唯一基准 |
| `sys_install_sec` | int | 系统安装秒；恒等于 `floor(mb_time) - 25` |
| `mcmeta_nsec` | int | MCMeta.plist 纳秒 = `round((mb_time - floor) * 1e9)` |
| `carrier_nsec` | int | `/var/mobile/Library/Carrier Bundles` 纳秒（按设备确定性生成） |
| `overlay_nsec` | int | `/var/mobile/Library/Carrier Bundles/Overlay` 纳秒（按设备确定性生成） |
| `boot_time_sec` | int | 开机秒（fid=12 / d_b0），距今 1~5 天 |
| `boot_usec` | int | 开机微秒 |

Python `doubao_device_manager.ensure_device_timing(device_info)` 负责补齐/派生并写回设备 JSON；
`DouBaoDevice.sync_timing_to_sign_service(force=False)` 调：

```
POST {sign_service}/api/enhanced/device-timing
  deviceId, mbTime, sysInstallSec, bootTimeSec, mcmetaNsec, carrierNsec, overlayNsec, bootUsec
```

Java 侧 `GraceIpaEngine.registerDeviceTiming(...)` 按 `deviceId` 保存，并在
`generateNativeSecurityHeaders`（从 URL 的 `device_id`/`did` 提取）、`generateBdInstallDtraitPayload`、
`generateBadgerPayload`、`generateGfCollectHeader/Body`、`swordPack`、`stats-collect/second` 执行前
激活该设备上下文；模拟器 syscall hook（`getattrlist` / `stat64` / `sysctl KERN_BOOTTIME`）读取当前
设备上下文而非 JVM 进程级 `final` 常量。

## 修复清单

### P0
1. **跨通道时间戳统一（Java+Python）**
   - Java：`sysInstallSec` / `bootTimeSec` / 3 个纳秒尾数改为按设备上下文；新增
     `POST /api/enhanced/device-timing`、`GET /api/enhanced/device-timing`；`isDegradedSignature` 不改结构；
     保留 `clearGfSecDtraitCache`。
   - Python：`ensure_device_timing` 统一生成 `mb_time` 与派生字段并持久化；`generate_sign` 前同步到签名服。
2. **MetaSec 状态回流 + f4 采集缺口（Java）**
   - `/api/mssdk/capture` 导出 `exported_iphonems_dir` 后自动登记 `deviceId -> dir`；下次该设备
     `generateNativeSecurityHeaders` 前把 `.iphonems` 灌入沙盒并重置 MSManagerML 单例使其重新读取。
   - `_SecItemCopyMatching` 增加进程内 keychain 存储（SecItemAdd/Update/Delete/CopyMatching 语义）；
     `sysctl NET_RT_IFLIST` 返回最小真实接口列表；`mach_vm_region` 非 flavor=9 不再直接报错，
     对 flavor=10 返回基本区域信息。
3. **签名退化校验兼容 0800（Java）**
   - `isDegradedSignature` 允许 `x-gorgon` bytes 4..5 ∈ {`0000`, `0800`}（16.3.0 激活态实测 0800）。

### P1
4. **冷启动时序与单一编排入口**
   - 目标顺序：`stats_collect #1(fetch_config)` → `device_register` → `get_client_cert` → `get_sec_ts`
     → `log_settings`/`app_alert_check` → `/service/2/dtrait/` → `app_log #1` → `mssdk /sdi/get_token + /ri/report`
     → `alice/*/launch`（含 settings/risk）→ `app_log #2` → `stats_collect #2`（按 `delay_sec` 等待，默认 10s）
     → `sinr` → `/chat/completion`。
   - `DouBaoFullFlow.run_full_flow` 为唯一编排入口；`test_new_device_full_chain.py` 复用之。
5. **请求头/Cookie 对齐与持久化**
   - `/ri/report`（mssdk.doubao.com）：保留 `.doubao.com` Cookie + `x-ss-dp: 482431`；仅
     `/sdi/get_token`（mssdk.bytedance.com）剥 Cookie。
   - `/im/chain/single` 补 `x-tt-device-dtrait`（值 = `encrypted_dtrait`）。
   - `stats_collect` 补 `bd-ticket-guard-*` 头；业务接口补 `x-ss-dp: 482431`。
   - 捕获并持久化 `x-ms-token` 响应头、`encrypted_dtrait`。
6. **TicketGuard v3 双密钥拆分（Python）**
   - REE 密钥（`bd_ree_private_key_pem` / `bd_ree_public_key`）负责 ECDH-HMAC `req_sign_ree`；
   - 客户端证书密钥（`bd_ticket_client_private_key_pem` / `bd_ticket_client_public_key` / `bd_ticket_client_cert`）
     负责 `get_client_cert` CSR 与 `bd-ticket-guard-static-sign`。
7. **stats_collect 静态老设备帧默认关闭**
   - `allow_static_stats_collect_frame` 默认 `False`。
8. **Badger fts 对齐去 Python 硬补丁（Python）**
   - `_align_badger_fts` 默认关闭（仅显式开关开启），并把缺口记录到文档；16.3.0 Keyhub v2 暂不实现，
     列为后续升级项。

### P2
9. **诊断 Hook 默认关闭（Java）**
   - `dtrait.dumpClasses`、`dtrait.diagFeature` 默认 `false`；保留 `clearGfSecDtraitCache` 跨设备清缓存。
10. **单编排入口**
    - 见 P1-4。

## 验证
- Java：`sh ./mvnw -o -Dmaven.test.skip=false -Dtest='RealGorgonAlgorithmV16Test,DoubaoV16RequestSupportTest,DeviceTimingTest' -DfailIfNoTests=false test`
- Python：`python3 -m pytest scripts/test_doubao_v16_flow.py scripts/test_doubao_sms_login.py -q`

## 状态（2026-12-26 更新）

| 项 | 状态 | 说明 |
|---|---|---|
| P0-1 时间戳统一 | 已完成 | Java `DeviceTiming` + syscall hook 按设备上下文；Python `ensure_device_timing` / `sync_timing_to_sign_service`；无标识时用 `secrets.randbelow` 随机种子，不再用固定 `pending` |
| P0-2 MetaSec 回流 + f4 | 部分完成（边界已明确） | worker 子进程已接收 `DeviceTiming` 参数并按设备选 `-Dunidbg.ms.seedDir`；主进程内 `applyMsSeedForDevice` 不再假装重置原生单例（已初始化后仅告警，需独立 worker 进程）。**边界**：主签名服 `/api/gorgon/sign` 若要按设备切到激活态（`x-medusa` 493B），须下一阶段补「按设备种子启动/池化签名 worker 进程」（每个 worker 进程冷启动加载该设备 `.iphonems`）；同进程热重载原生 MSManagerML 单例未做、也不可行。（**2026-12-29 勘误**：原注记将 `x-gorgon` `0800` 归为 MetaSec 激活态不准确——反汇编 `Grace+0x133be058` 证实 `0x08` 是 `LC_ENCRYPTION_INFO_64.cryptid == 0` `cryptid=0` 标记位，标准 `cryptid=1` App Store 原包与本地 unidbg 均为 `0000`。） |
| P0-3 0800 兼容 | 已完成 | `isDegradedSignature` 接受 `0000`/`0800`（`0000` 为常态，`0800` 为 `cryptid=0` 置位兼容） |
| P1-4 冷启动时序/单入口 | 已完成 | `run_full_flow` 唯一入口；`test_new_device_full_chain.py` 复用 |
| P1-5 头/Cookie/持久化 | 已完成 | `/ri/report` 保留 Cookie + `x-ss-dp`；`/im/chain/single` 带 `x-tt-device-dtrait`；捕获 `x-ms-token`/`encrypted_dtrait` |
| P1-6 TicketGuard v3 双密钥 | 已完成（兼容旧设备） | REE 私钥做 ECDH-HMAC `req_sign_ree`；客户端证书私钥做 CSR 与 static-sign；旧设备 JSON 缺客户端私钥且 `bd_ticket_client_cert` 对应 REE 公钥时，平滑复用 `bd_ree_private_key_pem`，新设备走双密钥 |
| P1-7 静态帧默认关闭 | 已完成 | `allow_static_stats_collect_frame=False`，仅显式开启时两段均可回退静态帧 |
| P1-8 Badger fts 补丁 | 保持开启 | `DouBaoChat.align_badger_fts = True`，等原生引擎真正修完 1003/1012/1014 再关；`--no-align-badger-fts` 仅作对照 |
| P2-9 诊断 Hook 默认关闭 | 已完成 | `dtrait.dumpClasses` / `dtrait.diagFeature` 默认 `false`；保留 `clearGfSecDtraitCache` |
| P2-10 双编排脚本合一 | 已完成 | 见 P1-4 |
| 16.3.0 Keyhub v2 | 暂缓 | `tnc3/get_domains/v5/` + `keyhub.zijieapi.com/handshake` + `x-tt-e-*` 加密通道未实现，列为后续升级项 |

### 回退/纠偏记录（同日按评审止血）
- 恢复 `0x11dd27450L`（`_SecAccessControlCreateWithFlags`）GOT 补丁；此前被 `installInMemoryKeychain` 一并替换导致该桩丢失。
- `mach_vm_region` flavor=10 回退为原 `KERN_INVALID_ADDRESS` 跳过（不套 `VmRegion64Reply` 硬塞 `outCnt=13`）。
- 进程内 Keychain 存储整体移除（原实现按整块 CFDictionary ASCII 做 key、复用模板对象无 CFRetain，有 UAF 风险），回到稳定的 `-25300/0` 空桩。

### 第二轮修复（同日真 IPA 烟测暴露的问题）
1. **`writeSyntheticIfList` 越界（pdp_ip0 7+6=13>12）**：`SockAddrDL.sdl_data` 固定 12B，pdp_ip0 名字 7B 再加 6B MAC 必抛
   `ArrayIndexOutOfBoundsException`（被外层 catch 吞掉导致合成列表从未生效）。改为 lo0/pdp_ip0 `mac=new byte[0]`（sdl_alen=0），
   只保留 en0 6B 派生 MAC（3+6=9≤12），并在 `System.arraycopy` 前加 `nameLen+macLen<=12` 防护；纯函数
   `buildSyntheticIfListBytes` 用 ByteBuffer 按 unidbg 结构真实布局（IfMsgHeader=112B 含 IfData，ifi_type@+16）构造。
2. **`writeSyntheticIfList` 缓冲不足返回规范**：`oldp!=null && cap<total` 时把所需长度写回 `*oldlenp` 并返回 -1，
   调用方按 Darwin 规范回 `X0=12(ENOMEM)` 并置 carry 标志位（此前返回 total 且 X0=0，调用方会读到未初始化内存）。
3. **`ifam_addrs=164` 三个 SockAddrIN 顺序**：RTA_NETMASK(0x04)→RTA_IFA(0x20)→RTA_BRD(0x80) 依次写
   netmask / IP / broadcast（此前 3 个全填 IP）；en0 MAC 改为按设备 hash 派生 `02:xx:xx:xx:xx:xx`。
4. **原生 dtrait 采集器跨设备缓存（烟测新发现）**：4 个采集器（d_m1 内层 getMB0 + 外层、d_c0、d_o0、d_b0）都是
   `dispatch_once` 进程级缓存，且 20B 摘要缓冲区（0x1219bf838/0x1219bf840）非空即复用——同一引擎进程第二台设备
   仍复用第一台的 20B 摘要。新增 `resetNativeDtraitCollectorCaches`（清 12 个槽）+ `resetDtraitStateForDevice`
   （设备切换时同时清 GFManager secDtrait 属性），在 dtrait 生成与 Badger 前置两处调用。
5. **`x-ss-dp` 头位置**：从 `build_common_headers(log_service=True)` 公共分支移除（guest2104 实测 stats_collect /
   service/2/dtrait / log_settings / app_log / sdi/get_token 均不带），仅在 `/ri/report`、`/passport/dtrait/sinr/`
   与业务接口（非 log_service 分支）显式携带。
6. **旧设备 cert 错配边界**：缺客户端私钥且旧 `bd_ticket_client_cert` 公钥 != `bd_ree_public_key` 时，新生成
   客户端私钥后同步刷新 `bd_ticket_client_cert`，避免私钥与证书公钥错配。

### 真 IPA 烟测（`Doubao1630RealIpaSmokeTest`，16.0.0 IPA）
- 方法：JDK `KeyPairGenerator("RSA")` 生成临时 2048-bit 密钥对，公钥 Base64 作为 pk1/pk2 传入
  `generateBdInstallDtraitPayload`，测试侧用私钥 `RSA/ECB/PKCS1Padding` 解密 `a0_...` 还原 30B 明文。
- 结果：
  - devA `2319294798814256` 20B 摘要 = `0862093542056c261ca806aac3a144028fe415d1`；
    devB `4403988087183516` 20B 摘要 = `085071732405e491e18f06ea3e78ff0294e9195f`（4 段 d_m1/d_c0/d_o0/d_b0 全不同）；
  - 两台明文均 30B 且 `plain[21] == '_'`；
  - Badger `generateBadgerPayload` 正常返回 `valid=true decodedLen=1159`；
  - `triggerMsReportAndCapture` 捕获到 `/sdi/get_token` 与 `/ri/report`；
  - `NET_RT_IFLIST` 合成分支命中 `iflistHits=2`，日志无 `[IFLIST] synthetic list failed` / `ArrayIndexOutOfBoundsException`。

### 实际验证结果
- Java 纯单测：`sh ./mvnw -o -q -Dmaven.test.skip=false -Dtest='BVX2DecompressionServiceTest,DoubaoV16RequestSupportTest,LocationEncryptServiceTest,RealGorgonAlgorithmBodyTest,RealGorgonAlgorithmV16Test,SecurityRequestWireBuilderTest,SignatureAndUnifiedFixTest,SwordCodecTest,SyntheticBehaviorTraceTest,TTTopSignatureServiceTest,TcProtocolCryptoTest,BdTicketGuardControllerTest,DocsEndpointTest,EnhancedDeviceControllerFixTest,ErrorStatusCodeTest,GorgonControllerBinaryBodyTest,GorgonSignModeHeaderTest,PassportSmsLoginControllerTest,StatsCollectSecondTest,DeviceTimingTest,AppLogProtocolCodecTest,SyntheticIfListLayoutTest' -DfailIfNoTests=false test` → 119 tests 通过
- Java 真 IPA 集成：`GraceIpaEngineTest`(6) + `SwordPackIntegrationTest`(1) + `Doubao1630RealIpaSmokeTest`(1) + `MssdkNativeCaptureTest`(2) 全部通过
- Python：`python3 -m pytest scripts/test_doubao_v16_flow.py scripts/test_doubao_sms_login.py -q` → 44 passed
- Python 字节码检查：`py_compile` 全部通过；`test_new_device_full_chain.py --help` 正常
