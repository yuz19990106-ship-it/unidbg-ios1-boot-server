# 豆包 iOS 16.0.0 原生签名与加解密服务（unidbg-ios）

基于 **Spring Boot 2.6.3 + Java 8 + `unidbg-ios 0.9.9`（Unicorn2）** 的豆包 iOS **16.0.0**（默认使用 `./research/豆包-16.0.0.ipa`）原生签名、加解密与设备注册 HTTP 服务，内置 `/docs` 本地交互式接口调试台与 Docker Compose + Nginx 多副本部署方案。

---

## 核心能力（豆包 iOS 16.0.0）

1. **MetaSec 原生签名头**（`Grace 16.0.0` `-[MSManagerML getFeatureHash:Body:]`）
   - 输出 `x-gorgon`、`x-khronos`、`x-argus`、`x-ladon`、`x-medusa`、`x-helios`、`x-ss-stub`
   - 入口：`POST /api/gorgon/sign`、`POST /api/unified/gorgon`、`POST /api/turing/argus`
2. **协议加解密与解压**
   - `0xBD01` AES-256-GCM 加解密：`POST /api/tt-encrypt/encrypt` / `decrypt`
   - v16 `tc` 帧加解密（`FlowBasicDynamic`，AES-128-CBC + SHA-512 + 可选 GZIP）：`POST /api/tt-encrypt/tc-encrypt` / `tc-decrypt`
   - `0xAC00` 响应解密（AES-CTR）：`POST /api/tt-encrypt/ac-response-decrypt`
   - BDInstall `Sword`（`AC 00 14 00`，AES-256-CBC + SHA-512 KDF，`salt0` 上行 / `salt1` 下行 `GFConfig`）封装与纯 Java 离线解密：`POST /api/enhanced/sword-pack`、`POST /api/enhanced/sword-unpack`
   - 定位字典加密（`BDLEncryptUtil` / XOR `0x9d`）：`POST /api/location/encrypt` / `base64` / `decrypt`
   - BVX2 / LZFSE / GZIP / ZLIB / TLV 解压：`POST /api/bvx2/decompress` / `decompress-tlv`、`POST /api/tt-encrypt/bvx2-decompress`
   - AWS Signature V4（`TTTopSignature`）：`POST /api/signature/generate` / `authorization`
3. **设备注册与安全通道**
   - 匿名设备指纹、16.0.0 `device_register`、`dtrait` 与 `stats_collect` 全链路：`GET /api/enhanced/fingerprint`、`POST /api/enhanced/register`、`POST /api/enhanced/gf-config`、`POST /api/enhanced/dtrait/generate`、`POST /api/enhanced/stats-collect/second`、`POST /api/enhanced/reset`
   - `mssdk` 原生通道（`-[MSManagerML getReportRaw:customInfo:mode:]`）：`POST /api/mssdk/report`、`POST /api/mssdk/get-token`
   - `bd-ticket-guard` App Attest / TEE 材料（缺口契约，恒 501 `unavailable_no_native_app_attest`，不伪造材料）：`POST /api/bd-ticket-guard/material`
4. **一站式门面与监控**
   - `POST /api/unified/request`、`POST /api/unified/share`、`GET /api/unified/health`、`GET /api/unified/ready`、`GET /api/unified/stats`
   - 本地接口文档与 16.0.0 HAR 分析台：`http://127.0.0.1:9999/docs`（OpenAPI 3.0 规范：`/openapi.json`）

---

## 环境要求与 IPA 配置

1. **JDK 8**（`pom.xml` 指定 `java.version=1.8`，`unidbg-ios` 版本为 `0.9.9`）
2. **Maven 3.5+**（或直接使用仓库自带 `./mvnw`）
3. **准备最新的 16.0.0 解密 IPA**：默认读取 `./research/豆包-16.0.0.ipa`，也可通过环境变量 `UNIDBG_IPA_PATH` 覆盖。

`src/main/resources/application.yml` / `application-dev.yml` 默认配置：

```yaml
application:
  unidbg:
    dynarmic: ${UNIDBG_DYNARMIC:false}
    verbose: ${UNIDBG_VERBOSE:false}
    async: false
    preload: ${UNIDBG_PRELOAD:true}
    ipa-path: ${UNIDBG_IPA_PATH:./research/豆包-16.0.0.ipa}
    max-requests: ${UNIDBG_MAX_REQUESTS:0}
```

> 生产容器部署建议使用 `deploy/slim-ipa.sh` 将 16.0.0 IPA 精简后再挂载，详见 [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md)。

---

## 快速开始

### 本地运行

```bash
# 直接启动（默认监听 9999，自动预热 ./research/豆包-16.0.0.ipa）
./mvnw spring-boot:run

# 或打包后运行（可覆盖 IPA 路径）
./mvnw package -Dmaven.test.skip=true
UNIDBG_IPA_PATH=./research/豆包-16.0.0.ipa java -jar target/unidbg-boot-server-0.0.1-SNAPSHOT.jar
```

启动后访问：
- 交互式接口文档与调试台：`http://127.0.0.1:9999/docs`
- 就绪探针：`curl http://127.0.0.1:9999/api/unified/ready`

### 常用调用示例

```bash
# 生成 16.0.0 MetaSec 签名头
curl -X POST "http://127.0.0.1:9999/api/gorgon/sign?url=https%3A%2F%2Fapi-normal.doubao.com%2Fv1%2Ftest%3Faid%3D482431%26version_name%3D16.0.0" \
  -H "Content-Type: application/json" \
  -d '{"test":"data"}'

# 新设备注册（16.0.0 tc 加密 + 签名并真实发送）
curl -X POST "http://127.0.0.1:9999/api/enhanced/register?fresh=true"
```

### 运行测试

Maven 默认配置 `maven.test.skip=true`，需要运行单元测试与 16.0.0 原生集成测试时显式执行：

```bash
sh ./mvnw test -Dmaven.test.skip=false
```

### Docker Compose 多副本部署

```bash
# 精简 16.0.0 IPA（保留 Grace 主程序与 FlowBasicDynamic 等运行期依赖）
sh deploy/slim-ipa.sh ./research/豆包-16.0.0.ipa ./research/doubao-16.0.0-slim.ipa

# 启动 4 副本 + Nginx 反向代理
LOCAL_IPA_FILE=./research/doubao-16.0.0-slim.ipa docker compose up -d --build
```

完整环境变量、内存调优与优雅轮换（`UNIDBG_MAX_REQUESTS`）说明请参见 [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md)。

---

## 文档导航

- [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md) — 16.0.0 IPA 精简、Docker Compose + Nginx 多副本部署与运维说明
- [docs/ROOT_LAYOUT.md](docs/ROOT_LAYOUT.md) — 仓库目录职责与本地研究工作区边界
- [docs/APPLOG_PROTOCOL_ANALYSIS.md](docs/APPLOG_PROTOCOL_ANALYSIS.md) — 16.0.0 AppLog、`tc-v16`、`stats_collect` 与 BDInstall `Sword`（`salt0`/`salt1`）完整协议、HAR 明文与接口文档
- [docs/GORGON_NATIVE_ANALYSIS.md](docs/GORGON_NATIVE_ANALYSIS.md) — 16.0.0 MetaSec 签名头（`x-gorgon`/`x-argus`/`x-medusa`/`x-helios`）逆向与实测结论
- [docs/SECURITY_SDK_ANALYSIS.md](docs/SECURITY_SDK_ANALYSIS.md) — 安全 SDK（`bd-ticket-guard`、`dtrait/sinr`、`mssdk`、`x-perseus`）分析
- [docs/DTRAIT_SINR_ANALYSIS.md](docs/DTRAIT_SINR_ANALYSIS.md) — `/passport/dtrait/sinr/` `badger_payload_data` 结构与 unidbg 直调方案
- [QA.md](QA.md) — 常见问题与排查参考

---

## 致谢

- [zhkl0228/unidbg](https://github.com/zhkl0228/unidbg)
- [anjia0532/unidbg-boot-server](https://github.com/anjia0532/unidbg-boot-server)
