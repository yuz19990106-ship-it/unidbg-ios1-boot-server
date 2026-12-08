# 生产部署指南（Docker Compose 多副本）

本文说明如何精简 IPA 并使用 Docker Compose + Nginx 部署多副本 `unidbg-ios16-server` 集群。

---

## 1. 打包与精简 IPA

### 1.1 构建可执行 JAR

```bash
sh ./mvnw clean package -Dmaven.test.skip=true
```

### 1.2 使用 `deploy/slim-ipa.sh` 精简 IPA

完整 IPA 包含大量图片、音频与非必要资源，会增加容器挂载与解压开销。建议先用精简脚本提取 Unidbg 运行所需的二进制与必要元数据：

```bash
sh deploy/slim-ipa.sh ./research/豆包-16.0.0.ipa ./research/doubao-16.0.0-slim.ipa
```

启动集群时通过 `LOCAL_IPA_FILE` 指定精简后的 IPA 路径（默认挂载 `./research/豆包-16.0.0.ipa` 为只读）：

```bash
export LOCAL_IPA_FILE=./research/doubao-16.0.0-slim.ipa
```

---

## 2. 启动多副本集群

`docker-compose.yml` 默认启动 `2` 个 `unidbg-ios16-server` 副本，并通过前置 `nginx`（监听 `${SERVER_PORT:-9999}`）做负载分发与故障切换。

```bash
# 示例：使用精简 IPA 启动 4 副本集群
LOCAL_IPA_FILE=./research/doubao-16.0.0-slim.ipa \
REPLICAS=4 \
docker compose up -d --build
```

常用运维命令：

```bash
# 查看副本状态与健康检查
docker compose ps

# 仅扩缩容后端副本（Nginx 通过 Docker DNS 自动感知新 IP，无需重载）
REPLICAS=6 docker compose up -d --no-build

# 查看日志
docker compose logs -f unidbg-ios16-server nginx
```

---

## 3. 性能与稳定性调优

### 3.1 关键环境变量

| 变量 | 默认值 | 说明 |
| --- | --- | --- |
| `REPLICAS` | `2` | 后端 `unidbg-ios16-server` 副本数 |
| `SERVER_PORT` | `9999` | Nginx 对外暴露端口 |
| `LOCAL_IPA_FILE` | `./research/豆包-16.0.0.ipa` | 宿主机 IPA 路径（容器内只读挂载至 `/app/data/ios/doubao-16.0.0.ipa`） |
| `MEMORY_LIMIT` | `4G` | 单副本容器内存上限 |
| `JAVA_OPTS` | `-Xms512m -Xmx2g ...` | JVM 堆参数，建议为堆外 Mach-O 与模拟引擎预留至少 1.5G–2G 空间 |
| `UNIDBG_DYNARMIC` | `false` | 是否启用 Dynarmic 后端（**生产请保持 `false` 使用 Unicorn2**：实测 unidbg 0.9.9 Dynarmic 在 16.0.0 IPA + `override/libobjc.A.dylib` 下会于 `libobjc` 初始化阶段异常阻塞；吞吐建议通过多副本水平扩展） |
| `UNIDBG_PRELOAD` | `true` | 启动时预加载并预热 IPA，避免首请求冷启动抖动 |
| `UNIDBG_MAX_REQUESTS` | `0` | 单副本最大请求数（`0` 表示不限制）。设为正整数（如 `5000`–`20000`）可开启优雅回收 |
| `UNIDBG_API_KEY` | 空 | 接口鉴权密钥（按需配置） |
| `UNIDBG_VERBOSE` | `false` | 是否开启详细日志 |
| `UNIDBG_MS_DEVICE_ID` / `UNIDBG_MS_BD_DEVICE_ID` / `UNIDBG_MS_INSTALL_ID` / `UNIDBG_MS_SESSION_ID` / `UNIDBG_MS_CHANNEL` | 空 | 可选设备/会话默认参数覆盖 |

### 3.2 `UNIDBG_MAX_REQUESTS` 优雅回收机制

长时间运行原生模拟可能累积堆外内存碎片。配置 `UNIDBG_MAX_REQUESTS`（例如 `10000`）后：

1. 副本处理请求数达到阈值后，`/api/unified/ready` 开始返回非 200（`503`），并进入优雅回收流程。
2. 容器 `HEALTHCHECK` 探测 `/api/unified/ready` 失败后标记为 `unhealthy`；Nginx 配置了 `proxy_next_upstream error timeout http_502 http_503 http_504`，会将流量自动重试到其他健康副本。
3. 副本退出后由 Docker `restart: unless-stopped` 自动拉起全新实例，完成预热后重新承接流量。

### 3.3 内存规划建议

- 单个副本在 `JAVA_OPTS="-Xms512m -Xmx2g ..."` 下，JVM 堆最高 `2G`，剩余 `1.5G`–`2G` 留给 Mach-O 镜像、Unicorn2/Dynarmic 堆外内存及原生库开销，因此单副本 `MEMORY_LIMIT=4G` 较稳妥。
- 宿主机总可用内存建议满足：`REPLICAS × MEMORY_LIMIT + 1G`（系统与 Nginx 预留）。

---

## 4. 健康检查与就绪探针

| 端点 | 所在服务 | 语义与用途 |
| --- | --- | --- |
| `GET /api/unified/health` | `unidbg-ios16-server` | **存活探针（Liveness）**：进程与 Web 服务本身是否存活，用于基础监控。 |
| `GET /api/unified/ready` | `unidbg-ios16-server` | **就绪探针（Readiness）**：仅在 IPA 预加载/预热完成且未触发 `UNIDBG_MAX_REQUESTS` 回收时返回 `200`；Dockerfile `HEALTHCHECK` 与 `nginx` 启动依赖均以此为准。 |
| `GET /nginx-health` | `nginx` | **网关存活检查**：直接返回 `200 ok`，用于外部负载均衡或监控探测入口层是否正常。 |

验证示例：

```bash
curl -i http://127.0.0.1:9999/nginx-health
curl -i http://127.0.0.1:9999/api/unified/ready
curl -i http://127.0.0.1:9999/api/unified/health
```
