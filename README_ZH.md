# VantaProbe

[English](./README.md) | **简体中文**

**VantaProbe** 是一个基于纯 Go（`CGO_ENABLED=0`）实现的开源分布式网络检测与自动根因归因平台，专为**全球游戏运维**场景设计——重点解决面向 **俄罗斯（RU）**、**东南亚（SEA）** 和 **欧洲（EU）** 玩家时常见的小批量/个别用户登录失败、运营商边界干扰、DPI 阻断与跨境路由异常定位难题。

- 架构与分阶段设计方案：[docs/architecture-plan.md](./docs/architecture-plan.md)
- RU / SEA / EU 区域故障排障手册：[docs/ops-playbooks.md](./docs/ops-playbooks.md)
- 游戏启动器集成示例：[examples/launcher-integration/README.md](./examples/launcher-integration/README.md)
- 贡献指南：[CONTRIBUTING.md](./CONTRIBUTING.md)

---

## 为什么做 VantaProbe？

全球发行的游戏服务端全局可用性往往保持在 99.9%+，传统服务端监控与云端通用拨测很难捕获发生在“玩家最后一公里”或特定运营商边界的局部故障：
- **俄罗斯（RU）**：TSPU/DPI 对特定 SNI 注入 TCP RST、连接建立后约 16KB 截断/限速、共享云/CDN 网段封禁、UDP/QUIC 过滤、本地 DNS 污染。
- **东南亚（SEA）**：海缆抖动与跨洲绕路（如印尼/越南访问新加坡绕道美西）、移动网络激进 CGNAT 导致 UDP 丢包抖动、DNS 劫持与透明代理。
- **欧洲（EU）**：晚高峰 ISP Peering 拥塞（如 DTAG 互联丢包）、DS-Lite / PPPoE 宽带 Path MTU 黑洞（小包通、大证书或登录载荷卡死）、IPv6 Happy Eyeballs 回退异常。

**VantaProbe** 通过**单二进制、双向协同**打通排查闭环：既支持全球分布式 PoP 探针常态化基线拨测，又支持玩家侧/客服一键运行多协议自检并上报控制面，自动按 `Country + ASN` 与健康基线做 **Diff 定界**，快速区分**单用户本地问题**、**运营商区域故障**与**源站/CDN 故障**。

---

## 系统架构

```mermaid
flowchart LR
    CLI["玩家侧 / 客服一键诊断 (vantaprobe diag)"] -->|"JSON 诊断包 + 基线自动 Diff"| Server
    Agents["全球 PoP 探针节点 (RU / SEA / EU)"] <-->|"出向 WebSocket 长连 (免 NAT 穿透)"| Server
    Server["VantaProbe Server (REST API + 内置 Web 控制台 + /metrics)"] --> Store["SQLite (默认) | PostgreSQL + ClickHouse"]
    Server --> Alerts["飞书 / Lark · Slack · Webhook"]
```

---

## 核心特性

### 1. 八层纯 Go 深度探测引擎（`pkg/probe`）
- **`dns`**：系统/指定 UDP-TCP DNS 与对照 DNS / RFC 8484 DoH 交叉解析，识别 DNS 污染、黑洞/私网 IP 与 NXDOMAIN 劫持（对正常 CDN GeoDNS 多公网 IP 零误报）。
- **`tcp`**：禁用 Go 静默 Happy Eyeballs，严格 `tcp4` / `tcp6` 单栈建连，精准隔离 IPv6 黑洞与端口/IP 封锁。
- **`tls`**：TCP 建连与 TLS 握手严格分层计时、X.509 与 SHA-256 SPKI 指纹校验，内置 **SNI / DPI 对照探测**（同 IP 对比目标 SNI 与中性对照 SNI 是否触发 RST/EOF）。
- **`http`**：冷启动 `httptrace` 全阶段耗时分解（`DNS`/`TCP`/`TLS`/`TTFB`/`Body`）、支持 `--resolve-ip` 边缘节点绑定、隐私安全响应头白名单（绝不持久化 `Set-Cookie`/`Authorization`）、内置 **~16KB DPI 断流限速检测**。
- **`udp`**：连续发包测量丢包率、Min/Avg/Max/P95 RTT、RFC 3550 抖动与乱序数，支持自定义 Hex 游戏网关握手包与响应前缀校验。
- **`quic`**：基于 `quic-go/http3` 探测 QUIC 与 HTTP/3 可达性（支持 IP 绑定），快速区分 UDP-443/QUIC 拦截与 TCP/H2 正常场景。
- **`mtr`**：Paris 风格固定流 ID 逐跳路由追踪 + 离线 MaxMind GeoLite2-ASN/City 标注与 ASN 跳变标记；无 `root`/`CAP_NET_RAW` 权限时自动优雅降级为 `tcp-fallback`。
- **`pmtu`**：`1280..1500B` 二分路径 MTU 探测，跨平台隔离 DF（Don't Fragment）标志位控制，精准定位欧洲 DS-Lite / PPPoE MTU 黑洞。

### 2. 自动根因归因引擎（`pkg/diagnose`）与中/英/俄三语支持
- 自底向上（L3 → L7）多信号交叉验证，输出置信度、证据链与可执行运维建议，支持 `--lang zh|en|ru` 本地化文案：
  - `DNS_POISONING_OR_HIJACK`、`DNS_RESOLUTION_FAILED`
  - `IPV6_BROKEN_DUALSTACK`、`IP_BLOCKED_OR_BLACKHOLED`、`PATH_MTU_BLACKHOLE`
  - `TLS_DPI_SNI_RST`、`TLS_DPI_THROTTLE_16KB`、`TLS_CERT_MITM_OR_INVALID`
  - `UDP_BLOCKED_OR_THROTTLED`、`QUIC_BLOCKED_OR_FAILED`
  - `PEERING_CONGESTION_OR_DETOUR`（严格遵守 MTR 黄金规则，自动免疫中间跳 ICMP CoPP 限速误报）
  - `L7_WAF_OR_GEO_BLOCK`、`L7_ORIGIN_ERROR`

### 3. 分布式控制面、三维联动热力图控制台与运维闭环（`internal/server` / `internal/agent` / `web`）
- **内置 `go:embed` 零外链 Web 控制台（`GET /`）**：提供 **三维联动热力图**（离线世界地理热力图支持 Global/RU/SEA/EU 聚焦 + `区域/ASN × 目标/协议` 空间归因矩阵 + 时序热力图，严格隔离 PoP 拨测健康与玩家异常热度双图层）、**MTR 路径并排对比（Player vs 健康 PoP）**、在线 PoP 列表、定向下发实时探测与中/英/俄切换。
- **自动基线 Diff、远程 Profile 与客服分享闭环**：上传诊断包默认匿名化 IP（IPv4 `/24`、IPv6 `/48`）并生成免鉴权只读分享短链 `GET /s/{token}`；支持 `vantaprobe diag --html report.html` 导出单文件离线可视化报告，以及 `GET /api/v1/profiles/{name}` 服务端远程下发诊断配置。
- **PoP 主动预警 + 恢复通知与安全加固**：支持定时 PoP 拨测连续失败主动触发 `[FIRING]` 与恢复 `[RESOLVED]` Webhook 通知（飞书/Slack/通用 JSON）、`trusted_proxies` 反向代理白名单防 XFF 伪造，以及 Prometheus `/metrics` ASN 标签基数上限保护。
- **可插拔存储层与自动 TTL 清理**：SQL 下推聚合 + 覆盖索引 + `retention_days` 自动过期清理；单机默认 **SQLite**（WAL 读写连接池分离），生产支持 **PostgreSQL** 与 **PostgreSQL/SQLite + ClickHouse** 混合时序存储。

---

## 快速开始

### 编译单二进制（纯 Go，零 CGO，支持 Linux / Windows / macOS）

```bash
CGO_ENABLED=0 go build -o vantaprobe ./cmd/vantaprobe
```

### 1. 单项快速探测（`vantaprobe probe`）

```bash
# DNS 本地解析 vs DoH 污染对比
./vantaprobe probe dns login.example.com --control-doh https://cloudflare-dns.com/dns-query

# TLS + 同 IP 对照 SNI 检测俄区 TSPU DPI RST
./vantaprobe probe tls login.example.com --control-sni example.com

# HTTP 全阶段耗时拆解 + ~16KB 截断限速检测
./vantaprobe probe http https://login.example.com/health --check-stall

# UDP 游戏网关丢包/抖动/乱序探测（支持自定义握手载荷）
./vantaprobe probe udp battle.example.com --port 9000 --udp-count 10

# QUIC / HTTP3 探测
./vantaprobe probe quic https://api.example.com/health

# MTR 路由追踪 + 离线 MaxMind GeoIP/ASN 标注
./vantaprobe probe mtr login.example.com --geoip-asn GeoLite2-ASN.mmdb

# Path MTU 黑洞二分探测
./vantaprobe probe pmtu eu-login.example.com --pmtu-min 1280 --pmtu-max 1500
```

### 2. 启动分布式控制面与 PoP 探针（含 Web 控制台）

```bash
# 启动控制面（默认内置 SQLite 与 Web UI：http://127.0.0.1:8080）
./vantaprobe server --listen :8080 --agent-token dev-agent --admin-token dev-admin

# 启动分布式 PoP 探针（纯出向 WebSocket 连接，无需开放入向端口）
./vantaprobe agent --server http://127.0.0.1:8080 --token dev-agent \
  --id pop-ru-mow-1 --tags region=RU,country=RU,asn=12389,isp=Rostelecom

# 玩家侧/运维一键诊断（输出中文报告 + 导出 JSON + 上传控制面获取基线 Diff 定界）
./vantaprobe diag --profile configs/profiles/ru-dpi-check.yaml \
  --lang zh --out report.json --upload http://127.0.0.1:8080
```

### 3. Docker Compose 一键体验（Server + RU / SEA / EU 三地探针）

```bash
docker compose -f deployments/docker-compose.yml up --build
```

启动后访问 `http://127.0.0.1:8080` 即可进入内置 Web 控制台。

---

## 生产级存储后端切换

```bash
# 默认：零依赖单机 SQLite
./vantaprobe server --storage-driver sqlite --dsn vantaprobe.db

# 大规模生产：PostgreSQL（元数据/诊断单） + ClickHouse（海量时序探测明细）
./vantaprobe server \
  --storage-driver postgres+clickhouse \
  --dsn "postgres://user:pass@pg-host:5432/vantaprobe?sslmode=disable" \
  --clickhouse-url "http://ch-host:8123"
```

---

## 零外网自动化测试

仓库内置纯 Go 零特权本地网络故障模拟器（`test/sim`，覆盖 DPI SNI RST、16KB 挂起、DNS 污染/DoH、UDP 丢包抖动乱序、QUIC/HTTP3、1380B PMTU 黑洞、WAF 451 及分布式 WebSocket 联调），无需访问公网或 `root` 权限即可完整回归：

```bash
go test -race -v ./...
```

---

## 开源协议

本项目采用 [Apache License 2.0](./LICENSE) 开源协议。
