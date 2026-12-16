# VantaProbe

[English](./README.md) | **简体中文**

[![Go Version](https://img.shields.io/badge/Go-1.24%2B-00ADD8?logo=go)](https://go.dev/)
[![CGO](https://img.shields.io/badge/CGO__ENABLED-0-success)](https://go.dev/)
[![License](https://img.shields.io/badge/License-Apache%202.0-blue.svg)](./LICENSE)

**VantaProbe** 是一个基于纯 Go（`CGO_ENABLED=0`）、单二进制交付的开源**全球网络检测与自动根因归因平台**，专为全球游戏运维及对延迟敏感的跨境业务打造。

它将**全球分布式 PoP 拨测**、**玩家/客服侧一键诊断**、**L3→L7 自动根因分类**、**玩家 vs PoP 基线自动 Diff** 与**零外链三维联动热力图 Web 控制台**融为一体，重点解决 **俄罗斯（RU）**、**东南亚（SEA）** 和 **欧洲（EU）** 等复杂网络环境下的局域化故障定位难题。

- 架构与路线设计：[docs/architecture-plan.md](./docs/architecture-plan.md)
- RU / SEA / EU 区域排障手册：[docs/ops-playbooks.md](./docs/ops-playbooks.md)
- 游戏启动器集成示例：[examples/launcher-integration/README.md](./examples/launcher-integration/README.md)
- 贡献指南：[CONTRIBUTING.md](./CONTRIBUTING.md)

---

## 为什么做 VantaProbe？

全球发行的业务往往服务端监控显示 99.9%+ 正常，但社区和客服仍持续收到特定地区/运营商玩家的断线与登录失败反馈：

- **俄罗斯（RU）**：TSPU/DPI 对特定 TLS SNI 注入 TCP RST、握手后 ~16KB 限速断流、共享云/CDN 网段封禁、UDP/QUIC 过滤、本地 ISP DNS 污染。
- **东南亚（SEA）**：海缆抖动与跨洲绕路（如印尼/越南访问新加坡绕道美西或香港）、移动网激进 CGNAT 导致 UDP 会话提前回收、透明代理与 DNS 劫持。
- **欧洲（EU）**：晚高峰 ISP Peering 拥塞（典型如 DTAG 互联丢包）、DS-Lite / PPPoE Path MTU 黑洞（小包通、大证书或登录包卡死）、IPv6 Happy Eyeballs 回退异常。

VantaProbe 通过**一个单二进制、四种运行角色**闭环解决上述问题：

| 子命令 | 角色 | 说明 |
| :--- | :--- | :--- |
| `vantaprobe server` | 控制面（大脑） | 提供内置 Web 控制台（三维热力图）、REST API、Agent Hub、定时调度器、基线 Diff、MTR 对比、主动告警与 `/metrics`。 |
| `vantaprobe agent` | 分布式 PoP 探针（手脚） | 常驻部署在各地云节点或 ISP 机房，**主动出向**连回 Server（免 NAT 穿透、免开入向端口），从当地真实网络视角执行拨测。 |
| `vantaprobe diag` | 玩家/客服一键诊断 | 临时执行全链路诊断套件（支持本地或远程拉取 Profile、输出多语种结论、导出离线 HTML/JSON 报告、上传获取基线定界与分享短链）。 |
| `vantaprobe probe` | 单层快速探测 | 替代 `dig + curl + openssl + mtr`，支持单次快速协议排查并输出结构化 JSON。 |

---

## 系统架构

```mermaid
flowchart LR
    subgraph Edge["玩家侧 / 客服现场取证"]
        Diag["vantaprobe diag<br/>(CLI / 游戏启动器集成)"]
    end

    subgraph PoPs["全球分布式 PoP 探针 (RU / SEA / EU)"]
        A1["Agent RU (AS12389)"]
        A2["Agent SEA (AS7473)"]
        A3["Agent EU (AS3320)"]
    end

    subgraph CP["VantaProbe Server (单二进制控制面)"]
        Web["内置零外链 Web 控制台<br/>三维热力图 · MTR Diff · 瀑布图"]
        Hub["WebSocket Agent Hub & 调度器"]
        Engine["基线自动 Diff & MTR 路径对比引擎"]
        API["REST API · 远程 Profile · /s/{token}"]
    end

    Diag -->|"1. 拉取诊断配置 / 2. 上传诊断单"| API
    A1 & A2 & A3 <-->|"出向 WebSocket 长连 (agent_token)"| Hub
    CP --> Store["SQLite (默认 WAL 读写分离)<br/>PostgreSQL · ClickHouse 混合存储"]
    CP --> Alert["飞书 / Lark · Slack · Webhook<br/>Prometheus /metrics"]
```

> **Server 与 Agent 的关系**：`server` 自身不直接探测业务目标，而是由分布在各地的 `agent` 主动通过 WebSocket（`/api/v1/agent/ws`）反向连入 `server`。Server 按标签（如 `region=RU`）下发定时或临时任务，Agent 在本地测完回传，数据用于渲染全球热力图、触发主动预警，并作为基线与玩家上传的诊断单自动 Diff。

---

## 核心特性

- **八层纯 Go 探测引擎（`pkg/probe`）**：
  - `dns`：系统/指定 DNS 与对照 DNS / RFC 8484 DoH 交叉比对，识别 DNS 污染与黑洞 IP（兼容正常 GeoDNS）。
  - `tcp`：禁用静默 Happy Eyeballs，严格 `tcp4` / `tcp6` 单栈建连，精准暴露 IPv6 黑洞。
  - `tls`：TCP 与 TLS 握手严格分层计时、X.509 与 SHA-256 SPKI 指纹校验、**SNI/DPI 同 IP 对照探测**。
  - `http`：冷启动 `httptrace` 全阶段耗时分解（`DNS`/`TCP`/`TLS`/`TTFB`/`Body`）、`--resolve-ip` 边缘节点绑定、敏感 Header 自动剔除与 **~16KB DPI 断流检测**。
  - `udp`：突发发包丢包率、Min/Avg/Max/P95 RTT、RFC 3550 抖动与乱序计数，支持自定义 Hex 游戏握手载荷。
  - `quic`：QUIC / HTTP/3（`quic-go/http3`）可达性探测（支持 IP 绑定）。
  - `mtr`：Paris 风格逐跳路由追踪 + 离线 MaxMind GeoLite2-ASN/City 标注，无 `root`/`CAP_NET_RAW` 自动降级 `tcp-fallback`。
  - `pmtu`：`1280..1500B` 二分路径 MTU 探测，跨平台 DF 标志控制。
- **自动根因归因引擎（`pkg/diagnose`）与中/英/俄三语**：
  - 自底向上（L3 → L7）输出置信度、证据链与修复建议，覆盖 13 类核心故障码（`DNS_POISONING_OR_HIJACK`、`IPV6_BROKEN_DUALSTACK`、`IP_BLOCKED_OR_BLACKHOLED`、`PATH_MTU_BLACKHOLE`、`TLS_DPI_SNI_RST`、`TLS_DPI_THROTTLE_16KB`、`TLS_CERT_MITM_OR_INVALID`、`UDP_BLOCKED_OR_THROTTLED`、`QUIC_BLOCKED_OR_FAILED`、`PEERING_CONGESTION_OR_DETOUR`、`L7_WAF_OR_GEO_BLOCK`、`L7_ORIGIN_ERROR` 等）。
- **零外链内置 Web 控制台（`GET /`）**：
  - **三维联动热力图**（SQL 下推聚合，支持 `1h / 6h / 24h / 7d`）：
    1. **离线世界地理热力图 & PoP 节点态势**：内置轻量国家矢量图（零外部 CDN），支持 `Global / RU / SEA / EU` 一键聚焦，点击国家同步下钻过滤。
    2. **空间归因矩阵热力图（`Region/ASN × Target/Protocol`）**：一眼区分“横向全红（源站/CDN 故障）”与“纵向/单格变红（ISP/DPI 定向阻断）”，点击色块展开延迟分桶并可一键回填复测。
    3. **时序热力图**：直观呈现晚高峰拥塞波峰与策略封锁起始时间点。
  - 严格隔离 **PoP 拨测健康图层** 与 **玩家异常上报热度图层**，防止幸存者偏差污染成功率。
  - **MTR 路径并排对比（Player vs 健康 PoP）**：自动标出首次 ASN 分叉跳、跨国绕路与丢包起始跳。
- **运维闭环与生产级安全默认**：
  - **PoP 主动预警 + 恢复通知（`[FIRING]` / `[RESOLVED]`）** 与同 ASN 玩家故障聚合告警（飞书/Lark、Slack、通用 JSON Webhook）。
  - **远程 Profile 分发（`GET /api/v1/profiles/{name}`）**，支持 ETag/304，玩家端免手动发 YAML 文件。
  - **客服免密只读分享链接（`GET /s/{token}`）** 与 **离线单文件 HTML 报告（`vantaprobe diag --html`）**。
  - 默认 IP 匿名化（`/24` & `/48`）、敏感 Header/URL Token 脱敏、`trusted_proxies` 代理白名单、常量时间 Token 校验、`retention_days` 自动清理与 Prometheus ASN 标签基数上限保护。

---

## 5 分钟快速体验

### 方式一：Docker Compose（生产分离部署 / 本地演示）

- **生产推荐：Server 与各地区 Agent 分机部署**（`server.yaml` 管定时任务/告警/Profile，`deployments/.env` 管 Token 与节点标签）：
  ```bash
  # 1. 准备控制面配置文件（配置 scheduled_tasks 定时拨测、飞书/Slack 告警、trusted_proxies 等）与环境变量
  cp configs/server.example.yaml configs/server.yaml
  cp deployments/.env.example deployments/.env
  # 编辑 deployments/.env：
  #   - 填入生成的 AGENT_TOKEN、ADMIN_TOKEN
  #   - 将 SERVER_CONFIG 改为 /app/configs/server.yaml（命令行参数会优先覆盖 Token 与 DSN）

  # 2. 在中心控制面服务器启动 Server（deployments/docker-compose.server.yml）
  make docker-server-up

  # 3. 在各地海外节点（RU / SEA / EU）编辑 deployments/.env 中的 SERVER_URL / AGENT_TOKEN / AGENT_COUNTRY 后启动 Agent：
  make docker-agent-up
  ```
- **本地单机演示（1 Server + 3 模拟 Agent，`deployments/docker-compose.yml`）**：
  ```bash
  git clone https://github.com/ChengJiuSu/vantaprobe.git
  cd vantaprobe
  make docker-up

  # 国内网络环境（指定镜像源与 GOPROXY，使用 sudo docker-compose）：
  make docker-up \
    DOCKER_COMPOSE="sudo docker-compose" \
    GO_IMAGE=docker.m.daocloud.io/library/golang:1.26-alpine \
    ALPINE_IMAGE=docker.m.daocloud.io/library/alpine:3.21 \
    GOPROXY=https://goproxy.cn,direct
  ```

> 若本机不想使用 Docker，也可以在源码编译后执行 `make dev-cluster` 一键启动本地 Server + RU/SEA/EU 三地模拟 Agent（默认 `Admin Token` 为 `dev-admin`）。

浏览器打开 **http://127.0.0.1:8080**，在右上角 `Admin Token` 输入框填入 `dev-admin-token`（`make dev-cluster` 为 `dev-admin`）即可查看控制台。

### 方式二：源码编译单二进制（纯 Go，无需 CGO 或 Node.js）

前置条件：**Go 1.24+**。

```bash
git clone https://github.com/ChengJiuSu/vantaprobe.git
cd vantaprobe

# 编译当前平台零 CGO 二进制 -> bin/vantaprobe
make build
# 或：CGO_ENABLED=0 go build -o bin/vantaprobe ./cmd/vantaprobe
```

无需启动 Server，可直接体验单机探测与一键诊断：

```bash
# DNS 本地解析 vs DoH 污染对比
./bin/vantaprobe probe dns login.example.com --control-doh https://cloudflare-dns.com/dns-query

# TLS 同 IP 对照 SNI 检测俄区 TSPU DPI RST
./bin/vantaprobe probe tls login.example.com --control-sni example.com

# HTTP 全阶段耗时分解 + ~16KB 截断检测
./bin/vantaprobe probe http https://login.example.com/health --check-stall

# 运行诊断模板并导出中文结果 + 单文件离线 HTML 报告
./bin/vantaprobe diag --profile configs/profiles/game-login-global.yaml --lang zh --html report.html
```

---

## 完整配置与部署指南

### 第一步：选择认证方式（内网免登 / 内置登录页 / 反代 SSO 透传）

VantaProbe 通过 `server.yaml` 中的 `auth:` 支持多种现代认证方式（同时保持脚本/CI 使用 `Authorization: Bearer <admin_token>` 100% 兼容）：

1. **内网免登模式（推荐纯内网自用）**：`admin_token` 与 `auth.password` 均留空（或设 `auth.mode: "none"`），打开 Web 控制台直接进热力图，无任何登录框与报错。
2. **内置登录页 + `HttpOnly` 签名 Cookie（推荐开源对外自托管）**：配置 `auth.password`（支持明文或 `$2a$` bcrypt 哈希）与 `auth.username`（默认 `admin`），前端自动呈现居中登录卡片，登录成功签发 7 天 `HttpOnly; SameSite=Lax` Cookie（内置防爆破限流）。
3. **反向代理 SSO 透传（Nginx / Caddy / Authelia / OAuth2-Proxy / 飞书网关 / Cloudflare Access）**：设置 `auth.mode: "proxy"`、`auth.proxy_header: "X-Forwarded-User"`，并将反代网段加入 `trusted_proxies`（来自非信任 IP 的伪造请求头一律 401 拒绝）。
4. **混合模式**：同时配置 `auth.proxy_header` 与 `auth.password`/`admin_token`（`auth.mode: "auto"`），经可信 SSO 网关直接透传登录，直连访问回退到内置登录页或 API Bearer Token。

生成高强度随机 Token（用于 `agent_token` 或可选的 API `admin_token`）：

```bash
AGENT_TOKEN=$(openssl rand -hex 32)
ADMIN_TOKEN=$(openssl rand -hex 32)
```

### 第二步：配置并启动控制面（`vantaprobe server`）

复制 [configs/server.example.yaml](./configs/server.example.yaml) 为 `server.yaml` 并按需修改：

```yaml
listen_addr: ":8080"

# 存储驱动：sqlite（默认）、postgres、sqlite+clickhouse、postgres+clickhouse
storage_driver: "sqlite"
storage_dsn: "/var/lib/vantaprobe/vantaprobe.db"
clickhouse_url: "" # 仅 *+clickhouse 混合模式需要

# 认证凭证（命令行 --agent-token / --admin-token 会覆盖此处配置）
agent_token: "填入你生成的agent_token"
admin_token: "填入你生成的admin_token"

# 可选：离线 MaxMind GeoLite2 MMDB 路径（用于玩家 GeoIP/ASN 归属与 MTR 逐跳标注）
geoip_asn_path: "/etc/vantaprobe/GeoLite2-ASN.mmdb"
geoip_city_path: "/etc/vantaprobe/GeoLite2-City.mmdb"

# 隐私、生命周期、远程配置与安全
anonymize_client_ip: true       # 默认匿名化玩家 IP（IPv4 /24、IPv6 /48）
baseline_window: "30m"          # 玩家报告与 PoP 基线 Diff 的回溯窗口
retention_days: 30              # 自动定时清理超过 N 天的 probe_runs 与 diag_reports
profiles_dir: "configs/profiles" # 对外托管诊断模板（GET /api/v1/profiles/{name}）
trusted_proxies:                # 允许传递 X-Forwarded-For / X-Real-IP 的反代 CIDR（填 ["none"] 禁用）
  - "127.0.0.1/8"
  - "::1/128"
metrics_max_asn_labels: 200     # 限制 Prometheus ASN 标签基数上限（超出归入 "OTHER"）

# 告警配置（同时支持玩家 ASN 聚合告警 + PoP 主动拨测失败/恢复告警）
alert:
  enabled: true
  window: "10m"                 # 玩家报告聚合窗口
  threshold: 3                  # 同 (Country, ASN, Verdict) 触发阈值
  probe_failure_threshold: 3    # PoP 定时拨测连续失败 N 次主动告警
  notify_recovery: true         # PoP 恢复正常后自动发送 [VantaProbe Resolved]
  cooldown: "15m"
  webhooks:
    - name: "ops-lark"
      type: "lark"              # 支持：lark（飞书）、slack、generic
      url: "https://open.feishu.cn/open-apis/bot/v2/hook/your-hook-id"
    - name: "ops-slack"
      type: "slack"
      url: "https://hooks.slack.com/services/T000/B000/XXX"

# 周期性定时拨测任务（按 selector 匹配在线 PoP Agent）
scheduled_tasks:
  - name: "ru-login-tls-dpi"
    interval: "60s"
    selector:
      region: "RU"
    request:
      protocol: "tls"
      target: "login.example.com"
      port: 443
      tls:
        control_sni: "example.com"

  - name: "eu-login-http"
    interval: "60s"
    selector:
      region: "EU"
    request:
      protocol: "http"
      target: "https://login.example.com/health"
```

启动 Server：

```bash
./bin/vantaprobe server --config server.yaml
```

> **反向代理（Nginx / Caddy）部署提示**：如果前方有 HTTPS 反代，请确保 `/api/v1/agent/ws` 正确透传 WebSocket 升级头（`Upgrade` / `Connection`），并把反代服务器所在网段加入 `server.yaml` 的 `trusted_proxies`。

### 第三步：部署全球分布式 PoP 探针（`vantaprobe agent`）

在目标地区的云主机或本地 ISP 机器上放同一个二进制，**仅需出向访问 Server（无需公网 IP 或开放入向端口）**：

```bash
# 俄罗斯探针（Rostelecom）
./vantaprobe agent \
  --server https://probe.yourdomain.com \
  --token "$AGENT_TOKEN" \
  --id pop-ru-mow-1 \
  --region RU \
  --country RU \
  --asn 12389 \
  --isp "Rostelecom"

# 东南亚探针（新加坡）
./vantaprobe agent \
  --server https://probe.yourdomain.com \
  --token "$AGENT_TOKEN" \
  --id pop-sea-sg-1 \
  --tags region=SEA,country=SG,asn=7473,isp=Singtel

# 欧洲探针（德国 DTAG）
./vantaprobe agent \
  --server https://probe.yourdomain.com \
  --token "$AGENT_TOKEN" \
  --id pop-eu-fra-1 \
  --tags region=EU,country=DE,asn=3320,isp=DTAG
```

| Agent 参数 | 说明 |
| :--- | :--- |
| `--server` | 控制面地址（支持 `http://`、`https://`、`ws://`、`wss://`，自动拼接 `/api/v1/agent/ws`） |
| `--token` | 必须与 Server 的 `agent_token` 一致 |
| `--id` | 节点全局唯一 ID（默认使用主机名 + 随机后缀） |
| `--region` | 大区标签（如 `RU`、`SEA`、`EU`），用于定时任务与手动下发匹配 |
| `--country` | 2 位 ISO 国家码（如 `RU`、`DE`、`SG`、`ID`），**决定世界地理热力图定位** |
| `--asn` / `--isp` | 运营商 ASN 与名称，用于热力矩阵分组和同 ASN 基线 Diff |
| `--tags` | 简写键值对（如 `region=RU,country=RU,asn=12389,isp=Rostelecom`） |
| `--concurrency` | 单节点最大并发探测数（默认 `8`） |
| `--geoip-asn` / `--geoip-city` | 可选：本地 MaxMind MMDB 路径，为 MTR 逐跳附加 ASN/国家信息 |

<details>
<summary>Linux systemd 托管 Agent 配置示例</summary>

```ini
# /etc/systemd/system/vantaprobe-agent.service
[Unit]
Description=VantaProbe Distributed PoP Agent
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=/usr/local/bin/vantaprobe agent \
  --server https://probe.yourdomain.com \
  --token YOUR_AGENT_TOKEN \
  --id pop-eu-fra-1 \
  --region EU --country DE --asn 3320 --isp DTAG
Restart=always
RestartSec=5s
AmbientCapabilities=CAP_NET_RAW

[Install]
WantedBy=multi-user.target
```

> `CAP_NET_RAW` 为可选项；无特权时 MTR 会自动降级为 `tcp-fallback`，不会报错退出。

</details>

### 第四步：编写与下发诊断模板（`vantaprobe diag`）

将业务诊断 YAML 放入 Server 配置的 `profiles_dir` 目录（参考 [configs/profiles/](./configs/profiles/)）：

```yaml
schema_version: v1
name: ru-game-login
description: 俄区登录网关与热更 CDN 诊断套件
region: RU
timeout: 5s

dns:
  control_doh_url: https://cloudflare-dns.com/dns-query

targets:
  - name: login-api
    host: login.yourgame.com
    port: 443
    url: https://login.yourgame.com/health
    control_sni: example.com
    check_dual_stack: true
    check_16kb_stall: true
    check_mtr: true

  - name: battle-udp
    host: gw-eu.yourgame.com
    check_udp: true
    udp_port: 9000
    check_pmtu: true
```

玩家或客服执行（自动从 Server 拉取最新 Profile，无需分发本地 YAML）：

```bash
./vantaprobe diag \
  --server https://probe.yourdomain.com \
  --profile ru-game-login \
  --lang zh \
  --html diag-report.html \
  --upload https://probe.yourdomain.com
```

上传成功后 CLI 会直接打印：
- 自动基线定界结论（`SINGLE_USER_LOCAL` / `ISP_REGIONAL_OUTAGE` / `ORIGIN_OR_CDN_OUTAGE`）
- **免密只读分享链接**（`https://probe.yourdomain.com/s/<token>`），可直接发给客服/研发排障。

### 第五步：生产级存储后端与 Prometheus 监控

```bash
# 单机零运维（默认）：SQLite（自动 WAL 读写分离）
./bin/vantaprobe server --storage-driver sqlite --dsn /var/lib/vantaprobe/vantaprobe.db

# 大规模生产：PostgreSQL（元数据/诊断单） + ClickHouse（海量时序探测）
./bin/vantaprobe server \
  --storage-driver postgres+clickhouse \
  --dsn "postgres://user:pass@pg-host:5432/vantaprobe?sslmode=require" \
  --clickhouse-url "http://ch-host:8123"
```

Prometheus 采集配置（`GET /metrics`）：

```yaml
scrape_configs:
  - job_name: vantaprobe
    static_configs:
      - targets: ["probe.yourdomain.com:8080"]
```

---

## HTTP API 速查表

| 接口 | 鉴权要求 | 说明 |
| :--- | :--- | :--- |
| `GET /` | 公开（数据请求带 Token） | 内置零外链 Web 控制台（三维热力图、定向下发、报告详情） |
| `GET /healthz` | 公开 | 存活检查与在线 Agent 数 |
| `GET /metrics` | 公开 | Prometheus 指标导出（`vantaprobe_*`） |
| `GET /api/v1/profiles` | 公开 | 列出服务端托管的远程诊断 Profile 元信息 |
| `GET /api/v1/profiles/{name}` | 公开 | 拉取指定诊断 Profile（默认 JSON，`?format=yaml` 返回原文，支持 ETag/304） |
| `POST /api/v1/reports` | 公开 | 上传玩家诊断包，返回 `report_id`、`share_path`、基线 `scope` 与 `diff` |
| `GET /s/{token}` | 分享 Token | 面向客服/玩家的免密只读脱敏 HTML 报告视图 |
| `GET /api/v1/agent/ws` | `agent_token` | 分布式 PoP Agent 反向 WebSocket 接入端点 |
| `GET /api/v1/summary` | `admin_token` | 窗口内探测成功率 KPI 与 ASN 故障聚类摘要 |
| `GET /api/v1/analytics/heatmap` | `admin_token` | SQL 下推热力图数据（`layer=probes\|reports`、`window=1h\|6h\|24h\|7d` 及多维过滤） |
| `GET /api/v1/agents` | `admin_token` | 查询已注册 PoP Agent 列表与在线状态 |
| `POST /api/v1/tasks/dispatch` | `admin_token` | 按 `selector` 标签向在线 PoP 下发实时探测 |
| `GET /api/v1/probes` | `admin_token` | 按目标/协议/区域/ASN 检索历史拨测记录 |
| `GET /api/v1/reports` | `admin_token` | 分页列出已上传诊断单 |
| `GET /api/v1/reports/{id}` | `admin_token` | 获取完整诊断单与基线 Diff 详情 |
| `GET /api/v1/reports/{id}/mtr-diff` | `admin_token` | 获取玩家 MTR 与健康 PoP MTR 的逐跳并排对比 |

---

## 开发、测试与多平台构建

所有单元、存储、告警、Web 安全与分布式联调测试均在本地进程内通过故障模拟器（`test/sim`）完成，**无需访问公网、无需 `root` 权限**：

```bash
# 运行完整本地 CI（包边界检查 + go vet + 竞态检测单测 + 零 CGO 编译）
make ci

# 一键交叉编译 Linux / Windows / macOS 四平台单二进制 -> dist/
make build-all

# 查看所有 Makefile 目标
make help
```

欢迎社区贡献！开发规范与包边界约束（`pkg/` 禁止导入 `internal/`）请参阅 [CONTRIBUTING.md](./CONTRIBUTING.md)。

---

## 开源协议

本项目采用 [Apache License 2.0](./LICENSE) 开源协议。
