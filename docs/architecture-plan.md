# VantaProbe — 面向全球游戏运维的开源网络检测与故障归因平台方案

> **项目定位**：基于 Go 开发的轻量级、单二进制、双向协同（云端分布式探针 + 玩家侧一键诊断）的全球网络检测与自动归因平台，重点解决面向 **俄罗斯（RU）、东南亚（SEA）、欧洲（EU）** 等复杂网络环境下“个别/小批量用户登录失败、连接超时、弱网掉线”的定位难题。

---

## 1. 背景与核心痛点

在面向全球用户的游戏运维场景中，服务端监控（APM / Prometheus / 网关错误率）往往显示全局可用性 99.9%+，但客服与社区仍持续反馈**个别或小批量玩家登录失败、更新卡死、进服超时**。这类问题通常具备以下特征：

1. **高度局域化（ASN / ISP / 地区强相关）**：仅发生在特定运营商、特定城市或特定晚高峰时段，云端通用拨测极易漏报。
2. **故障位于“最后一公里”或跨境中间链路**：
   - **俄罗斯（RU）**：TSPU/DPI 对特定 SNI 注入 TCP RST 或连接建立后限速/断流（如 16KB 截断）、CDN/云厂商 IP 段封锁、UDP/QUIC 协议限流或丢包、本地 ISP DNS 污染/劫持。
   - **东南亚（SEA，如印尼/越南/菲律宾/泰国）**：海缆抖动或绕路（如雅加达访问新加坡绕道香港或美西）、运营商互联质量差、激进 CGNAT 导致 UDP 会话过早回收、透明代理/DNS 劫持、移动网络 IPv6-only + NAT64/DNS64 兼容问题。
   - **欧洲（EU，如德国/法国/英国/波兰）**：晚高峰 ISP Peering 拥塞（典型如 DTAG 互联丢包）、DS-Lite 宽带导致的 Path MTU 黑洞（小包通、大证书或登录包卡死）、Anycast BGP 调度漂移、Happy Eyeballs 双栈回退异常。
3. **取证门槛高**：让海外普通玩家手动跑 `mtr`、`dig`、`curl -v`、`openssl s_client` 并截图发给客服几乎不可能。

**VantaProbe 的差异化价值**：
不是再造一个普通的 `blackbox_exporter`，而是把 **“多协议深度探测引擎” + “玩家侧一键自检/匿名上报” + “全球 PoP 分布式基线拨测” + “面向游戏运维的自动根因分类器”** 融合进一个易于部署和二次开发的 Go 开源项目。

---

## 2. 系统总体架构

### 2.1 架构拓扑

```mermaid
flowchart TB
    subgraph PlayerSide["玩家侧 / 现场取证 (Edge Diagnostics)"]
        CLI["vantaprobe diag (单文件 CLI / 游戏启动器集成)"]
    end

    subgraph GlobalPoPs["全球分布式探针节点 (RU / SEA / EU / Cloud & ISP PoPs)"]
        A1["Agent - RU (Moscow/SPB)"]
        A2["Agent - SEA (SG/ID/VN/TH)"]
        A3["Agent - EU (DE/NL/PL/UK)"]
    end

    subgraph ControlPlane["VantaProbe Server (控制面 & 分析面)"]
        API["HTTP/REST API & Web UI (go:embed)"]
        Hub["Agent Hub (gRPC / WebSocket + mTLS 反向建连)"]
        Sched["Task Scheduler (定时拨测 + 临时定向排查)"]
        Diag["Root-Cause Engine (自动故障归因 & 基线对比)"]
        Geo["GeoIP / ASN / ISP 离线库 (MaxMind MMDB)"]
        Alert["Alerting & Exporter (Prometheus / Webhook / Lark / Slack)"]
    end

    subgraph Storage["可插拔存储层"]
        SQLite["SQLite (零依赖单机模式 / MVP)"]
        ProdDB["PostgreSQL (元数据/诊断单) + ClickHouse (海量时序探测)"]
    end

    CLI -->|"1. 拉取诊断配置 / 2. 上传诊断包(JSON)"| API
    A1 & A2 & A3 <-->|"长连接心跳 / 下发任务 / 上报结果"| Hub
    Sched --> Hub
    API --> Diag
    Hub --> Diag
    Diag --> Geo
    Diag --> Storage
    Diag --> Alert
```

### 2.2 核心设计原则

1. **单二进制多角色**：类似 `tailscale` / `caddy`，主程序 `vantaprobe` 通过子命令切换角色：
   - `vantaprobe probe`：单次快速探测（替代 `dig + curl + mtr + openssl`）
   - `vantaprobe diag`：面向玩家/运维的一键全链路诊断套件（生成本地报告或上报服务端返回短链接/Report ID）
   - `vantaprobe agent`：常驻分布式探针节点（仅需出向连接控制面，免 NAT 穿透、免开放入向端口）
   - `vantaprobe server`：控制面、调度器、数据汇聚、归因引擎与内置 Web UI
2. **核心引擎可嵌入（Library-First）**：`pkg/probe` 与 `pkg/diagnose` 保持零重依赖、纯 Go 接口设计，既供 CLI/Agent 使用，也可被其他 Go 服务或游戏启动器（via CGO / gomobile）直接集成。
3. **渐进式部署复杂度**：
   - 个人/中小团队：`./vantaprobe server`（内置 SQLite + `go:embed` 前端，1 分钟跑起来）。
   - 生产大规模部署：切换 `--storage-driver=postgres+clickhouse`，支持数百个全球探针并发拨测。
4. **权限友好与安全合规**：
   - 无 `root`/`CAP_NET_RAW` 权限时，ICMP/Traceroute 自动降级为非特权 UDP/TCP 模式（不直接报错退出）。
   - 玩家上报数据默认脱敏（不采集游戏 Token/Cookie/敏感 Payload，IP 可按配置做网段匿名化）。

---

## 3. 核心功能模块设计

### 3.1 多层协议探测引擎 (`pkg/probe`)

每个探测模块实现统一 `Prober` 接口，输出严格结构化的耗时分解、错误码与原始证据：

| 层次 | 探针模块 | 核心检测能力 | 解决的典型游戏运维问题 |
| :--- | :--- | :--- | :--- |
| **L3 / 路径** | `dns` | 系统默认 DNS vs 指定上游（8.8.8.8 / 1.1.1.1）vs DoH/DoT 对比；EDNS0-Client-Subnet；IPv4(A)/IPv6(AAAA) 分离解析 | DNS 劫持/污染、运营商返回错误 CDN 边缘节点、AAAA 记录污染 |
| **L3 / 路由** | `mtr` / `trace` | ICMP/UDP/TCP 混合路由追踪（Paris 风格防 ECMP 漂移）+ 每一跳 GeoIP/ASN/ISP 标注 + 逐跳丢包与 RTT 分位 | 东南亚绕美/绕港、欧洲 DTAG Peering 丢包定位、跨境边界跳异常 |
| **L3 / 传输特性** | `pmtu` | 基于 DF(Don't Fragment) 标志二分探测路径最大 MTU（1500 -> 1452 -> 1400 -> 1280） | 欧洲 DS-Lite / 隧道宽带 MTU 黑洞（握手通、大包卡死） |
| **L4 / 传输** | `tcp` | IPv4/IPv6 双栈分别建连（禁用静默回退）、SYN-ACK RTT、RST 捕获、半开/超时区分 | IP 被封、IPv6 黑洞导致 Happy Eyeballs 卡顿、高 RTT |
| **L4 / 游戏通信** | `udp` | UDP Echo / 自定义游戏登录探测包（可配置 Hex/魔数模板）、连续发包丢包率/乱序率/抖动（Jitter）、STUN 反射检测 NAT 类型 | 俄区/东南亚 UDP 阻断限流、游戏战斗服丢包抖动、CGNAT 映射异常 |
| **L4.5 / 加密与 DPI** | `tls` | 完整 TLS 握手分解、证书链与指纹校验；**DPI/SNI 对照探针**（同 IP 发送目标 SNI vs 对照 SNI、检测 ClientHello 后秒级 RST/EOF 以及 16KB 截断/限速） | 俄罗斯 TSPU SNI 阻断、16KB 限速特征、企业/运营商 TLS MITM 劫持 |
| **L7 / 应用** | `http` | 支持 HTTP/1.1、HTTP/2、HTTP/3(QUIC)；全阶段耗时（DNS/TCP/TLS/TTFB/Body）、响应头/WAF 特征（Cloudflare Ray/403/451）、指定 IP 绑定 Host 压测 | CDN 节点异常、WAF 误拦截、QUIC 不可达、静态资源/热更下载限速 |

### 3.2 自动根因归因引擎 (`pkg/diagnose`)

将分散的探针指标组合为确定性的**诊断结论（Verdict）**与**置信度（Confidence）**，并给出可执行的运维建议：

| 归因类型 (`VerdictCode`) | 典型判定逻辑（多维证据交叉验证） | 典型高发区 |
| :--- | :--- | :--- |
| `DNS_POISONING_OR_HIJACK` | 本地 DNS 返回私网/黑洞 IP 或 NXDOMAIN，而 DoH/1.1.1.1 返回正常公网 IP；或返回 IP 证书不匹配 | RU / SEA (ID/VN) |
| `DNS_SUBOPTIMAL_CDN_ROUTING` | 本地 DNS 解析出的边缘 IP 与玩家同区基线相比 RTT 高出 >2x 且跨大洲 ASN | SEA / EU |
| `IP_BLOCKED_OR_BLACKHOLED` | DNS 正常，所有协议/端口 TCP SYN 超时，路由追踪在本地 ISP 出口或跨境跳彻底中断 | RU |
| `TLS_DPI_SNI_RST` | TCP 建连成功，发送目标 SNI 的 `ClientHello` 后立即收到 `RST`/EOF；同 IP 换对照 SNI 不触发 RST | RU |
| `TLS_DPI_THROTTLE_16KB` | TLS 握手成功，HTTP 响应前 ~16KB 正常接收，随后连接挂起/超时（吞吐骤降至 0） | RU |
| `TLS_CERT_MITM` | 证书链校验失败或颁发者/SPKI 指纹与服务端基线不一致 | SEA / 企业网 |
| `PATH_MTU_BLACKHOLE` | TCP 握手与小响应正常，发送 >1400B 载荷或大证书握手超时，PMTU 探测 < 1450 | EU (DS-Lite) / 移动网 |
| `IPV6_BROKEN_DUALSTACK` | IPv6(AAAA) TCP/HTTP 失败或超时，强制 IPv4(A) 完全正常 | EU / SEA 4G/5G |
| `UDP_BLOCKED_OR_THROTTLED` | 同目标 TCP 正常，UDP/QUIC 丢包率 >30% 或 100% 超时 | RU / SEA |
| `PEERING_CONGESTION_OR_DETOUR` | MTR 某中间 ASN 跳点及后续跳点同步出现持续丢包（>3%）或跨洲地理绕路 | SEA / EU (DTAG) |
| `L7_WAF_OR_GEO_BLOCK` | 链路与 TLS 正常，HTTP 返回 403/451/52x 或命中 WAF/GeoIP 拦截页特征 | 全球 |

### 3.3 玩家侧诊断与基线对比工作流

1. **运维预配置诊断模板（Diagnostic Profile）**：按游戏大区/发行区域定义待测目标清单（登录服域名、认证 API、热更 CDN、TCP/UDP 游戏网关、对照组连通性基准）。
2. **玩家一键执行**：运行 `vantaprobe diag --profile eu-login`（或由游戏启动器内置按钮触发），15~30 秒内完成全套并行探测。
3. **自动归因与上报**：
   - 本地先输出可读摘要与诊断码，玩家也可导出 `.json` 离线文件发给客服。
   - 若开启上报，客户端匿名上传至 `vantaprobe server`，获得短 ID（如 `VP-20261216-A9F2`）。
4. **服务端自动基线对比**：
   - 服务端根据报告中的 `Country + ASN`，自动拉取同一区域/同运营商（或同大区健康 PoP）近期拨测数据做 **Diff 对比**，直观高亮：
     - 是**单用户本地环境问题**（DNS/路由器/代理/杀软）？
     - 是**某运营商局部链路故障**（如 Rostelecom / Telkomsel / DTAG 异常，自动聚合同类报告触发告警）？
     - 还是**游戏服务端/CDN 边缘节点故障**？

---

## 4. 技术选型与项目目录结构

### 4.1 推荐技术栈（纯 Go 优先，极简依赖）

- **Go 版本**：Go 1.24+（当前环境 Go 1.26.5）
- **CLI 框架**：`github.com/spf13/cobra`
- **HTTP / API**：Go 标准库 `net/http`（1.22+ 增强路由）或 `chi`，保持轻量
- **Agent 控制通道**：gRPC (`google.golang.org/grpc`) 或 WebSocket (`github.com/coder/websocket`)，支持双向流、断线重连、mTLS 鉴权
- **网络底层库**：
  - 标准库 `net`, `crypto/tls`, `net/http/httptrace`
  - `github.com/miekg/dns`（精细 DNS / DoH / DoT / EDNS0 控制）
  - `github.com/quic-go/quic-go`（HTTP/3 & QUIC 探测）
  - `golang.org/x/net/icmp`, `golang.org/x/net/ipv4`, `golang.org/x/net/ipv6`（ICMP / TTL / DF 标志 / Traceroute）
- **GeoIP / ASN**：`github.com/oschwald/maxminddb-golang`（零外部网络依赖，加载 GeoLite2-City & GeoLite2-ASN）
- **存储层**：
  - 默认内置：`modernc.org/sqlite`（纯 Go，无需 CGO，跨平台交叉编译极其丝滑）
  - 大规模可选：`pgx` (PostgreSQL) + `clickhouse-go/v2` (ClickHouse)
- **可观测性**：`log/slog`（标准库结构化日志）+ `prometheus/client_golang`
- **Web 前端（后期）**：Vue 3 / React + Tailwind + ECharts（地理/ASN 拓扑与探测瀑布图），构建产物通过 `go:embed` 打进服务端单二进制

### 4.2 标准代码目录结构

```text
vantaprobe/
├── AGENTS.md                        # 项目开发约定与 Skill 路由指引
├── .agents/
│   └── skills/                      # 项目专属 Agent Skills
│       ├── vantaprobe-probe-dev/
│       ├── vantaprobe-region-diagnose/
│       ├── vantaprobe-arch-module/
│       └── vantaprobe-net-sim/
├── cmd/
│   └── vantaprobe/                  # 统一入口 (probe / diag / agent / server)
├── pkg/                             # 可对外复用的公共 Go 库
│   ├── probe/                       # 探测引擎核心接口与各协议实现
│   │   ├── dns/
│   │   ├── tcp/
│   │   ├── tls/                     # 含 SNI/DPI 对照探测
│   │   ├── http/                    # 含 H1/H2/H3 阶段拆解
│   │   ├── udp/                     # 含游戏自定义载荷与抖动测量
│   │   ├── mtr/                     # 路由追踪 + ASN 聚合
│   │   └── pmtu/                    # 路径 MTU 二分探测
│   ├── diagnose/                    # 根因归因规则引擎与报告模型
│   └── model/                       # 公共 Schema (Task, ProbeResult, DiagReport)
├── internal/                        # 内部实现（不对外暴露）
│   ├── server/                      # 控制面 API、Agent Hub、调度器、基线对比
│   ├── agent/                       # 分布式探针客户端与任务执行器
│   ├── storage/                     # Storage 接口 + sqlite / clickhouse 实现
│   ├── geoip/                       # MMDB 加载与 IP->ASN/ISP/Geo 查询
│   ├── alert/                       # 聚合告警与 Webhook (Lark/Slack/PagerDuty)
│   └── config/                      # YAML 配置加载与校验
├── api/
│   └── proto/                       # Agent <-> Server gRPC 协议定义
├── web/                             # 轻量 Web UI 源码与静态打包目录
├── deployments/                     # Dockerfile, docker-compose, systemd, Helm
├── docs/                            # 架构方案、协议设计、运维排障手册
└── test/                            # 集成测试与本地故障模拟测试套件
```

---

## 5. 分阶段实施路线图（Roadmap）

为了快速拿到可用成果、同时沉淀高质量开源架构，建议分为 **4 个里程碑**：

### Phase 1：MVP — 探测内核 + 本地一键诊断 CLI（第 1~3 周）
- **目标**：先做出一个运维和玩家立即可用的单文件诊断神器。
- **核心交付**：
  1. 初始化 Go Module、`cmd/vantaprobe` CLI 框架与统一结果模型 (`pkg/model`)。
  2. 实现首批核心探针：`dns`（系统 vs DoH 对比）、`tcp`（IPv4/IPv6 独立测试）、`tls`（证书校验 + SNI/DPI RST 对照检测）、`http`（全阶段耗时分解）。
  3. 实现规则归因引擎 v1 (`pkg/diagnose`)，覆盖 DNS 污染、TCP 阻断、TLS SNI DPI 阻断、IPv6 双栈故障、HTTP 403/451。
  4. `vantaprobe diag --profile <file.yaml>` 支持终端彩色表格输出 + 导出结构化 JSON 诊断包。
  5. 配套本地故障模拟器测试套件（无需真实坏网即可完整回归测试）。

### Phase 2：深度网络诊断扩展（第 4~6 周）
- **目标**：补齐游戏运维最关键的 UDP、路由追踪与 MTU 黑洞检测能力。
- **核心交付**：
  1. `mtr` 路由追踪探针（ICMP/UDP/TCP 自动降级）+ 离线 MaxMind GeoIP/ASN 逐跳标注。
  2. `udp` 探测（支持自定义游戏握手包、丢包/抖动/乱序统计）与 `http3/quic` 探测。
  3. `pmtu` 路径 MTU 二分探测与 TLS 16KB 限速/截断检测器。
  4. 完善 RU / SEA / EU 专项归因规则与修复建议映射。

### Phase 3：分布式控制面 & 全球探针网络（第 7~10 周）
- **目标**：从“单机诊断工具”升级为“全球网络检测平台”。
- **核心交付**：
  1. `vantaprobe server` 控制面 + SQLite 默认存储 + mTLS Agent Hub。
  2. `vantaprobe agent` 轻量探针节点（支持标签 `region=ru,asn=12389,isp=rostelecom`、按标签定向下发临时探测任务）。
  3. 玩家诊断包上报 API + **同区域/同 ASN 基线自动 Diff 对比** + 相同 ASN 短时异常自动聚合告警（支持飞书/Slack Webhook 与 Prometheus `/metrics`）。
  4. Docker / Docker Compose 一键部署编排。

### Phase 4：可视化平台与开源生态打磨（第 11~14 周）
- **目标**：达到对外正式开源发布的成熟度。
- **核心交付**：
  1. 内置轻量 Web UI（全球探针地图、ASN 故障聚合看板、诊断单时间轴瀑布图、MTR 路径对比视图）。
  2. ClickHouse + PostgreSQL 生产存储适配器。
  3. 面向游戏启动器的无侵入集成示例（C-shared / CLI 静默调用）与多语言诊断文案（中/英/俄）。
  4. 完善的开源文档（README、中英文档、Contribution Guide、GitHub Actions CI/Release、Goreleaser 跨平台多架构发布）。

---

## 6. 开源项目设计亮点与工程规范建议

为了让项目具备高辨识度和开源社区吸引力：
1. **开箱即用的真实场景 Profile 示例**：仓库内置 `configs/profiles/` 示例模板（如 `game-login-global.yaml`、`ru-dpi-check.yaml`、`sea-routing-check.yaml`）。
2. **确定性测试（Zero-Flake CI）**：所有探针与归因规则都必须能在无外网环境下，通过本地 Mock/故障注入服务端 100% 覆盖测试并通过 `go test -race ./...`。
3. **跨平台无 CGO 交叉编译**：支持 Linux (amd64/arm64)、Windows (玩家端极其重要！)、macOS 一键 `GOOS=... GOARCH=... go build`。
4. **配套 Agent Skills**：项目内置 `.agents/skills/`，后续开发探针、扩充地区故障签名、搭建模块和做故障模拟时可直接复用标准工作流。
