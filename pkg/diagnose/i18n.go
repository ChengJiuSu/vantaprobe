package diagnose

import (
	"fmt"
	"strings"

	"github.com/ChengJiuSu/vantaprobe/pkg/model"
)

// Lang represents a supported diagnostic report localization language.
type Lang string

const (
	LangEN Lang = "en"
	LangZH Lang = "zh"
	LangRU Lang = "ru"
)

type localizedCopy struct {
	SummaryTemplate string
	Recommendations []string
}

var translations = map[Lang]map[model.VerdictCode]localizedCopy{
	LangZH: {
		model.VerdictHealthy: {
			SummaryTemplate: "目标 %s 全链路探测正常，未发现网络异常",
		},
		model.VerdictDNSPoisoningOrHijack: {
			SummaryTemplate: "检测到 %s 存在 DNS 污染或运营商劫持",
			Recommendations: []string{
				"在游戏客户端/启动器内启用 HTTP-DNS 或 DoH 兜底解析",
				"核查该域名及其 CNAME 链是否命中地区运营商屏蔽名单（如 RU RKN / SEA Kominfo）",
				"测试切换至独立干净的登录域名",
			},
		},
		model.VerdictDNSResolutionFailed: {
			SummaryTemplate: "域名 %s DNS 解析失败",
			Recommendations: []string{
				"检查权威 DNS 记录及本地 DNS 服务器可达性",
				"建议玩家尝试切换公共 DNS（1.1.1.1 / 8.8.8.8）或开启客户端 DoH",
			},
		},
		model.VerdictIPv6BrokenDualStack: {
			SummaryTemplate: "到 %s 的 IPv6 链路异常但 IPv4 正常（存在 Happy Eyeballs 卡顿风险）",
			Recommendations: []string{
				"检查游戏边缘负载均衡的 IPv6 路由与防火墙策略",
				"客户端实现 RFC 8305 快速回退 IPv4，或临时下线异常 AAAA 记录",
			},
		},
		model.VerdictIPBlockedOrBlackholed: {
			SummaryTemplate: "到 %s 的 TCP 建连疑似被 IP 封锁或路由黑洞",
			Recommendations: []string{
				"排查解析出的云厂商/CDN IP 段是否在特定运营商被封禁（如俄区常见共享 Cloudflare/AWS/Hetzner 网段）",
				"通过 Geo-DNS 将受影响地区调度至独立可达入口 IP",
			},
		},
		model.VerdictTLSDPISNIRST: {
			SummaryTemplate: "检测到 %s 遭遇 TLS DPI / SNI 阻断（TCP 通但握手被 RST/断连）",
			Recommendations: []string{
				"将登录/热更域名迁出被标记的共享 CDN SNI 或受限云 IP 池",
				"为受影响运营商/ASN 群体部署区域专属域名与接入入口（RU TSPU 常见）",
			},
		},
		model.VerdictTLSDPIThrottle16KB: {
			SummaryTemplate: "检测到 %s 在约 16KB 处断流挂起（典型 DPI 16KB 限速特征）",
			Recommendations: []string{
				"确认目标 IP 是否属于俄区 TSPU 16KB 限速的高发云/CDN ASN",
				"将受影响地区的登录及热更下载流量切换至未限速的区域 PoP 或直连 CDN",
			},
		},
		model.VerdictTLSCertMITMOrInvalid: {
			SummaryTemplate: "检测到 %s TLS 证书校验失败或存在中间人劫持（MITM）",
			Recommendations: []string{
				"检查观测到的证书颁发者（Issuer），排查运营商拦截页代理、企业代理或本地杀软 TLS 扫描",
				"核验源站与 CDN 证书有效期及完整中间证书链",
			},
		},
		model.VerdictPathMTUBlackhole: {
			SummaryTemplate: "检测到到 %s 的路径 MTU 偏低或存在 MTU 黑洞（小包通、大包卡死）",
			Recommendations: []string{
				"在游戏边缘负载均衡上配置 TCP MSS Clamping（1360~1400 字节，常见于欧洲 DS-Lite / PPPoE 宽带）",
				"精简 TLS 证书链体积并确认边缘防火墙未丢弃 ICMP 分片需要报文",
			},
		},
		model.VerdictUDPBlockedOrThrottled: {
			SummaryTemplate: "检测到到 %s 的 UDP 流量被阻断、高丢包或严重抖动",
			Recommendations: []string{
				"为受影响地区（RU 运营商 / SEA 移动 CGNAT）提供 TCP 回退通道或备用 UDP 网关端口",
				"缩短客户端 UDP NAT 心跳保活周期（15~20 秒）并支持源端口变化会话迁移",
			},
		},
		model.VerdictQUICBlockedOrFailed: {
			SummaryTemplate: "到 %s 的 QUIC / HTTP3 连接失败",
			Recommendations: []string{
				"对受影响地区/ASN 关闭 HTTP/3（强制 HTTP/2 over TCP）以规避 QUIC 回退卡顿",
				"检查 UDP/443 入口防火墙规则与 Alt-Svc 响应头配置",
			},
		},
		model.VerdictPeeringCongestionDetour: {
			SummaryTemplate: "检测到到 %s 的中间互联链路拥塞或跨洲路由绕行",
			Recommendations: []string{
				"结合晚高峰时段核查起丢跳 ASN 互联质量（如欧洲 DTAG 晚高峰或东南亚海缆抖动）",
				"通过直连 Peering CDN、全球加速或备用跨境专线优化该 ASN 调度",
			},
		},
		model.VerdictL7WAFOrGeoBlock: {
			SummaryTemplate: "检测到 %s 触发应用层 WAF 或地区访问限制（HTTP 403/451）",
			Recommendations: []string{
				"排查 CDN WAF 规则、Bot 防护策略及玩家所属 ASN/国家的地理封禁配置",
				"使用报告中的 CF-Ray / 边缘请求 ID 在 CDN 安全日志中定位具体命中规则",
			},
		},
		model.VerdictL7OriginError: {
			SummaryTemplate: "目标 %s 返回服务端/源站错误（HTTP 5xx 或 TTFB 超时）",
			Recommendations: []string{
				"排查游戏登录网关服务健康状态、上游超时配置及 CDN 回源链路",
			},
		},
		model.VerdictClockSkewTLSRisk: {
			SummaryTemplate: "客户端系统时钟偏差过大（%s），可能导致 HTTPS/TLS 证书校验失败",
			Recommendations: []string{
				"开启操作系统自动同步网络时间（NTP）后重试",
			},
		},
		model.VerdictLDNSEgressMismatch: {
			SummaryTemplate: "检测到本地 DNS 出口与公网出口不匹配（%s），可能导致 CDN 调度跨区绕路",
			Recommendations: []string{
				"建议将本地 DNS 恢复为运营商默认 DNS 或支持 ECS 的本地低延迟 DNS",
			},
		},
		model.VerdictLocalProxyOrVPN: {
			SummaryTemplate: "检测到客户端存在本地代理或 VPN 虚拟网卡（%s），实际流量可能绕行非运营商直连路径",
			Recommendations: []string{
				"如遇地区误判或高延迟，建议临时关闭代理/VPN 后重新检测对比",
			},
		},
		model.VerdictHostsHijack: {
			SummaryTemplate: "检测到本机 hosts 文件存在目标域名静态映射（%s），已绕过正常 DNS 解析",
			Recommendations: []string{
				"检查系统 hosts 文件，清理残留或失效的加速器/手动域名绑定条目",
			},
		},
		model.VerdictUnknownFailure: {
			SummaryTemplate: "访问 %s 出现未归类的网络异常",
			Recommendations: []string{
				"查看 JSON 诊断包中的原始探针明细，并与同地区/同 ASN 健康基线对比",
			},
		},
	},
	LangRU: {
		model.VerdictHealthy: {
			SummaryTemplate: "Все проверки для %s прошли успешно, сетевые аномалии не обнаружены",
		},
		model.VerdictDNSPoisoningOrHijack: {
			SummaryTemplate: "Обнаружена подмена DNS или перехват провайдером для %s",
			Recommendations: []string{
				"Включите резервный DoH / HTTP-DNS в игровом клиенте или лаунчере",
				"Проверьте домен и цепочку CNAME на наличие ограничений со стороны провайдеров",
				"Проверьте доступность через альтернативный чистый домен входа",
			},
		},
		model.VerdictDNSResolutionFailed: {
			SummaryTemplate: "Ошибка разрешения DNS для %s",
			Recommendations: []string{
				"Проверьте DNS-записи и доступность локального DNS-сервера",
				"Попробуйте переключиться на публичный DNS (1.1.1.1 / 8.8.8.8) или DoH",
			},
		},
		model.VerdictIPv6BrokenDualStack: {
			SummaryTemplate: "IPv6-маршрут к %s недоступен, тогда как IPv4 работает (риск задержек Happy Eyeballs)",
			Recommendations: []string{
				"Проверьте маршрутизацию IPv6 на пограничном балансировщике",
				"Настройте быстрый откат на IPv4 (RFC 8305) или временно отключите проблемную AAAA-запись",
			},
		},
		model.VerdictIPBlockedOrBlackholed: {
			SummaryTemplate: "TCP-подключение к %s заблокировано по IP или попадает в черную дыру",
			Recommendations: []string{
				"Проверьте, не заблокирована ли подсеть облака/CDN (например, Cloudflare/AWS/Hetzner) у региональных провайдеров",
				"Настройте Geo-DNS для направления регионального трафика на выделенные доступные IP-адреса",
			},
		},
		model.VerdictTLSDPISNIRST: {
			SummaryTemplate: "Обнаружена блокировка TLS DPI по SNI для %s (TCP работает, рукопожатие сбрасывается RST/EOF)",
			Recommendations: []string{
				"Перенесите домены входа и патчей с общих проблемных SNI/пулов CDN на выделенный региональный узел",
				"Настройте отдельный домен входа и точку доступа для затронутых ASN/провайдеров",
			},
		},
		model.VerdictTLSDPIThrottle16KB: {
			SummaryTemplate: "Обнаружено зависание потока для %s около 16 КБ (характерное ограничение DPI 16KB)",
			Recommendations: []string{
				"Проверьте принадлежность IP к диапазонам облаков/CDN с ограничением 16 КБ",
				"Перенаправьте трафик входа и загрузок через незатронутый региональный PoP или CDN",
			},
		},
		model.VerdictTLSCertMITMOrInvalid: {
			SummaryTemplate: "Ошибка проверки TLS-сертификата или перехват MITM для %s",
			Recommendations: []string{
				"Проверьте издателя сертификата (антивирус, корпоративный прокси или страница-заглушка провайдера)",
				"Проверьте срок действия и полную цепочку сертификатов на сервере",
			},
		},
		model.VerdictPathMTUBlackhole: {
			SummaryTemplate: "Обнаружено снижение Path MTU или MTU blackhole на маршруте к %s",
			Recommendations: []string{
				"Настройте TCP MSS Clamping (1360-1400 байт) на пограничных балансировщиках",
				"Убедитесь, что межсетевой экран не блокирует ICMP Fragmentation Needed / Packet Too Big",
			},
		},
		model.VerdictUDPBlockedOrThrottled: {
			SummaryTemplate: "UDP-трафик к %s заблокирован или наблюдаются высокие потери пакетов",
			Recommendations: []string{
				"Предоставьте резервный TCP-транспорт или альтернативный UDP-порт игрового шлюза",
				"Уменьшите интервал UDP keepalive (15-20 с) для устойчивости за CGNAT",
			},
		},
		model.VerdictQUICBlockedOrFailed: {
			SummaryTemplate: "Подключение по QUIC / HTTP3 к %s не удалось",
			Recommendations: []string{
				"Отключите HTTP/3 (используйте HTTP/2 по TCP) для затронутого региона во избежание задержек",
				"Проверьте доступность порта UDP/443 и заголовок Alt-Svc",
			},
		},
		model.VerdictPeeringCongestionDetour: {
			SummaryTemplate: "Обнаружена перегрузка пиринга или неоптимальный обходной маршрут до %s",
			Recommendations: []string{
				"Проверьте потери на границе ASN в часы пиковой нагрузки",
				"Переведите трафик проблемного ASN на альтернативный транзит или прямой пиринг",
			},
		},
		model.VerdictL7WAFOrGeoBlock: {
			SummaryTemplate: "Обнаружена блокировка WAF или гео-ограничение (HTTP 403/451) для %s",
			Recommendations: []string{
				"Проверьте правила CDN WAF и политику геоблокировки для ASN игрока",
				"Найдите точное правило в логах CDN по заголовку CF-Ray",
			},
		},
		model.VerdictL7OriginError: {
			SummaryTemplate: "Ошибка сервера или источника (HTTP 5xx / таймаут TTFB) для %s",
			Recommendations: []string{
				"Проверьте состояние шлюза авторизации и связь между CDN и origin-сервером",
			},
		},
		model.VerdictClockSkewTLSRisk: {
			SummaryTemplate: "Обнаружен сильный сдвиг системных часов (%s), возможны ошибки проверки TLS-сертификата",
			Recommendations: []string{
				"Включите автоматическую синхронизацию времени (NTP) в системе и повторите проверку",
			},
		},
		model.VerdictLDNSEgressMismatch: {
			SummaryTemplate: "Выходной DNS-резолвер не совпадает с внешней сетью игрока (%s), возможна неоптимальная маршрутизация CDN",
			Recommendations: []string{
				"Используйте DNS провайдера или локальный резолвер с поддержкой ECS",
			},
		},
		model.VerdictLocalProxyOrVPN: {
			SummaryTemplate: "На устройстве обнаружен локальный прокси или VPN-интерфейс (%s)",
			Recommendations: []string{
				"При геоблокировке или высокой задержке повторите проверку с отключенным VPN/прокси",
			},
		},
		model.VerdictHostsHijack: {
			SummaryTemplate: "Обнаружена статическая запись в файле hosts для целевого домена (%s)",
			Recommendations: []string{
				"Проверьте системный файл hosts и удалите устаревшие записи для игровых доменов",
			},
		},
		model.VerdictUnknownFailure: {
			SummaryTemplate: "Неизвестная сетевая ошибка при доступе к %s",
			Recommendations: []string{
				"Передайте JSON-отчет в службу поддержки для сравнения с базовой линией региона/ASN",
			},
		},
	},
}

// LocalizeReport translates verdict summaries and recommendations in report into lang ("en", "zh", "ru").
// Canonical VerdictCode identifiers remain stable English enums for machine processing.
func LocalizeReport(report *model.DiagReport, lang string) {
	if report == nil {
		return
	}
	l := Lang(strings.ToLower(strings.TrimSpace(lang)))
	dict, ok := translations[l]
	if !ok {
		return // Default "en" copy is already populated by Analyze().
	}
	for i := range report.ClientVerdicts {
		v := &report.ClientVerdicts[i]
		if cp, found := dict[v.Code]; found {
			if cp.SummaryTemplate != "" {
				v.Summary = fmt.Sprintf(cp.SummaryTemplate, report.Client.OS)
			}
			if len(cp.Recommendations) > 0 {
				v.Recommendations = append([]string(nil), cp.Recommendations...)
			}
		}
	}
	for i := range report.Results {
		host := report.Results[i].Target.Host
		for j := range report.Results[i].Verdicts {
			v := &report.Results[i].Verdicts[j]
			if cp, found := dict[v.Code]; found {
				if cp.SummaryTemplate != "" {
					v.Summary = fmt.Sprintf(cp.SummaryTemplate, host)
				}
				if len(cp.Recommendations) > 0 {
					v.Recommendations = append([]string(nil), cp.Recommendations...)
				}
			}
		}
	}
}
