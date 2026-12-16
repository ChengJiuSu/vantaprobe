(() => {
  const I18N = {
    en: {
      title: 'VantaProbe Network Self-Check',
      subtitle: 'Mobile & Web End-User Network Diagnostics',
      heroTitle: 'Test Your Real Network Connection',
      heroDesc: 'Measures your real public IP (IPv4/IPv6), ISP/ASN, DNS, latency/loss/jitter, TCP/TLS/HTTP timing, and client network environment. Inside Android/iOS App WebView, automatically unlocks full 11-module native diagnostics.',
      startBtn: 'Start Network Diagnosis',
      runningBtn: 'Diagnosing...',
      rerunBtn: 'Run Diagnosis Again',
      downloadBtn: 'Download Offline JSON',
      copyJsonBtn: 'Copy Diagnostic Code',
      copied: 'Copied!',
      privacyNote: 'Privacy by default: No game tokens, cookies, MAC/SSID, or personal files are collected. Client IPs are anonymized (/24 or /48) on the server.',
      modulesTitle: '11-Module Network Diagnostic Checklist',
      ctxTitle: 'Your Network Identity & Environment',
      kPublicIP: 'Public Egress IP',
      kISP: 'Country / ASN / ISP',
      kStack: 'IPv4 / IPv6 Stack',
      kLDNS: 'LDNS / Local DNS',
      kWSRTT: 'Latency / Loss / Jitter',
      kClock: 'Clock / Network / Proxy',
      probesTitle: 'Endpoint Handshake & Latency Breakdown',
      legendText: 'DNS / TCP / TLS / TTFB (ms)',
      thTarget: 'Target',
      thStatus: 'Status',
      thWaterfall: 'Stages',
      notStarted: 'Click "Start Network Diagnosis" to begin.',
      verdictsTitle: 'Root-Cause Analysis & Recommendations',
      uploadOK: 'Report Uploaded to Operations',
      uploadFail: 'Direct Upload Failed — Offline Fallback Ready',
      uploadFailDesc: 'Your network could not reach the collector endpoints. Click "Copy Diagnostic Code" or "Download Offline JSON" and send it to support.',
      copyId: 'Copy Report ID',
      openShare: 'Open Shareable Report',
      stepEcho: 'Checking public egress IP, ASN & clock offset...',
      stepLDNS: 'Probing local DNS resolver egress...',
      stepWS: 'Measuring continuous WebSocket RTT, loss & jitter...',
      stepHTTP: 'Probing endpoint DNS/TCP/TLS/HTTP timing...',
      stepUpload: 'Uploading diagnostic report & comparing baseline...',
      done: 'Diagnosis complete.',
      m1: 'Local Network & NICs',
      m2: 'Public IP / ISP / ASN / Geo',
      m3: 'DNS Resolution Check',
      m4: 'Latency / Loss / Jitter',
      m5: 'TCP Connectivity & Handshake',
      m6: 'TLS Handshake & Certificate',
      m7: 'HTTP Full-Stage Timing',
      m8: 'Route Trace (MTR)',
      m9: 'Proxy & VPN Detection',
      m10: 'Comprehensive Diagnosis',
      m11: 'Full Client Net-Env Audit',
      appOnly: 'Requires Android/iOS App SDK or Desktop Doctor',
    },
    zh: {
      title: 'VantaProbe 网络一键自检',
      subtitle: '移动端与网页端全链路网络体检',
      heroTitle: '检测您的真实网络链路状态',
      heroDesc: '直接从您当前设备采集公网 IP (IPv4/IPv6)、运营商 ASN、DNS、延迟/丢包/抖动、TCP/TLS/HTTP 耗时与网络环境；在 Android / iOS App 内置页面打开时，自动启用原生 11 项全量体检。',
      startBtn: '开始一键网络检测',
      runningBtn: '正在检测中...',
      rerunBtn: '重新检测',
      downloadBtn: '下载离线 JSON 报告',
      copyJsonBtn: '复制离线诊断数据',
      copied: '已复制！',
      privacyNote: '默认隐私保护：不采集游戏 Token、Cookie、MAC/Wi-Fi 名称或本地文件；服务端自动对客户端 IP 做网段脱敏（/24 或 /48）。',
      modulesTitle: '11 项网络诊断体检清单',
      ctxTitle: '您的网络出口画像与本地环境',
      kPublicIP: '公网出口 IP',
      kISP: '国家 / ASN / 运营商',
      kStack: 'IPv4 / IPv6 双栈',
      kLDNS: '本地 DNS / 出口',
      kWSRTT: '延迟 / 丢包 / 抖动',
      kClock: '时钟 / 网络 / 代理',
      probesTitle: '目标节点握手与各阶段耗时拆解',
      legendText: 'DNS / TCP / TLS / TTFB (毫秒)',
      thTarget: '目标节点',
      thStatus: '状态',
      thWaterfall: '阶段分布',
      notStarted: '点击上方“开始一键网络检测”启动诊断。',
      verdictsTitle: '自动根因分析与排查建议',
      uploadOK: '诊断报告已成功上报运维平台',
      uploadFail: '直接上报失败 — 已生成离线兜底包',
      uploadFailDesc: '当前网络无法连通上报节点。请点击“复制离线诊断数据”或“下载离线 JSON 报告”发给客服导入分析。',
      copyId: '复制报告 ID',
      openShare: '查看完整 11 项分享报告',
      stepEcho: '正在检测公网出口 IP、运营商与系统时钟偏移...',
      stepLDNS: '正在探测本地 DNS 解析器出口 IP...',
      stepWS: '正在测试 WebSocket 连续延迟、丢包与抖动...',
      stepHTTP: '正在探测目标节点 DNS/TCP/HTTPS 握手与下载耗时...',
      stepUpload: '正在上报诊断数据并进行双基线比对...',
      done: '网络诊断已完成。',
      m1: '本地网络及网卡信息',
      m2: '公网 IP、ISP、ASN、归属地',
      m3: 'DNS 解析检测',
      m4: '延迟、丢包、抖动',
      m5: 'TCP 连通性及握手耗时',
      m6: 'TLS 握手及证书检测',
      m7: 'HTTP 全链路耗时',
      m8: '路由追踪 (MTR)',
      m9: '代理与 VPN 环境检测',
      m10: '综合网络诊断',
      m11: '客户端网络环境全面检查',
      appOnly: '浏览器受限：请在 Android/iOS App 内或桌面 Doctor 中执行',
    },
    ru: {
      title: 'VantaProbe Самодиагностика сети',
      subtitle: 'Мобильная и веб-диагностика сети',
      heroTitle: 'Проверьте реальное сетевое соединение',
      heroDesc: 'Измеряет внешний IP (IPv4/IPv6), провайдера/ASN, DNS, задержку/потери/джиттер и HTTP/TLS. Внутри Android/iOS App WebView автоматически запускается полная 11-модульная диагностика.',
      startBtn: 'Начать диагностику',
      runningBtn: 'Выполняется...',
      rerunBtn: 'Повторить диагностику',
      downloadBtn: 'Скачать JSON (офлайн)',
      copyJsonBtn: 'Скопировать код отчета',
      copied: 'Скопировано!',
      privacyNote: 'Приватность: игровые токены, куки и MAC/SSID не собираются; IP анонимизируется (/24 или /48) на сервере.',
      modulesTitle: '11 модулей сетевой диагностики',
      ctxTitle: 'Профиль вашей сети',
      kPublicIP: 'Внешний IP',
      kISP: 'Страна / ASN / Провайдер',
      kStack: 'Стек IPv4 / IPv6',
      kLDNS: 'Локальный DNS',
      kWSRTT: 'Задержка / Потери / Джиттер',
      kClock: 'Часы / Сеть / Прокси',
      probesTitle: 'Время рукопожатий и задержки по целям',
      legendText: 'DNS / TCP / TLS / TTFB (мс)',
      thTarget: 'Цель',
      thStatus: 'Статус',
      thWaterfall: 'Этапы',
      notStarted: 'Нажмите «Начать диагностику».',
      verdictsTitle: 'Анализ причин и рекомендации',
      uploadOK: 'Отчет отправлен в поддержку',
      uploadFail: 'Прямая отправка не удалась — доступен офлайн-экспорт',
      uploadFailDesc: 'Сеть не смогла достучаться до сервера. Скопируйте код или скачайте JSON и отправьте в поддержку.',
      copyId: 'Копировать ID отчета',
      openShare: 'Открыть полный отчет',
      stepEcho: 'Определение внешнего IP, ASN и сдвига часов...',
      stepLDNS: 'Проверка выходного DNS-резолвера...',
      stepWS: 'Измерение RTT, потерь и джиттера через WebSocket...',
      stepHTTP: 'Проверка DNS/TCP/TLS/HTTP задержек...',
      stepUpload: 'Отправка отчета и сравнение с базовой линией...',
      done: 'Диагностика завершена.',
      m1: 'Локальная сеть и интерфейсы',
      m2: 'Внешний IP, ISP, ASN, Гео',
      m3: 'Проверка DNS',
      m4: 'Задержка, потери, джиттер',
      m5: 'TCP-соединение и рукопожатие',
      m6: 'TLS-рукопожатие и сертификат',
      m7: 'Полное время HTTP',
      m8: 'Трассировка маршрута (MTR)',
      m9: 'Проверка прокси и VPN',
      m10: 'Комплексная диагностика',
      m11: 'Полный аудит сетевой среды',
      appOnly: 'Требуется Android/iOS App SDK или Desktop Doctor',
    },
  };

  let lang = (navigator.language || 'en').toLowerCase().startsWith('zh')
    ? 'zh'
    : (navigator.language || 'en').toLowerCase().startsWith('ru')
      ? 'ru'
      : 'en';
  let diagConfig = null;
  let lastReport = null;
  let ticketId = '';
  let nativePendingResolve = null;

  const $ = (id) => document.getElementById(id);

  function t(key) {
    return (I18N[lang] && I18N[lang][key]) || I18N.en[key] || key;
  }

  function detectNativeBridge() {
    if (window.VantaProbeNative && typeof window.VantaProbeNative.runDiagnosis === 'function') {
      return { type: 'android', label: 'Android Native SDK (11/11)' };
    }
    if (window.webkit && window.webkit.messageHandlers && window.webkit.messageHandlers.vantaprobe) {
      return { type: 'ios', label: 'iOS Native SDK (11/11)' };
    }
    return null;
  }

  function updateRuntimeBadge() {
    const bridge = detectNativeBridge();
    const badge = $('runtimeModeBadge');
    const hint = $('modulesHint');
    if (bridge) {
      badge.classList.add('native');
      badge.textContent = bridge.label;
      if (hint) hint.textContent = '11/11 Native SDK';
    } else {
      badge.classList.remove('native');
      const isMobile = /Android|iPhone|iPad|iPod/i.test(navigator.userAgent || '');
      badge.textContent = isMobile ? 'Mobile Browser Mode' : 'Browser Mode';
      if (hint) hint.textContent = 'Web H5 + App SDK Ready';
    }
  }

  function applyLang() {
    document.querySelectorAll('[data-i18n]').forEach((el) => {
      const k = el.getAttribute('data-i18n');
      if (k) el.textContent = t(k);
    });
    $('langSelect').value = lang;
    updateRuntimeBadge();
    if (!lastReport) renderInitialModuleMatrix();
  }

  function showError(msg) {
    const b = $('errorBanner');
    if (!msg) {
      b.classList.remove('visible');
      $('errorBannerText').textContent = '';
      return;
    }
    $('errorBannerText').textContent = msg;
    b.classList.add('visible');
  }

  function setProgress(pct, label) {
    $('progressWrap').style.display = 'block';
    $('progressBar').style.width = `${Math.max(0, Math.min(100, pct))}%`;
    $('progressText').textContent = label || '';
  }

  function escapeHtml(s) {
    return String(s || '')
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;');
  }

  function statusBadge(status) {
    const s = String(status || '').toUpperCase();
    if (s === 'OK' || s === 'HEALTHY') return `<span class="badge b-ok">${escapeHtml(s)}</span>`;
    if (s === 'WARN' || s === 'DEGRADED') return `<span class="badge b-warn">${escapeHtml(s)}</span>`;
    if (s === 'FAIL' || s === 'CRITICAL') return `<span class="badge b-crit">${escapeHtml(s)}</span>`;
    return `<span class="badge b-info">${escapeHtml(s || 'PENDING')}</span>`;
  }

  function renderModuleCards(items) {
    const grid = $('moduleMatrix');
    grid.innerHTML = items.map((m) => `
      <div class="mod-card">
        <div class="mod-head">
          <span class="mod-name">${escapeHtml(m.title)}</span>
          ${statusBadge(m.status)}
        </div>
        <div class="mod-detail mono">${escapeHtml(m.detail)}</div>
      </div>
    `).join('');
  }

  function renderInitialModuleMatrix() {
    const isNative = !!detectNativeBridge();
    const keys = ['m1', 'm2', 'm3', 'm4', 'm5', 'm6', 'm7', 'm8', 'm9', 'm10', 'm11'];
    const webSupported = { m2: true, m3: true, m4: true, m7: true, m10: true, m11: true };
    renderModuleCards(keys.map((k, idx) => ({
      title: `${idx + 1}. ${t(k)}`,
      status: isNative || webSupported[k] ? 'READY' : 'APP SDK',
      detail: isNative || webSupported[k] ? '-' : t('appOnly'),
    })));
  }

  function renderModulesFromReport(report, echoData, pingMode) {
    const c = report.client || {};
    const env = report.net_env || null;
    const results = report.results || [];
    const isWeb = (c.source || 'web') === 'web';

    // Module 1: Local NICs & Gateway
    let m1St = isWeb ? 'APP SDK' : 'OK';
    let m1Det = isWeb ? `Net=${c.network_type || 'unknown'} (${t('appOnly')})` : 'Enumerated';
    if (env && Array.isArray(env.interfaces) && env.interfaces.length > 0) {
      m1St = 'OK';
      const first = env.interfaces[0];
      m1Det = `${env.interfaces.length} NIC(s): ${first.name}(${first.type || '-'}, MTU ${first.mtu || '-'}) GW=${env.default_gateway || '-'}`;
    }

    // Module 2: Public IP / ISP / ASN / Geo
    const pubIP = c.public_ipv4 || c.public_ipv6 || (echoData && echoData.client_ip) || '';
    const ispInfo = [echoData && echoData.country, echoData && echoData.asn ? `AS${echoData.asn}` : '', echoData && echoData.isp].filter(Boolean).join(' · ');
    const m2St = !pubIP ? 'FAIL' : (echoData && echoData.is_private_ip ? 'WARN' : 'OK');
    const m2Det = pubIP ? `${pubIP}${ispInfo ? ' | ' + ispInfo : ''}` : 'Public IP unavailable';

    // Module 3: DNS
    const dnsRes = results.find((r) => r.dns);
    let m3St = 'OK', m3Det = '';
    if (dnsRes && dnsRes.dns) {
      m3St = dnsRes.dns.success ? 'OK' : 'FAIL';
      const ips = (dnsRes.dns.dns && dnsRes.dns.dns.local_ips) || [];
      m3Det = `${dnsRes.dns.duration_ms}ms | IPs: ${ips.join(', ') || '-'}`;
    } else {
      m3Det = c.ldns_egress_ip ? `LDNS=${c.ldns_egress_ip}` : (c.local_resolver || 'browser DNS');
    }

    // Module 4: Latency / Loss / Jitter
    const pingRes = results.find((r) => r.ping && r.ping.ping);
    let m4St = 'OK', m4Det = '-';
    if (pingRes) {
      const pd = pingRes.ping.ping;
      m4St = pingRes.ping.success ? 'OK' : 'FAIL';
      m4Det = `${pd.mode} | P50=${pd.p50_ms}ms P95=${pd.p95_ms}ms Loss=${pd.loss_percent}% Jitter=${pd.jitter_ms}ms`;
    } else if (c.ws_rtt_p50_ms != null) {
      m4St = (c.ws_loss_percent || 0) > 10 ? 'WARN' : 'OK';
      const label = pingMode === 'http-ping' ? 'HTTP-Ping' : 'WS';
      m4Det = `${label} P50=${c.ws_rtt_p50_ms}ms P95=${c.ws_rtt_p95_ms || 0}ms Loss=${c.ws_loss_percent || 0}% Jitter=${c.ws_jitter_ms || 0}ms`;
    } else {
      m4St = 'WARN';
      m4Det = 'Ping burst unavailable';
    }

    // Module 5: TCP
    const tcpRes = results.find((r) => r.tcp_v4 || r.tcp_v6);
    let m5St = isWeb ? 'APP SDK' : 'OK';
    let m5Det = isWeb ? t('appOnly') : '-';
    if (tcpRes) {
      const p4 = tcpRes.tcp_v4;
      const p6 = tcpRes.tcp_v6;
      const ok = (p4 && p4.success) || (p6 && p6.success);
      m5St = ok ? 'OK' : 'FAIL';
      m5Det = `v4=${p4 ? (p4.success ? p4.duration_ms + 'ms' : p4.error_code) : '-'} | v6=${p6 ? (p6.success ? p6.duration_ms + 'ms' : p6.error_code) : '-'}`;
    }

    // Module 6: TLS & Cert
    const tlsRes = results.find((r) => r.tls && r.tls.tls);
    let m6St = isWeb ? 'APP SDK' : 'OK';
    let m6Det = isWeb ? t('appOnly') : '-';
    if (tlsRes) {
      const td = tlsRes.tls.tls;
      m6St = tlsRes.tls.success ? 'OK' : 'FAIL';
      m6Det = `${td.tls_version || 'TLS'} ${td.handshake_ms || tlsRes.tls.duration_ms}ms | Issuer=${td.cert_issuer || '-'} | Verified=${td.cert_verified ? 'Yes' : 'No'}`;
    }

    // Module 7: HTTP Full-Stage
    const httpAll = results.filter((r) => r.http);
    const httpOk = httpAll.length > 0 && httpAll.every((r) => r.http.success);
    const m7St = httpAll.length === 0 ? 'WARN' : (httpOk ? 'OK' : 'FAIL');
    const firstH = httpAll[0] && httpAll[0].http && httpAll[0].http.http;
    const m7Det = firstH
      ? `${httpAll.filter((r) => r.http.success).length}/${httpAll.length} OK | TTFB=${firstH.ttfb_ms}ms Total=${firstH.total_ms}ms (${firstH.protocol || '-'})`
      : '-';

    // Module 8: MTR Route Trace
    const mtrRes = results.find((r) => r.mtr && r.mtr.mtr);
    let m8St = isWeb ? 'APP SDK' : 'OK';
    let m8Det = isWeb ? t('appOnly') : 'Not enabled in profile';
    if (mtrRes) {
      const md = mtrRes.mtr.mtr;
      m8St = mtrRes.mtr.success ? 'OK' : 'WARN';
      m8Det = `${md.probe_mode || 'mtr'} | ${(md.hops || []).length} hops | reached=${md.reached}`;
    }

    // Module 9: Proxy & VPN
    let m9St = isWeb ? 'APP SDK' : 'OK';
    let m9Det = isWeb ? `TZ=${c.timezone || '-'} (${t('appOnly')})` : 'Direct (no proxy/VPN)';
    if (env && env.system_proxy) {
      const sp = env.system_proxy;
      if (sp.enabled || sp.vpn_active) {
        m9St = 'WARN';
        m9Det = [sp.enabled ? `Proxy(${sp.http_proxy || sp.pac_url || 'on'})` : '', sp.vpn_active ? `VPN(${(sp.vpn_interfaces || []).join(',')})` : ''].filter(Boolean).join(' | ');
      } else {
        m9St = 'OK';
        m9Det = `Direct (${sp.source || 'verified'})`;
      }
    }

    // Module 10: Comprehensive Diagnosis
    const score = report.health_score != null ? report.health_score : (report.overall_status === 'HEALTHY' ? 100 : 60);
    const m10St = report.overall_status === 'HEALTHY' ? 'OK' : (report.overall_status === 'DEGRADED' ? 'WARN' : 'FAIL');
    const m10Det = `Score ${score}/100 | Status=${report.overall_status}`;

    // Module 11: Full Client Environment Check
    let m11St = 'OK', m11Det = `OS=${c.os || '-'} Clock=${c.clock_offset_ms || 0}ms`;
    if (env && Array.isArray(env.checks) && env.checks.length > 0) {
      const warns = env.checks.filter((ch) => ch.status === 'warn' || ch.status === 'fail');
      m11St = warns.length > 0 ? 'WARN' : 'OK';
      m11Det = `${env.checks.length - warns.length}/${env.checks.length} checks passed${warns.length ? ' (' + warns.map((w) => w.key).join(', ') + ')' : ''}`;
    } else if (Math.abs(c.clock_offset_ms || 0) > 60000) {
      m11St = 'WARN';
      m11Det = `Clock skew ${c.clock_offset_ms}ms`;
    }

    renderModuleCards([
      { title: `1. ${t('m1')}`, status: m1St, detail: m1Det },
      { title: `2. ${t('m2')}`, status: m2St, detail: m2Det },
      { title: `3. ${t('m3')}`, status: m3St, detail: m3Det },
      { title: `4. ${t('m4')}`, status: m4St, detail: m4Det },
      { title: `5. ${t('m5')}`, status: m5St, detail: m5Det },
      { title: `6. ${t('m6')}`, status: m6St, detail: m6Det },
      { title: `7. ${t('m7')}`, status: m7St, detail: m7Det },
      { title: `8. ${t('m8')}`, status: m8St, detail: m8Det },
      { title: `9. ${t('m9')}`, status: m9St, detail: m9Det },
      { title: `10. ${t('m10')}`, status: m10St, detail: m10Det },
      { title: `11. ${t('m11')}`, status: m11St, detail: m11Det },
    ]);
  }

  function extractTicketFromURL() {
    const pathMatch = window.location.pathname.match(/^\/t\/([A-Za-z0-9_-]+)$/);
    if (pathMatch) return pathMatch[1];
    const params = new URLSearchParams(window.location.search);
    return params.get('ticket') || '';
  }

  async function loadConfig(profileOverride) {
    showError('');
    ticketId = extractTicketFromURL();
    const params = new URLSearchParams(window.location.search);
    const profile = profileOverride || params.get('profile') || '';
    const qs = new URLSearchParams();
    if (profile) qs.set('profile', profile);
    if (ticketId) qs.set('ticket', ticketId);

    try {
      const resp = await fetch(`/api/v1/diag/config?${qs.toString()}`, { cache: 'no-store' });
      const data = await resp.json();
      if (!resp.ok) throw new Error(data.error || `HTTP ${resp.status}`);
      diagConfig = data;
      renderConfigMeta();
    } catch (err) {
      showError(`Failed to load diagnostic configuration: ${err.message}`);
    }
  }

  function renderConfigMeta() {
    if (!diagConfig) return;
    const tb = $('ticketBanner');
    if (diagConfig.ticket) {
      tb.style.display = 'block';
      const note = diagConfig.ticket.note ? ` — ${diagConfig.ticket.note}` : '';
      tb.textContent = `Support Ticket: ${diagConfig.ticket.id}${note} (Profile: ${diagConfig.profile_name})`;
    } else if (diagConfig.require_ticket) {
      tb.style.display = 'block';
      tb.textContent = 'Notice: This server requires a valid support ticket link (/t/<ticket>) to upload reports directly.';
    } else {
      tb.style.display = 'none';
    }

    const sel = $('profileSelect');
    if (!diagConfig.ticket && Array.isArray(diagConfig.available_profiles) && diagConfig.available_profiles.length > 0) {
      sel.style.display = 'inline-block';
      sel.innerHTML = '';
      diagConfig.available_profiles.forEach((p) => {
        const opt = document.createElement('option');
        opt.value = p.name;
        opt.textContent = p.region ? `${p.name} (${p.region})` : p.name;
        if (p.name === diagConfig.profile_name) opt.selected = true;
        sel.appendChild(opt);
      });
    } else {
      sel.style.display = 'none';
    }
  }

  // Global callbacks invoked by Android VantaProbeBridge.kt & iOS VantaProbeBridge.swift
  window.__vpNativeProgress = function (pct, stage) {
    setProgress(pct, stage);
  };
  window.__vpNativeComplete = function (resultJson, errMsg) {
    if (nativePendingResolve) {
      const fn = nativePendingResolve;
      nativePendingResolve = null;
      fn({ resultJson, errMsg });
    }
  };

  async function runViaNativeBridge(bridge) {
    const payload = JSON.stringify({
      server_url: window.location.origin,
      profile_name: (diagConfig && diagConfig.profile_name) || '',
      ticket_id: ticketId || '',
      lang,
      full_audit: true,
    });

    const outcome = await new Promise((resolve) => {
      nativePendingResolve = resolve;
      if (bridge.type === 'android') {
        window.VantaProbeNative.runDiagnosis(payload);
      } else if (bridge.type === 'ios') {
        window.webkit.messageHandlers.vantaprobe.postMessage(payload);
      }
    });

    if (outcome.errMsg) throw new Error(outcome.errMsg);
    const res = JSON.parse(outcome.resultJson || '{}');
    const report = JSON.parse(res.report_json || '{}');
    lastReport = report;
    $('downloadBtn').style.display = 'inline-block';
    $('copyJsonBtn').style.display = 'inline-block';

    // Populate summary cards from native report
    const c = report.client || {};
    const env = report.net_env || {};
    $('ctxIP').textContent = c.public_ipv4 || c.public_ipv6 || '-';
    $('ctxISP').textContent = `${report.region || '-'} · ${env.platform || c.os || ''}`;
    $('ctxStack').textContent = `v4=${c.has_ipv4 ? 'OK' : '-'} | v6=${c.has_ipv6 ? 'OK' : '-'} (${c.preferred_ip_version || '-'})`;
    $('ctxLDNS').textContent = c.ldns_egress_ip || (c.local_resolvers || []).join(', ') || c.local_resolver || '-';
    const firstPing = (report.results || []).find((r) => r.ping && r.ping.ping);
    $('ctxWS').textContent = firstPing
      ? `P50 ${firstPing.ping.ping.p50_ms}ms / Loss ${firstPing.ping.ping.loss_percent}% / Jitter ${firstPing.ping.ping.jitter_ms}ms`
      : '-';
    $('ctxClock').textContent = `${c.clock_offset_ms || 0}ms · ${c.network_type || env.active_network_type || '-'} · Proxy=${!!c.proxy_detected}`;

    $('probeRows').innerHTML = '';
    (report.results || []).forEach((r) => {
      const h = (r.http && r.http.http) || {};
      const rowData = {
        target: r.target,
        http: r.http || { error_code: r.healthy ? '' : 'FAIL' },
        healthy: r.healthy,
        _ui: {
          timingRestricted: false,
          connReused: false,
          proto: h.protocol || (r.tls && r.tls.tls && r.tls.tls.tls_version) || 'tcp',
          dnsMS: h.dns_ms || (r.dns && r.dns.duration_ms) || 0,
          tcpMS: h.tcp_ms || (r.tcp_v4 && r.tcp_v4.duration_ms) || 0,
          tlsMS: h.tls_ms || (r.tls && r.tls.tls && r.tls.tls.handshake_ms) || 0,
          ttfbMS: h.ttfb_ms || 0,
          totalMS: h.total_ms || (r.http && r.http.duration_ms) || 0,
          statusCode: h.status_code || (r.healthy ? 'OK' : 'FAIL'),
        },
      };
      $('probeRows').appendChild(renderProbeRow(rowData));
    });

    renderModulesFromReport(report, null);
    renderVerdicts(report.client_verdicts || [], report.results || []);
    renderUploadResult(
      {
        ok: !!res.uploaded,
        error: res.upload_error,
        data: {
          report_id: res.report_id,
          share_path: res.share_path,
          scope: res.scope,
          diff: { summary: res.baseline_summary, baseline_source: res.baseline_source },
        },
      },
      report
    );
  }

  async function fetchEcho(url) {
    const t0 = Date.now();
    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), 5000);
    try {
      const resp = await fetch(url, { cache: 'no-store', mode: 'cors', signal: ctrl.signal });
      const data = await resp.json();
      const t1 = Date.now();
      return { ok: resp.ok, data, rttMS: t1 - t0, clientMidMS: Math.round((t0 + t1) / 2) };
    } catch (err) {
      return { ok: false, error: err.message || String(err) };
    } finally {
      clearTimeout(timer);
    }
  }

  function randomHexToken(len = 16) {
    const bytes = new Uint8Array(Math.ceil(len / 2));
    if (window.crypto && window.crypto.getRandomValues) {
      window.crypto.getRandomValues(bytes);
    } else {
      for (let i = 0; i < bytes.length; i++) bytes[i] = Math.floor(Math.random() * 256);
    }
    return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('').slice(0, len);
  }

  async function probeDNSEcho(domain) {
    if (!domain) return null;
    const tok = randomHexToken(16);
    const triggerURL = `${window.location.protocol}//${tok}.${domain}/__vp_dns_echo`;
    try {
      const ctrl = new AbortController();
      const timer = setTimeout(() => ctrl.abort(), 2000);
      await fetch(triggerURL, { mode: 'no-cors', cache: 'no-store', signal: ctrl.signal }).catch(() => {});
      clearTimeout(timer);
    } catch (_) {}

    for (let i = 0; i < 3; i++) {
      try {
        const resp = await fetch(`/api/v1/dns-echo/${tok}`, { cache: 'no-store' });
        if (resp.ok) return await resp.json();
      } catch (_) {}
      await new Promise((r) => setTimeout(r, 350));
    }
    return null;
  }

  async function probeWSJitter(count = 10) {
    return new Promise((resolve) => {
      const proto = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
      const wsURL = `${proto}//${window.location.host}/api/v1/probe/ws`;
      const rtts = [];
      let sent = 0;
      let finished = false;
      const done = () => {
        if (finished) return;
        finished = true;
        clearTimeout(overallTimer);
        if (rtts.length === 0) {
          resolve({ ok: false, lossPercent: 100 });
          return;
        }
        const sorted = [...rtts].sort((a, b) => a - b);
        const min = sorted[0];
        const p50 = sorted[Math.floor((sorted.length - 1) * 0.5)];
        const p95 = sorted[Math.min(sorted.length - 1, Math.ceil(sorted.length * 0.95) - 1)];
        let jitterSum = 0;
        for (let i = 1; i < rtts.length; i++) jitterSum += Math.abs(rtts[i] - rtts[i - 1]);
        const jitter = rtts.length > 1 ? jitterSum / (rtts.length - 1) : 0;
        const loss = sent > 0 ? ((sent - rtts.length) / sent) * 100 : 0;
        resolve({
          ok: true,
          mode: 'ws',
          minMS: round2(min),
          p50MS: round2(p50),
          p95MS: round2(p95),
          jitterMS: round2(jitter),
          lossPercent: round2(loss),
        });
      };

      const overallTimer = setTimeout(done, 8000);
      let ws;
      try {
        ws = new WebSocket(wsURL);
      } catch (_) {
        done();
        return;
      }

      let sendTS = 0;
      const sendNext = () => {
        if (sent >= count) {
          try { ws.close(); } catch (_) {}
          done();
          return;
        }
        sent++;
        sendTS = performance.now();
        try { ws.send(`p:${sent}`); } catch (_) { done(); }
      };

      ws.onopen = () => sendNext();
      ws.onmessage = () => {
        rtts.push(Math.max(0, performance.now() - sendTS));
        setTimeout(sendNext, 40);
      };
      ws.onerror = () => done();
      ws.onclose = () => done();
    });
  }

  async function probeHTTPPingFallback(count = 8) {
    const rtts = [];
    for (let i = 0; i < count; i++) {
      const t0 = performance.now();
      const ctrl = new AbortController();
      const timer = setTimeout(() => ctrl.abort(), 3000);
      try {
        const resp = await fetch(`/api/v1/probe/payload?bytes=0&_p=${Date.now()}_${i}`, {
          method: 'GET',
          cache: 'no-store',
          signal: ctrl.signal,
        });
        if (resp.ok) {
          rtts.push(Math.max(0, performance.now() - t0));
        }
      } catch (_) {
        // Count as lost packet
      } finally {
        clearTimeout(timer);
      }
      if (i + 1 < count) {
        await new Promise((r) => setTimeout(r, 40));
      }
    }
    if (rtts.length === 0) {
      return { ok: false, mode: 'http-ping', lossPercent: 100 };
    }
    const sorted = [...rtts].sort((a, b) => a - b);
    const min = sorted[0];
    const p50 = sorted[Math.floor((sorted.length - 1) * 0.5)];
    const p95 = sorted[Math.min(sorted.length - 1, Math.ceil(sorted.length * 0.95) - 1)];
    let jitterSum = 0;
    for (let i = 1; i < rtts.length; i++) jitterSum += Math.abs(rtts[i] - rtts[i - 1]);
    const jitter = rtts.length > 1 ? jitterSum / (rtts.length - 1) : 0;
    const loss = ((count - rtts.length) / count) * 100;
    return {
      ok: true,
      mode: 'http-ping',
      minMS: round2(min),
      p50MS: round2(p50),
      p95MS: round2(p95),
      jitterMS: round2(jitter),
      lossPercent: round2(loss),
    };
  }

  function round2(n) {
    return Math.round((Number(n) || 0) * 100) / 100;
  }

  function findResourceTiming(fullURL) {
    if (!performance || !performance.getEntriesByName) return null;
    const entries = performance.getEntriesByName(fullURL, 'resource');
    if (entries && entries.length > 0) return entries[entries.length - 1];
    return null;
  }

  async function probeHTTPTarget(target) {
    const absURL = new URL(target.url, window.location.origin);
    absURL.searchParams.set('_vp_ts', `${Date.now()}_${Math.random().toString(36).slice(2, 7)}`);
    const fullURL = absURL.toString();
    const isSameOrigin = absURL.origin === window.location.origin;

    const t0 = performance.now();
    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), 10000);

    let ok = false;
    let statusCode = 0;
    let bytesRead = 0;
    let errCode = '';
    let errMsg = '';
    let stalled16KB = false;
    let safeHeaders = {};

    try {
      let resp;
      try {
        resp = await fetch(fullURL, { method: 'GET', mode: 'cors', cache: 'no-store', credentials: 'omit', signal: ctrl.signal });
      } catch (corsErr) {
        if (ctrl.signal.aborted) throw corsErr;
        resp = await fetch(fullURL, { method: 'GET', mode: 'no-cors', cache: 'no-store', credentials: 'omit', signal: ctrl.signal });
      }

      if (resp.type === 'opaque') {
        ok = true;
      } else {
        statusCode = resp.status;
        ['server', 'cf-ray', 'x-cache', 'via', 'alt-svc', 'x-served-by', 'x-amz-cf-pop'].forEach((h) => {
          const val = resp.headers.get(h);
          if (val) safeHeaders[h] = val;
        });
        const buf = await resp.arrayBuffer();
        bytesRead = buf.byteLength;
        const exp = target.expected_status || 200;
        if (statusCode === exp || (exp === 200 && statusCode >= 200 && statusCode < 400)) {
          ok = true;
        } else {
          errCode = 'HTTP_BAD_STATUS';
          errMsg = `HTTP ${statusCode}`;
        }
      }
    } catch (err) {
      if (ctrl.signal.aborted) {
        if (target.check_16kb_stall) {
          stalled16KB = true;
          errCode = 'HTTP_BODY_STALL';
          errMsg = 'Request timed out during body download (possible 16KB DPI stall)';
        } else {
          errCode = 'HTTP_TTFB_TIMEOUT';
          errMsg = 'HTTP request timed out';
        }
      } else {
        errCode = 'HTTP_FAILED';
        errMsg = err.message || String(err);
      }
    } finally {
      clearTimeout(timer);
    }

    const totalMS = round2(performance.now() - t0);
    const rt = findResourceTiming(fullURL);
    let dnsMS = 0, tcpMS = 0, tlsMS = 0, ttfbMS = 0, proto = '';
    let timingRestricted = false;
    let connReused = false;
    if (rt) {
      proto = rt.nextHopProtocol || '';
      if (rt.domainLookupEnd > rt.domainLookupStart) dnsMS = round2(rt.domainLookupEnd - rt.domainLookupStart);
      if (rt.connectEnd > rt.connectStart) {
        if (rt.secureConnectionStart > 0 && rt.connectEnd >= rt.secureConnectionStart) {
          tcpMS = round2(rt.secureConnectionStart - rt.connectStart);
          tlsMS = round2(rt.connectEnd - rt.secureConnectionStart);
        } else {
          tcpMS = round2(rt.connectEnd - rt.connectStart);
        }
      } else if (rt.responseStart > 0 && rt.connectEnd === rt.connectStart) {
        connReused = true;
      }
      if (rt.responseStart > rt.requestStart) ttfbMS = round2(rt.responseStart - rt.requestStart);
      if (!isSameOrigin && rt.responseStart === 0 && rt.connectEnd === 0) timingRestricted = true;
    }

    const verdicts = [];
    if (stalled16KB) {
      verdicts.push({
        code: 'TLS_DPI_THROTTLE_16KB',
        severity: 'critical',
        confidence: 0.78,
        summary: 'Download stalled on large payload (>16KB) while smaller checks may pass.',
        evidence: [`target=${target.name}`, `total_ms=${totalMS}`],
        recommendations: ['Verify ISP DPI throttling on this SNI/CDN edge'],
      });
    } else if (!ok && (statusCode === 403 || statusCode === 451)) {
      verdicts.push({
        code: 'L7_WAF_OR_GEO_BLOCK',
        severity: 'critical',
        confidence: 0.9,
        summary: `Endpoint returned HTTP ${statusCode} (WAF or geo-restriction).`,
        evidence: [`status=${statusCode}`, `url=${target.url}`],
        recommendations: ['Check WAF/GeoIP rules for user ASN and country'],
      });
    } else if (!ok && statusCode >= 500) {
      verdicts.push({
        code: 'L7_ORIGIN_ERROR',
        severity: 'critical',
        confidence: 0.85,
        summary: `Origin/CDN returned HTTP ${statusCode}.`,
        evidence: [`status=${statusCode}`],
        recommendations: ['Check origin health and CDN edge status'],
      });
    } else if (!ok) {
      verdicts.push({
        code: 'UNKNOWN_NETWORK_FAILURE',
        severity: 'critical',
        confidence: 0.7,
        summary: `Browser failed to reach ${target.name}: ${errMsg || errCode}`,
        evidence: [`error=${errMsg || errCode}`, `duration_ms=${totalMS}`],
        recommendations: ['Run inside App SDK or Desktop Doctor for raw TCP/TLS/MTR packet evidence'],
      });
    } else {
      verdicts.push({ code: 'HEALTHY', severity: 'info', confidence: 0.9, summary: `HTTP probe succeeded in ${totalMS}ms.` });
    }

    return {
      target: {
        name: target.name,
        host: absURL.hostname,
        port: absURL.port ? Number(absURL.port) : (absURL.protocol === 'https:' ? 443 : 80),
        url: target.url,
        check_16kb_stall: !!target.check_16kb_stall,
      },
      http: {
        protocol: 'http',
        target: target.url,
        success: ok,
        error_code: errCode,
        error_message: errMsg,
        duration_ms: totalMS,
        timestamp: new Date().toISOString(),
        http: {
          url: target.url,
          method: 'GET',
          status_code: statusCode,
          protocol: proto || (absURL.protocol === 'https:' ? 'https' : 'http'),
          dns_ms: dnsMS,
          tcp_ms: tcpMS,
          tls_ms: tlsMS,
          ttfb_ms: ttfbMS,
          total_ms: totalMS,
          body_bytes_read: bytesRead,
          stalled_after_16kb: stalled16KB,
          safe_headers: Object.keys(safeHeaders).length ? safeHeaders : undefined,
        },
      },
      verdicts,
      healthy: ok,
      _ui: { timingRestricted, connReused, proto, dnsMS, tcpMS, tlsMS, ttfbMS, totalMS, statusCode },
    };
  }

  function renderProbeRow(res) {
    const tr = document.createElement('tr');
    const stBadge = res.healthy
      ? `<span class="badge b-ok">${res._ui.statusCode || 'OK'}</span>`
      : `<span class="badge b-crit">${res._ui.statusCode || res.http.error_code || 'FAIL'}</span>`;
    const fmtStage = (v) => {
      if (res._ui.timingRestricted && v === 0) return '<span style="color:var(--muted)" title="Cross-origin lacks Timing-Allow-Origin">TAO*</span>';
      if (res._ui.connReused && v === 0) return '<span style="color:var(--muted)" title="Keep-Alive connection reused">reused</span>';
      return `${v}`;
    };
    const fmtTTFB = (v) => (res._ui.timingRestricted && v === 0 ? '<span style="color:var(--muted)">TAO*</span>' : `${v}`);
    const total = Math.max(res._ui.totalMS, 1);
    const pDNS = Math.min(100, (res._ui.dnsMS / total) * 100);
    const pTCP = Math.min(100, (res._ui.tcpMS / total) * 100);
    const pTLS = Math.min(100, (res._ui.tlsMS / total) * 100);
    const pTTFB = Math.min(100, (res._ui.ttfbMS / total) * 100);

    tr.innerHTML = `
      <td><strong>${escapeHtml(res.target.name)}</strong><div class="mono" style="font-size:11px;color:var(--muted)">${escapeHtml(res.target.host)}</div></td>
      <td>${stBadge}</td>
      <td class="mono">${escapeHtml(res._ui.proto || '-')}</td>
      <td class="mono">${fmtStage(res._ui.dnsMS)}</td>
      <td class="mono">${fmtStage(res._ui.tcpMS)}</td>
      <td class="mono">${fmtStage(res._ui.tlsMS)}</td>
      <td class="mono">${fmtTTFB(res._ui.ttfbMS)}</td>
      <td class="mono"><strong>${res._ui.totalMS}</strong></td>
      <td>
        <div class="timing-bar" title="DNS ${res._ui.dnsMS}ms | TCP ${res._ui.tcpMS}ms | TLS ${res._ui.tlsMS}ms | TTFB ${res._ui.ttfbMS}ms">
          <div class="seg-dns" style="width:${pDNS}%"></div>
          <div class="seg-tcp" style="width:${pTCP}%"></div>
          <div class="seg-tls" style="width:${pTLS}%"></div>
          <div class="seg-ttfb" style="width:${pTTFB}%"></div>
        </div>
      </td>
    `;
    return tr;
  }

  async function uploadWithFallback(report) {
    const urls = ['/api/v1/reports'];
    if (diagConfig && Array.isArray(diagConfig.fallback_upload_urls)) {
      diagConfig.fallback_upload_urls.forEach((u) => {
        if (u) {
          const clean = u.replace(/\/+$/, '');
          urls.push(clean.endsWith('/api/v1/reports') ? clean : `${clean}/api/v1/reports`);
        }
      });
    }
    const headers = { 'Content-Type': 'application/json' };
    if (ticketId) headers['X-VantaProbe-Ticket'] = ticketId;

    let lastErr = null;
    for (const endpoint of urls) {
      try {
        const ctrl = new AbortController();
        const timer = setTimeout(() => ctrl.abort(), 8000);
        const resp = await fetch(endpoint, { method: 'POST', headers, body: JSON.stringify(report), signal: ctrl.signal });
        clearTimeout(timer);
        const data = await resp.json();
        if (!resp.ok) throw new Error(data.error || `HTTP ${resp.status}`);
        return { ok: true, data, endpoint };
      } catch (err) {
        lastErr = err;
      }
    }
    return { ok: false, error: lastErr ? lastErr.message : 'upload failed' };
  }

  function detectNetworkType() {
    const conn = navigator.connection || navigator.mozConnection || navigator.webkitConnection;
    if (!conn) return 'unknown';
    return conn.effectiveType || conn.type || 'unknown';
  }

  async function runDiagnosis() {
    if (!diagConfig) await loadConfig();
    if (!diagConfig) return;

    const btn = $('startBtn');
    btn.disabled = true;
    btn.textContent = t('runningBtn');
    $('uploadCard').style.display = 'none';
    $('verdictsCard').style.display = 'none';
    $('probeRows').innerHTML = '';
    showError('');

    try {
      const bridge = detectNativeBridge();
      if (bridge) {
        await runViaNativeBridge(bridge);
        setProgress(100, t('done'));
        return;
      }

      const startedAt = new Date();
      const tStart = performance.now();

      setProgress(15, t('stepEcho'));
      const primaryEcho = await fetchEcho('/api/v1/echo');
      const v4Echo = diagConfig.ipv4_echo_url ? await fetchEcho(diagConfig.ipv4_echo_url) : null;
      const v6Echo = diagConfig.ipv6_echo_url ? await fetchEcho(diagConfig.ipv6_echo_url) : null;

      let publicV4 = '', publicV6 = '', preferred = '', country = '', isp = '', asn = 0, clockOffsetMS = 0, isPrivateIP = false;
      if (primaryEcho.ok && primaryEcho.data) {
        const d = primaryEcho.data;
        preferred = d.ip_version || '';
        country = d.country || '';
        asn = d.asn || 0;
        isp = d.isp || '';
        isPrivateIP = !!d.is_private_ip;
        if (d.ip_version === 'ipv4') publicV4 = d.client_ip || '';
        if (d.ip_version === 'ipv6') publicV6 = d.client_ip || '';
        if (d.server_time_ms) clockOffsetMS = primaryEcho.clientMidMS - d.server_time_ms;
      }
      if (v4Echo && v4Echo.ok && v4Echo.data) publicV4 = v4Echo.data.client_ip || publicV4;
      if (v6Echo && v6Echo.ok && v6Echo.data) publicV6 = v6Echo.data.client_ip || publicV6;

      const tz = Intl.DateTimeFormat ? Intl.DateTimeFormat().resolvedOptions().timeZone : '';
      const netType = detectNetworkType();

      const ipText = publicV4 || publicV6 || 'Unavailable';
      $('ctxIP').innerHTML = isPrivateIP
        ? `${escapeHtml(ipText)} <span style="font-size:11px;color:var(--warn);font-weight:400;">(LAN/Proxy IP — check reverse proxy X-Forwarded-For / X-Real-IP)</span>`
        : escapeHtml(ipText);
      $('ctxISP').textContent = [country || 'N/A', asn ? `AS${asn}` : '', isp].filter(Boolean).join(' · ') || '-';
      $('ctxStack').textContent = `v4=${publicV4 ? 'OK' : (v4Echo ? 'FAIL' : '-')} | v6=${publicV6 ? 'OK' : (v6Echo ? 'FAIL' : '-')} (${preferred || '-'})`;
      $('ctxClock').textContent = `${clockOffsetMS >= 0 ? '+' : ''}${clockOffsetMS}ms · ${netType}`;

      let ldns = null;
      if (diagConfig.dns_echo_domain) {
        setProgress(32, t('stepLDNS'));
        ldns = await probeDNSEcho(diagConfig.dns_echo_domain);
      }
      $('ctxLDNS').textContent = (ldns && ldns.resolver_ip)
        ? `${ldns.resolver_ip}${ldns.asn ? ` (AS${ldns.asn} ${ldns.country || ''})` : ''}`
        : (diagConfig.dns_echo_domain ? 'No observation' : 'Not configured');

      setProgress(50, t('stepWS'));
      let wsRes = await probeWSJitter(10);
      if (!wsRes.ok) {
        wsRes = await probeHTTPPingFallback(8);
      }
      const pingLabel = wsRes.mode === 'ws' ? 'WS' : 'HTTP-Ping';
      $('ctxWS').textContent = wsRes.ok
        ? `${pingLabel} P50 ${wsRes.p50MS}ms / Loss ${wsRes.lossPercent}% / Jitter ${wsRes.jitterMS}ms`
        : 'Ping burst failed (WS & HTTP blocked)';

      setProgress(65, t('stepHTTP'));
      const targets = Array.isArray(diagConfig.targets) ? diagConfig.targets : [];
      const results = [];
      for (let i = 0; i < targets.length; i++) {
        const res = await probeHTTPTarget(targets[i]);
        results.push(res);
        $('probeRows').appendChild(renderProbeRow(res));
        setProgress(65 + Math.round(((i + 1) / Math.max(targets.length, 1)) * 22), t('stepHTTP'));
      }

      const clientVerdicts = [];
      if (Math.abs(clockOffsetMS) > 60000) {
        clientVerdicts.push({
          code: 'CLOCK_SKEW_TLS_RISK',
          severity: 'warning',
          confidence: 0.95,
          summary: `Device clock differs from server time by ${Math.round(clockOffsetMS / 1000)}s.`,
          evidence: [`clock_offset_ms=${clockOffsetMS}`],
          recommendations: ['Enable automatic OS date & time synchronization (NTP)'],
        });
      }
      if (ldns && ldns.resolver_ip && ((country && ldns.country && country !== ldns.country) || (asn && ldns.asn && asn !== ldns.asn))) {
        clientVerdicts.push({
          code: 'LDNS_EGRESS_MISMATCH',
          severity: 'warning',
          confidence: 0.85,
          summary: `Local DNS egress (${ldns.country || '?'} AS${ldns.asn || 0}) differs from your public IP (${country || '?'} AS${asn || 0}).`,
          evidence: [`client=${country}/AS${asn}`, `ldns=${ldns.country}/AS${ldns.asn}`],
          recommendations: ['Switch DNS to ISP default or an ECS-capable local resolver'],
        });
      }

      const completedAt = new Date();
      const pingHighLoss = !wsRes.ok || (wsRes.lossPercent || 0) > 10;
      const hasCrit = results.some((r) => !r.healthy);
      const hasWarn = clientVerdicts.some((v) => v.severity === 'warning') || pingHighLoss;
      const overallStatus = hasCrit ? 'CRITICAL' : (hasWarn ? 'DEGRADED' : 'HEALTHY');
      const healthScore = Math.max(0, 100 - results.filter((r) => !r.healthy).length * 25 - clientVerdicts.length * 10 - (pingHighLoss ? 10 : 0));

      const report = {
        schema_version: 'v1',
        report_id: `VP-WEB-${startedAt.toISOString().slice(0, 10).replace(/-/g, '')}-${randomHexToken(12).toUpperCase()}`,
        profile_name: diagConfig.profile_name || 'web-self-check',
        region: diagConfig.region || country || 'GLOBAL',
        started_at: startedAt.toISOString(),
        completed_at: completedAt.toISOString(),
        duration_ms: round2(performance.now() - tStart),
        health_score: healthScore,
        client: {
          source: 'web',
          os: navigator.platform || 'browser',
          arch: 'web',
          has_ipv4: !!publicV4,
          has_ipv6: !!publicV6,
          local_resolver: 'browser',
          public_ipv4: publicV4 || undefined,
          public_ipv6: publicV6 || undefined,
          preferred_ip_version: preferred || undefined,
          ldns_egress_ip: ldns ? ldns.resolver_ip : undefined,
          ldns_country: ldns ? ldns.country : undefined,
          ldns_asn: ldns ? ldns.asn : undefined,
          ldns_isp: ldns ? ldns.isp : undefined,
          clock_offset_ms: clockOffsetMS,
          timezone: tz || undefined,
          network_type: netType,
          user_agent: (navigator.userAgent || '').slice(0, 180),
          ticket_id: ticketId || undefined,
          ws_rtt_min_ms: wsRes.ok ? wsRes.minMS : undefined,
          ws_rtt_p50_ms: wsRes.ok ? wsRes.p50MS : undefined,
          ws_rtt_p95_ms: wsRes.ok ? wsRes.p95MS : undefined,
          ws_jitter_ms: wsRes.ok ? wsRes.jitterMS : undefined,
          ws_loss_percent: wsRes.ok ? wsRes.lossPercent : undefined,
        },
        client_verdicts: clientVerdicts.length ? clientVerdicts : undefined,
        results: results.map(({ _ui, ...clean }) => clean),
        overall_status: overallStatus,
      };
      lastReport = report;
      $('downloadBtn').style.display = 'inline-block';
      $('copyJsonBtn').style.display = 'inline-block';

      renderModulesFromReport(report, primaryEcho.data, wsRes.mode);
      renderVerdicts(clientVerdicts, results);

      setProgress(92, t('stepUpload'));
      const up = await uploadWithFallback(report);
      renderUploadResult(up, report);
      setProgress(100, t('done'));
    } catch (err) {
      showError(err.message || String(err));
    } finally {
      btn.disabled = false;
      btn.textContent = t('rerunBtn');
    }
  }

  function renderVerdicts(clientVerdicts, results) {
    const list = $('verdictsList');
    list.innerHTML = '';
    const items = [];
    clientVerdicts.forEach((v) => items.push({ target: 'Client Environment', ...v }));
    results.forEach((r) => {
      (r.verdicts || []).forEach((v) => {
        if (v.code !== 'HEALTHY') items.push({ target: r.target.name, ...v });
      });
    });

    $('verdictsCard').style.display = 'block';
    if (items.length === 0) {
      list.innerHTML = `<div class="verdict-box ok"><strong>HEALTHY</strong> — All network checks passed cleanly.</div>`;
      return;
    }
    items.forEach((v) => {
      const div = document.createElement('div');
      div.className = `verdict-box ${v.severity === 'critical' ? 'critical' : ''}`;
      const recs = (v.recommendations || []).map((r) => `<li>${escapeHtml(r)}</li>`).join('');
      div.innerHTML = `
        <div><strong>[${escapeHtml(v.code)}]</strong> ${escapeHtml(v.target)}</div>
        <div style="margin-top:4px;">${escapeHtml(v.summary)}</div>
        ${recs ? `<ul style="margin:6px 0 0 18px;padding:0;color:var(--muted);">${recs}</ul>` : ''}
      `;
      list.appendChild(div);
    });
  }

  function renderUploadResult(up, report) {
    const card = $('uploadCard');
    card.style.display = 'block';
    const actions = $('uploadActions');
    actions.innerHTML = '';

    const sb = $('scoreBadge');
    if (report && report.health_score != null) {
      sb.style.display = 'inline-flex';
      sb.className = 'score-ring' + (report.health_score < 60 ? ' crit' : (report.health_score < 90 ? ' warn' : ''));
      sb.textContent = `Health ${report.health_score}/100`;
    }

    if (up.ok && up.data) {
      card.classList.remove('failed');
      $('uploadTitle').textContent = t('uploadOK');
      const scope = up.data.scope || 'UNKNOWN';
      const summary = (up.data.diff && up.data.diff.summary) ? up.data.diff.summary : '';
      $('uploadSummary').textContent = `Scope: ${scope}${summary ? ` — ${summary}` : ''}`;

      const pill = document.createElement('span');
      pill.className = 'code-pill';
      pill.textContent = up.data.report_id || report.report_id;
      actions.appendChild(pill);

      const copyBtn = document.createElement('button');
      copyBtn.textContent = t('copyId');
      copyBtn.onclick = () => copyText(up.data.report_id || report.report_id, copyBtn);
      actions.appendChild(copyBtn);

      if (up.data.share_path) {
        const a = document.createElement('a');
        a.href = up.data.share_path;
        a.target = '_blank';
        a.rel = 'noopener';
        a.style.cssText = 'display:inline-block;background:var(--accent);color:#fff;font-weight:600;font-size:13px;border-radius:999px;text-decoration:none;padding:6px 14px;';
        a.textContent = t('openShare');
        actions.appendChild(a);
      }
    } else {
      card.classList.add('failed');
      $('uploadTitle').textContent = t('uploadFail');
      $('uploadSummary').textContent = `${t('uploadFailDesc')} (${up.error || 'network error'})`;
    }
  }

  function copyText(txt, btn) {
    if (!navigator.clipboard) return;
    navigator.clipboard.writeText(txt).then(() => {
      const orig = btn.textContent;
      btn.textContent = t('copied');
      setTimeout(() => { btn.textContent = orig; }, 1600);
    }).catch(() => {});
  }

  function downloadJSON() {
    if (!lastReport) return;
    const blob = new Blob([JSON.stringify(lastReport, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `${lastReport.report_id}.json`;
    a.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }

  $('langSelect').addEventListener('change', (e) => {
    lang = e.target.value;
    applyLang();
  });
  $('profileSelect').addEventListener('change', (e) => {
    loadConfig(e.target.value);
  });
  $('startBtn').addEventListener('click', runDiagnosis);
  $('downloadBtn').addEventListener('click', downloadJSON);
  $('copyJsonBtn').addEventListener('click', (e) => {
    if (lastReport) copyText(JSON.stringify(lastReport), e.target);
  });

  applyLang();
  loadConfig();
})();
