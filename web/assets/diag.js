(() => {
  const I18N = {
    en: {
      title: 'VantaProbe Network Self-Check',
      subtitle: 'Zero-Install End-User Network Diagnostics',
      heroTitle: 'Test Your Real Network Connection',
      heroDesc: 'Measures your real public IP (IPv4/IPv6), ISP/ASN, local DNS egress, DNS/TCP/HTTPS handshake timing, WebSocket jitter, and 16KB throttling directly from your network — no installation required.',
      startBtn: 'Start Network Diagnosis',
      runningBtn: 'Diagnosing...',
      rerunBtn: 'Run Diagnosis Again',
      downloadBtn: 'Download Offline JSON',
      copyJsonBtn: 'Copy Diagnostic Code',
      copied: 'Copied!',
      privacyNote: 'Privacy by default: No game tokens, cookies, or personal files are collected. Client IPs are anonymized (/24 or /48) on the server.',
      ctxTitle: 'Your Network Identity & Environment',
      kPublicIP: 'Public Egress IP',
      kISP: 'Country / ASN / ISP',
      kStack: 'IPv4 / IPv6 Stack',
      kLDNS: 'LDNS Egress',
      kWSRTT: 'WS RTT / Jitter',
      kClock: 'Clock Offset / Net',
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
      stepWS: 'Measuring continuous WebSocket RTT & jitter...',
      stepHTTP: 'Probing endpoint DNS/TCP/TLS/HTTP timing...',
      stepUpload: 'Uploading diagnostic report & comparing baseline...',
      done: 'Diagnosis complete.',
    },
    zh: {
      title: 'VantaProbe 网络一键自检',
      subtitle: '零安装终端用户网络诊断与自动上报',
      heroTitle: '检测您的真实网络链路状态',
      heroDesc: '直接从您当前真实网络采集公网 IP (IPv4/IPv6)、运营商 ASN、本地 DNS 出口、DNS/TCP/HTTPS 握手耗时、WebSocket 抖动及 16KB 限速特征，无需安装任何软件。',
      startBtn: '开始一键网络检测',
      runningBtn: '正在检测中...',
      rerunBtn: '重新检测',
      downloadBtn: '下载离线 JSON 报告',
      copyJsonBtn: '复制离线诊断数据',
      copied: '已复制！',
      privacyNote: '默认隐私保护：不采集游戏 Token、Cookie 或本地隐私文件，服务端自动对客户端 IP 做网段脱敏（/24 或 /48）。',
      ctxTitle: '您的网络出口画像与本地环境',
      kPublicIP: '公网出口 IP',
      kISP: '国家 / ASN / 运营商',
      kStack: 'IPv4 / IPv6 双栈',
      kLDNS: '本地 DNS 出口',
      kWSRTT: 'WS 延时 / 抖动',
      kClock: '时钟偏移 / 网络类型',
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
      openShare: '查看只读分享报告',
      stepEcho: '正在检测公网出口 IP、运营商与系统时钟偏移...',
      stepLDNS: '正在探测本地 DNS 解析器出口 IP...',
      stepWS: '正在测试 WebSocket 连续延时与抖动...',
      stepHTTP: '正在探测目标节点 DNS/TCP/HTTPS 握手与下载耗时...',
      stepUpload: '正在上报诊断数据并进行基线比对...',
      done: '网络诊断已完成。',
    },
    ru: {
      title: 'VantaProbe Самодиагностика сети',
      subtitle: 'Диагностика сети игрока в браузере без установки',
      heroTitle: 'Проверьте реальное сетевое соединение',
      heroDesc: 'Измеряет внешний IP (IPv4/IPv6), провайдера/ASN, выходной DNS, время DNS/TCP/HTTPS рукопожатия, джиттер WebSocket и 16KB троттлинг прямо из вашей сети.',
      startBtn: 'Начать диагностику',
      runningBtn: 'Выполняется...',
      rerunBtn: 'Повторить диагностику',
      downloadBtn: 'Скачать JSON (офлайн)',
      copyJsonBtn: 'Скопировать код отчета',
      copied: 'Скопировано!',
      privacyNote: 'Приватность: игровые токены и куки не собираются; IP анонимизируется (/24 или /48) на сервере.',
      ctxTitle: 'Профиль вашей сети',
      kPublicIP: 'Внешний IP',
      kISP: 'Страна / ASN / Провайдер',
      kStack: 'Стек IPv4 / IPv6',
      kLDNS: 'Выходной DNS',
      kWSRTT: 'WS RTT / Джиттер',
      kClock: 'Сдвиг часов / Сеть',
      probesTitle: 'Время рукопожатий и задержки по целям',
      legendText: 'DNS / TCP / TLS / TTFB (мс)',
      thTarget: 'Цель',
      thStatus: 'Статус',
      thWaterfall: 'Этапы',
      notStarted: 'Нажмите «Начать диагностику».',
      verdictsTitle: 'Анализ причин и рекомендации',
      uploadOK: 'Отчет отправлен в поддержку',
      uploadFail: 'Прямая отправка не удалась — доступен офлайн-экспорт',
      uploadFailDesc: 'Сеть не смогла достучаться до сервера отчетов. Скопируйте код или скачайте JSON и отправьте в поддержку.',
      copyId: 'Копировать ID отчета',
      openShare: 'Открыть ссылку на отчет',
      stepEcho: 'Определение внешнего IP, ASN и сдвига часов...',
      stepLDNS: 'Проверка выходного DNS-резолвера...',
      stepWS: 'Измерение RTT и джиттера через WebSocket...',
      stepHTTP: 'Проверка DNS/TCP/TLS/HTTP задержек...',
      stepUpload: 'Отправка отчета и сравнение с базовой линией...',
      done: 'Диагностика завершена.',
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

  const $ = (id) => document.getElementById(id);

  function t(key) {
    return (I18N[lang] && I18N[lang][key]) || I18N.en[key] || key;
  }

  function applyLang() {
    document.querySelectorAll('[data-i18n]').forEach((el) => {
      const k = el.getAttribute('data-i18n');
      if (k) el.textContent = t(k);
    });
    $('langSelect').value = lang;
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
      if (!resp.ok) {
        throw new Error(data.error || `HTTP ${resp.status}`);
      }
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
    // Trigger browser DNS lookup for <tok>.<domain> (ignoring HTTP failure since only the DNS query matters).
    const triggerURL = `${window.location.protocol}//${tok}.${domain}/__vp_dns_echo`;
    try {
      const ctrl = new AbortController();
      const timer = setTimeout(() => ctrl.abort(), 2000);
      await fetch(triggerURL, { mode: 'no-cors', cache: 'no-store', signal: ctrl.signal }).catch(() => {});
      clearTimeout(timer);
    } catch (_) {}

    // Poll server for observed recursive resolver IP.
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
        try {
          ws.send(`p:${sent}`);
        } catch (_) {
          done();
        }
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
        resp = await fetch(fullURL, {
          method: 'GET',
          mode: 'cors',
          cache: 'no-store',
          credentials: 'omit',
          signal: ctrl.signal,
        });
      } catch (corsErr) {
        if (ctrl.signal.aborted) throw corsErr;
        // Fallback to no-cors reachability probe when third-party endpoint lacks CORS headers.
        resp = await fetch(fullURL, {
          method: 'GET',
          mode: 'no-cors',
          cache: 'no-store',
          credentials: 'omit',
          signal: ctrl.signal,
        });
      }

      if (resp.type === 'opaque') {
        ok = true;
        statusCode = 0;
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
          ok = false;
          errCode = 'HTTP_BAD_STATUS';
          errMsg = `HTTP ${statusCode}`;
        }
      }
    } catch (err) {
      ok = false;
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
      if (!isSameOrigin && rt.responseStart === 0 && rt.connectEnd === 0) {
        timingRestricted = true;
      }
    }

    const verdicts = [];
    if (stalled16KB) {
      verdicts.push({
        code: 'TLS_DPI_THROTTLE_16KB',
        severity: 'critical',
        confidence: 0.78,
        summary: 'Download stalled on large payload (>16KB) while smaller checks may pass.',
        evidence: [`target=${target.name}`, `total_ms=${totalMS}`],
        recommendations: ['Verify ISP DPI throttling on this SNI/CDN edge', 'Run native VantaProbe CLI for raw TCP/TLS packet evidence'],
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
        recommendations: ['Check DNS, TLS handshake, or ISP blocking; escalate to native CLI diagnosis if needed'],
      });
    } else {
      verdicts.push({
        code: 'HEALTHY',
        severity: 'info',
        confidence: 0.9,
        summary: `HTTP probe succeeded in ${totalMS}ms.`,
      });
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

  function escapeHtml(s) {
    return String(s || '')
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;');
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
        const resp = await fetch(endpoint, {
          method: 'POST',
          headers,
          body: JSON.stringify(report),
          signal: ctrl.signal,
        });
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

    const startedAt = new Date();
    const tStart = performance.now();

    // 1. Public Egress Identity & Dual-Stack & Clock Skew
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

    // 2. Optional LDNS Egress Echo
    let ldns = null;
    if (diagConfig.dns_echo_domain) {
      setProgress(32, t('stepLDNS'));
      ldns = await probeDNSEcho(diagConfig.dns_echo_domain);
    }
    if (ldns && ldns.resolver_ip) {
      $('ctxLDNS').textContent = `${ldns.resolver_ip}${ldns.asn ? ` (AS${ldns.asn} ${ldns.country || ''})` : ''}`;
    } else {
      $('ctxLDNS').textContent = diagConfig.dns_echo_domain ? 'No observation' : 'Not configured';
    }

    // 3. Continuous WebSocket RTT & Jitter
    setProgress(50, t('stepWS'));
    const wsRes = await probeWSJitter(10);
    if (wsRes.ok) {
      $('ctxWS').textContent = `P50 ${wsRes.p50MS}ms / P95 ${wsRes.p95MS}ms (Jitter ${wsRes.jitterMS}ms)`;
    } else {
      $('ctxWS').textContent = 'WebSocket blocked / failed';
    }

    // 4. Whitelisted HTTP(S) Targets (Resource Timing)
    setProgress(65, t('stepHTTP'));
    const targets = Array.isArray(diagConfig.targets) ? diagConfig.targets : [];
    const results = [];
    for (let i = 0; i < targets.length; i++) {
      const res = await probeHTTPTarget(targets[i]);
      results.push(res);
      $('probeRows').appendChild(renderProbeRow(res));
      setProgress(65 + Math.round(((i + 1) / Math.max(targets.length, 1)) * 22), t('stepHTTP'));
    }

    // 5. Client-Wide Environment Verdicts
    const clientVerdicts = [];
    if (Math.abs(clockOffsetMS) > 60000) {
      clientVerdicts.push({
        code: 'CLOCK_SKEW_TLS_RISK',
        severity: 'warning',
        confidence: 0.95,
        summary: `Device clock differs from server time by ${Math.round(clockOffsetMS / 1000)}s — this can cause TLS/HTTPS certificate validation errors.`,
        evidence: [`clock_offset_ms=${clockOffsetMS}`],
        recommendations: ['Enable automatic OS date & time synchronization (NTP)'],
      });
    }
    if (ldns && ldns.resolver_ip && ((country && ldns.country && country !== ldns.country) || (asn && ldns.asn && asn !== ldns.asn))) {
      clientVerdicts.push({
        code: 'LDNS_EGRESS_MISMATCH',
        severity: 'warning',
        confidence: 0.85,
        summary: `Local DNS egress (${ldns.country || '?'} AS${ldns.asn || 0}) differs from your public IP (${country || '?'} AS${asn || 0}), which can cause suboptimal CDN routing.`,
        evidence: [`client=${country}/AS${asn}`, `ldns=${ldns.country}/AS${ldns.asn}`],
        recommendations: ['Switch DNS to ISP default or a local low-latency resolver supporting ECS'],
      });
    }

    const completedAt = new Date();
    const hasCrit = results.some((r) => !r.healthy);
    const hasWarn = clientVerdicts.some((v) => v.severity === 'warning') || !wsRes.ok;
    const overallStatus = hasCrit ? 'CRITICAL' : (hasWarn ? 'DEGRADED' : 'HEALTHY');

    // Build canonical DiagReport compatible with VantaProbe Server & Diff Engine
    const report = {
      schema_version: 'v1',
      report_id: `VP-WEB-${startedAt.toISOString().slice(0, 10).replace(/-/g, '')}-${randomHexToken(12).toUpperCase()}`,
      profile_name: diagConfig.profile_name || 'web-self-check',
      region: diagConfig.region || country || 'GLOBAL',
      started_at: startedAt.toISOString(),
      completed_at: completedAt.toISOString(),
      duration_ms: round2(performance.now() - tStart),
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
        ws_rtt_min_ms: wsRes.minMS || undefined,
        ws_rtt_p50_ms: wsRes.p50MS || undefined,
        ws_rtt_p95_ms: wsRes.p95MS || undefined,
        ws_jitter_ms: wsRes.jitterMS || undefined,
        ws_loss_percent: wsRes.lossPercent || undefined,
      },
      client_verdicts: clientVerdicts.length ? clientVerdicts : undefined,
      results: results.map(({ _ui, ...clean }) => clean),
      overall_status: overallStatus,
    };
    lastReport = report;
    $('downloadBtn').style.display = 'inline-block';
    $('copyJsonBtn').style.display = 'inline-block';

    renderVerdicts(clientVerdicts, results);

    // 6. Auto-Upload with Fallback
    setProgress(92, t('stepUpload'));
    const up = await uploadWithFallback(report);
    renderUploadResult(up, report);

    setProgress(100, t('done'));
    btn.disabled = false;
    btn.textContent = t('rerunBtn');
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
      list.innerHTML = `<div class="verdict-box ok"><strong>HEALTHY</strong> — All browser-level network checks passed cleanly.</div>`;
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
