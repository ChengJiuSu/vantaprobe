(function () {
  var I18N = {
    en: {
      subtitle: "Global Game-Ops Network Probing & Root-Cause Diagnostics",
      kpiAgents: "Online PoP Agents",
      kpiProbeRate: "Recent Probe Success (1h)",
      kpiCritical: "Critical Diag Reports",
      kpiTopASN: "Top Impacted ASN",
      hmTitle: "Global Network Telemetry Heatmap (3-View Linked)",
      geoTitle: "World Geo Choropleth & PoP Status (Click Country to Drill Down)",
      matrixTitle: "Spatial Attribution Matrix (Region/ASN × Target/Protocol)",
      matrixReportTitle: "Player Incident Matrix (Region/ASN × Verdict)",
      tsTitle: "Time-Bucket Heatmap (Peak-Hour & Cutoff Timeline)",
      asnTitle: "ASN & Regional Incident Aggregation",
      dispatchTitle: "On-Demand PoP Probe Dispatch",
      agentsTitle: "Global PoP Probe Agents",
      reportsTitle: "Uploaded Player Diagnostic Reports (Click to Inspect Waterfall & Diff)",
      refresh: "Refresh",
      dispatch: "Dispatch"
    },
    zh: {
      subtitle: "面向全球游戏运维的网络检测与自动根因归因平台",
      kpiAgents: "在线 PoP 探针数",
      kpiProbeRate: "近 1h 拨测成功率",
      kpiCritical: "严重诊断报告数",
      kpiTopASN: "受影响最高 ASN",
      hmTitle: "全球网络质量三维联动热力图（地理态势 · 空间归因矩阵 · 时序热力）",
      geoTitle: "全球地理热力图与 PoP 节点状态（点击国家下钻联动）",
      matrixTitle: "空间归因矩阵热力图（区域/ASN × 目标/协议）",
      matrixReportTitle: "玩家异常归因矩阵（区域/ASN × 根因诊断码）",
      tsTitle: "时序热力图（晚高峰拥塞与封锁拐点时间轴）",
      asnTitle: "ASN 与区域故障聚合看板",
      dispatchTitle: "按区域定向下发实时探测",
      agentsTitle: "全球分布式 PoP 探针节点",
      reportsTitle: "玩家上传诊断报告（点击展开阶段瀑布图、MTR 路径与基线 Diff）",
      refresh: "刷新",
      dispatch: "下发探测"
    },
    ru: {
      subtitle: "Платформа глобальной сетевой диагностики для игровых сервисов",
      kpiAgents: "Онлайн PoP агенты",
      kpiProbeRate: "Успешность проверок (1ч)",
      kpiCritical: "Критические отчеты",
      kpiTopASN: "Основной проблемный ASN",
      hmTitle: "Тепловая карта сети (Гео · Матрица ASN · Временная шкала)",
      geoTitle: "Глобальная гео-карта и статус PoP (нажмите на страну для фильтрации)",
      matrixTitle: "Матрица атрибуции (Регион/ASN × Цель/Протокол)",
      matrixReportTitle: "Матрица инцидентов игроков (Регион/ASN × Вердикт)",
      tsTitle: "Временная тепловая карта (Пики и блокировки)",
      asnTitle: "Агрегация инцидентов по ASN и регионам",
      dispatchTitle: "Запуск проверки на PoP агентах",
      agentsTitle: "Распределенные PoP агенты",
      reportsTitle: "Отчеты диагностики игроков (нажмите для просмотра Waterfall и Diff)",
      refresh: "Обновить",
      dispatch: "Запустить"
    }
  };

  var LANG_STORAGE_KEY = "vantaprobe.lang";

  var state = {
    lang: "en",
    layer: "probes",      // "probes" | "reports"
    metric: "success_rate", // "success_rate" | "est_p95_ms" | "avg_ms"
    window: "6h",         // "1h" | "6h" | "24h" | "7d"
    focus: "GLOBAL",      // "GLOBAL" | "RU" | "SEA" | "EU"
    country: "",
    agents: [],
    reports: [],
    auth: { auth_enabled: false, authenticated: true, mode: "none" },
    pollStarted: false
  };

  function esc(s) {
    return String(s == null ? "" : s)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function normalizeLang(lang) {
    if (lang && Object.prototype.hasOwnProperty.call(I18N, lang)) {
      return lang;
    }
    return "en";
  }

  function loadSavedLang() {
    try {
      var saved = window.localStorage.getItem(LANG_STORAGE_KEY);
      if (saved && Object.prototype.hasOwnProperty.call(I18N, saved)) {
        return saved;
      }
      return "en";
    } catch (_) {
      var select = document.getElementById("langSelect");
      if (select && Object.prototype.hasOwnProperty.call(I18N, select.value)) {
        return select.value;
      }
      return "en";
    }
  }

  function saveLang(lang) {
    try {
      window.localStorage.setItem(LANG_STORAGE_KEY, lang);
    } catch (_) {}
  }

  function applyLang(lang, persist) {
    var normalized = normalizeLang(lang);
    state.lang = normalized;
    if (persist) {
      saveLang(normalized);
    }
    if (document.documentElement) {
      document.documentElement.lang = normalized;
    }
    var langSelect = document.getElementById("langSelect");
    if (langSelect && langSelect.value !== normalized) {
      langSelect.value = normalized;
    }
    var dict = I18N[normalized] || I18N.en;
    var subtitle = document.getElementById("subtitle");
    if (subtitle) subtitle.textContent = dict.subtitle;
    var refreshBtn = document.getElementById("refreshBtn");
    if (refreshBtn) refreshBtn.textContent = dict.refresh;
    var dispatchBtn = document.getElementById("dispatchBtn");
    if (dispatchBtn) dispatchBtn.textContent = dict.dispatch;
    document.querySelectorAll("[data-i18n]").forEach(function (el) {
      var k = el.getAttribute("data-i18n");
      if (dict[k]) el.textContent = dict[k];
    });
    updateDynamicTitles();
  }

  function updateDynamicTitles() {
    var dict = I18N[state.lang] || I18N.en;
    var matTitle = document.getElementById("matrixTitleText");
    if (matTitle) {
      matTitle.textContent = state.layer === "reports" ? dict.matrixReportTitle : dict.matrixTitle;
    }
    var metricGroup = document.getElementById("metricGroup");
    if (metricGroup) {
      metricGroup.style.display = state.layer === "probes" ? "flex" : "none";
    }
  }

  function setErrorBanner(msg) {
    var b = document.getElementById("errorBanner");
    var t = document.getElementById("errorBannerText");
    if (!b || !t) return;
    if (!msg) {
      b.classList.remove("visible");
      t.textContent = "";
    } else {
      t.textContent = msg;
      b.classList.add("visible");
    }
  }

  function statusBadge(val) {
    var u = String(val || "").toUpperCase();
    if (u === "ONLINE" || u === "HEALTHY" || u === "OK") return '<span class="badge b-ok">' + esc(u) + "</span>";
    if (u === "DEGRADED" || u === "SINGLE_USER_LOCAL" || u === "NO_BASELINE") return '<span class="badge b-warn">' + esc(u) + "</span>";
    if (u === "CRITICAL" || u === "OFFLINE" || u === "ISP_REGIONAL_OUTAGE" || u === "ORIGIN_OR_CDN_OUTAGE") return '<span class="badge b-crit">' + esc(u) + "</span>";
    return '<span class="badge b-info">' + esc(u || "-") + "</span>";
  }

  async function fetchJSON(url, opts) {
    var options = Object.assign({ credentials: "same-origin" }, opts || {});
    options.headers = Object.assign({}, options.headers || {});
    var res = await fetch(url, options);
    var data = {};
    try { data = await res.json(); } catch (_) {}
    if (!res.ok) {
      var err = new Error(data.error || ("HTTP " + res.status));
      err.status = res.status;
      throw err;
    }
    return data;
  }

  function applyAuthUI(auth) {
    state.auth = auth || { auth_enabled: false, authenticated: true, mode: "none" };
    var overlay = document.getElementById("loginOverlay");
    var form = document.getElementById("loginForm");
    var proxyNotice = document.getElementById("loginProxyNotice");
    var userRow = document.getElementById("loginUserRow");
    var passLabel = document.getElementById("loginPassLabel");
    var passInput = document.getElementById("loginPassword");
    var authBox = document.getElementById("authStatusBox");
    var userBadge = document.getElementById("authUserBadge");
    var logoutBtn = document.getElementById("logoutBtn");

    if (!state.auth.auth_enabled) {
      if (overlay) overlay.style.display = "none";
      if (authBox) authBox.style.display = "none";
      return;
    }

    if (state.auth.authenticated) {
      if (overlay) overlay.style.display = "none";
      if (authBox) authBox.style.display = "inline-flex";
      if (userBadge) {
        var prefix = state.auth.method === "proxy" ? "SSO: " : "";
        userBadge.textContent = prefix + (state.auth.user || "admin");
      }
      if (logoutBtn) {
        logoutBtn.style.display = state.auth.method === "cookie" ? "inline-block" : "none";
      }
      return;
    }

    // Auth enabled & unauthenticated -> display clean login overlay (never a red error banner)
    setErrorBanner("");
    if (authBox) authBox.style.display = "none";
    if (overlay) overlay.style.display = "grid";

    if (state.auth.login_form_enabled) {
      if (form) form.style.display = "block";
      if (proxyNotice) proxyNotice.style.display = "none";
      if (userRow) userRow.style.display = state.auth.requires_username ? "flex" : "none";
      if (passLabel) passLabel.textContent = state.auth.requires_username ? "Password" : "Admin Token / Password";
      if (passInput) passInput.focus();
    } else {
      if (form) form.style.display = "none";
      if (proxyNotice) {
        proxyNotice.style.display = "block";
        proxyNotice.textContent = "Reverse-proxy SSO authentication is required. Please access VantaProbe through your configured SSO gateway (header: " + (state.auth.proxy_header || "X-Forwarded-User") + ").";
      }
    }
  }

  async function initAuthAndLoad() {
    try {
      var auth = await fetchJSON("/api/v1/auth/status");
      applyAuthUI(auth);
      if (!auth.auth_enabled || auth.authenticated) {
        await loadAll(false);
        startPolling();
      }
    } catch (err) {
      setErrorBanner("Connection error: " + (err && err.message ? err.message : String(err)));
    }
  }

  function startPolling() {
    if (state.pollStarted) return;
    state.pollStarted = true;
    setInterval(function () {
      if (!state.auth.auth_enabled || state.auth.authenticated) {
        loadAll(false);
      }
    }, 15000);
  }

  function renderFilterChips() {
    var box = document.getElementById("filterChips");
    if (!box) return;
    box.textContent = "";
    if (!state.country) return;

    var chip = document.createElement("span");
    chip.className = "chip";
    chip.textContent = "Country: " + state.country + " ";
    var xBtn = document.createElement("button");
    xBtn.type = "button";
    xBtn.textContent = "×";
    xBtn.addEventListener("click", function () {
      state.country = "";
      renderFilterChips();
      renderReportsTable();
      loadHeatmap(true);
    });
    chip.appendChild(xBtn);
    box.appendChild(chip);

    var clearBtn = document.createElement("button");
    clearBtn.type = "button";
    clearBtn.className = "pill";
    clearBtn.textContent = "Clear Filters";
    clearBtn.addEventListener("click", function () {
      state.country = "";
      renderFilterChips();
      renderReportsTable();
      loadHeatmap(true);
    });
    box.appendChild(clearBtn);
  }

  function toggleCountryFilter(iso) {
    state.country = (state.country === iso) ? "" : iso;
    renderFilterChips();
    renderReportsTable();
    loadHeatmap(false);
  }

  function prefillDispatchFromCell(cell) {
    var proto = document.getElementById("dProto");
    var target = document.getElementById("dTarget");
    var region = document.getElementById("dRegion");
    if (proto && cell.protocol) proto.value = cell.protocol;
    if (target && cell.target_host) target.value = cell.target_host;
    if (region) region.value = cell.region || cell.country || "";
    if (target) {
      target.scrollIntoView({ behavior: "smooth", block: "center" });
      target.focus();
    }
  }

  async function loadHeatmap(nocache) {
    var params = new URLSearchParams();
    params.set("layer", state.layer);
    params.set("window", state.window);
    if (state.country) params.set("country", state.country);
    if (nocache) params.set("nocache", "1");

    var data = await fetchJSON("/api/v1/analytics/heatmap?" + params.toString());
    var tt = document.getElementById("hmTooltip");
    var opts = {
      layer: state.layer,
      metric: state.metric,
      window: state.window,
      focus: state.focus,
      selectedCountry: state.country,
      agents: state.agents,
      tooltipEl: tt,
      onSelectCountry: toggleCountryFilter,
      onPrefillDispatch: prefillDispatchFromCell
    };

    window.VantaHeatmap.renderGeo(
      document.getElementById("geoHeatmap"),
      document.getElementById("geoLegend"),
      data,
      opts
    );
    window.VantaHeatmap.renderMatrix(
      document.getElementById("matrixHeatmap"),
      document.getElementById("cellInspector"),
      data,
      opts
    );
    window.VantaHeatmap.renderTimeseries(
      document.getElementById("timeseriesHeatmap"),
      data,
      opts
    );

    var meta = document.getElementById("hmMeta");
    if (meta) {
      if (state.layer === "probes") {
        var totalRuns = (data.probes && data.probes.total_runs) || 0;
        meta.textContent = "Layer: PoP Probes | " + totalRuns + " runs | Bucket: " + Math.round((data.bucket_sec || 0) / 60) + "m";
      } else {
        var totalRep = (data.reports && data.reports.total_reports) || 0;
        var critRep = (data.reports && data.reports.critical_count) || 0;
        meta.textContent = "Layer: Player Reports | " + totalRep + " reports (" + critRep + " critical) | Bucket: " + Math.round((data.bucket_sec || 0) / 60) + "m";
      }
    }
  }

  function renderReportsTable() {
    var reports = state.reports || [];
    if (state.country) {
      reports = reports.filter(function (r) {
        var c = String(r.country || r.region || "").toUpperCase();
        return c === state.country;
      });
    }
    var tbody = document.getElementById("reportsTable");
    if (!tbody) return;
    tbody.innerHTML = reports.length === 0
      ? '<tr><td colspan="8" class="empty">No matching player diagnostic reports. Run: vantaprobe diag --profile ... --upload http://...</td></tr>'
      : reports.map(function (r) {
        return '<tr class="clickable" data-report-id="' + esc(r.report_id) + '">' +
          '<td class="mono">' + esc(r.report_id) + "</td>" +
          "<td>" + esc(r.profile_name) + "</td>" +
          "<td>" + esc(r.country || "-") + ' / <span class="mono">AS' + esc(r.asn || 0) + "</span></td>" +
          '<td class="mono">' + esc(r.client_ip_anon || "-") + "</td>" +
          "<td>" + statusBadge(r.overall_status) + "</td>" +
          "<td>" + statusBadge(r.scope) + "</td>" +
          '<td class="mono">' + esc((r.verdict_codes || []).join(", ") || "HEALTHY") + "</td>" +
          '<td class="mono">' + esc(new Date(r.created_at).toLocaleString()) + "</td>" +
          "</tr>";
      }).join("");
  }

  async function loadAll(nocache) {
    try {
      var results = await Promise.all([
        fetchJSON("/api/v1/summary"),
        fetchJSON("/api/v1/agents"),
        fetchJSON("/api/v1/reports?limit=50")
      ]);
      var summary = results[0];
      var agentsResp = results[1];
      var reportsResp = results[2];

      setErrorBanner("");
      state.agents = agentsResp.agents || [];
      state.reports = reportsResp.reports || [];

      document.getElementById("kpiOnline").textContent = summary.online_agents;
      document.getElementById("kpiRegions").textContent = "Regions: " + ((summary.regions || []).join(", ") || "none");
      document.getElementById("kpiSuccess").textContent = summary.recent_probe_total > 0 ? summary.recent_probe_success_rate.toFixed(1) + "%" : "N/A";
      var avgPart = summary.recent_probe_avg_ms > 0 ? (" · avg " + summary.recent_probe_avg_ms.toFixed(0) + "ms") : "";
      document.getElementById("kpiProbeTotal").textContent = summary.recent_probe_total + " runs (1h)" + avgPart;
      document.getElementById("kpiCritReports").textContent = summary.critical_reports;
      document.getElementById("kpiTotalReports").textContent = summary.total_reports + " total uploaded";

      var clusters = summary.asn_incidents || [];
      if (clusters.length > 0) {
        document.getElementById("kpiASN").textContent = clusters[0].asn ? ("AS" + clusters[0].asn) : clusters[0].country;
        document.getElementById("kpiASNSub").textContent = (clusters[0].isp || clusters[0].country) + " (" + clusters[0].count + " reports)";
      } else {
        document.getElementById("kpiASN").textContent = "None";
        document.getElementById("kpiASNSub").textContent = "No active ASN clusters";
      }

      var asnBody = document.getElementById("asnTable");
      asnBody.innerHTML = clusters.length === 0
        ? '<tr><td colspan="5" class="empty">No critical ASN incident clusters recorded yet.</td></tr>'
        : clusters.map(function (c) {
          return "<tr>" +
            "<td>" + esc(c.country || "-") + "</td>" +
            '<td><span class="mono">AS' + esc(c.asn) + "</span> " + esc(c.isp || "") + "</td>" +
            '<td><span class="badge b-crit">' + esc(c.verdict_code) + "</span></td>" +
            "<td><strong>" + esc(c.count) + "</strong></td>" +
            "<td>" + statusBadge(c.latest_scope) + "</td>" +
            "</tr>";
        }).join("");

      document.getElementById("agentsTable").innerHTML = state.agents.length === 0
        ? '<tr><td colspan="7" class="empty">No agents connected yet. Start one with: vantaprobe agent --server ...</td></tr>'
        : state.agents.map(function (a) {
          return "<tr>" +
            '<td class="mono">' + esc(a.id) + "</td>" +
            "<td>" + statusBadge(a.status) + "</td>" +
            "<td>" + esc(a.region || "-") + " / " + esc(a.country || "-") + "</td>" +
            '<td><span class="mono">' + (a.asn ? "AS" + esc(a.asn) : "-") + "</span> " + esc(a.isp || "") + "</td>" +
            '<td class="mono">' + esc(JSON.stringify(a.tags || {})) + "</td>" +
            '<td class="mono">' + esc(a.version || "-") + "</td>" +
            '<td class="mono">' + esc(new Date(a.last_seen_at).toLocaleTimeString()) + "</td>" +
            "</tr>";
        }).join("");

      renderReportsTable();
      await loadHeatmap(Boolean(nocache));
    } catch (err) {
      if (err && err.status === 401) {
        try {
          var auth = await fetchJSON("/api/v1/auth/status");
          applyAuthUI(auth);
          return;
        } catch (_) {}
      }
      setErrorBanner("API error: " + (err && err.message ? err.message : String(err)));
    }
  }

  async function inspectReport(id) {
    var box = document.getElementById("reportDetail");
    box.innerHTML = '<div class="detail-box">Loading ' + esc(id) + "...</div>";
    try {
      var rec = await fetchJSON("/api/v1/reports/" + encodeURIComponent(id));
      var report = JSON.parse(rec.report_json || "{}");
      var diff = rec.diff_json ? JSON.parse(rec.diff_json) : null;

      var html = '<div class="detail-box">';
      html += "<h3>Report " + esc(rec.report_id) + " " + statusBadge(rec.overall_status) + (report.health_score ? (' <span class="badge b-info">Score ' + esc(report.health_score) + "/100</span>") : "") + " " + statusBadge(rec.scope);
      if (rec.share_token) {
        var shareHref = "/s/" + encodeURIComponent(rec.share_token);
        html += ' <a href="' + shareHref + '" target="_blank" rel="noopener" class="badge b-info" style="text-decoration:none;">Open Read-Only Share Link ↗</a>';
      }
      html += "</h3>";
      if (report.client) {
        var c = report.client;
        var ctxBits = [];
        if (c.source) ctxBits.push("Source=" + c.source);
        if (c.public_ipv4) ctxBits.push("PubV4=" + c.public_ipv4);
        if (c.public_ipv6) ctxBits.push("PubV6=" + c.public_ipv6);
        if (c.ldns_egress_ip) ctxBits.push("LDNS=" + c.ldns_egress_ip + (c.ldns_asn ? " (AS" + c.ldns_asn + " " + (c.ldns_country || "") + ")" : ""));
        if (c.clock_offset_ms) ctxBits.push("ClockOffset=" + c.clock_offset_ms + "ms");
        if (c.ws_rtt_p50_ms) ctxBits.push("WS P50=" + c.ws_rtt_p50_ms + "ms / Jitter=" + (c.ws_jitter_ms || 0) + "ms");
        if (c.proxy_detected || c.vpn_detected) ctxBits.push("Proxy/VPN=Detected");
        if (c.ticket_id) ctxBits.push("Ticket=" + c.ticket_id);
        if (ctxBits.length > 0) {
          html += '<div class="mono" style="font-size:12px;color:var(--muted);margin:6px 0 8px;">' + esc(ctxBits.join("  |  ")) + "</div>";
        }
      }
      if (diff) {
        var srcBadge = diff.baseline_source ? (' <span class="badge b-info">source: ' + esc(diff.baseline_source) + "</span>") : "";
        html += "<p><strong>Baseline Diff:</strong> " + esc(diff.summary) + srcBadge + "</p>";
      }
      if (report.net_env) {
        var ne = report.net_env;
        html += '<div style="margin:10px 0;padding:8px 10px;border:1px solid var(--border);border-radius:6px;background:var(--panel);">';
        html += "<strong>Client Network Environment (" + esc(ne.platform || "-") + (ne.device_model ? " · " + esc(ne.device_model) : "") + ")</strong>";
        var neBits = [];
        if (ne.active_network_type) neBits.push("Net=" + ne.active_network_type);
        if (ne.default_gateway) neBits.push("GW=" + ne.default_gateway + (ne.default_interface ? " (" + ne.default_interface + ")" : ""));
        if (ne.dns_servers && ne.dns_servers.length) neBits.push("DNS=" + ne.dns_servers.join(","));
        if (ne.system_proxy) neBits.push("Proxy=" + (ne.system_proxy.enabled ? "ON" : "OFF") + " VPN=" + (ne.system_proxy.vpn_active ? "ON" : "OFF"));
        if (ne.hosts_matches && ne.hosts_matches.length) neBits.push("HostsOverrides=" + ne.hosts_matches.length);
        if (neBits.length) html += '<div class="mono" style="font-size:12px;color:var(--muted);margin-top:4px;">' + esc(neBits.join("  |  ")) + "</div>";
        if (ne.interfaces && ne.interfaces.length > 0) {
          html += '<table class="std" style="margin-top:6px;"><thead><tr><th>NIC</th><th>Type</th><th>MTU</th><th>IPv4</th><th>IPv6</th></tr></thead><tbody>';
          ne.interfaces.forEach(function (ic) {
            html += '<tr><td class="mono">' + esc(ic.name) + "</td><td>" + esc(ic.type || "-") + (ic.is_vpn ? ' <span class="badge b-warn">VPN</span>' : "") + '</td><td class="mono">' + esc(ic.mtu || "-") + '</td><td class="mono">' + esc((ic.ipv4s || []).join(", ") || "-") + '</td><td class="mono">' + esc((ic.ipv6s || []).join(", ") || "-") + "</td></tr>";
          });
          html += "</tbody></table>";
        }
        html += "</div>";
      }
      if (Array.isArray(report.client_verdicts) && report.client_verdicts.length > 0) {
        html += '<div style="margin:10px 0;padding:8px 10px;border:1px solid var(--border);border-radius:6px;background:var(--panel);">';
        html += "<strong>Client Environment Findings</strong>";
        report.client_verdicts.forEach(function (v) {
          html += '<div style="margin-top:6px;font-size:12px;">' + statusBadge(v.code) + " " + esc(v.summary) + "</div>";
        });
        html += "</div>";
      }
      var hasMTR = false;

      (report.results || []).forEach(function (tr) {
        if (tr.mtr && tr.mtr.mtr && tr.mtr.mtr.hops && tr.mtr.mtr.hops.length > 0) {
          hasMTR = true;
        }
        html += '<div style="margin-top:14px;padding-top:10px;border-top:1px solid var(--border);">';
        html += "<strong>" + esc(tr.target.name) + '</strong> (<span class="mono">' + esc(tr.target.host) + ":" + esc(tr.target.port) + "</span>) ";
        (tr.verdicts || []).forEach(function (v) {
          html += statusBadge(v.code) + ' <span class="mono">' + Math.round((v.confidence || 0) * 100) + "%</span> ";
        });

        var stages = [];
        if (tr.dns) stages.push(["DNS", tr.dns.duration_ms || 0, "#38bdf8"]);
        if (tr.ping && tr.ping.ping) stages.push(["Ping P50", tr.ping.ping.p50_ms || 0, "#06b6d4"]);
        if (tr.tcp_v4) stages.push(["TCPv4", tr.tcp_v4.duration_ms || 0, "#4f8cff"]);
        if (tr.tls && tr.tls.tls) stages.push(["TLS HS", tr.tls.tls.handshake_ms || 0, "#a855f7"]);
        if (tr.http && tr.http.http) {
          stages.push(["HTTP TTFB", tr.http.http.ttfb_ms || 0, "#22c55e"]);
          stages.push(["HTTP Body", tr.http.http.body_ms || 0, "#f59e0b"]);
        }
        if (tr.udp) stages.push(["UDP Burst", tr.udp.duration_ms || 0, "#ec4899"]);
        if (tr.quic) stages.push(["QUIC/H3", tr.quic.duration_ms || 0, "#14b8a6"]);
        var maxMS = Math.max.apply(null, [1].concat(stages.map(function (s) { return s[1]; })));
        if (stages.length > 0) {
          html += '<div style="margin-top:8px;">';
          stages.forEach(function (s) {
            var pct = Math.min(100, Math.max(2, (s[1] / maxMS) * 100));
            html += '<div class="waterfall-row"><span class="mono">' + esc(s[0]) + '</span><div class="bar-track"><div class="bar-fill" style="width:' + pct + "%;background:" + s[2] + ';"></div></div><span class="mono">' + s[1].toFixed(1) + "ms</span></div>";
          });
          html += "</div>";
        }
        if (tr.ping && tr.ping.ping) {
          var pd = tr.ping.ping;
          html += '<div class="mono" style="font-size:11.5px;color:var(--muted);margin-top:6px;">Ping (' + esc(pd.mode) + "): " + esc(pd.received) + "/" + esc(pd.sent) + " | Loss " + esc(pd.loss_percent) + "% | Min/P50/P95/Max " + esc(pd.min_ms) + "/" + esc(pd.p50_ms) + "/" + esc(pd.p95_ms) + "/" + esc(pd.max_ms) + "ms | Jitter " + esc(pd.jitter_ms) + "ms</div>";
        }
        if (tr.tls && tr.tls.tls) {
          var td = tr.tls.tls;
          html += '<div class="mono" style="font-size:11.5px;color:var(--muted);margin-top:4px;">TLS: ' + esc(td.tls_version || "-") + " " + esc(td.cipher_suite || "") + (td.alpn ? " [" + esc(td.alpn) + "]" : "") + (td.cert_issuer ? " | Issuer: " + esc(td.cert_issuer) : "") + " | Verified: " + (td.cert_verified ? "Yes" : "No") + "</div>";
        }

        if (tr.mtr && tr.mtr.mtr && tr.mtr.mtr.hops && tr.mtr.mtr.hops.length > 0) {
          html += '<div style="margin-top:8px;"><strong>MTR Path (' + esc(tr.mtr.mtr.probe_mode) + '):</strong><table class="std"><thead><tr><th>TTL</th><th>IP</th><th>ASN / ISP</th><th>Country</th><th>Loss</th><th>Avg RTT</th></tr></thead><tbody>';
          tr.mtr.mtr.hops.forEach(function (h) {
            html += '<tr><td class="mono">' + h.ttl + '</td><td class="mono">' + esc(h.ip || "*") + "</td><td>" + (h.asn ? "AS" + h.asn + " " : "") + esc(h.isp || "") + (h.asn_changed ? ' <span class="badge b-warn">ASNΔ</span>' : "") + "</td><td>" + esc(h.country || "-") + '</td><td class="mono">' + (h.loss_percent || 0).toFixed(1) + '%</td><td class="mono">' + (h.avg_ms || 0).toFixed(1) + "ms</td></tr>";
          });
          html += "</tbody></table></div>";
        }

        (tr.verdicts || []).forEach(function (v) {
          if (v.code === "HEALTHY") return;
          html += '<div style="margin-top:8px;font-size:12px;">';
          html += "<div><strong>" + esc(v.code) + ":</strong> " + esc(v.summary) + "</div>";
          (v.evidence || []).forEach(function (e) { html += '<div class="mono" style="color:var(--muted);">• ' + esc(e) + "</div>"; });
          (v.recommendations || []).forEach(function (a) { html += '<div style="color:#93c5fd;">→ ' + esc(a) + "</div>"; });
          html += "</div>";
        }
        if (tr.ping && tr.ping.ping) {
          var pd = tr.ping.ping;
          html += '<div class="mono" style="font-size:11.5px;color:var(--muted);margin-top:6px;">Ping (' + esc(pd.mode) + "): " + esc(pd.received) + "/" + esc(pd.sent) + " | Loss " + esc(pd.loss_percent) + "% | Min/P50/P95/Max " + esc(pd.min_ms) + "/" + esc(pd.p50_ms) + "/" + esc(pd.p95_ms) + "/" + esc(pd.max_ms) + "ms | Jitter " + esc(pd.jitter_ms) + "ms</div>";
        }
        if (tr.tls && tr.tls.tls) {
          var td = tr.tls.tls;
          html += '<div class="mono" style="font-size:11.5px;color:var(--muted);margin-top:4px;">TLS: ' + esc(td.tls_version || "-") + " " + esc(td.cipher_suite || "") + (td.alpn ? " [" + esc(td.alpn) + "]" : "") + (td.cert_issuer ? " | Issuer: " + esc(td.cert_issuer) : "") + " | Verified: " + (td.cert_verified ? "Yes" : "No") + "</div>";
        });
        html += "</div>";
      });

      if (hasMTR) {
        html += '<div id="mtrDiffSlot" style="margin-top:14px;padding-top:10px;border-top:1px solid var(--border);"><span class="mono" style="color:var(--muted);">Loading MTR Path Diff vs Healthy PoP...</span></div>';
      }
      html += "</div>";
      box.innerHTML = html;

      if (hasMTR) {
        loadMTRDiff(id);
      }
    } catch (err) {
      box.innerHTML = '<div class="detail-box">Error: ' + esc(err.message) + "</div>";
    }
  }

  async function loadMTRDiff(reportId) {
    var slot = document.getElementById("mtrDiffSlot");
    if (!slot) return;
    try {
      var diffResp = await fetchJSON("/api/v1/reports/" + encodeURIComponent(reportId) + "/mtr-diff");
      var targets = diffResp.targets || [];
      if (targets.length === 0) {
        slot.textContent = "";
        return;
      }
      var html = "<strong>MTR Path Side-by-Side Diff (Player vs Healthy PoP)</strong>";
      targets.forEach(function (t) {
        html += '<div style="margin-top:8px;">';
        html += '<div class="mono" style="margin-bottom:6px;color:#93c5fd;">' + esc(t.target_name) + " (" + esc(t.host) + "): " + esc(t.summary) + "</div>";
        html += '<table class="std"><thead><tr><th>TTL</th><th>Player Hop (IP / ASN / Country)</th><th>Player Loss/RTT</th><th>Healthy PoP Hop</th><th>PoP Loss/RTT</th><th>Delta</th></tr></thead><tbody>';
        (t.hops || []).forEach(function (h) {
          var pStr = h.player ? ((h.player.ip || "*") + (h.player.asn ? " AS" + h.player.asn : "") + (h.player.country ? " [" + h.player.country + "]" : "")) : "-";
          var pMet = h.player ? ((h.player.loss_percent || 0).toFixed(1) + "% / " + (h.player.avg_ms || 0).toFixed(1) + "ms") : "-";
          var bStr = h.baseline ? ((h.baseline.ip || "*") + (h.baseline.asn ? " AS" + h.baseline.asn : "") + (h.baseline.country ? " [" + h.baseline.country + "]" : "")) : "-";
          var bMet = h.baseline ? ((h.baseline.loss_percent || 0).toFixed(1) + "% / " + (h.baseline.avg_ms || 0).toFixed(1) + "ms") : "-";
          var flags = [];
          if (h.asn_diverged) flags.push('<span class="badge b-warn">ASN Diverged</span>');
          if (h.loss_delta >= 5) flags.push('<span class="badge b-crit">+' + esc(h.loss_delta.toFixed(1)) + "% loss</span>");
          if (h.rtt_delta_ms >= 50) flags.push('<span class="badge b-warn">+' + esc(h.rtt_delta_ms.toFixed(0)) + "ms</span>");
          html += '<tr><td class="mono">' + h.ttl + '</td><td class="mono">' + esc(pStr) + '</td><td class="mono">' + esc(pMet) + '</td><td class="mono">' + esc(bStr) + '</td><td class="mono">' + esc(bMet) + "</td><td>" + (flags.join(" ") || '<span class="mono" style="color:var(--muted);">-</span>') + "</td></tr>";
        });
        html += "</tbody></table></div>";
      });
      slot.innerHTML = html;
    } catch (err) {
      slot.innerHTML = '<span class="mono" style="color:var(--muted);">MTR Diff unavailable: ' + esc(err.message) + "</span>";
    }
  }

  function bindPillGroup(containerId, stateKey, onChange) {
    var root = document.getElementById(containerId);
    if (!root) return;
    root.addEventListener("click", function (ev) {
      var btn = ev.target.closest("button[data-val]");
      if (!btn) return;
      root.querySelectorAll("button[data-val]").forEach(function (b) { b.classList.remove("active"); });
      btn.classList.add("active");
      state[stateKey] = btn.getAttribute("data-val");
      if (onChange) onChange();
    });
  }

  // Built-in login form (HttpOnly signed session cookie)
  var loginForm = document.getElementById("loginForm");
  if (loginForm) {
    loginForm.addEventListener("submit", async function (ev) {
      ev.preventDefault();
      var errEl = document.getElementById("loginError");
      var btn = document.getElementById("loginSubmitBtn");
      var uEl = document.getElementById("loginUsername");
      var pEl = document.getElementById("loginPassword");
      if (errEl) errEl.textContent = "";
      if (btn) btn.disabled = true;
      try {
        await fetchJSON("/api/v1/auth/login", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            username: uEl ? uEl.value.trim() : "",
            password: pEl ? pEl.value : ""
          })
        });
        if (pEl) pEl.value = "";
        await initAuthAndLoad();
      } catch (err) {
        if (errEl) errEl.textContent = err && err.message ? err.message : "Login failed";
      } finally {
        if (btn) btn.disabled = false;
      }
    });
  }

  var logoutBtn = document.getElementById("logoutBtn");
  if (logoutBtn) {
    logoutBtn.addEventListener("click", async function () {
      try {
        await fetchJSON("/api/v1/auth/logout", { method: "POST" });
      } catch (_) {}
      await initAuthAndLoad();
    });
  }

  bindPillGroup("layerGroup", "layer", function () {
    updateDynamicTitles();
    document.getElementById("cellInspector").classList.remove("visible");
    loadHeatmap(false);
  });
  bindPillGroup("metricGroup", "metric", function () { loadHeatmap(false); });
  bindPillGroup("windowGroup", "window", function () { loadHeatmap(false); });
  bindPillGroup("focusGroup", "focus", function () { loadHeatmap(false); });

  document.getElementById("reportsTable").addEventListener("click", function (e) {
    var row = e.target.closest("tr[data-report-id]");
    if (row && row.dataset.reportId) {
      inspectReport(row.dataset.reportId);
    }
  });

  document.getElementById("dispatchBtn").addEventListener("click", async function () {
    var out = document.getElementById("dispatchOut");
    var proto = document.getElementById("dProto").value;
    var target = document.getElementById("dTarget").value.trim();
    var region = document.getElementById("dRegion").value.trim();
    var controlSNI = document.getElementById("dControlSNI").value.trim();
    if (!target) { out.innerHTML = '<span class="badge b-warn">Target required</span>'; return; }

    var body = {
      selector: region ? { region: region } : {},
      request: { protocol: proto, target: target }
    };
    if (proto === "tls" && controlSNI) body.request.tls = { control_sni: controlSNI };

    out.innerHTML = '<div class="mono" style="color:var(--muted);">Dispatching...</div>';
    try {
      var data = await fetchJSON("/api/v1/tasks/dispatch", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(body)
      });
      out.innerHTML = "<pre>" + esc(JSON.stringify(data, null, 2)) + "</pre>";
      loadAll(true);
    } catch (err) {
      out.innerHTML = '<div class="badge b-crit">' + esc(err.message) + "</div>";
    }
  });

  var issueTicketBtn = document.getElementById("issueTicketBtn");
  if (issueTicketBtn) {
    issueTicketBtn.addEventListener("click", async function () {
      var out = document.getElementById("ticketOut");
      var profile = (document.getElementById("tktProfile").value || "").trim();
      var region = (document.getElementById("tktRegion").value || "").trim();
      var note = (document.getElementById("tktNote").value || "").trim();
      var maxUses = parseInt(document.getElementById("tktMaxUses").value || "5", 10) || 5;
      out.innerHTML = '<span class="mono" style="color:var(--muted);">Creating ticket...</span>';
      try {
        var data = await fetchJSON("/api/v1/tickets", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ profile: profile, region: region, note: note, max_uses: maxUses, ttl_hours: 24 })
        });
        var fullURL = window.location.origin + data.share_path;
        var cliCmd = "vantaprobe diag --server " + window.location.origin + " --profile " + (profile || "quick-auto-diag") + " --ticket " + data.ticket.id + " --upload " + window.location.origin;
        out.innerHTML =
          '<div class="detail-box" style="margin-top:6px;font-size:12px;">' +
          '<div><strong>Ticket:</strong> <span class="mono">' + esc(data.ticket.id) + "</span></div>" +
          '<div style="margin-top:4px;"><strong>Web Self-Check Link:</strong> <a href="' + esc(data.share_path) + '" target="_blank" rel="noopener" class="mono">' + esc(fullURL) + "</a></div>" +
          '<div style="margin-top:4px;"><strong>CLI Command:</strong> <code class="mono">' + esc(cliCmd) + "</code></div>" +
          "</div>";
      } catch (err) {
        out.innerHTML = '<span class="badge b-crit">' + esc(err.message) + "</span>";
      }
    });
  }

  var importReportBtn = document.getElementById("importReportBtn");
  if (importReportBtn) {
    importReportBtn.addEventListener("click", async function () {
      var ta = document.getElementById("offlineReportJson");
      var out = document.getElementById("importOut");
      var raw = (ta.value || "").trim();
      if (!raw) {
        out.textContent = "Paste JSON first";
        return;
      }
      out.textContent = "Importing...";
      try {
        var data = await fetchJSON("/api/v1/reports/import", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: raw
        });
        ta.value = "";
        out.innerHTML = 'Imported <span class="badge b-ok">' + esc(data.report_id) + "</span> Scope: " + statusBadge(data.scope);
        loadAll(true);
      } catch (err) {
        out.innerHTML = '<span class="badge b-crit">' + esc(err.message) + "</span>";
      }
    });
  }

  var langSelectEl = document.getElementById("langSelect");
  if (langSelectEl) {
    langSelectEl.addEventListener("change", function (e) { applyLang(e.target.value, true); });
  }
  window.addEventListener("storage", function (e) {
    if (e.key === LANG_STORAGE_KEY || e.key === null) {
      applyLang(loadSavedLang(), false);
    }
  });
  document.getElementById("refreshBtn").addEventListener("click", function () { loadAll(true); });

  applyLang(loadSavedLang(), false);
  initAuthAndLoad();
})();
