// VantaProbe 3D Linked Heatmap Renderer (Geo Choropleth + Spatial Attribution Matrix + Time-Bucket Heatmap)
// Uses pure DOM/SVG APIs with zero external CDN dependencies.
window.VantaHeatmap = (function () {
  var SVG_NS = "http://www.w3.org/2000/svg";

  function el(tag, cls, text) {
    var node = document.createElement(tag);
    if (cls) node.className = cls;
    if (text != null) node.textContent = String(text);
    return node;
  }

  function svgEl(tag, attrs) {
    var node = document.createElementNS(SVG_NS, tag);
    if (attrs) {
      Object.keys(attrs).forEach(function (k) {
        node.setAttribute(k, String(attrs[k]));
      });
    }
    return node;
  }

  function colorForSuccess(rate) {
    if (rate >= 95) return { bg: "rgba(34, 197, 94, 0.78)", fg: "#052e16" };
    if (rate >= 85) return { bg: "rgba(132, 204, 22, 0.75)", fg: "#1a2e05" };
    if (rate >= 70) return { bg: "rgba(245, 158, 11, 0.80)", fg: "#2b1600" };
    if (rate >= 40) return { bg: "rgba(249, 115, 22, 0.82)", fg: "#fff" };
    return { bg: "rgba(239, 68, 68, 0.86)", fg: "#fff" };
  }

  function colorForLatency(ms) {
    if (ms < 60) return { bg: "rgba(34, 197, 94, 0.75)", fg: "#052e16" };
    if (ms < 150) return { bg: "rgba(56, 189, 248, 0.72)", fg: "#082f49" };
    if (ms < 300) return { bg: "rgba(245, 158, 11, 0.80)", fg: "#2b1600" };
    if (ms < 700) return { bg: "rgba(249, 115, 22, 0.82)", fg: "#fff" };
    return { bg: "rgba(239, 68, 68, 0.86)", fg: "#fff" };
  }

  function colorForIncidentCount(cnt, maxCnt) {
    if (cnt <= 0) return { bg: "#1a243f", fg: "#64748b" };
    var ratio = maxCnt > 0 ? cnt / maxCnt : 1;
    if (ratio <= 0.25) return { bg: "rgba(245, 158, 11, 0.58)", fg: "#fff" };
    if (ratio <= 0.6) return { bg: "rgba(249, 115, 22, 0.78)", fg: "#fff" };
    return { bg: "rgba(239, 68, 68, 0.88)", fg: "#fff" };
  }

  function metricValue(cell, metric) {
    if (metric === "est_p95_ms") return cell.est_p95_ms || 0;
    if (metric === "avg_ms") return cell.avg_ms || 0;
    return cell.success_rate != null ? cell.success_rate : 0;
  }

  function metricColor(cell, metric) {
    if (metric === "est_p95_ms" || metric === "avg_ms") {
      return colorForLatency(metricValue(cell, metric));
    }
    return colorForSuccess(metricValue(cell, metric));
  }

  function formatMetricShort(cell, metric) {
    if (metric === "est_p95_ms") return Math.round(cell.est_p95_ms || 0) + "ms";
    if (metric === "avg_ms") return Math.round(cell.avg_ms || 0) + "ms";
    return Math.round(cell.success_rate || 0) + "%";
  }

  function showTooltip(ttEl, ev, title, rows) {
    if (!ttEl) return;
    ttEl.textContent = "";
    ttEl.appendChild(el("div", "tt-title", title));
    rows.forEach(function (pair) {
      var r = el("div", "tt-row");
      r.appendChild(el("span", "", pair[0]));
      r.appendChild(el("strong", "", pair[1]));
      ttEl.appendChild(r);
    });
    ttEl.style.display = "block";
    var x = Math.min(window.innerWidth - 315, ev.clientX + 14);
    var y = Math.min(window.innerHeight - 170, ev.clientY + 14);
    ttEl.style.left = Math.max(8, x) + "px";
    ttEl.style.top = Math.max(8, y) + "px";
  }

  function hideTooltip(ttEl) {
    if (ttEl) ttEl.style.display = "none";
  }

  function rowEntityKey(c) {
    var ctry = c.country || c.region || "GLOBAL";
    var asnPart = c.asn ? "AS" + c.asn : "No-ASN";
    return ctry + " · " + asnPart + (c.isp ? " (" + c.isp.slice(0, 14) + ")" : "");
  }

  function formatBucketLabel(iso, windowKey) {
    var d = new Date(iso);
    if (isNaN(d.getTime())) return iso;
    var hh = String(d.getHours()).padStart(2, "0");
    var mm = String(d.getMinutes()).padStart(2, "0");
    if (windowKey === "7d" || windowKey === "24h") {
      var mo = String(d.getMonth() + 1).padStart(2, "0");
      var dd = String(d.getDate()).padStart(2, "0");
      return mo + "-" + dd + " " + hh + ":" + mm;
    }
    return hh + ":" + mm;
  }

  // 1. Render Offline World Geo Choropleth + PoP Markers
  function renderGeo(container, legendEl, data, opts) {
    container.textContent = "";
    legendEl.textContent = "";

    var mapLib = window.VantaWorldMap;
    var focus = (mapLib.focusViews[opts.focus] || mapLib.focusViews.GLOBAL).viewBox;
    var svg = svgEl("svg", { class: "map-svg", viewBox: focus, preserveAspectRatio: "xMidYMid meet" });

    // Subtle ocean graticule lines
    for (var gx = 100; gx < 1000; gx += 100) {
      svg.appendChild(svgEl("line", { x1: gx, y1: 0, x2: gx, y2: 500, stroke: "#131e38", "stroke-width": 0.6 }));
    }
    for (var gy = 100; gy < 500; gy += 100) {
      svg.appendChild(svgEl("line", { x1: 0, y1: gy, x2: 1000, y2: gy, stroke: "#131e38", "stroke-width": 0.6 }));
    }

    var geoByISO = {};
    var maxIncidents = 0;
    if (opts.layer === "probes") {
      (data.probes && data.probes.geo || []).forEach(function (g) {
        geoByISO[String(g.country || "").toUpperCase()] = g;
      });
    } else {
      (data.reports && data.reports.geo || []).forEach(function (g) {
        var iso = String(g.country || "").toUpperCase();
        geoByISO[iso] = g;
        var cnt = g.critical_count || g.total_reports || 0;
        if (cnt > maxIncidents) maxIncidents = cnt;
      });
    }

    mapLib.list.forEach(function (country) {
      var stats = geoByISO[country.iso];
      var fill = "#1a243f";
      if (stats) {
        if (opts.layer === "probes") {
          fill = metricColor(stats, opts.metric).bg;
        } else {
          fill = colorForIncidentCount(stats.critical_count || stats.total_reports || 0, maxIncidents).bg;
        }
      }
      var cls = "map-country" + (opts.selectedCountry === country.iso ? " selected" : "");
      var p = svgEl("path", { d: country.path, fill: fill, class: cls, "data-iso": country.iso });

      p.addEventListener("mousemove", function (ev) {
        var rows = [];
        if (!stats) {
          rows.push(["Telemetry", "No data in window"]);
        } else if (opts.layer === "probes") {
          rows.push(["Runs", stats.total + " (" + stats.success_count + " ok / " + stats.fail_count + " fail)"]);
          rows.push(["Success Rate", (stats.success_rate || 0).toFixed(1) + "%"]);
          rows.push(["Avg / Est P95", (stats.avg_ms || 0).toFixed(1) + "ms / " + (stats.est_p95_ms || 0).toFixed(1) + "ms"]);
          if (stats.top_error) rows.push(["Top Error", stats.top_error]);
        } else {
          rows.push(["Reports", stats.total_reports + " (" + stats.critical_count + " critical)"]);
          if (stats.degraded_count) rows.push(["Degraded", String(stats.degraded_count)]);
          if (stats.top_verdict) rows.push(["Top Verdict", stats.top_verdict]);
        }
        rows.push(["Action", "Click to filter Matrix & Timeline"]);
        showTooltip(opts.tooltipEl, ev, country.name + " (" + country.iso + ")", rows);
      });
      p.addEventListener("mouseleave", function () { hideTooltip(opts.tooltipEl); });
      p.addEventListener("click", function () {
        if (opts.onSelectCountry) opts.onSelectCountry(country.iso);
      });
      svg.appendChild(p);
    });

    // Overlay PoP Agent Markers by country centroid
    var agentsByISO = {};
    (opts.agents || []).forEach(function (a) {
      var iso = String(a.country || (a.region && a.region.length === 2 ? a.region : "")).toUpperCase();
      if (!iso || !mapLib.byISO[iso]) return;
      if (!agentsByISO[iso]) agentsByISO[iso] = { online: 0, total: 0, ids: [] };
      agentsByISO[iso].total++;
      if (a.status === "online") agentsByISO[iso].online++;
      agentsByISO[iso].ids.push(a.id);
    });
    Object.keys(agentsByISO).forEach(function (iso) {
      var c = mapLib.byISO[iso];
      var info = agentsByISO[iso];
      var isOnline = info.online > 0;
      var col = isOnline ? "#38bdf8" : "#64748b";
      var g = svgEl("g", { class: "pop-marker" });
      if (isOnline) {
        g.appendChild(svgEl("circle", { cx: c.cx, cy: c.cy, r: 7, class: "pop-pulse", stroke: col }));
      }
      g.appendChild(svgEl("circle", { cx: c.cx, cy: c.cy, r: 3.5, fill: col, stroke: "#080d1a", "stroke-width": 1 }));
      g.addEventListener("mousemove", function (ev) {
        showTooltip(opts.tooltipEl, ev, "PoP Agents in " + c.name + " (" + iso + ")", [
          ["Online / Total", info.online + " / " + info.total],
          ["Agents", info.ids.slice(0, 4).join(", ")]
        ]);
      });
      g.addEventListener("mouseleave", function () { hideTooltip(opts.tooltipEl); });
      g.addEventListener("click", function () {
        if (opts.onSelectCountry) opts.onSelectCountry(iso);
      });
      svg.appendChild(g);
    });

    container.appendChild(svg);

    // Build Legend
    var items = [];
    if (opts.layer === "reports") {
      items = [
        ["#1a243f", "No Reports"],
        ["rgba(245, 158, 11, 0.58)", "Low Volume"],
        ["rgba(249, 115, 22, 0.78)", "Elevated"],
        ["rgba(239, 68, 68, 0.88)", "Hotspot"],
        ["#38bdf8", "Online PoP"]
      ];
    } else if (opts.metric === "success_rate") {
      items = [
        ["#1a243f", "No Telemetry"],
        ["rgba(34, 197, 94, 0.78)", ">=95%"],
        ["rgba(132, 204, 22, 0.75)", "85-95%"],
        ["rgba(245, 158, 11, 0.80)", "70-85%"],
        ["rgba(249, 115, 22, 0.82)", "40-70%"],
        ["rgba(239, 68, 68, 0.86)", "<40%"],
        ["#38bdf8", "Online PoP"]
      ];
    } else {
      items = [
        ["#1a243f", "No Telemetry"],
        ["rgba(34, 197, 94, 0.75)", "<60ms"],
        ["rgba(56, 189, 248, 0.72)", "60-150ms"],
        ["rgba(245, 158, 11, 0.80)", "150-300ms"],
        ["rgba(249, 115, 22, 0.82)", "300-700ms"],
        ["rgba(239, 68, 68, 0.86)", ">=700ms"]
      ];
    }
    items.forEach(function (pair) {
      var li = el("span", "legend-item");
      var sw = el("span", "swatch");
      sw.style.background = pair[0];
      li.appendChild(sw);
      li.appendChild(document.createTextNode(pair[1]));
      legendEl.appendChild(li);
    });
  }

  var MATRIX_HIDE_INACTIVE_MS = 60 * 60 * 1000; // Hide inactive ASN/target cells after 1 hour without telemetry
  var MATRIX_STALE_GRACE_MS = 5 * 60 * 1000;    // Grace period before marking a missed-bucket cell stale

  function effectiveCountry(country, region) {
    var c = String(country || "").trim().toUpperCase();
    if (c.length === 2) return c;
    var r = String(region || "").trim().toUpperCase();
    if (r.length === 2 && r !== "EU") return r;
    return c || r;
  }

  function formatAgeShort(ms) {
    if (isNaN(ms) || ms < 0) return "";
    var mins = Math.floor(ms / 60000);
    if (mins < 1) return "<1m ago";
    if (mins < 60) return mins + "m ago";
    var hrs = Math.floor(mins / 60);
    var rem = mins % 60;
    return rem > 0 ? (hrs + "h " + rem + "m ago") : (hrs + "h ago");
  }

  // 2. Render Spatial Attribution Matrix Heatmap
  function renderMatrix(container, inspectorEl, data, opts) {
    container.textContent = "";
    var cells = opts.layer === "probes"
      ? (data.probes && data.probes.matrix || [])
      : (data.reports && data.reports.matrix || []);

    if (cells.length === 0) {
      container.appendChild(el("div", "empty", "No matrix telemetry in selected window / filters."));
      return;
    }

    var nowMs = data && data.until ? Date.parse(data.until) : Date.now();
    if (isNaN(nowMs)) nowMs = Date.now();
    var bucketMs = ((data && data.bucket_sec) || 900) * 1000;

    var onlineASNSet = {};
    var hasAgentInventory = Array.isArray(opts.agents) && opts.agents.length > 0;
    (opts.agents || []).forEach(function (a) {
      if (String(a.status || "").toLowerCase() !== "online") return;
      var ctry = effectiveCountry(a.country, a.region);
      onlineASNSet[ctry + "|" + (a.asn || 0)] = true;
    });

    var latestBucketMs = NaN;
    if (opts.layer === "probes") {
      ((data.probes && data.probes.timeseries) || []).forEach(function (t) {
        var bms = Date.parse(t.bucket_start);
        if (!isNaN(bms) && (isNaN(latestBucketMs) || bms > latestBucketMs)) {
          latestBucketMs = bms;
        }
      });
    }

    var rowOrder = [];
    var colOrder = [];
    var rowSet = {};
    var colSet = {};
    var rowHasActive = {};
    var grid = {};
    var cellMeta = {};
    var maxReportCount = 0;

    cells.forEach(function (c) {
      var isStale = false;
      var ageMs = NaN;
      if (opts.layer === "probes") {
        var lastSeenMs = c.last_seen_at ? Date.parse(c.last_seen_at) : NaN;
        if (!isNaN(lastSeenMs)) {
          ageMs = Math.max(0, nowMs - lastSeenMs);
          if (ageMs > MATRIX_HIDE_INACTIVE_MS) {
            return;
          }
        }
        var ctry = effectiveCountry(c.country, c.region);
        var hasOnlineAgent = !hasAgentInventory || Boolean(onlineASNSet[ctry + "|" + (c.asn || 0)]);
        var missedLatestBucket = !isNaN(lastSeenMs) && ageMs >= MATRIX_STALE_GRACE_MS &&
          ((!isNaN(latestBucketMs) && lastSeenMs < latestBucketMs) || ageMs >= bucketMs);
        isStale = !hasOnlineAgent || missedLatestBucket;
      }

      var rk = rowEntityKey(c);
      var ck = opts.layer === "probes"
        ? (c.target_host + " (" + c.protocol + ")")
        : c.verdict_code;
      if (!rowSet[rk]) { rowSet[rk] = true; rowOrder.push(rk); }
      if (!colSet[ck]) { colSet[ck] = true; colOrder.push(ck); }
      if (!isStale) rowHasActive[rk] = true;
      grid[rk + "||" + ck] = c;
      cellMeta[rk + "||" + ck] = { stale: isStale, ageMs: ageMs };
      if (opts.layer === "reports" && c.count > maxReportCount) maxReportCount = c.count;
    });

    if (rowOrder.length === 0) {
      container.appendChild(el("div", "empty", "No active matrix telemetry in the last 1h."));
      return;
    }

    if (opts.layer === "probes") {
      rowOrder.sort(function (a, b) {
        var aa = Boolean(rowHasActive[a]);
        var bb = Boolean(rowHasActive[b]);
        if (aa !== bb) return aa ? -1 : 1;
        return 0;
      });
    }

    var table = el("table", "hm-table");
    var thead = document.createElement("thead");
    var htr = document.createElement("tr");
    htr.appendChild(el("th", "row-head", opts.layer === "probes" ? "Region / ASN" : "Region / ASN"));
    colOrder.forEach(function (col) {
      var th = el("th", "", col);
      th.title = col;
      htr.appendChild(th);
    });
    thead.appendChild(htr);
    table.appendChild(thead);

    var tbody = document.createElement("tbody");
    rowOrder.forEach(function (rk) {
      var tr = document.createElement("tr");
      tr.appendChild(el("td", "row-label", rk));
      colOrder.forEach(function (ck) {
        var cell = grid[rk + "||" + ck];
        var meta = cellMeta[rk + "||" + ck] || { stale: false, ageMs: NaN };
        var td = document.createElement("td");
        if (!cell) {
          td.className = "hm-cell empty-cell";
          td.textContent = "-";
          tr.appendChild(td);
          return;
        }
        if (opts.layer === "probes" && meta.stale) {
          td.className = "hm-cell stale-cell";
          td.textContent = "-";
        } else {
          td.className = "hm-cell";
          var colStyle;
          if (opts.layer === "probes") {
            colStyle = metricColor(cell, opts.metric);
            td.textContent = formatMetricShort(cell, opts.metric);
          } else {
            colStyle = colorForIncidentCount(cell.count, maxReportCount);
            td.textContent = String(cell.count);
          }
          td.style.background = colStyle.bg;
          td.style.color = colStyle.fg;
        }

        td.addEventListener("mousemove", function (ev) {
          var rows = [];
          if (opts.layer === "probes") {
            if (meta.stale) {
              var ageTxt = formatAgeShort(meta.ageMs);
              rows.push(["Status", "Inactive / No monitoring" + (ageTxt ? " (" + ageTxt + ")" : "")]);
            }
            rows.push(["Samples", cell.total + " (" + cell.success_count + " ok / " + cell.fail_count + " fail)"]);
            rows.push(["Success Rate", (cell.success_rate || 0).toFixed(1) + "%"]);
            rows.push(["Avg / Est P95 / Max", (cell.avg_ms || 0).toFixed(1) + " / " + (cell.est_p95_ms || 0).toFixed(1) + " / " + (cell.max_ms || 0).toFixed(1) + "ms"]);
            if (cell.top_error) rows.push(["Top Error", cell.top_error]);
            rows.push(["Action", "Click to inspect & re-probe"]);
          } else {
            rows.push(["Incidents", String(cell.count)]);
            if (cell.latest_scope) rows.push(["Latest Scope", cell.latest_scope]);
            rows.push(["Action", "Click to filter country"]);
          }
          showTooltip(opts.tooltipEl, ev, rk + " → " + ck, rows);
        });
        td.addEventListener("mouseleave", function () { hideTooltip(opts.tooltipEl); });
        td.addEventListener("click", function () {
          if (opts.layer === "probes") {
            renderCellInspector(inspectorEl, cell, opts.onPrefillDispatch);
          } else if (cell.country && opts.onSelectCountry) {
            opts.onSelectCountry(cell.country);
          }
        });
        tr.appendChild(td);
      });
      tbody.appendChild(tr);
    });
    table.appendChild(tbody);
    container.appendChild(table);
  }

  function renderCellInspector(inspectorEl, cell, onPrefillDispatch) {
    if (!inspectorEl) return;
    inspectorEl.textContent = "";
    inspectorEl.classList.add("visible");

    var head = el("div", "");
    head.style.display = "flex";
    head.style.justifyContent = "space-between";
    head.style.alignItems = "center";
    head.style.flexWrap = "wrap";
    head.style.gap = "8px";

    var title = el("strong", "mono",
      (cell.country || cell.region || "-") +
      (cell.asn ? " AS" + cell.asn : "") +
      " → " + cell.target_host + " [" + cell.protocol + "]"
    );
    head.appendChild(title);

    var actions = el("div", "hm-group");
    var reprobeBtn = el("button", "primary", "Prefill On-Demand Re-Probe");
    reprobeBtn.addEventListener("click", function () {
      if (onPrefillDispatch) onPrefillDispatch(cell);
    });
    var closeBtn = el("button", "", "Close");
    closeBtn.addEventListener("click", function () {
      inspectorEl.classList.remove("visible");
    });
    actions.appendChild(reprobeBtn);
    actions.appendChild(closeBtn);
    head.appendChild(actions);
    inspectorEl.appendChild(head);

    var summary = el("div", "mono",
      "Total=" + cell.total +
      " | Success=" + cell.success_count +
      " (" + (cell.success_rate || 0).toFixed(1) + "%)" +
      " | Avg=" + (cell.avg_ms || 0).toFixed(1) + "ms" +
      " | Est P95=" + (cell.est_p95_ms || 0).toFixed(1) + "ms" +
      " | Max=" + (cell.max_ms || 0).toFixed(1) + "ms" +
      (cell.top_error ? " | TopErr=" + cell.top_error : "")
    );
    summary.style.marginTop = "6px";
    summary.style.color = "var(--muted)";
    inspectorEl.appendChild(summary);

    var b = cell.latency_buckets || {};
    var bars = el("div", "bucket-bars");
    [
      ["<50ms", b.lt_50ms || 0],
      ["50-150ms", b.ms_50_150 || 0],
      ["150-300ms", b.ms_150_300 || 0],
      ["300-800ms", b.ms_300_800 || 0],
      [">=800ms", b.gt_800ms || 0]
    ].forEach(function (pair) {
      var box = el("div", "bucket-box");
      box.appendChild(el("div", "", pair[0]));
      box.appendChild(el("div", "b-cnt", String(pair[1])));
      bars.appendChild(box);
    });
    inspectorEl.appendChild(bars);
  }

  // 3. Render Time-Bucket Heatmap (Time x Region/ASN)
  function renderTimeseries(container, data, opts) {
    container.textContent = "";
    var cells = opts.layer === "probes"
      ? (data.probes && data.probes.timeseries || [])
      : (data.reports && data.reports.timeseries || []);

    if (cells.length === 0) {
      container.appendChild(el("div", "empty", "No time-bucket telemetry in selected window / filters."));
      return;
    }

    var rowOrder = [];
    var colOrder = [];
    var rowSet = {};
    var colSet = {};
    var grid = {};
    var maxReportCount = 0;

    cells.forEach(function (c) {
      var rk = rowEntityKey(c);
      var ck = c.bucket_start;
      if (!rowSet[rk]) { rowSet[rk] = true; rowOrder.push(rk); }
      if (!colSet[ck]) { colSet[ck] = true; colOrder.push(ck); }
      grid[rk + "||" + ck] = c;
      if (opts.layer === "reports") {
        var cnt = c.critical_count || c.total_reports || 0;
        if (cnt > maxReportCount) maxReportCount = cnt;
      }
    });
    colOrder.sort();

    var table = el("table", "hm-table");
    var thead = document.createElement("thead");
    var htr = document.createElement("tr");
    htr.appendChild(el("th", "row-head", "Region / ASN"));
    colOrder.forEach(function (iso) {
      htr.appendChild(el("th", "", formatBucketLabel(iso, opts.window)));
    });
    thead.appendChild(htr);
    table.appendChild(thead);

    var tbody = document.createElement("tbody");
    rowOrder.forEach(function (rk) {
      var tr = document.createElement("tr");
      tr.appendChild(el("td", "row-label", rk));
      colOrder.forEach(function (ck) {
        var cell = grid[rk + "||" + ck];
        var td = document.createElement("td");
        if (!cell) {
          td.className = "hm-cell ts-cell empty-cell";
          td.textContent = "";
          tr.appendChild(td);
          return;
        }
        td.className = "hm-cell ts-cell";
        var colStyle;
        if (opts.layer === "probes") {
          colStyle = metricColor(cell, opts.metric);
          td.textContent = formatMetricShort(cell, opts.metric);
        } else {
          var cnt = cell.critical_count || cell.total_reports || 0;
          colStyle = colorForIncidentCount(cnt, maxReportCount);
          td.textContent = String(cell.total_reports || 0);
        }
        td.style.background = colStyle.bg;
        td.style.color = colStyle.fg;

        td.addEventListener("mousemove", function (ev) {
          var rows = [["Bucket", formatBucketLabel(ck, opts.window)]];
          if (opts.layer === "probes") {
            rows.push(["Runs", cell.total + " (" + cell.success_count + " ok / " + cell.fail_count + " fail)"]);
            rows.push(["Success Rate", (cell.success_rate || 0).toFixed(1) + "%"]);
            rows.push(["Avg / Est P95", (cell.avg_ms || 0).toFixed(1) + "ms / " + (cell.est_p95_ms || 0).toFixed(1) + "ms"]);
          } else {
            rows.push(["Total Reports", String(cell.total_reports || 0)]);
            rows.push(["Critical", String(cell.critical_count || 0)]);
          }
          showTooltip(opts.tooltipEl, ev, rk, rows);
        });
        td.addEventListener("mouseleave", function () { hideTooltip(opts.tooltipEl); });
        tr.appendChild(td);
      });
      tbody.appendChild(tr);
    });
    table.appendChild(tbody);
    container.appendChild(table);
  }

  return {
    renderGeo: renderGeo,
    renderMatrix: renderMatrix,
    renderTimeseries: renderTimeseries
  };
})();
