/* ═══════════════════════════════════════════════════════
   InterVision IDS — Dashboard App Logic
   Live alerts, Chart.js charts, filters, toast notifications
═══════════════════════════════════════════════════════ */

"use strict";

/** ── Configuration ── */
const API_BASE = "";          // Same origin (served by Flask)
const REFRESH_MS = 3000;        // Poll interval
const MAX_ALERTS = 100;         // Max rows in table

/** ── Global state ── */
let allAlerts = [];
let prevAlertCount = 0;
let charts = {};

/** ── Helpers ── */
const $ = (id) => document.getElementById(id);

function formatTime(isoString) {
    try {
        const d = new Date(isoString);
        return d.toLocaleTimeString("en-US", {
            hour12: false,
            hour: "2-digit", minute: "2-digit", second: "2-digit"
        });
    } catch { return "—"; }
}

function sevClass(sev) {
    return `sev-badge sev-badge--${(sev || "info").toLowerCase()}`;
}

function sevLabel(sev) {
    const icons = { CRITICAL: "🔴", HIGH: "🟠", MEDIUM: "🟡", LOW: "🔵", INFO: "🟢" };
    return `${icons[sev] || "⚪"} ${sev || "INFO"}`;
}

function catClass(cat) {
    return `cat-badge cat-badge--${(cat || "unknown").replace("-", "_")}`;
}

function catLabel(cat) {
    const icons = {
        port_scan: "🔍", brute_force: "🔐",
        sql_injection: "💉", dos: "💥", unknown: "❓"
    };
    const labels = {
        port_scan: "Port Scan", brute_force: "Brute Force",
        sql_injection: "SQL Injection", dos: "DoS", unknown: "Unknown"
    };
    const key = (cat || "unknown").replace("-", "_");
    return `${icons[key] || "❓"} ${labels[key] || cat || "Unknown"}`;
}

function truncate(str, n = 60) {
    if (!str) return "—";
    return str.length > n ? str.slice(0, n) + "…" : str;
}

/** ── Toast ── */
function showToast(message, type = "info") {
    const container = $("toast-container");
    const toast = document.createElement("div");
    toast.className = `toast toast--${type}`;
    toast.textContent = message;
    container.appendChild(toast);
    setTimeout(() => toast.remove(), 3200);
}

/** ── Stat Cards ── */
function updateStats(stats) {
    $("stat-total").textContent = stats.total ?? 0;
    $("stat-critical").textContent = (stats.by_severity || {}).CRITICAL ?? 0;
    $("stat-high").textContent = (stats.by_severity || {}).HIGH ?? 0;

    const topIPs = stats.top_src_ips || [];
    if (topIPs.length > 0) {
        $("stat-top-ip").textContent = topIPs[0].ip;
        $("stat-top-ip-count").textContent = `${topIPs[0].count} alert(s)`;
    } else {
        $("stat-top-ip").textContent = "—";
        $("stat-top-ip-count").textContent = "No data yet";
    }
}

/** ── Top IPs Panel ── */
function updateIPList(topIPs) {
    const container = $("ip-list");
    $("badge-ips").textContent = `${topIPs.length} sources`;

    if (!topIPs.length) {
        container.innerHTML = `<div class="empty-state">
      <div class="empty-icon">🔍</div><p>No data yet</p></div>`;
        return;
    }

    const max = topIPs[0]?.count || 1;
    container.innerHTML = topIPs.map((item, i) => `
    <div class="ip-item">
      <span class="ip-rank">${i + 1}</span>
      <span class="ip-addr">${item.ip}</span>
      <div class="ip-bar-wrap">
        <div class="ip-bar" style="width:${Math.round((item.count / max) * 100)}%"></div>
      </div>
      <span class="ip-count">${item.count}</span>
    </div>
  `).join("");
}

/** ── Chart.js Charts ── */
const CHART_COLORS = {
    port_scan: "#8b5cf6",
    brute_force: "#ff4757",
    sql_injection: "#ff7f2a",
    dos: "#ec4899",
    unknown: "#64748b",
    CRITICAL: "#ff4757",
    HIGH: "#ff7f2a",
    MEDIUM: "#ffd32a",
    LOW: "#3b82f6",
    INFO: "#10b981",
};

const CHART_DEFAULTS = {
    plugins: {
        legend: {
            position: "bottom",
            labels: {
                color: "#94a3b8",
                boxWidth: 10,
                padding: 12,
                font: { size: 11, family: "Inter" }
            }
        },
        tooltip: {
            backgroundColor: "rgba(13, 20, 36, 0.95)",
            borderColor: "rgba(0, 212, 255, 0.2)",
            borderWidth: 1,
            titleColor: "#e2e8f0",
            bodyColor: "#94a3b8",
            padding: 10,
            cornerRadius: 8,
        }
    }
};

function initCharts() {
    // Category doughnut
    charts.category = new Chart($("chart-category"), {
        type: "doughnut",
        data: {
            labels: [], datasets: [{
                data: [], backgroundColor: [], borderWidth: 2,
                borderColor: "rgba(7,11,20,0.8)", hoverOffset: 6
            }]
        },
        options: {
            ...CHART_DEFAULTS,
            cutout: "65%",
            maintainAspectRatio: false,
        }
    });

    // Severity doughnut
    charts.severity = new Chart($("chart-severity"), {
        type: "doughnut",
        data: {
            labels: [], datasets: [{
                data: [], backgroundColor: [], borderWidth: 2,
                borderColor: "rgba(7,11,20,0.8)", hoverOffset: 6
            }]
        },
        options: {
            ...CHART_DEFAULTS,
            cutout: "65%",
            maintainAspectRatio: false,
        }
    });
}

function updateCharts(stats) {
    // Category chart
    const catData = stats.by_category || {};
    const catKeys = Object.keys(catData);
    $("badge-categories").textContent = `${catKeys.length} types`;

    charts.category.data.labels = catKeys.map(k => catLabel(k).replace(/^[^ ]+ /, ""));
    charts.category.data.datasets[0].data = catKeys.map(k => catData[k]);
    charts.category.data.datasets[0].backgroundColor = catKeys.map(k => CHART_COLORS[k] || "#64748b");
    charts.category.update("none");

    // Severity chart
    const sevData = stats.by_severity || {};
    const sevKeys = Object.keys(sevData);
    $("badge-severity").textContent = `${sevKeys.length} levels`;

    charts.severity.data.labels = sevKeys;
    charts.severity.data.datasets[0].data = sevKeys.map(k => sevData[k]);
    charts.severity.data.datasets[0].backgroundColor = sevKeys.map(k => CHART_COLORS[k] || "#64748b");
    charts.severity.update("none");
}

/** ── Alert Table ── */
function buildRow(alert, isNew = false) {
    const dst = [alert.dst_ip, alert.dst_port].filter(Boolean).join(":");
    return `
    <tr class="${isNew ? "alert-new" : ""}">
      <td><span class="mono">${formatTime(alert.timestamp)}</span></td>
      <td><span class="${sevClass(alert.severity)}">${sevLabel(alert.severity)}</span></td>
      <td><span class="${catClass(alert.category)}">${catLabel(alert.category)}</span></td>
      <td style="max-width:220px;overflow:hidden;text-overflow:ellipsis" title="${alert.rule || ''}">
        <span style="font-size:0.77rem">${truncate(alert.rule, 35)}</span>
      </td>
      <td><span class="mono">${alert.src_ip || "—"}</span></td>
      <td><span class="mono" style="color:var(--text-secondary)">${dst || "—"}</span></td>
      <td><span style="font-size:0.72rem;color:var(--text-muted)">${alert.protocol || "—"}</span></td>
      <td style="max-width:260px;overflow:hidden;text-overflow:ellipsis" title="${alert.description || ''}">
        <span style="font-size:0.75rem;color:var(--text-secondary)">${truncate(alert.description, 50)}</span>
      </td>
    </tr>
  `;
}

function updateAlertTable(alerts) {
    const tbody = $("alert-tbody");
    const sevF = $("filter-severity").value;
    const catF = $("filter-category").value;

    const newCount = alerts.length;
    const hasNew = newCount > prevAlertCount;

    let filtered = alerts;
    if (sevF) filtered = filtered.filter(a => a.severity === sevF);
    if (catF) filtered = filtered.filter(a => a.category === catF);

    $("badge-alerts").textContent = `${filtered.length} alerts`;

    if (!filtered.length) {
        tbody.innerHTML = `<tr><td colspan="8">
      <div class="empty-state">
        <div class="empty-icon">🛡️</div>
        <p>No alerts match filter</p>
        <small>Run a simulation script to generate alerts</small>
      </div>
    </td></tr>`;
        return;
    }

    const rows = filtered.slice(0, MAX_ALERTS).map((a, i) =>
        buildRow(a, hasNew && i < (newCount - prevAlertCount))
    ).join("");

    tbody.innerHTML = rows;

    if (hasNew && newCount > prevAlertCount) {
        const diff = newCount - prevAlertCount;
        showToast(`🚨 ${diff} new alert${diff > 1 ? "s" : ""} detected!`, "alert");
        prevAlertCount = newCount;
    }
}

/** ── Timestamp ── */
function updateTimestamp() {
    $("last-update").textContent = new Date().toLocaleTimeString("en-US", {
        hour12: false, hour: "2-digit", minute: "2-digit", second: "2-digit"
    });
}

/** ── Fetch Loop ── */
async function fetchAndUpdate() {
    try {
        const [alertsRes, statsRes] = await Promise.all([
            fetch(`${API_BASE}/api/alerts?limit=${MAX_ALERTS}`),
            fetch(`${API_BASE}/api/stats`),
        ]);

        if (!alertsRes.ok || !statsRes.ok) throw new Error("API error");

        const alerts = await alertsRes.json();
        const stats = await statsRes.json();

        allAlerts = alerts;

        updateStats(stats);
        updateIPList(stats.top_src_ips || []);
        updateCharts(stats);
        updateAlertTable(alerts);
        updateTimestamp();

        // Status indicator
        $("status-pill").style.background = "rgba(16,185,129,0.1)";
        $("status-text").textContent = "MONITORING";

    } catch (err) {
        console.warn("Fetch failed:", err.message);
        $("status-pill").style.background = "rgba(255,71,87,0.1)";
        $("status-text").textContent = "OFFLINE";
    }
}

/** ── Clear Alerts ── */
$("btn-clear").addEventListener("click", async () => {
    if (!confirm("Clear all alerts? This cannot be undone.")) return;
    try {
        const res = await fetch(`${API_BASE}/api/clear`, { method: "POST" });
        if (res.ok) {
            allAlerts = [];
            prevAlertCount = 0;
            showToast("✅ All alerts cleared.", "info");
            await fetchAndUpdate();
        }
    } catch {
        showToast("❌ Failed to clear alerts.", "alert");
    }
});

/** ── Filter listeners ── */
$("filter-severity").addEventListener("change", () => updateAlertTable(allAlerts));
$("filter-category").addEventListener("change", () => updateAlertTable(allAlerts));

/** ── Boot ── */
initCharts();
fetchAndUpdate();
setInterval(fetchAndUpdate, REFRESH_MS);
