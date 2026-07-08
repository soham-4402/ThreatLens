/**
 * Dashboard client logic.
 *
 * Talks ONLY to the read-API endpoint defined in config.js. Never touches
 * AWS directly, never holds credentials. Pure fetch + render.
 */

(function () {
  "use strict";

  const state = {
    alerts: [],
    severityFilter: "",
    pollTimer: null,
  };

  const el = {
    body: document.getElementById("alerts-body"),
    statusDot: document.getElementById("connection-status"),
    lastUpdated: document.getElementById("last-updated"),
    severityFilter: document.getElementById("severity-filter"),
    refreshBtn: document.getElementById("refresh-btn"),
    counts: {
      CRITICAL: document.getElementById("count-critical"),
      HIGH: document.getElementById("count-high"),
      MEDIUM: document.getElementById("count-medium"),
      LOW: document.getElementById("count-low"),
    },
  };

  function escapeHtml(value) {
    // Prevent XSS from any alert field that ends up containing unexpected content
    const div = document.createElement("div");
    div.textContent = value == null ? "" : String(value);
    return div.innerHTML;
  }

  function setStatus(ok) {
    el.statusDot.classList.remove("status-ok", "status-error", "status-unknown");
    el.statusDot.classList.add(ok ? "status-ok" : "status-error");
  }

  function updateCounts(alerts) {
    const tally = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0 };
    alerts.forEach((a) => {
      if (tally[a.severity] !== undefined) tally[a.severity] += 1;
    });
    Object.keys(tally).forEach((sev) => {
      if (el.counts[sev]) el.counts[sev].textContent = tally[sev];
    });
  }

  function renderAlerts(alerts) {
    if (!alerts.length) {
      el.body.innerHTML = '<tr><td colspan="5" class="empty-state">No alerts found.</td></tr>';
      return;
    }

    el.body.innerHTML = alerts
      .map((a) => {
        const sevClass = `severity-${(a.severity || "").toLowerCase()}`;
        return `
          <tr>
            <td><span class="badge ${sevClass}">${escapeHtml(a.severity)}</span></td>
            <td>${escapeHtml(a.alert_type)}</td>
            <td>${escapeHtml(a.source_ip)}</td>
            <td>${escapeHtml(a.details)}</td>
            <td>${escapeHtml(a.timestamp)}</td>
          </tr>
        `;
      })
      .join("");
  }

  async function fetchAlerts() {
    if (!CONFIG.API_BASE_URL || CONFIG.API_BASE_URL.startsWith("REPLACE_WITH")) {
      el.body.innerHTML =
        '<tr><td colspan="5" class="empty-state">Set API_BASE_URL in config.js first.</td></tr>';
      setStatus(false);
      return;
    }

    const url = new URL(CONFIG.API_BASE_URL);
    if (state.severityFilter) {
      url.searchParams.set("severity", state.severityFilter);
    }

    try {
      const response = await fetch(url.toString());
      if (!response.ok) throw new Error(`HTTP ${response.status}`);

      const data = await response.json();

      // Support both:
      // 1. [{...}, {...}]
      // 2. { alerts: [{...}, {...}] }
      state.alerts = Array.isArray(data) ? data : (data.alerts || []);

      renderAlerts(state.alerts);
      updateCounts(state.alerts);
      setStatus(true);
      el.lastUpdated.textContent = `Last updated: ${new Date().toLocaleTimeString()}`;
    } catch (err) {
      console.error("Failed to fetch alerts:", err);
      setStatus(false);
      el.lastUpdated.textContent = "Last update failed";
    }
  }

  function startPolling() {
    if (state.pollTimer) clearInterval(state.pollTimer);
    state.pollTimer = setInterval(fetchAlerts, CONFIG.REFRESH_INTERVAL);
  }

  el.severityFilter.addEventListener("change", (e) => {
    state.severityFilter = e.target.value;
    fetchAlerts();
  });

  el.refreshBtn.addEventListener("click", fetchAlerts);

  // Initial load
  fetchAlerts();
  startPolling();
})();
