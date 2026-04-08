/**
 * EDR Local — dashboard.js
 * Dashboard view: stat cards, resource gauges, recent event feeds.
 */

'use strict';

(function () {
  let refreshInterval = null;

  // -----------------------------------------------------------------------
  // Init on view activate
  // -----------------------------------------------------------------------
  document.addEventListener('edr:view-change', (e) => {
    if (e.detail.view === 'dashboard') {
      loadDashboard();
      if (!refreshInterval) {
        refreshInterval = setInterval(loadDashboard, 10_000);
      }
    } else {
      if (refreshInterval) {
        clearInterval(refreshInterval);
        refreshInterval = null;
      }
    }
  });

  // Also load on first page visit
  document.addEventListener('DOMContentLoaded', () => {
    // Short delay to let app.js finish auth check
    setTimeout(loadDashboard, 500);
  });

  // -----------------------------------------------------------------------
  // WebSocket: system stats update
  // -----------------------------------------------------------------------
  onWS('system_stats', (data) => {
    updateGauges(data);
  });

  // -----------------------------------------------------------------------
  // Load dashboard summary from API
  // -----------------------------------------------------------------------
  async function loadDashboard() {
    try {
      const data = await apiGet('/api/dashboard/summary');
      updateStatCards(data.alerts);
      if (data.system) updateGauges(data.system);
      renderRecentAlerts(data.recent_alerts || []);
      renderRecentProcesses(data.recent_processes || []);
      renderRecentNetwork(data.recent_network || []);
      renderEventTotals(data.events || {});
      updateSystemMeta(data.system || {});
      setAlertBadge(data.unacknowledged_alerts || 0);
    } catch (e) {
      console.error('Dashboard load error:', e);
    }
  }

  // -----------------------------------------------------------------------
  // Stat Cards
  // -----------------------------------------------------------------------
  function updateStatCards(alerts = {}) {
    setText('stat-critical', alerts.critical ?? 0);
    setText('stat-high', alerts.high ?? 0);
    setText('stat-medium', alerts.medium ?? 0);
    setText('stat-low', (alerts.low ?? 0));
  }

  // -----------------------------------------------------------------------
  // Resource Gauges
  // -----------------------------------------------------------------------
  function updateGauges(sys) {
    if (sys.cpu_percent !== undefined) {
      const cpu = sys.cpu_percent;
      setText('gauge-cpu', cpu + '%');
      setGauge('gauge-cpu-bar', cpu);
      setText('gauge-cpu-detail', `${cpu}% utilization`);
    }
    if (sys.memory_percent !== undefined) {
      const mem = sys.memory_percent;
      const used = sys.memory_used_mb ? (sys.memory_used_mb / 1024).toFixed(1) : '—';
      const total = sys.memory_total_mb ? (sys.memory_total_mb / 1024).toFixed(1) : '—';
      setText('gauge-mem', mem + '%');
      setGauge('gauge-mem-bar', mem);
      setText('gauge-mem-detail', `${used} GB / ${total} GB`);
    }
    if (sys.disk_percent !== undefined) {
      const disk = sys.disk_percent;
      setText('gauge-disk', disk + '%');
      setGauge('gauge-disk-bar', disk);
      setText('gauge-disk-detail', `${sys.disk_used_gb || '—'} GB / ${sys.disk_total_gb || '—'} GB`);
    }
    if (sys.boot_time) {
      setText('gauge-uptime', fmtUptime(sys.boot_time));
      setText('gauge-boot', 'Boot: ' + fmtDateTime(sys.boot_time));
    }
  }

  function setGauge(id, pct) {
    const el = document.getElementById(id);
    if (!el) return;
    el.style.width = Math.min(100, Math.max(0, pct)) + '%';
    el.className = 'gauge-fill' +
      (pct >= 90 ? ' danger' : pct >= 70 ? ' warning' : '');
  }

  // -----------------------------------------------------------------------
  // Recent Feeds
  // -----------------------------------------------------------------------
  function renderRecentAlerts(alerts) {
    const el = document.getElementById('recent-alerts-feed');
    if (!el) return;
    if (!alerts.length) {
      el.innerHTML = '<div class="empty-state"><p>No recent alerts.</p></div>';
      return;
    }
    el.innerHTML = alerts.map(a => `
      <div class="feed-item">
        <span class="feed-time">${fmtDateTime(a.timestamp)}</span>
        <div class="feed-content">
          <div class="feed-title">${severityBadge(a.severity)} ${escHtml(a.title)}</div>
          <div class="feed-sub">${escHtml(a.category)} · ${escHtml(a.source)}</div>
        </div>
      </div>
    `).join('');
  }

  function renderRecentProcesses(events) {
    const el = document.getElementById('recent-processes-feed');
    if (!el) return;
    if (!events.length) {
      el.innerHTML = '<div class="empty-state"><p>No recent process events.</p></div>';
      return;
    }
    el.innerHTML = events.map(p => `
      <div class="feed-item">
        <span class="feed-time">${fmtDateTime(p.timestamp)}</span>
        <div class="feed-content">
          <div class="feed-title">${escHtml(p.event_type?.toUpperCase())} · <span class="mono">${escHtml(p.name)}</span> (PID ${p.pid})</div>
          <div class="feed-sub">${escHtml(p.user || '—')} · ${escHtml(p.status || '—')}${p.is_suspicious ? ' · <span class="text-high">⚠ Suspicious</span>' : ''}</div>
        </div>
      </div>
    `).join('');
  }

  function renderRecentNetwork(events) {
    const el = document.getElementById('recent-network-feed');
    if (!el) return;
    if (!events.length) {
      el.innerHTML = '<div class="empty-state"><p>No recent network events.</p></div>';
      return;
    }
    el.innerHTML = events.map(n => `
      <div class="feed-item">
        <span class="feed-time">${fmtDateTime(n.timestamp)}</span>
        <div class="feed-content">
          <div class="feed-title">${escHtml(n.event_type?.toUpperCase())} · <span class="mono">${escHtml(n.process_name || '—')}</span></div>
          <div class="feed-sub mono">${escHtml(n.remote_addr || '—')}${n.remote_port ? ':' + n.remote_port : ''}${n.is_suspicious ? ' · <span class="text-high">⚠</span>' : ''}</div>
        </div>
      </div>
    `).join('');
  }

  function renderEventTotals(events) {
    setText('total-proc-events', events.processes ?? '—');
    setText('total-net-events', events.network ?? '—');
    setText('total-file-events', events.files ?? '—');
  }

  function updateSystemMeta(sys) {
    setText('dash-hostname', sys.hostname ? `⬡ ${sys.hostname}` : '');
    setText('dash-platform', sys.platform ? sys.platform : '');
  }

  // -----------------------------------------------------------------------
  // Helpers
  // -----------------------------------------------------------------------
  function setText(id, val) {
    const el = document.getElementById(id);
    if (el) el.textContent = val;
  }
})();
