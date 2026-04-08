/**
 * EDR Local — alerts.js
 * Security alerts table: display, filter, acknowledge, real-time updates.
 */

'use strict';

(function () {
  let allAlerts = [];

  // -----------------------------------------------------------------------
  // Init
  // -----------------------------------------------------------------------
  document.addEventListener('edr:view-change', (e) => {
    if (e.detail.view === 'alerts') {
      loadAlerts();
    }
  });

  document.addEventListener('DOMContentLoaded', () => {
    const refreshBtn = document.getElementById('alerts-refresh-btn');
    if (refreshBtn) refreshBtn.addEventListener('click', loadAlerts);

    const clearBtn = document.getElementById('alerts-clear-btn');
    if (clearBtn) clearBtn.addEventListener('click', clearAcknowledged);

    const sevFilter = document.getElementById('alerts-severity-filter');
    const ackFilter = document.getElementById('alerts-ack-filter');
    const soundToggle = document.getElementById('alerts-sound');

    if (sevFilter) sevFilter.addEventListener('change', renderTable);
    if (ackFilter) ackFilter.addEventListener('change', renderTable);
    if (soundToggle) soundToggle.addEventListener('change', () => {
      EDR.soundEnabled = soundToggle.checked;
    });
  });

  // -----------------------------------------------------------------------
  // WebSocket: receive new alerts in real-time
  // -----------------------------------------------------------------------
  ['process_alert', 'network_alert', 'file_alert'].forEach(evt => {
    onWS(evt, (data) => {
      if (data.alert_id) {
        // Reload alerts to get the full record
        loadAlerts();
      }
    });
  });

  // -----------------------------------------------------------------------
  // Load
  // -----------------------------------------------------------------------
  async function loadAlerts() {
    const tbody = document.getElementById('alerts-tbody');
    if (!tbody) return;

    const sevFilter = document.getElementById('alerts-severity-filter')?.value || '';
    const ackFilter = document.getElementById('alerts-ack-filter')?.value || '';

    let url = '/api/alerts?limit=200';
    if (sevFilter) url += `&severity=${encodeURIComponent(sevFilter)}`;
    if (ackFilter) url += `&acknowledged=${encodeURIComponent(ackFilter)}`;

    try {
      const data = await apiGet(url);
      allAlerts = data.alerts || [];
      renderTable();
    } catch (e) {
      tbody.innerHTML = `<tr><td colspan="8" style="text-align:center;color:var(--text-muted);padding:24px">Error: ${escHtml(e.message)}</td></tr>`;
    }
  }

  // -----------------------------------------------------------------------
  // Render
  // -----------------------------------------------------------------------
  function renderTable() {
    const tbody = document.getElementById('alerts-tbody');
    const countEl = document.getElementById('alerts-count');
    if (!tbody) return;

    if (countEl) countEl.textContent = `${allAlerts.length} alert${allAlerts.length !== 1 ? 's' : ''}`;

    if (!allAlerts.length) {
      tbody.innerHTML = `
        <tr><td colspan="8">
          <div class="empty-state">
            <div class="empty-icon">✓</div>
            <p>No alerts found. System appears clean.</p>
          </div>
        </td></tr>`;
      return;
    }

    tbody.innerHTML = allAlerts.map(a => {
      const acked = Boolean(a.acknowledged);
      const msgShort = (a.message || '').length > 80
        ? a.message.slice(0, 80) + '…'
        : (a.message || '—');
      return `
        <tr class="${a.severity === 'critical' && !acked ? 'suspicious' : ''}">
          <td class="mono" style="white-space:nowrap">${fmtDateTime(a.timestamp)}</td>
          <td>${severityBadge(a.severity)}</td>
          <td><span class="badge badge-info">${escHtml(a.category || '—')}</span></td>
          <td style="max-width:180px" class="truncate" title="${escHtml(a.title)}">${escHtml(a.title || '—')}</td>
          <td style="max-width:240px" class="truncate" title="${escHtml(a.message)}">${escHtml(msgShort)}</td>
          <td class="mono" style="font-size:11px">${escHtml(a.source || '—')}</td>
          <td>${acked
            ? '<span class="badge badge-acked">ACKED</span>'
            : '<span class="badge badge-open">OPEN</span>'}</td>
          <td>
            ${!acked
              ? `<button class="btn btn-outline btn-sm" onclick="ackAlert(${a.id})">✓ Ack</button>`
              : ''}
          </td>
        </tr>
      `;
    }).join('');
  }

  // -----------------------------------------------------------------------
  // Actions
  // -----------------------------------------------------------------------
  async function ackAlert(alertId) {
    try {
      await apiPost(`/api/alerts/${alertId}/acknowledge`);
      // Update locally
      const alert = allAlerts.find(a => a.id === alertId);
      if (alert) alert.acknowledged = 1;
      renderTable();
      refreshAlertBadge();
    } catch (e) {
      showToast('Error', `Failed to acknowledge alert: ${e.message}`, 'high');
    }
  }

  async function clearAcknowledged() {
    try {
      await apiPost('/api/alerts/clear');
      allAlerts = allAlerts.filter(a => !a.acknowledged);
      renderTable();
      showToast('Cleared', 'Acknowledged alerts removed.', 'info');
      refreshAlertBadge();
    } catch (e) {
      showToast('Error', `Failed to clear: ${e.message}`, 'high');
    }
  }

  // Expose for inline onclick
  window.ackAlert = ackAlert;
})();
