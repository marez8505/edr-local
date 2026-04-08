/**
 * EDR Local — files.js
 * File system events table with filtering and real-time updates via WebSocket.
 */

'use strict';

(function () {
  let allEvents = [];
  const MAX_EVENTS = 500;

  // -----------------------------------------------------------------------
  // Init
  // -----------------------------------------------------------------------
  document.addEventListener('edr:view-change', (e) => {
    if (e.detail.view === 'files') {
      loadFileEvents();
    }
  });

  document.addEventListener('DOMContentLoaded', () => {
    const btn = document.getElementById('files-refresh-btn');
    if (btn) btn.addEventListener('click', loadFileEvents);

    const search = document.getElementById('files-search');
    const typeFilter = document.getElementById('files-type-filter');
    const suspOnly = document.getElementById('files-suspicious-only');
    if (search) search.addEventListener('input', renderTable);
    if (typeFilter) typeFilter.addEventListener('change', renderTable);
    if (suspOnly) suspOnly.addEventListener('change', renderTable);
  });

  // -----------------------------------------------------------------------
  // WebSocket
  // -----------------------------------------------------------------------
  onWS('file_event', (data) => {
    // Prepend new event; cap list size
    allEvents.unshift(data);
    if (allEvents.length > MAX_EVENTS) allEvents = allEvents.slice(0, MAX_EVENTS);
    renderTable();
  });

  // -----------------------------------------------------------------------
  // Load
  // -----------------------------------------------------------------------
  async function loadFileEvents() {
    const tbody = document.getElementById('files-tbody');
    if (!tbody) return;
    tbody.innerHTML = '<tr class="loading-row"><td colspan="6"><span class="spinner"></span>Loading…</td></tr>';

    try {
      const data = await apiGet('/api/files/events?limit=200');
      allEvents = data.events || [];
      renderTable();
    } catch (e) {
      tbody.innerHTML = `<tr><td colspan="6" style="text-align:center;color:var(--text-muted);padding:24px">Error: ${escHtml(e.message)}</td></tr>`;
    }
  }

  // -----------------------------------------------------------------------
  // Render
  // -----------------------------------------------------------------------
  function renderTable() {
    const tbody = document.getElementById('files-tbody');
    const countEl = document.getElementById('files-count');
    if (!tbody) return;

    const search = (document.getElementById('files-search')?.value || '').toLowerCase();
    const typeFilter = (document.getElementById('files-type-filter')?.value || '').toLowerCase();
    const suspOnly = document.getElementById('files-suspicious-only')?.checked || false;

    let filtered = allEvents.filter(ev => {
      if (suspOnly && !ev.is_suspicious) return false;
      if (typeFilter && ev.event_type?.toLowerCase() !== typeFilter) return false;
      if (search) {
        const hay = `${ev.path} ${ev.hash_after} ${ev.process_name}`.toLowerCase();
        if (!hay.includes(search)) return false;
      }
      return true;
    });

    if (countEl) countEl.textContent = `${filtered.length} / ${allEvents.length} events`;

    if (!filtered.length) {
      tbody.innerHTML = `
        <tr><td colspan="6">
          <div class="empty-state">
            <div class="empty-icon">📁</div>
            <p>No file events recorded yet.<br>
            <span style="font-size:11px">File system monitoring watches /etc, /tmp, ~/.ssh, and other configured paths.</span></p>
          </div>
        </td></tr>`;
      return;
    }

    tbody.innerHTML = filtered.map(ev => {
      const path = ev.path || '—';
      const pathShort = path.length > 60 ? '…' + path.slice(-58) : path;
      const hash = ev.hash_after || '—';
      const hashShort = hash !== '—' ? hash.slice(0, 12) + '…' : '—';

      return `
        <tr class="${ev.is_suspicious ? 'suspicious new-item' : ''}">
          <td class="mono" style="white-space:nowrap">${fmtDateTime(ev.timestamp)}</td>
          <td>${fileTypeBadge(ev.event_type)}</td>
          <td class="mono truncate" style="max-width:280px" title="${escHtml(path)}">${escHtml(pathShort)}</td>
          <td class="mono">${ev.size != null ? fmtBytes(ev.size) : '—'}</td>
          <td class="mono" title="${escHtml(hash)}">${escHtml(hashShort)}</td>
          <td>${threatBadge(ev.is_suspicious)}</td>
        </tr>
      `;
    }).join('');
  }
})();
