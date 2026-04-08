/**
 * EDR Local — network.js
 * Network connections table with filtering and real-time updates.
 */

'use strict';

(function () {
  let allConnections = [];
  const MAX_FEED_ITEMS = 100;

  // -----------------------------------------------------------------------
  // Init
  // -----------------------------------------------------------------------
  document.addEventListener('edr:view-change', (e) => {
    if (e.detail.view === 'network') {
      loadConnections();
    }
  });

  document.addEventListener('DOMContentLoaded', () => {
    const btn = document.getElementById('net-refresh-btn');
    if (btn) btn.addEventListener('click', loadConnections);

    const feedClear = document.getElementById('net-feed-clear');
    if (feedClear) feedClear.addEventListener('click', () => {
      const feed = document.getElementById('net-event-feed');
      if (feed) feed.innerHTML = '';
    });

    const search = document.getElementById('net-search');
    const statusFilter = document.getElementById('net-status-filter');
    const suspOnly = document.getElementById('net-suspicious-only');
    if (search) search.addEventListener('input', renderTable);
    if (statusFilter) statusFilter.addEventListener('change', renderTable);
    if (suspOnly) suspOnly.addEventListener('change', renderTable);
  });

  // -----------------------------------------------------------------------
  // WebSocket
  // -----------------------------------------------------------------------
  onWS('connection_new', (data) => {
    // Avoid duplicates
    const key = connKey(data);
    const idx = allConnections.findIndex(c => connKey(c) === key);
    if (idx >= 0) allConnections[idx] = data;
    else allConnections.push(data);
    renderTable();
    addFeedItem(data, 'new');
  });

  onWS('connection_closed', (data) => {
    const key = connKey(data);
    allConnections = allConnections.filter(c => connKey(c) !== key);
    renderTable();
    addFeedItem(data, 'closed');
  });

  // -----------------------------------------------------------------------
  // Load
  // -----------------------------------------------------------------------
  async function loadConnections() {
    const tbody = document.getElementById('net-tbody');
    if (!tbody) return;
    tbody.innerHTML = '<tr class="loading-row"><td colspan="7"><span class="spinner"></span>Loading…</td></tr>';

    try {
      const data = await apiGet('/api/network/connections');
      allConnections = data.connections || [];
      renderTable();
    } catch (e) {
      tbody.innerHTML = `<tr><td colspan="7" style="text-align:center;color:var(--text-muted);padding:24px">Error: ${escHtml(e.message)}</td></tr>`;
    }
  }

  // -----------------------------------------------------------------------
  // Render
  // -----------------------------------------------------------------------
  function renderTable() {
    const tbody = document.getElementById('net-tbody');
    const countEl = document.getElementById('net-count');
    if (!tbody) return;

    const search = (document.getElementById('net-search')?.value || '').toLowerCase();
    const statusFilter = (document.getElementById('net-status-filter')?.value || '').toUpperCase();
    const suspOnly = document.getElementById('net-suspicious-only')?.checked || false;

    let filtered = allConnections.filter(c => {
      if (suspOnly && !c.is_suspicious) return false;
      if (statusFilter && c.status?.toUpperCase() !== statusFilter) return false;
      if (search) {
        const hay = `${c.pid} ${c.process_name} ${c.local_addr} ${c.local_port} ${c.remote_addr} ${c.remote_port} ${c.status}`.toLowerCase();
        if (!hay.includes(search)) return false;
      }
      return true;
    });

    if (countEl) countEl.textContent = `${filtered.length} / ${allConnections.length} connections`;

    if (!filtered.length) {
      tbody.innerHTML = '<tr><td colspan="7" style="text-align:center;color:var(--text-muted);padding:24px">No connections match filter.</td></tr>';
      return;
    }

    tbody.innerHTML = filtered.map(c => {
      const localAddr = `${c.local_addr || ''}:${c.local_port ?? '—'}`;
      const remoteAddr = c.remote_addr ? `${c.remote_addr}:${c.remote_port ?? '—'}` : '—';
      return `
        <tr class="${c.is_suspicious ? 'suspicious' : ''}">
          <td class="mono">${c.pid ?? '—'}</td>
          <td>${escHtml(c.process_name || '—')}</td>
          <td class="mono">${escHtml(localAddr)}</td>
          <td class="mono ${c.is_suspicious ? 'text-high' : ''}">${escHtml(remoteAddr)}</td>
          <td>${netStatusBadge(c.status)}</td>
          <td><span class="badge badge-info">${escHtml(c.protocol || 'TCP')}</span></td>
          <td>${threatBadge(c.is_suspicious)}</td>
        </tr>
      `;
    }).join('');
  }

  // -----------------------------------------------------------------------
  // Feed
  // -----------------------------------------------------------------------
  function addFeedItem(conn, type) {
    const feed = document.getElementById('net-event-feed');
    if (!feed) return;

    while (feed.children.length >= MAX_FEED_ITEMS) {
      feed.removeChild(feed.lastChild);
    }

    const remoteAddr = conn.remote_addr ? `${conn.remote_addr}:${conn.remote_port ?? '—'}` : '—';
    const div = document.createElement('div');
    div.className = 'feed-item new-item';
    div.innerHTML = `
      <span class="feed-time">${fmtDateTime(conn.timestamp)}</span>
      <div class="feed-content">
        <div class="feed-title">
          <span class="${type === 'new' ? 'text-accent' : 'text-muted'}">${type === 'new' ? '▲ NEW' : '▼ CLOSED'}</span>
          &nbsp;<span class="mono">${escHtml(conn.process_name || '—')}</span> (PID ${conn.pid ?? '—'})
          ${conn.is_suspicious ? '&nbsp;<span class="text-high">⚠</span>' : ''}
        </div>
        <div class="feed-sub mono">${escHtml(remoteAddr)} · ${escHtml(conn.status || '—')} · ${escHtml(conn.protocol || 'TCP')}</div>
      </div>
    `;
    feed.insertBefore(div, feed.firstChild);
  }

  // -----------------------------------------------------------------------
  // Helpers
  // -----------------------------------------------------------------------
  function connKey(c) {
    return `${c.pid}|${c.local_addr}|${c.local_port}|${c.remote_addr}|${c.remote_port}|${c.protocol}`;
  }
})();
