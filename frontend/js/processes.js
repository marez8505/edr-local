/**
 * EDR Local — processes.js
 * Running processes table with sorting, filtering, and real-time updates.
 */

'use strict';

(function () {
  let allProcesses = [];
  let sortCol = 'cpu_percent';
  let sortAsc = false;
  const MAX_FEED_ITEMS = 100;

  // -----------------------------------------------------------------------
  // Init
  // -----------------------------------------------------------------------
  document.addEventListener('edr:view-change', (e) => {
    if (e.detail.view === 'processes') {
      loadProcesses();
    }
  });

  // Refresh button
  document.addEventListener('DOMContentLoaded', () => {
    const btn = document.getElementById('proc-refresh-btn');
    if (btn) btn.addEventListener('click', loadProcesses);

    const feedClear = document.getElementById('proc-feed-clear');
    if (feedClear) feedClear.addEventListener('click', () => {
      const feed = document.getElementById('proc-event-feed');
      if (feed) feed.innerHTML = '';
    });

    // Filter inputs
    const search = document.getElementById('proc-search');
    const suspOnly = document.getElementById('proc-suspicious-only');
    if (search) search.addEventListener('input', renderTable);
    if (suspOnly) suspOnly.addEventListener('change', renderTable);

    // Sortable headers
    document.querySelectorAll('#proc-table thead th.sortable').forEach(th => {
      th.addEventListener('click', () => {
        const col = th.dataset.col;
        if (sortCol === col) {
          sortAsc = !sortAsc;
        } else {
          sortCol = col;
          sortAsc = col === 'name' || col === 'user';
        }
        renderTable();
        // Update header classes
        document.querySelectorAll('#proc-table thead th').forEach(h => {
          h.classList.remove('sort-asc', 'sort-desc');
        });
        th.classList.add(sortAsc ? 'sort-asc' : 'sort-desc');
      });
    });
  });

  // -----------------------------------------------------------------------
  // WebSocket handlers
  // -----------------------------------------------------------------------
  onWS('process_new', (data) => {
    // Update or add to allProcesses
    const idx = allProcesses.findIndex(p => p.pid === data.pid);
    if (idx >= 0) allProcesses[idx] = data;
    else allProcesses.push(data);

    renderTable();
    addFeedItem({
      type: 'new',
      name: data.name,
      pid: data.pid,
      user: data.user,
      is_suspicious: data.is_suspicious,
      timestamp: data.timestamp,
    });
  });

  onWS('process_terminated', (data) => {
    allProcesses = allProcesses.filter(p => p.pid !== data.pid);
    renderTable();
    addFeedItem({
      type: 'terminated',
      name: data.name,
      pid: data.pid,
      timestamp: data.timestamp,
    });
  });

  // -----------------------------------------------------------------------
  // Load
  // -----------------------------------------------------------------------
  async function loadProcesses() {
    const tbody = document.getElementById('proc-tbody');
    if (!tbody) return;
    tbody.innerHTML = '<tr class="loading-row"><td colspan="8"><span class="spinner"></span>Loading…</td></tr>';

    try {
      const data = await apiGet('/api/processes');
      allProcesses = data.processes || [];
      renderTable();
    } catch (e) {
      tbody.innerHTML = `<tr><td colspan="8" style="text-align:center;color:var(--text-muted);padding:24px">Error: ${escHtml(e.message)}</td></tr>`;
    }
  }

  // -----------------------------------------------------------------------
  // Render
  // -----------------------------------------------------------------------
  function renderTable() {
    const tbody = document.getElementById('proc-tbody');
    const countEl = document.getElementById('proc-count');
    if (!tbody) return;

    const search = (document.getElementById('proc-search')?.value || '').toLowerCase();
    const suspOnly = document.getElementById('proc-suspicious-only')?.checked || false;

    let filtered = allProcesses.filter(p => {
      if (suspOnly && !p.is_suspicious) return false;
      if (search) {
        const hay = `${p.pid} ${p.name} ${p.user} ${p.exe} ${p.cmdline}`.toLowerCase();
        if (!hay.includes(search)) return false;
      }
      return true;
    });

    // Sort
    filtered.sort((a, b) => {
      let av = a[sortCol] ?? '';
      let bv = b[sortCol] ?? '';
      if (typeof av === 'number' && typeof bv === 'number') {
        return sortAsc ? av - bv : bv - av;
      }
      av = String(av).toLowerCase();
      bv = String(bv).toLowerCase();
      return sortAsc ? av.localeCompare(bv) : bv.localeCompare(av);
    });

    if (countEl) countEl.textContent = `${filtered.length} / ${allProcesses.length} processes`;

    if (!filtered.length) {
      tbody.innerHTML = '<tr><td colspan="8" style="text-align:center;color:var(--text-muted);padding:24px">No processes match filter.</td></tr>';
      return;
    }

    tbody.innerHTML = filtered.map(p => {
      const exe = p.exe || p.name || '—';
      const exeShort = exe.length > 40 ? '…' + exe.slice(-40) : exe;
      return `
        <tr class="${p.is_suspicious ? 'suspicious' : ''}">
          <td class="mono">${p.pid ?? '—'}</td>
          <td class="name-col"><strong>${escHtml(p.name || '—')}</strong></td>
          <td class="mono">${escHtml(p.user || '—')}</td>
          <td class="mono ${p.cpu_percent > 50 ? 'text-high' : p.cpu_percent > 20 ? 'text-medium' : ''}">${p.cpu_percent?.toFixed(1) ?? '—'}</td>
          <td class="mono">${p.memory_mb?.toFixed(1) ?? '—'}</td>
          <td>${statusBadge(p.status)}</td>
          <td class="mono truncate" style="max-width:200px" title="${escHtml(exe)}">${escHtml(exeShort)}</td>
          <td>${threatBadge(p.is_suspicious)}</td>
        </tr>
      `;
    }).join('');
  }

  // -----------------------------------------------------------------------
  // Real-time feed
  // -----------------------------------------------------------------------
  function addFeedItem(item) {
    const feed = document.getElementById('proc-event-feed');
    if (!feed) return;

    // Remove oldest if too many
    while (feed.children.length >= MAX_FEED_ITEMS) {
      feed.removeChild(feed.lastChild);
    }

    const suspIconHtml = item.is_suspicious
      ? ' <span class="text-high">⚠</span>'
      : '';

    const div = document.createElement('div');
    div.className = 'feed-item new-item';
    div.innerHTML = `
      <span class="feed-time">${fmtDateTime(item.timestamp)}</span>
      <div class="feed-content">
        <div class="feed-title">
          <span class="${item.type === 'new' ? 'text-accent' : 'text-muted'}">${item.type === 'new' ? '▲ NEW' : '▼ TERM'}</span>
          &nbsp;<span class="mono">${escHtml(item.name || '—')}</span> PID ${item.pid ?? '—'}${suspIconHtml}
        </div>
        ${item.user ? `<div class="feed-sub">User: ${escHtml(item.user)}</div>` : ''}
      </div>
    `;

    feed.insertBefore(div, feed.firstChild);
  }
})();
