/**
 * EDR Local — ioc.js
 * IOC (Indicator of Compromise) management: list, add, delete.
 */

'use strict';

(function () {
  let allIOCs = [];

  // -----------------------------------------------------------------------
  // Init
  // -----------------------------------------------------------------------
  document.addEventListener('edr:view-change', (e) => {
    if (e.detail.view === 'ioc') {
      loadIOCs();
    }
  });

  document.addEventListener('DOMContentLoaded', () => {
    const addBtn = document.getElementById('ioc-add-btn');
    if (addBtn) addBtn.addEventListener('click', addIOC);

    // Allow Enter key in value field
    const valueInput = document.getElementById('ioc-value');
    if (valueInput) {
      valueInput.addEventListener('keydown', (e) => {
        if (e.key === 'Enter') addIOC();
      });
    }
  });

  // -----------------------------------------------------------------------
  // Load
  // -----------------------------------------------------------------------
  async function loadIOCs() {
    const tbody = document.getElementById('ioc-tbody');
    if (!tbody) return;
    tbody.innerHTML = '<tr class="loading-row"><td colspan="6"><span class="spinner"></span>Loading…</td></tr>';

    try {
      const data = await apiGet('/api/ioc');
      allIOCs = data.iocs || [];
      renderTable();
    } catch (e) {
      tbody.innerHTML = `<tr><td colspan="6" style="text-align:center;color:var(--text-muted);padding:24px">Error: ${escHtml(e.message)}</td></tr>`;
    }
  }

  // -----------------------------------------------------------------------
  // Render
  // -----------------------------------------------------------------------
  function renderTable() {
    const tbody = document.getElementById('ioc-tbody');
    if (!tbody) return;

    if (!allIOCs.length) {
      tbody.innerHTML = `
        <tr><td colspan="6">
          <div class="empty-state">
            <div class="empty-icon">🎯</div>
            <p>No IOCs configured. Add indicators above to enable custom threat detection.</p>
          </div>
        </td></tr>`;
      return;
    }

    tbody.innerHTML = allIOCs.map(ioc => {
      const typeClass = {
        process_name: 'info',
        ip: 'high',
        port: 'medium',
        path_keyword: 'low',
        hash: 'critical',
      }[ioc.ioc_type] || 'info';

      return `
        <tr>
          <td class="mono" style="color:var(--text-muted)">#${ioc.id}</td>
          <td><span class="badge badge-${typeClass}">${escHtml(ioc.ioc_type)}</span></td>
          <td class="mono" style="color:var(--text-primary);font-weight:500">${escHtml(ioc.value)}</td>
          <td style="color:var(--text-secondary);max-width:300px" class="truncate" title="${escHtml(ioc.description || '')}">${escHtml(ioc.description || '—')}</td>
          <td class="mono" style="font-size:11px;white-space:nowrap">${fmtDateTime(ioc.created_at)}</td>
          <td>
            <button class="btn btn-danger btn-sm" onclick="deleteIOC(${ioc.id})">✕ Delete</button>
          </td>
        </tr>
      `;
    }).join('');
  }

  // -----------------------------------------------------------------------
  // Add IOC
  // -----------------------------------------------------------------------
  async function addIOC() {
    const errorEl = document.getElementById('ioc-add-error');
    const typeEl = document.getElementById('ioc-type');
    const valueEl = document.getElementById('ioc-value');
    const descEl = document.getElementById('ioc-desc');
    const addBtn = document.getElementById('ioc-add-btn');

    if (!typeEl || !valueEl) return;

    const ioc_type = typeEl.value.trim();
    const value = valueEl.value.trim();
    const description = descEl?.value.trim() || '';

    errorEl.classList.remove('show');

    if (!value) {
      errorEl.textContent = 'Value is required.';
      errorEl.classList.add('show');
      return;
    }

    // Validate port type
    if (ioc_type === 'port' && (isNaN(parseInt(value)) || parseInt(value) < 1 || parseInt(value) > 65535)) {
      errorEl.textContent = 'Port must be a number between 1 and 65535.';
      errorEl.classList.add('show');
      return;
    }

    // Validate IP type
    if (ioc_type === 'ip' && !isValidIP(value)) {
      errorEl.textContent = 'Please enter a valid IPv4 or IPv6 address.';
      errorEl.classList.add('show');
      return;
    }

    addBtn.disabled = true;
    addBtn.textContent = 'Adding…';

    try {
      const res = await fetch('/api/ioc', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ ioc_type, value, description }),
      });
      const data = await res.json();

      if (!res.ok) {
        errorEl.textContent = data.error || 'Failed to add IOC.';
        errorEl.classList.add('show');
        return;
      }

      showToast('IOC Added', `${ioc_type}: ${value}`, 'info');
      valueEl.value = '';
      if (descEl) descEl.value = '';
      await loadIOCs();
    } catch (e) {
      errorEl.textContent = `Error: ${e.message}`;
      errorEl.classList.add('show');
    } finally {
      addBtn.disabled = false;
      addBtn.textContent = '+ Add IOC';
    }
  }

  // -----------------------------------------------------------------------
  // Delete IOC
  // -----------------------------------------------------------------------
  async function deleteIOC(iocId) {
    if (!confirm(`Delete IOC #${iocId}? This will immediately affect threat detection.`)) return;

    try {
      await apiDelete(`/api/ioc/${iocId}`);
      allIOCs = allIOCs.filter(i => i.id !== iocId);
      renderTable();
      showToast('IOC Removed', `IOC #${iocId} deleted.`, 'info');
    } catch (e) {
      showToast('Error', `Failed to delete: ${e.message}`, 'high');
    }
  }

  // -----------------------------------------------------------------------
  // Helpers
  // -----------------------------------------------------------------------
  function isValidIP(ip) {
    // Basic IPv4 check
    const ipv4 = /^(\d{1,3}\.){3}\d{1,3}$/.test(ip);
    // Basic IPv6 check (contains at least one colon)
    const ipv6 = ip.includes(':') && ip.length <= 39;
    return ipv4 || ipv6;
  }

  // Expose for inline onclick
  window.deleteIOC = deleteIOC;
})();
