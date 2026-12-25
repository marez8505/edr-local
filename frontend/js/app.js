/**
 * EDR Local — app.js
 * Main application controller: routing, WebSocket management,
 * authentication check, global notifications.
 */

'use strict';

/* =====================================================================
   Global App State
   ===================================================================== */
const EDR = {
  socket: null,
  authenticated: false,
  views: {},       // view-name -> HTMLElement
  navLinks: {},    // view-name -> HTMLElement
  currentView: 'dashboard',
  alertBadgeCount: 0,
  soundEnabled: false,

  // Callbacks registered by sub-modules for WS events
  _handlers: {},  // event-name -> [callback, ...]
};

/* =====================================================================
   Initialization
   ===================================================================== */
document.addEventListener('DOMContentLoaded', async () => {
  // Check authentication first
  await checkAuth();

  // Set up navigation
  initNavigation();

  // Connect WebSocket
  initWebSocket();

  // Logout button
  document.getElementById('logout-btn').addEventListener('click', logout);

  // Load initial view
  const hash = window.location.hash.replace('#', '') || 'dashboard';
  navigateTo(hash in EDR.views ? hash : 'dashboard');

  // Periodic alert badge refresh
  setInterval(refreshAlertBadge, 30_000);
  refreshAlertBadge();
});

/* =====================================================================
   Auth
   ===================================================================== */
async function checkAuth() {
  try {
    const res = await fetch('/api/auth/status');
    const data = await res.json();
    if (!data.configured) {
      window.location.href = '/setup';
      return;
    }
    if (!data.authenticated) {
      window.location.href = '/login';
      return;
    }
    EDR.authenticated = true;
  } catch (e) {
    console.error('Auth check failed:', e);
    window.location.href = '/login';
  }
}

async function logout() {
  try {
    await fetch('/api/auth/logout', { method: 'POST' });
  } catch {}
  window.location.href = '/login';
}

/* =====================================================================
   Navigation / Routing
   ===================================================================== */
function initNavigation() {
  // Collect all views and nav links
  document.querySelectorAll('.view').forEach(el => {
    const id = el.id.replace('view-', '');
    EDR.views[id] = el;
  });

  document.querySelectorAll('.nav-link[data-view]').forEach(el => {
    const view = el.dataset.view;
    EDR.navLinks[view] = el;
    el.addEventListener('click', e => {
      e.preventDefault();
      navigateTo(view);
    });
  });

  // Also handle "View All" links in dashboard cards
  document.querySelectorAll('a[data-view]').forEach(el => {
    el.addEventListener('click', e => {
      e.preventDefault();
      navigateTo(el.dataset.view);
    });
  });
}

function navigateTo(viewName) {
  if (!EDR.views[viewName]) return;

  // Hide all views
  Object.values(EDR.views).forEach(v => v.classList.remove('active'));
  // Remove active from all nav links
  Object.values(EDR.navLinks).forEach(l => l.classList.remove('active'));

  // Show selected
  EDR.views[viewName].classList.add('active');
  if (EDR.navLinks[viewName]) EDR.navLinks[viewName].classList.add('active');

  EDR.currentView = viewName;
  window.location.hash = viewName;

  // Trigger view-specific load
  const event = new CustomEvent('edr:view-change', { detail: { view: viewName } });
  document.dispatchEvent(event);
}

/* =====================================================================
   WebSocket
   ===================================================================== */
function initWebSocket() {
  const dot = document.getElementById('ws-dot');
  const label = document.getElementById('ws-label');

  function setStatus(state, text) {
    dot.className = `ws-dot ${state}`;
    label.textContent = text;
  }

  setStatus('connecting', 'Connecting…');

  EDR.socket = io({
    transports: ['websocket', 'polling'],
    reconnectionDelay: 2000,
    reconnectionDelayMax: 10000,
    timeout: 10000,
  });

  EDR.socket.on('connect', () => {
    setStatus('connected', 'Live');
    // Subscribe to all rooms
    EDR.socket.emit('subscribe', { rooms: ['processes', 'network', 'files', 'alerts'] });
    showToast('WebSocket connected', 'Receiving real-time telemetry.', 'info', 2000);
  });

  EDR.socket.on('disconnect', (reason) => {
    setStatus('disconnected', 'Disconnected');
    console.warn('WS disconnected:', reason);
  });

  EDR.socket.on('connect_error', (err) => {
    setStatus('disconnected', 'Error');
    console.error('WS connect error:', err);
  });

  EDR.socket.on('reconnecting', () => {
    setStatus('connecting', 'Reconnecting…');
  });

  // Forward all events to registered handlers
  const ALL_EVENTS = [
    'process_new', 'process_terminated', 'process_alert', 'system_stats',
    'connection_new', 'connection_closed', 'network_alert',
    'file_event', 'file_alert',
    'pong_edr',
  ];

  ALL_EVENTS.forEach(eventName => {
    EDR.socket.on(eventName, (data) => {
      _dispatch(eventName, data);

      // Show toast for alert events
      if (eventName === 'process_alert' || eventName === 'network_alert' || eventName === 'file_alert') {
        const sev = data.severity || 'medium';
        showToast(data.title || 'Security Alert', data.message || '', sev, 6000);
        refreshAlertBadge();
        if (EDR.soundEnabled && sev === 'critical') {
          playAlertSound();
        }
      }
    });
  });

  // Keepalive ping every 25s
  setInterval(() => {
    if (EDR.socket && EDR.socket.connected) {
      EDR.socket.emit('ping_edr');
    }
  }, 25_000);
}

/**
 * Register a WebSocket event handler from a sub-module.
 * @param {string} event - SocketIO event name
 * @param {Function} callback
 */
function onWS(event, callback) {
  if (!EDR._handlers[event]) EDR._handlers[event] = [];
  EDR._handlers[event].push(callback);
}

function _dispatch(event, data) {
  (EDR._handlers[event] || []).forEach(cb => {
    try { cb(data); } catch (e) { console.error(`Handler error for ${event}:`, e); }
  });
}

/* =====================================================================
   Alert Badge
   ===================================================================== */
async function refreshAlertBadge() {
  try {
    const res = await fetch('/api/dashboard/summary');
    if (!res.ok) return;
    const data = await res.json();
    const count = data.unacknowledged_alerts || 0;
    setAlertBadge(count);
  } catch {}
}

function setAlertBadge(count) {
  EDR.alertBadgeCount = count;
  const badge = document.getElementById('alert-badge');
  if (!badge) return;
  badge.textContent = count > 0 ? (count > 99 ? '99+' : count) : '';
  badge.style.display = count > 0 ? '' : 'none';
  // Pulse the navbar alerts link if critical alerts exist
  const alertsNav = document.getElementById('nav-alerts');
  if (alertsNav) {
    alertsNav.classList.toggle('pulse-critical', count > 0);
  }
}

/* =====================================================================
   Toast Notification System
   ===================================================================== */
function showToast(title, message, severity = 'info', duration = 4000) {
  const container = document.getElementById('toast-container');
  if (!container) return;

  const toast = document.createElement('div');
  toast.className = `toast ${severity}`;
  toast.innerHTML = `
    <div class="toast-title">${escHtml(title)}</div>
    ${message ? `<div class="toast-msg">${escHtml(message)}</div>` : ''}
  `;

  container.appendChild(toast);

  setTimeout(() => {
    toast.style.animation = 'toastOut 0.3s ease forwards';
    setTimeout(() => toast.remove(), 300);
  }, duration);
}

/* =====================================================================
   Sound Alert (optional)
   ===================================================================== */
function playAlertSound() {
  try {
    const ctx = new (window.AudioContext || window.webkitAudioContext)();
    const osc = ctx.createOscillator();
    const gain = ctx.createGain();
    osc.connect(gain);
    gain.connect(ctx.destination);
    osc.frequency.setValueAtTime(880, ctx.currentTime);
    osc.frequency.setValueAtTime(440, ctx.currentTime + 0.1);
    gain.gain.setValueAtTime(0.3, ctx.currentTime);
    gain.gain.exponentialRampToValueAtTime(0.001, ctx.currentTime + 0.5);
    osc.start(ctx.currentTime);
    osc.stop(ctx.currentTime + 0.5);
  } catch {}
}

/* =====================================================================
   Utility Functions (global, used by all modules)
   ===================================================================== */

/** Escape HTML special characters */
function escHtml(str) {
  if (str == null) return '';
  return String(str)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

/** Format ISO timestamp to local time string */
function fmtTime(iso) {
  if (!iso) return '—';
  try {
    const d = new Date(iso.endsWith('Z') ? iso : iso + 'Z');
    return d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' });
  } catch { return iso; }
}

/** Format ISO timestamp to date + time */
function fmtDateTime(iso) {
  if (!iso) return '—';
  try {
    const d = new Date(iso.endsWith('Z') ? iso : iso + 'Z');
    return d.toLocaleString([], { month: 'short', day: 'numeric',
      hour: '2-digit', minute: '2-digit', second: '2-digit' });
  } catch { return iso; }
}

/** Format bytes to human-readable */
function fmtBytes(bytes) {
  if (bytes == null || bytes === '') return '—';
  if (bytes < 1024) return bytes + ' B';
  if (bytes < 1024 * 1024) return (bytes / 1024).toFixed(1) + ' KB';
  return (bytes / 1024 / 1024).toFixed(1) + ' MB';
}

/** Allowlist a value for use as a CSS class token (no quotes, angles, or spaces). */
function badgeClass(value, fallback) {
  const cleaned = String(value || '').toLowerCase().replace(/[^a-z0-9_-]/g, '');
  return cleaned || fallback;
}

/** Severity badge */
function severityBadge(sev) {
  const s = (sev || 'info').toLowerCase();
  const cls = badgeClass(s, 'info');
  return `<span class="badge badge-${cls}">${escHtml(s.toUpperCase())}</span>`;
}

/** Status badge for processes */
function statusBadge(status) {
  const s = (status || '').toLowerCase();
  const cls = s === 'running' ? 'running'
    : s === 'sleeping' ? 'sleeping'
    : s === 'stopped' ? 'stopped'
    : s === 'zombie' ? 'zombie'
    : 'sleeping';
  return `<span class="badge badge-${cls}">${escHtml(s || '—')}</span>`;
}

/** Network status badge */
function netStatusBadge(status) {
  const s = (status || '').toUpperCase();
  const cls = s === 'ESTABLISHED' ? 'established'
    : s === 'LISTEN' ? 'listen'
    : s === 'CLOSE_WAIT' ? 'close_wait'
    : s === 'TIME_WAIT' ? 'time_wait'
    : 'sleeping';
  return `<span class="badge badge-${cls}">${escHtml(s || '—')}</span>`;
}

/** File event type badge */
function fileTypeBadge(type) {
  const t = (type || '').toLowerCase();
  const cls = badgeClass(t, 'info');
  return `<span class="badge badge-${cls}">${escHtml(t.toUpperCase())}</span>`;
}

/** Threat badge */
function threatBadge(isSuspicious) {
  return isSuspicious
    ? '<span class="badge badge-suspicious">⚠ SUSPICIOUS</span>'
    : '<span class="badge badge-clean">CLEAN</span>';
}

/** Format uptime from boot ISO string */
function fmtUptime(bootIso) {
  if (!bootIso) return '—';
  try {
    const boot = new Date(bootIso.endsWith('Z') ? bootIso : bootIso + 'Z');
    const diff = Date.now() - boot.getTime();
    const h = Math.floor(diff / 3600000);
    const m = Math.floor((diff % 3600000) / 60000);
    if (h > 48) return `${Math.floor(h / 24)}d ${h % 24}h`;
    return `${h}h ${m}m`;
  } catch { return '—'; }
}

/** Simple API fetch wrapper */
async function apiGet(path) {
  const res = await fetch(path);
  if (res.status === 401) {
    window.location.href = '/login';
    throw new Error('Unauthorized');
  }
  if (!res.ok) throw new Error(`HTTP ${res.status}`);
  return res.json();
}

async function apiPost(path, body = {}) {
  const res = await fetch(path, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  });
  if (res.status === 401) { window.location.href = '/login'; throw new Error('Unauthorized'); }
  return res.json();
}

async function apiDelete(path) {
  const res = await fetch(path, { method: 'DELETE' });
  if (res.status === 401) { window.location.href = '/login'; throw new Error('Unauthorized'); }
  return res.json();
}

// Expose globals for sub-modules
window.EDR = EDR;
window.onWS = onWS;
window.navigateTo = navigateTo;
window.showToast = showToast;
window.setAlertBadge = setAlertBadge;
window.refreshAlertBadge = refreshAlertBadge;
window.escHtml = escHtml;
window.fmtTime = fmtTime;
window.fmtDateTime = fmtDateTime;
window.fmtBytes = fmtBytes;
window.severityBadge = severityBadge;
window.statusBadge = statusBadge;
window.netStatusBadge = netStatusBadge;
window.fileTypeBadge = fileTypeBadge;
window.threatBadge = threatBadge;
window.fmtUptime = fmtUptime;
window.apiGet = apiGet;
window.apiPost = apiPost;
window.apiDelete = apiDelete;
