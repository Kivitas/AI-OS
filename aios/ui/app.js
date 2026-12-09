/**
 * AIOS Control Plane — Application Router, Auth Session & API Client
 */

import { esc, fmtUptime } from './lib/format.js';
import { openModal, closeModal, showToast, emptyState } from './lib/components.js';
import {
  initTheme,
  toggleTheme,
  openCommandPalette,
  openOnboardingWizard,
  initPaletteShortcuts,
} from './lib/palette.js';

const VIEW_MODULES = {
  home: './views/home.js',
  brain: './views/brain.js',
  box: './views/box.js',
  approvals: './views/approvals.js',
  overview: './views/overview.js',
  missions: './views/missions.js',
  tasks: './views/tasks.js',
  providers: './views/providers.js',
  harnesses: './views/harnesses.js',
  browser: './views/browser.js',
  wallet: './views/wallet_governance.js',
  agents: './views/agents.js',
  memory: './views/memory_jobs.js',
  traces: './views/traces_events.js',
  costs: './views/costs.js',
  settings: './views/settings.js',
};

const DEFAULT_VIEW = 'home';

const WORKSPACES = {
  chat: [
    { view: 'home', label: 'Chat' },
    { view: 'missions', label: 'Missions' },
    { view: 'tasks', label: 'Tasks' },
  ],
  brain: [
    { view: 'brain', label: 'Knowledge Graph' },
    { view: 'memory', label: 'Memory & Jobs' },
  ],
  boxes: [
    { view: 'box', label: 'Boxes & Terminal' },
    { view: 'browser', label: 'Browser' },
  ],
  agents: [
    { view: 'agents', label: 'Agents' },
    { view: 'harnesses', label: 'Harnesses & Tools' },
  ],
  governance: [
    { view: 'approvals', label: 'Approvals' },
    { view: 'wallet', label: 'Wallet' },
  ],
  system: [
    { view: 'settings', label: 'Settings' },
    { view: 'providers', label: 'Providers' },
    { view: 'costs', label: 'Costs' },
    { view: 'traces', label: 'Traces & Events' },
    { view: 'overview', label: 'Overview' },
  ],
};

function getWorkspaceForView(viewName) {
  const normalized = String(viewName || '').toLowerCase();
  for (const [workspace, tabs] of Object.entries(WORKSPACES)) {
    if (tabs.some((t) => t.view === normalized)) {
      return workspace;
    }
  }
  return 'chat';
}

const state = {
  bootstrap: null,
  agentId: 'root',
  view: DEFAULT_VIEW,
  principal: null,
  params: {},
};

let currentCleanup = null;
let authModalOpen = false;
let terminalInitialized = false;
let renderSeq = 0;

/**
 * Parses location.hash into { view, params }.
 * Supports formats like "#overview", "#traces?trace_id=tr_123".
 */
function parseHash(hashStr) {
  const raw = (hashStr || '').replace(/^#\/?/, '').trim();
  if (!raw) {
    return { view: DEFAULT_VIEW, params: {} };
  }
  const qIdx = raw.indexOf('?');
  const viewPart = (qIdx >= 0 ? raw.slice(0, qIdx) : raw).toLowerCase();
  const queryPart = qIdx >= 0 ? raw.slice(qIdx + 1) : '';
  const params = {};
  if (queryPart) {
    const sp = new URLSearchParams(queryPart);
    for (const [k, v] of sp.entries()) {
      params[k] = v;
    }
  }
  const view = Object.prototype.hasOwnProperty.call(VIEW_MODULES, viewPart)
    ? viewPart
    : DEFAULT_VIEW;
  return { view, params };
}

/**
 * Formats view + params into a hash string.
 */
function buildHash(viewName, params = {}) {
  const normalized = String(viewName || '').toLowerCase();
  const view = Object.prototype.hasOwnProperty.call(VIEW_MODULES, normalized)
    ? normalized
    : DEFAULT_VIEW;
  const entries = Object.entries(params || {}).filter(
    ([, v]) => v !== undefined && v !== null && String(v) !== ''
  );
  if (entries.length === 0) return `#${view}`;
  const sp = new URLSearchParams();
  for (const [k, v] of entries) {
    sp.set(k, String(v));
  }
  return `#${view}?${sp.toString()}`;
}

/**
 * Parses response body as JSON if content-type is JSON, otherwise text.
 */
async function parseResponseBody(res) {
  const ct = (res.headers.get('content-type') || '').toLowerCase();
  if (ct.includes('application/json')) {
    try {
      return await res.json();
    } catch {
      return null;
    }
  }
  return await res.text();
}

/**
 * Extracts a human-readable error message from a failed HTTP response payload.
 */
function extractErrorMessage(res, body) {
  if (body && typeof body === 'object') {
    if (typeof body.detail === 'string') return body.detail;
    if (body.error && typeof body.error.message === 'string') return body.error.message;
    if (typeof body.message === 'string') return body.message;
  }
  if (typeof body === 'string' && body.trim()) {
    return body.trim().slice(0, 240);
  }
  return `HTTP ${res.status} ${res.statusText || 'Error'}`.trim();
}

/**
 * Authenticated GET helper.
 */
async function apiGet(path) {
  const res = await fetch(path, {
    method: 'GET',
    credentials: 'same-origin',
    headers: {
      Accept: 'application/json, text/plain;q=0.9, */*;q=0.8',
    },
  });
  if (res.status === 401) {
    openAuthModal('Your session expired or requires authentication.');
    throw new Error('Authentication required (HTTP 401)');
  }
  const body = await parseResponseBody(res);
  if (!res.ok) {
    throw new Error(extractErrorMessage(res, body));
  }
  return body;
}

/**
 * Authenticated POST helper.
 */
async function apiPost(path, payload = {}) {
  const res = await fetch(path, {
    method: 'POST',
    credentials: 'same-origin',
    headers: {
      'Content-Type': 'application/json',
      Accept: 'application/json, text/plain;q=0.9, */*;q=0.8',
    },
    body: JSON.stringify(payload ?? {}),
  });
  if (res.status === 401) {
    openAuthModal('Your session expired or requires authentication.');
    throw new Error('Authentication required (HTTP 401)');
  }
  const body = await parseResponseBody(res);
  if (!res.ok) {
    throw new Error(extractErrorMessage(res, body));
  }
  return body;
}

/**
 * Calls POST /v1/rpc and returns the CommandResult JSON.
 */
async function rpc(command, args = {}, opts = {}) {
  const payload = {
    command,
    args: args || {},
    agent_id: opts.agentId || state.agentId || 'root',
    dry_run: !!opts.dryRun,
  };
  if (opts.traceId) payload.trace_id = opts.traceId;
  if (opts.idempotencyKey) payload.idempotency_key = opts.idempotencyKey;

  return await apiPost('/v1/rpc', payload);
}

/**
 * Updates topbar status pills and agent selector from bootstrap payload.
 */
function updateTopbarFromBootstrap(bootstrap) {
  if (!bootstrap || typeof bootstrap !== 'object') return;
  const health = bootstrap.health || {};
  const principal = bootstrap.principal || state.principal || {};
  const wallet = bootstrap.wallet || {};
  const agentsSlice = bootstrap.agents || {};

  // Version badge
  const verEl = document.getElementById('aios-version');
  if (verEl && health.version) {
    verEl.textContent = `v${health.version}`;
  }

  // Daemon pill
  const daemonPill = document.getElementById('daemon-pill');
  if (daemonPill) {
    daemonPill.classList.add('active');
    const textEl = daemonPill.querySelector('.pill-text');
    if (textEl) {
      const pid = health.pid !== undefined ? health.pid : '?';
      const up = fmtUptime(health.uptime_s || 0);
      textEl.textContent = `DAEMON: pid ${pid} · ${up}`;
    }
  }

  // Vault pill
  const vaultPill = document.getElementById('vault-pill');
  if (vaultPill) {
    const iconEl = vaultPill.querySelector('.pill-icon');
    const textEl = vaultPill.querySelector('.pill-text');
    const wStatus = wallet.status || {};

    if (wallet.forbidden) {
      vaultPill.classList.remove('active');
      if (iconEl) iconEl.textContent = '🔒';
      if (textEl) textEl.textContent = 'VAULT: restricted';
    } else if (wallet.available === false) {
      vaultPill.classList.remove('active');
      if (iconEl) iconEl.textContent = '⚪';
      if (textEl) textEl.textContent = 'VAULT: unavailable';
    } else if (wStatus.initialized === false) {
      vaultPill.classList.remove('active');
      if (iconEl) iconEl.textContent = '⚪';
      if (textEl) textEl.textContent = 'VAULT: uninitialized';
    } else if (wStatus.unlocked || health.wallet_unlocked) {
      vaultPill.classList.add('active');
      if (iconEl) iconEl.textContent = '🔓';
      if (textEl) textEl.textContent = 'VAULT: unlocked';
    } else {
      vaultPill.classList.remove('active');
      if (iconEl) iconEl.textContent = '🔒';
      if (textEl) textEl.textContent = 'VAULT: locked';
    }
  }

  // Agent selector
  const agentSelect = document.getElementById('agent-select');
  if (agentSelect) {
    const rawList = Array.isArray(agentsSlice.list)
      ? agentsSlice.list
      : Array.isArray(agentsSlice.agents)
        ? agentsSlice.agents
        : [];

    const options = [];
    const seen = new Set();
    for (const ag of rawList) {
      if (!ag || !ag.agent_id || seen.has(ag.agent_id)) continue;
      seen.add(ag.agent_id);
      const label = ag.name ? `${ag.agent_id} (${ag.name})` : ag.agent_id;
      options.push({ id: ag.agent_id, label });
    }

    const principalAgent = principal.agent_id || 'root';
    if (!seen.has(principalAgent)) {
      options.unshift({ id: principalAgent, label: principalAgent });
      seen.add(principalAgent);
    }

    if (!state.agentId || !seen.has(state.agentId)) {
      state.agentId = principalAgent;
    }
    if (principal.is_root === false) {
      state.agentId = principalAgent;
    }

    agentSelect.innerHTML = options
      .map(
        (opt) =>
          `<option value="${esc(opt.id)}"${opt.id === state.agentId ? ' selected' : ''}>${esc(opt.label)}</option>`
      )
      .join('');
    agentSelect.value = state.agentId;
    agentSelect.disabled = principal.is_root === false;
    agentSelect.title =
      principal.is_root === false
        ? `Scoped session locked to agent '${principalAgent}'`
        : 'Select active agent identity for RPC requests';
  }
}

/**
 * Updates the live pending approvals badge in the sidebar.
 */
function updateApprovalsBadge(count) {
  const badgeEl = document.getElementById('approvals-badge');
  if (!badgeEl) return;
  const n = Number(count) || 0;
  if (n > 0) {
    badgeEl.textContent = String(n > 99 ? '99+' : n);
    badgeEl.classList.remove('hidden');
  } else {
    badgeEl.textContent = '0';
    badgeEl.classList.add('hidden');
  }
}

/**
 * Queries GET /v1/approvals/inbox to refresh the sidebar pending approvals badge.
 */
async function refreshApprovalsBadge() {
  try {
    const res = await apiGet('/v1/approvals/inbox');
    const count = Array.isArray(res?.items) ? res.items.length : Number(res?.count || 0);
    updateApprovalsBadge(count);
    return count;
  } catch {
    return 0;
  }
}

/**
 * Re-fetches GET /v1/ui/bootstrap and updates state + topbar pills + approvals badge.
 */
async function refreshBootstrap() {
  const data = await apiGet('/v1/ui/bootstrap');
  state.bootstrap = data;
  if (data && data.principal) {
    state.principal = data.principal;
  }
  updateTopbarFromBootstrap(data);
  refreshApprovalsBadge();
  return data;
}

/**
 * Updates active agent ID in state and dropdown.
 */
function setAgentId(id) {
  if (!id) return;
  if (state.principal && state.principal.is_root === false && id !== state.principal.agent_id) {
    showToast(`Scoped token is locked to agent '${state.principal.agent_id}'`, 'warn');
    return;
  }
  state.agentId = String(id);
  const agentSelect = document.getElementById('agent-select');
  if (agentSelect) {
    let found = false;
    for (const opt of agentSelect.options) {
      if (opt.value === state.agentId) {
        found = true;
        break;
      }
    }
    if (!found) {
      const opt = document.createElement('option');
      opt.value = state.agentId;
      opt.textContent = state.agentId;
      agentSelect.appendChild(opt);
    }
    agentSelect.value = state.agentId;
  }
}

/**
 * Renders the sub-tab bar for the workspace owning `viewName`.
 */
function renderWorkspaceSubtabs(viewName) {
  const subtabsEl = document.getElementById('workspace-subtabs');
  if (!subtabsEl) return;

  const wsKey = getWorkspaceForView(viewName);
  const tabs = WORKSPACES[wsKey] || [];
  if (tabs.length === 0) {
    subtabsEl.innerHTML = '';
    subtabsEl.classList.add('hidden');
    return;
  }

  subtabsEl.classList.remove('hidden');
  subtabsEl.innerHTML = tabs
    .map((tab) => {
      const isActive = tab.view === viewName;
      return `<a href="#${esc(tab.view)}" class="subtab-item${isActive ? ' active' : ''}" role="tab" aria-selected="${isActive ? 'true' : 'false'}" data-view="${esc(tab.view)}">${esc(tab.label)}</a>`;
    })
    .join('');
}

/**
 * Updates active workspace highlight in #nav-rail and renders #workspace-subtabs.
 */
function syncNavHighlight(viewName) {
  const wsKey = getWorkspaceForView(viewName);
  const rail = document.getElementById('nav-rail');
  if (rail) {
    rail.querySelectorAll('.nav-item').forEach((item) => {
      const itemWs = item.getAttribute('data-workspace');
      const isMatch = itemWs === wsKey;
      item.classList.toggle('active', isMatch);
      if (isMatch) {
        item.setAttribute('aria-current', 'page');
      } else {
        item.removeAttribute('aria-current');
      }
    });
  }
  renderWorkspaceSubtabs(viewName);
}

/**
 * Cleans up the currently mounted view if it returned a teardown callback.
 */
function teardownCurrentView() {
  if (typeof currentCleanup === 'function') {
    try {
      currentCleanup();
    } catch (err) {
      console.error('Error during view cleanup:', err);
    }
  }
  currentCleanup = null;
}

/**
 * Shared context object passed to every view and component.
 */
const ctx = {
  state,
  rpc,
  apiGet,
  apiPost,
  refreshBootstrap,
  navigate,
  setAgentId,
  updateApprovalsBadge,
  refreshApprovalsBadge,
  openPalette: () => openCommandPalette(ctx),
  openWizard: (onComplete) => openOnboardingWizard(ctx, onComplete),
  toggleTheme,
};

/**
 * Loads and renders a view into #view-root.
 */
async function renderActiveView(viewName, params = {}) {
  const seq = ++renderSeq;
  const view = Object.prototype.hasOwnProperty.call(VIEW_MODULES, viewName)
    ? viewName
    : DEFAULT_VIEW;

  teardownCurrentView();
  state.view = view;
  state.params = params || {};
  syncNavHighlight(view);

  const root = document.getElementById('view-root');
  if (!root) return;

  root.innerHTML = `<div class="panel"><div class="panel-body text-muted mono">Loading ${esc(view)} view...</div></div>`;

  try {
    const modPath = VIEW_MODULES[view];
    const mod = await import(modPath);
    if (seq !== renderSeq) return; // Superseded by a newer navigation

    if (typeof mod.renderView !== 'function') {
      throw new Error(`View module '${modPath}' does not export renderView(container, ctx)`);
    }

    root.innerHTML = '';
    const cleanup = await mod.renderView(root, ctx);
    if (seq !== renderSeq) {
      if (typeof cleanup === 'function') cleanup();
      return;
    }
    currentCleanup = typeof cleanup === 'function' ? cleanup : null;
  } catch (err) {
    if (seq !== renderSeq) return;
    console.error(`Failed to render view '${view}':`, err);
    root.innerHTML = `
      <div class="panel">
        <div class="panel-header">
          <div class="panel-title">View Load Error — ${esc(view)}</div>
        </div>
        <div class="panel-body">
          ${emptyState('Unable to render view', err?.message || String(err))}
        </div>
      </div>
    `;
  }
}

/**
 * Navigates to a view and updates window.location.hash.
 */
function navigate(viewName, params = {}) {
  const targetHash = buildHash(viewName, params);
  state.params = params || {};
  if (window.location.hash !== targetHash) {
    window.location.hash = targetHash;
  } else {
    renderActiveView(viewName, params);
  }
}

/**
 * Opens the Sign In to AIOS modal.
 */
function openAuthModal(notice = '') {
  if (authModalOpen) return;
  authModalOpen = true;

  const bodyHtml = `
    <form id="aios-auth-form" style="display:flex;flex-direction:column;gap:12px;">
      <p style="color:var(--ink-muted);font-size:12px;line-height:1.5;">
        Authenticate with your AIOS root daemon token or a scoped agent token
        (<code class="mono">aios_ag_*</code>) to access the Control Plane.
      </p>
      ${
        notice
          ? `<div class="badge badge-warn" style="padding:6px 10px;text-transform:none;font-size:11px;">${esc(notice)}</div>`
          : ''
      }
      <div style="display:flex;flex-direction:column;gap:6px;">
        <label for="aios-auth-token" style="font-size:11px;color:var(--ink-muted);text-transform:uppercase;letter-spacing:0.5px;">
          Access Token
        </label>
        <input
          type="password"
          id="aios-auth-token"
          class="input mono"
          placeholder="Paste root daemon token or aios_ag_... token"
          autocomplete="current-password"
          required
        />
      </div>
      <div id="aios-auth-error" style="color:var(--err);font-size:12px;display:none;"></div>
      <div style="display:flex;justify-content:flex-end;gap:8px;margin-top:4px;">
        <button type="submit" id="aios-auth-submit" class="btn btn-primary">Sign In</button>
      </div>
    </form>
  `;

  openModal({
    title: 'Sign In to AIOS',
    bodyHtml,
    dismissible: Boolean(state.principal),
    onClose() {
      authModalOpen = false;
    },
    onMount(bodyEl) {
      const form = bodyEl.querySelector('#aios-auth-form');
      const input = bodyEl.querySelector('#aios-auth-token');
      const errEl = bodyEl.querySelector('#aios-auth-error');
      const submitBtn = bodyEl.querySelector('#aios-auth-submit');

      if (input) setTimeout(() => input.focus(), 30);

      form.addEventListener('submit', async (e) => {
        e.preventDefault();
        const token = (input.value || '').trim();
        if (!token) {
          errEl.textContent = 'Please enter a token.';
          errEl.style.display = 'block';
          return;
        }

        errEl.style.display = 'none';
        submitBtn.disabled = true;
        submitBtn.textContent = 'Signing in...';

        try {
          const res = await fetch('/v1/auth/session', {
            method: 'POST',
            credentials: 'same-origin',
            headers: {
              'Content-Type': 'application/json',
              Accept: 'application/json',
            },
            body: JSON.stringify({ token }),
          });
          const data = await parseResponseBody(res);
          if (!res.ok) {
            throw new Error(extractErrorMessage(res, data));
          }

          state.principal = data;
          if (data && data.agent_id) {
            state.agentId = data.agent_id;
          }
          authModalOpen = false;
          closeModal();
          showToast(`Signed in as ${data.agent_id || 'root'}`, 'ok');

          await bootstrapAndRender();
        } catch (err) {
          errEl.textContent = err?.message || 'Authentication failed';
          errEl.style.display = 'block';
        } finally {
          submitBtn.disabled = false;
          submitBtn.textContent = 'Sign In';
        }
      });
    },
  });
}

/**
 * Fetches bootstrap and renders the active hash route.
 */
async function bootstrapAndRender() {
  await refreshBootstrap();
  const { view, params } = parseHash(window.location.hash);
  await renderActiveView(view, params);
}

/**
 * Toggles the bottom terminal drawer and lazily mounts components/terminal.js.
 */
async function toggleTerminalDrawer() {
  const drawerEl = document.getElementById('terminal-drawer');
  if (!drawerEl) return;

  const willOpen = drawerEl.classList.contains('hidden');
  drawerEl.classList.toggle('hidden');

  if (willOpen && !terminalInitialized) {
    terminalInitialized = true;
    try {
      const mod = await import('./components/terminal.js');
      if (typeof mod.initTerminalDrawer === 'function') {
        await mod.initTerminalDrawer(drawerEl, ctx);
      }
    } catch (err) {
      terminalInitialized = false;
      console.error('Failed to initialize terminal drawer:', err);
      const out = drawerEl.querySelector('#terminal-output');
      if (out) {
        const line = document.createElement('div');
        line.className = 'terminal-line';
        line.style.color = 'var(--warn)';
        line.textContent = `[system] Terminal module unavailable: ${err?.message || err}`;
        out.appendChild(line);
      }
    }
  }

  if (willOpen) {
    const input = drawerEl.querySelector('#terminal-input');
    if (input) setTimeout(() => input.focus(), 60);
  }
}

/**
 * Wires topbar, navigation, and global DOM event listeners.
 */
function wireShellEvents() {
  // Hash routing
  window.addEventListener('hashchange', () => {
    if (!state.principal) return;
    const { view, params } = parseHash(window.location.hash);
    renderActiveView(view, params);
  });

  // Mobile navigation drawer helpers
  const navRail = document.getElementById('nav-rail');
  const mobileNavBtn = document.getElementById('mobile-nav-btn');
  const sidebarBackdrop = document.getElementById('sidebar-backdrop');

  function closeMobileDrawer() {
    if (navRail) navRail.classList.remove('open');
    if (sidebarBackdrop) sidebarBackdrop.classList.add('hidden');
    if (mobileNavBtn) mobileNavBtn.setAttribute('aria-expanded', 'false');
  }

  function toggleMobileDrawer() {
    if (!navRail) return;
    const willOpen = !navRail.classList.contains('open');
    navRail.classList.toggle('open', willOpen);
    if (sidebarBackdrop) sidebarBackdrop.classList.toggle('hidden', !willOpen);
    if (mobileNavBtn) mobileNavBtn.setAttribute('aria-expanded', willOpen ? 'true' : 'false');
  }

  if (mobileNavBtn) {
    mobileNavBtn.addEventListener('click', toggleMobileDrawer);
  }
  if (sidebarBackdrop) {
    sidebarBackdrop.addEventListener('click', closeMobileDrawer);
  }

  // Command palette button
  const paletteBtn = document.getElementById('palette-btn');
  if (paletteBtn) {
    paletteBtn.addEventListener('click', () => {
      if (!state.principal) return;
      openCommandPalette(ctx);
    });
  }

  // Theme toggle button
  const themeBtn = document.getElementById('theme-toggle-btn');
  if (themeBtn) {
    themeBtn.addEventListener('click', () => {
      toggleTheme();
    });
  }

  // Nav rail clicks (re-render even if clicking the active workspace nav item)
  if (navRail) {
    navRail.addEventListener('click', (e) => {
      const link = e.target.closest('.nav-item');
      if (!link) return;
      const wsKey = link.getAttribute('data-workspace');
      const view =
        link.getAttribute('data-view') ||
        (wsKey && WORKSPACES[wsKey]?.[0]?.view) ||
        DEFAULT_VIEW;
      e.preventDefault();
      closeMobileDrawer();
      navigate(view, {});
    });
  }

  // Workspace sub-tabs clicks
  const subtabsEl = document.getElementById('workspace-subtabs');
  if (subtabsEl) {
    subtabsEl.addEventListener('click', (e) => {
      const link = e.target.closest('.subtab-item');
      if (!link) return;
      const view = link.getAttribute('data-view');
      if (!view) return;
      e.preventDefault();
      closeMobileDrawer();
      if (state.view === view && window.location.hash === buildHash(view, {})) {
        return;
      }
      navigate(view, {});
    });
  }

  // Agent selector
  const agentSelect = document.getElementById('agent-select');
  if (agentSelect) {
    agentSelect.addEventListener('change', () => {
      setAgentId(agentSelect.value);
      showToast(`Active agent set to ${state.agentId}`, 'info', 2500);
    });
  }

  // Refresh button
  const refreshBtn = document.getElementById('refresh-btn');
  if (refreshBtn) {
    refreshBtn.addEventListener('click', async () => {
      if (!state.principal) return;
      refreshBtn.disabled = true;
      try {
        await refreshBootstrap();
        await renderActiveView(state.view, state.params);
        showToast('State refreshed', 'ok', 2000);
      } catch (err) {
        showToast(`Refresh failed: ${err?.message || err}`, 'err');
      } finally {
        refreshBtn.disabled = false;
      }
    });
  }

  // Logout button
  const logoutBtn = document.getElementById('logout-btn');
  if (logoutBtn) {
    logoutBtn.addEventListener('click', async () => {
      try {
        await fetch('/v1/auth/logout', {
          method: 'POST',
          credentials: 'same-origin',
        });
      } catch {
        // Proceed with local sign-out even if request fails
      }
      teardownCurrentView();
      state.principal = null;
      state.bootstrap = null;
      const daemonPill = document.getElementById('daemon-pill');
      if (daemonPill) {
        daemonPill.classList.remove('active');
        const t = daemonPill.querySelector('.pill-text');
        if (t) t.textContent = 'DAEMON: signed out';
      }
      const root = document.getElementById('view-root');
      if (root) {
        root.innerHTML = emptyState('Signed out', 'Sign in to reconnect to the AIOS daemon.');
      }
      authModalOpen = false;
      showToast('Signed out', 'info', 2500);
      openAuthModal();
    });
  }

  // Terminal toggle button
  const termBtn = document.getElementById('toggle-terminal-btn');
  if (termBtn) {
    termBtn.addEventListener('click', () => {
      toggleTerminalDrawer();
    });
  }

  // Terminal close fallback
  const termCloseBtn = document.getElementById('terminal-close-btn');
  if (termCloseBtn) {
    termCloseBtn.addEventListener('click', () => {
      const drawerEl = document.getElementById('terminal-drawer');
      if (drawerEl) drawerEl.classList.add('hidden');
    });
  }
}

/**
 * Bootstraps the application on DOMContentLoaded.
 */
async function initApp() {
  initTheme();
  syncNavHighlight(parseHash(window.location.hash).view);
  wireShellEvents();
  initPaletteShortcuts(ctx);

  // Register PWA Service Worker after load (static app shell only; never caches /v1/*)
  if ('serviceWorker' in navigator) {
    const registerSw = () => {
      try {
        navigator.serviceWorker.register('/sw.js', { scope: '/' }).catch(() => {
          // Non-fatal in restricted or insecure test contexts
        });
      } catch {
        // Ignore registration errors
      }
    };
    if (document.readyState === 'complete') {
      registerSw();
    } else {
      window.addEventListener('load', registerSw, { once: true });
    }
  }

  try {
    const res = await fetch('/v1/auth/session', {
      method: 'GET',
      credentials: 'same-origin',
      headers: { Accept: 'application/json' },
    });

    if (res.status === 401) {
      const root = document.getElementById('view-root');
      if (root) {
        root.innerHTML = emptyState('Authentication Required', 'Sign in with a daemon or agent token to continue.');
      }
      openAuthModal();
      return;
    }

    const session = await parseResponseBody(res);
    if (!res.ok || !session || !session.authenticated) {
      openAuthModal('Unable to verify active session.');
      return;
    }

    state.principal = session;
    if (session.agent_id) {
      state.agentId = session.agent_id;
    }

    await bootstrapAndRender();
  } catch (err) {
    console.error('Initialization failed:', err);
    showToast(`Failed to connect to AIOS daemon: ${err?.message || err}`, 'err');
    openAuthModal('Could not verify session. Please sign in.');
  }
}

if (document.readyState === 'loading') {
  document.addEventListener('DOMContentLoaded', initApp);
} else {
  initApp();
}
