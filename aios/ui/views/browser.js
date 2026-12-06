/**
 * AIOS Control Plane — Live Playwright Accessibility Browser Workbench
 */

import { esc, shortHash, fmtTime, copyToClipboard } from '../lib/format.js';
import { badge, emptyState, dataTable, showToast } from '../lib/components.js';

function formatBytes(bytes) {
  const n = Number(bytes);
  if (!Number.isFinite(n) || n < 0) return '-';
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  return `${(n / (1024 * 1024)).toFixed(2)} MB`;
}

function normalizeUrlInput(raw) {
  const trimmed = String(raw || '').trim();
  if (!trimmed) return '';
  if (/^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(trimmed)) return trimmed;
  return `https://${trimmed}`;
}

function getErrorMessage(res, fallback = 'Command failed') {
  if (!res) return fallback;
  if (typeof res === 'string') return res;
  if (res.error && res.error.message) return res.error.message;
  if (res.detail) return typeof res.detail === 'string' ? res.detail : JSON.stringify(res.detail);
  if (res.message) return res.message;
  return fallback;
}

export async function renderView(container, ctx) {
  const viewState = {
    sessionId: 'default',
    sessions: [],
    tabs: [],
    activeTabId: null,
    currentUrl: '',
    currentTitle: '',
    somAnnotate: true,
    interactiveOnly: false,
    diffMode: false,
    selectedRef: null,
    selectedNode: null,
    snapshot: null,
    annotatedRefsCount: null,
    frameObjectUrl: null,
    inspectorTab: 'extract',
    extractMode: 'markdown',
    extractSelector: '',
    extractResult: null,
    consoleEntries: [],
    networkEntries: [],
    downloadEntries: [],
    busy: false,
  };

  container.innerHTML = `
    <div id="browser-workbench" style="display: flex; flex-direction: column; gap: 14px;">
      <!-- Top Navigation Bar -->
      <div class="panel" style="margin-bottom: 0;">
        <div class="browser-toolbar" style="flex-wrap: wrap; gap: 8px;">
          <div style="display: flex; align-items: center; gap: 6px;">
            <span class="mono" style="font-size: 11px; color: var(--ink-muted);">SESSION</span>
            <select id="browser-session-select" class="select select-sm mono" style="min-width: 120px;">
              <option value="default">default</option>
            </select>
            <button id="browser-session-new-btn" class="btn btn-sm" title="Create isolated browser session">+ Session</button>
          </div>

          <div class="divider-vertical"></div>

          <div style="display: flex; align-items: center; gap: 4px;">
            <button id="browser-back-btn" class="btn btn-sm" title="Back">←</button>
            <button id="browser-forward-btn" class="btn btn-sm" title="Forward">→</button>
            <button id="browser-reload-btn" class="btn btn-sm" title="Reload">↻</button>
          </div>

          <form id="browser-url-form" style="display: flex; flex: 1; min-width: 240px; gap: 6px;">
            <input
              id="browser-url-input"
              type="text"
              class="input browser-url-input mono"
              placeholder="Enter URL (e.g. https://example.com) and press Go..."
              autocomplete="off"
              spellcheck="false"
            />
            <button type="submit" id="browser-go-btn" class="btn btn-primary btn-sm">Go</button>
          </form>

          <div style="display: flex; align-items: center; gap: 10px; flex-wrap: wrap;">
            <label style="display: inline-flex; align-items: center; gap: 5px; font-size: 11px; color: var(--ink-muted); cursor: pointer;">
              <input id="browser-som-toggle" type="checkbox" checked />
              <span>SoM Annotate</span>
            </label>
            <label style="display: inline-flex; align-items: center; gap: 5px; font-size: 11px; color: var(--ink-muted); cursor: pointer;">
              <input id="browser-interactive-toggle" type="checkbox" />
              <span>Interactive Only</span>
            </label>
            <label style="display: inline-flex; align-items: center; gap: 5px; font-size: 11px; color: var(--ink-muted); cursor: pointer;">
              <input id="browser-diff-toggle" type="checkbox" />
              <span>Diff Mode</span>
            </label>
            <button id="browser-refresh-btn" class="btn btn-sm">Refresh Frame</button>
          </div>
        </div>

        <!-- Tab Strip -->
        <div id="browser-tab-strip" style="display: flex; align-items: center; gap: 6px; padding: 6px 12px; background: var(--bg-surface); border-top: 1px solid var(--border); overflow-x: auto;">
          <span class="mono" style="font-size: 11px; color: var(--ink-dim);">Loading tabs...</span>
        </div>
      </div>

      <!-- Main Split Pane -->
      <div class="split-pane" style="height: 520px; min-height: 420px; grid-template-columns: minmax(0, 1.45fr) minmax(340px, 1fr);">
        <!-- Left: Live Chromium Viewport -->
        <div class="browser-viewport">
          <div class="inspector-header" style="display: flex; align-items: center; justify-content: space-between; gap: 8px;">
            <div style="display: flex; align-items: center; gap: 8px; min-width: 0;">
              <span>Live Chromium Viewport</span>
              <span id="browser-page-meta" class="mono" style="font-weight: 400; text-transform: none; color: var(--ink-muted); overflow: hidden; text-overflow: ellipsis; white-space: nowrap;"></span>
            </div>
            <div id="browser-som-badge" style="flex-shrink: 0;"></div>
          </div>
          <div id="browser-canvas" class="browser-canvas-container">
            <img
              id="browser-viewport-img"
              alt="Live Chromium viewport"
              style="max-width: 100%; max-height: 100%; object-fit: contain; display: none;"
            />
            <div id="browser-viewport-empty" style="width: 100%;">
              ${emptyState('No active page — enter a URL above and click Go', 'Playwright Chromium frames with Set-of-Mark overlays will stream here.')}
            </div>
          </div>
        </div>

        <!-- Right: Interactive WAI-ARIA Tree -->
        <div class="browser-inspector">
          <div class="inspector-header" style="display: flex; align-items: center; justify-content: space-between;">
            <span>Interactive WAI-ARIA Tree</span>
            <span id="browser-a11y-stats" class="mono" style="font-weight: 400; text-transform: none; color: var(--ink-muted);">0 refs</span>
          </div>

          <!-- Action Bar -->
          <div id="browser-action-bar" style="padding: 10px 12px; background: var(--bg-elevated); border-bottom: 1px solid var(--border); display: flex; flex-direction: column; gap: 8px;">
            <div style="display: flex; align-items: center; justify-content: space-between; gap: 8px;">
              <div id="browser-selected-ref-label" class="mono" style="font-size: 11px; color: var(--ink-muted); overflow: hidden; text-overflow: ellipsis; white-space: nowrap;">
                Click an @eN node below to target it
              </div>
              <button id="browser-clear-ref-btn" class="btn btn-ghost btn-xs" style="display: none;">Clear</button>
            </div>

            <div style="display: flex; flex-wrap: wrap; gap: 6px; align-items: center;">
              <button id="act-click-btn" class="btn btn-primary btn-xs" title="Click selected @eN">Click</button>
              <button id="act-check-btn" class="btn btn-xs" title="Check selected checkbox/radio">Check</button>
              <button id="act-uncheck-btn" class="btn btn-xs" title="Uncheck selected checkbox">Uncheck</button>
              <button id="act-scroll-up-btn" class="btn btn-xs" title="Scroll up">↑ Scroll Up</button>
              <button id="act-scroll-down-btn" class="btn btn-xs" title="Scroll down">↓ Scroll Down</button>
            </div>

            <div style="display: flex; gap: 6px; align-items: center;">
              <input id="act-fill-input" type="text" class="input mono" style="flex: 1; padding: 4px 8px; font-size: 11px;" placeholder="Value to fill into selected @eN..." />
              <button id="act-fill-btn" class="btn btn-xs">Fill</button>
            </div>

            <div style="display: flex; gap: 6px; align-items: center;">
              <input id="act-press-input" type="text" class="input mono" style="flex: 1; padding: 4px 8px; font-size: 11px;" placeholder="Key (e.g. Enter, Tab, Escape)" value="Enter" />
              <button id="act-press-btn" class="btn btn-xs">Press Key</button>
            </div>
          </div>

          <!-- Diff Banner (shown when Diff Mode is active) -->
          <div id="browser-diff-banner" style="display: none; padding: 8px 12px; background: var(--bg-canvas); border-bottom: 1px solid var(--border); max-height: 140px; overflow-y: auto;"></div>

          <!-- ARIA Tree Container -->
          <div id="browser-a11y-tree" class="a11y-tree mono">
            ${emptyState('No ARIA snapshot yet', 'Navigate to a page or click Refresh Frame.')}
          </div>
        </div>
      </div>

      <!-- Bottom Inspector Tabs -->
      <div class="panel" style="margin-bottom: 0;">
        <div class="panel-header" style="padding: 8px 12px;">
          <div id="browser-inspector-tabs" style="display: flex; align-items: center; gap: 6px;">
            <button class="btn btn-sm btn-primary" data-itab="extract">Extract</button>
            <button class="btn btn-sm" data-itab="console">Console <span id="itab-console-count" class="badge badge-neutral" style="margin-left: 4px;">0</span></button>
            <button class="btn btn-sm" data-itab="network">Network <span id="itab-network-count" class="badge badge-neutral" style="margin-left: 4px;">0</span></button>
            <button class="btn btn-sm" data-itab="downloads">Downloads <span id="itab-downloads-count" class="badge badge-neutral" style="margin-left: 4px;">0</span></button>
          </div>
          <div style="display: flex; align-items: center; gap: 6px;">
            <button id="browser-inspector-refresh-btn" class="btn btn-ghost btn-xs">↻ Refresh Inspector</button>
          </div>
        </div>
        <div id="browser-inspector-body" class="panel-body" style="padding: 12px;"></div>
      </div>
    </div>
  `;

  const $ = (sel) => container.querySelector(sel);

  function revokeFrameUrl() {
    if (viewState.frameObjectUrl) {
      try {
        URL.revokeObjectURL(viewState.frameObjectUrl);
      } catch (_) {
        // ignore
      }
      viewState.frameObjectUrl = null;
    }
  }

  function showViewportEmpty(title, subtitle = '') {
    const img = $('#browser-viewport-img');
    const emptyEl = $('#browser-viewport-empty');
    if (img) {
      img.style.display = 'none';
      img.removeAttribute('src');
    }
    revokeFrameUrl();
    if (emptyEl) {
      emptyEl.style.display = 'block';
      emptyEl.innerHTML = emptyState(title, subtitle);
    }
  }

  function updateSelectedRefUI() {
    const label = $('#browser-selected-ref-label');
    const clearBtn = $('#browser-clear-ref-btn');
    if (!label) return;
    if (viewState.selectedRef) {
      const node = viewState.selectedNode;
      const roleStr = node && node.role ? ` [${node.role}]` : '';
      const nameStr = node && node.name ? ` "${node.name}"` : '';
      label.innerHTML = `${badge(viewState.selectedRef, 'info')} <span style="color: var(--ink);">${esc(roleStr + nameStr)}</span>`;
      if (clearBtn) clearBtn.style.display = 'inline-flex';
    } else {
      label.textContent = 'Click an @eN node below to target it';
      if (clearBtn) clearBtn.style.display = 'none';
    }
    container.querySelectorAll('.a11y-node[data-ref]').forEach((el) => {
      const isSelected = el.dataset.ref === viewState.selectedRef;
      el.style.backgroundColor = isSelected ? 'rgba(59, 130, 246, 0.18)' : '';
      el.style.borderLeft = isSelected ? '2px solid var(--accent)' : '2px solid transparent';
      el.style.color = isSelected ? 'var(--ink)' : '';
    });
  }

  function renderSessionSelect() {
    const select = $('#browser-session-select');
    if (!select) return;
    const ids = new Set(viewState.sessions.map((s) => s.session_id));
    ids.add(viewState.sessionId || 'default');
    select.innerHTML = Array.from(ids)
      .map((id) => `<option value="${esc(id)}" ${id === viewState.sessionId ? 'selected' : ''}>${esc(id)}</option>`)
      .join('');
  }

  function renderTabStrip() {
    const strip = $('#browser-tab-strip');
    if (!strip) return;

    const tabsHtml = viewState.tabs
      .map((t) => {
        const isActive = t.active || t.tab_id === viewState.activeTabId;
        const label = t.title || t.url || t.tab_id;
        const shortLabel = label.length > 32 ? `${label.slice(0, 32)}…` : label;
        return `
          <div
            class="btn btn-xs ${isActive ? 'btn-primary' : ''}"
            data-tab-switch="${esc(t.tab_id)}"
            title="${esc(t.url || t.tab_id)}"
            style="display: inline-flex; align-items: center; gap: 6px; max-width: 240px;"
          >
            <span class="mono" style="opacity: 0.75;">${esc(t.tab_id)}</span>
            <span style="overflow: hidden; text-overflow: ellipsis; white-space: nowrap;">${esc(shortLabel)}</span>
            <span
              data-tab-close="${esc(t.tab_id)}"
              title="Close tab"
              style="margin-left: 2px; padding: 0 3px; border-radius: 3px; font-weight: 700; cursor: pointer;"
            >×</span>
          </div>
        `;
      })
      .join('');

    strip.innerHTML = `
      ${tabsHtml || '<span class="mono" style="font-size: 11px; color: var(--ink-dim);">No open tabs in this session</span>'}
      <button id="browser-tab-new-btn" class="btn btn-ghost btn-xs mono" style="margin-left: 4px;">+ New Tab</button>
    `;

    strip.querySelectorAll('[data-tab-switch]').forEach((el) => {
      el.addEventListener('click', async (e) => {
        const closeEl = e.target.closest('[data-tab-close]');
        if (closeEl) {
          e.stopPropagation();
          await closeTab(closeEl.dataset.tabClose);
          return;
        }
        await switchTab(el.dataset.tabSwitch);
      });
    });

    const newBtn = strip.querySelector('#browser-tab-new-btn');
    if (newBtn) {
      newBtn.addEventListener('click', async () => {
        await createTab();
      });
    }
  }

  function renderA11yTree() {
    const treeEl = $('#browser-a11y-tree');
    const statsEl = $('#browser-a11y-stats');
    const diffBanner = $('#browser-diff-banner');
    if (!treeEl) return;

    const snap = viewState.snapshot;
    if (!snap) {
      if (statsEl) statsEl.textContent = '0 refs';
      if (diffBanner) diffBanner.style.display = 'none';
      treeEl.innerHTML = emptyState('No ARIA snapshot yet', 'Navigate to a page or click Refresh Frame.');
      return;
    }

    const refCount = snap.refs ? Object.keys(snap.refs).length : 0;
    if (statsEl) statsEl.textContent = `${refCount} refs`;

    if (diffBanner) {
      if (viewState.diffMode && (snap.diff_text || snap.diff_summary)) {
        const ds = snap.diff_summary || {};
        const summaryBadges = [
          badge(`+${ds.added || 0} added`, 'ok'),
          badge(`~${ds.modified || 0} modified`, 'warn'),
          badge(`-${ds.removed || 0} removed`, 'err'),
          badge(`${ds.unchanged || 0} unchanged`, 'neutral'),
        ].join(' ');
        diffBanner.style.display = 'block';
        diffBanner.innerHTML = `
          <div style="display: flex; align-items: center; gap: 6px; margin-bottom: 6px; flex-wrap: wrap;">
            <span class="mono" style="font-size: 10px; color: var(--ink-muted);">A11Y DIFF</span>
            ${summaryBadges}
          </div>
          ${snap.diff_text ? `<pre class="mono" style="font-size: 11px; white-space: pre-wrap; color: var(--ink-muted); margin: 0;">${esc(snap.diff_text)}</pre>` : ''}
        `;
      } else {
        diffBanner.style.display = 'none';
      }
    }

    const nodes = Array.isArray(snap.tree) ? snap.tree : [];
    if (nodes.length === 0) {
      treeEl.innerHTML = emptyState('Empty accessibility tree', 'Try turning off "Interactive Only" or navigating to a page.');
      return;
    }

    const nodeLookup = new Map();
    const lines = [];

    function walk(node, depth) {
      const ref = node.ref || '';
      if (ref) nodeLookup.set(ref, node);
      const padLeft = Math.min(depth * 14, 160);
      const roleTone = node.interactive ? 'ok' : 'neutral';
      const states = [];
      if (node.value !== null && node.value !== undefined && node.value !== '') {
        states.push(`val="${node.value}"`);
      }
      if (node.checked !== null && node.checked !== undefined) {
        states.push(node.checked ? 'checked' : 'unchecked');
      }
      if (node.selected) states.push('selected');
      if (node.expanded !== null && node.expanded !== undefined) {
        states.push(node.expanded ? 'expanded' : 'collapsed');
      }
      if (node.disabled) states.push('disabled');
      if (node.required) states.push('required');

      const refHtml = ref
        ? `<span class="badge badge-info" style="margin-right: 4px;">${esc(ref)}</span>`
        : '';
      const roleHtml = `<span class="badge badge-${roleTone}" style="margin-right: 5px;">${esc(node.role || 'node')}</span>`;
      const nameHtml = node.name
        ? `<span style="color: var(--ink);">${esc(node.name)}</span>`
        : `<span style="color: var(--ink-dim);">(unnamed)</span>`;
      const stateHtml = states.length
        ? ` <span style="color: var(--warn); font-size: 10px;">[${esc(states.join(', '))}]</span>`
        : '';

      lines.push(`
        <div
          class="a11y-node"
          ${ref ? `data-ref="${esc(ref)}"` : ''}
          style="padding-left: ${padLeft + 6}px; border-left: 2px solid transparent; display: flex; align-items: center; gap: 2px; overflow: hidden; text-overflow: ellipsis;"
          title="${esc(`${ref ? ref + ' ' : ''}${node.role || ''} ${node.name || ''}`.trim())}"
        >
          ${refHtml}${roleHtml}${nameHtml}${stateHtml}
        </div>
      `);

      if (Array.isArray(node.children)) {
        for (const child of node.children) {
          walk(child, depth + 1);
        }
      }
    }

    for (const root of nodes) {
      walk(root, 0);
    }

    treeEl.innerHTML = lines.join('');

    treeEl.querySelectorAll('.a11y-node[data-ref]').forEach((el) => {
      el.addEventListener('click', () => {
        const ref = el.dataset.ref;
        viewState.selectedRef = ref;
        viewState.selectedNode = nodeLookup.get(ref) || null;
        updateSelectedRefUI();
      });
    });

    if (viewState.selectedRef && !nodeLookup.has(viewState.selectedRef)) {
      viewState.selectedRef = null;
      viewState.selectedNode = null;
    }
    updateSelectedRefUI();
  }

  function renderInspectorPanel() {
    const body = $('#browser-inspector-body');
    if (!body) return;

    container.querySelectorAll('#browser-inspector-tabs [data-itab]').forEach((btn) => {
      const active = btn.dataset.itab === viewState.inspectorTab;
      btn.classList.toggle('btn-primary', active);
    });

    const cCount = $('#itab-console-count');
    const nCount = $('#itab-network-count');
    const dCount = $('#itab-downloads-count');
    if (cCount) cCount.textContent = String(viewState.consoleEntries.length);
    if (nCount) nCount.textContent = String(viewState.networkEntries.length);
    if (dCount) dCount.textContent = String(viewState.downloadEntries.length);

    if (viewState.inspectorTab === 'extract') {
      const modes = ['article', 'markdown', 'text', 'links', 'tables'];
      const modeOptions = modes
        .map((m) => `<option value="${m}" ${m === viewState.extractMode ? 'selected' : ''}>${m}</option>`)
        .join('');

      let outputHtml = emptyState('Run an extraction', 'Choose a mode and click Run Extract to pull structured content from the active page.');
      if (viewState.extractResult) {
        const res = viewState.extractResult;
        const content = res.content;
        if (typeof content === 'string') {
          outputHtml = `<pre class="mono" style="background: var(--bg-canvas); border: 1px solid var(--border); border-radius: 6px; padding: 12px; max-height: 280px; overflow: auto; white-space: pre-wrap; font-size: 12px; color: var(--ink);">${esc(content || '(empty)')}</pre>`;
        } else if (Array.isArray(content) && res.mode === 'links') {
          outputHtml = dataTable({
            columns: [
              { key: 'text', label: 'Text', render: (r) => esc(r.text || '(no text)') },
              { key: 'href', label: 'URL', render: (r) => `<span class="mono" style="word-break: break-all;">${esc(r.href || r.url || '')}</span>` },
            ],
            rows: content,
            emptyText: 'No links extracted',
          });
        } else {
          outputHtml = `<pre class="mono" style="background: var(--bg-canvas); border: 1px solid var(--border); border-radius: 6px; padding: 12px; max-height: 280px; overflow: auto; white-space: pre-wrap; font-size: 11px; color: var(--ink);">${esc(JSON.stringify(content, null, 2))}</pre>`;
        }
      }

      body.innerHTML = `
        <div style="display: flex; align-items: center; gap: 8px; margin-bottom: 12px; flex-wrap: wrap;">
          <label class="mono" style="font-size: 11px; color: var(--ink-muted);">MODE</label>
          <select id="extract-mode-select" class="select select-sm mono">${modeOptions}</select>
          <input id="extract-selector-input" type="text" class="input mono" style="min-width: 200px; flex: 1; padding: 4px 8px; font-size: 11px;" placeholder="Optional CSS selector (e.g. main, article)" value="${esc(viewState.extractSelector)}" />
          <button id="extract-run-btn" class="btn btn-primary btn-sm">Run Extract</button>
        </div>
        ${outputHtml}
      `;

      const modeSel = body.querySelector('#extract-mode-select');
      const selInput = body.querySelector('#extract-selector-input');
      const runBtn = body.querySelector('#extract-run-btn');
      if (modeSel) modeSel.addEventListener('change', () => { viewState.extractMode = modeSel.value; });
      if (selInput) selInput.addEventListener('input', () => { viewState.extractSelector = selInput.value; });
      if (runBtn) runBtn.addEventListener('click', () => runExtract());
      return;
    }

    if (viewState.inspectorTab === 'console') {
      body.innerHTML = dataTable({
        columns: [
          {
            key: 'type',
            label: 'Type',
            render: (r) => {
              const t = String(r.type || 'log').toLowerCase();
              const tone = t === 'error' ? 'err' : t === 'warning' || t === 'warn' ? 'warn' : 'info';
              return badge(t, tone);
            },
          },
          {
            key: 'text',
            label: 'Message',
            render: (r) => `<span class="mono" style="word-break: break-word;">${esc(r.text || '')}</span>`,
          },
          {
            key: 'timestamp',
            label: 'Time',
            render: (r) => `<span class="mono" style="color: var(--ink-muted);">${esc(fmtTime(r.timestamp))}</span>`,
          },
        ],
        rows: viewState.consoleEntries,
        emptyText: 'No console messages captured for this tab',
      });
      return;
    }

    if (viewState.inspectorTab === 'network') {
      body.innerHTML = dataTable({
        columns: [
          {
            key: 'method',
            label: 'Method',
            render: (r) => badge(r.method || 'GET', 'neutral'),
          },
          {
            key: 'status',
            label: 'Status',
            render: (r) => {
              if (r.blocked) {
                return badge('BLOCKED', 'err');
              }
              if (r.status === null || r.status === undefined) {
                return r.error || r.failure_text
                  ? badge(r.error || 'FAILED', 'err')
                  : badge('PENDING', 'neutral');
              }
              const code = Number(r.status);
              const tone = code >= 400 ? 'err' : code >= 300 ? 'warn' : 'ok';
              return badge(String(code), tone);
            },
          },
          {
            key: 'url',
            label: 'URL',
            render: (r) => `<span class="mono" style="word-break: break-all;">${esc(r.url || '')}</span>`,
          },
          {
            key: 'resource_type',
            label: 'Type',
            render: (r) => `<span class="mono" style="color: var(--ink-muted);">${esc(r.resource_type || '-')}</span>`,
          },
        ],
        rows: viewState.networkEntries,
        emptyText: 'No network requests recorded for this tab',
      });
      return;
    }

    if (viewState.inspectorTab === 'downloads') {
      body.innerHTML = dataTable({
        columns: [
          {
            key: 'suggested_filename',
            label: 'Filename',
            render: (r) => `<span class="mono">${esc(r.suggested_filename || r.saved_path || '-')}</span>`,
          },
          {
            key: 'size_bytes',
            label: 'Size',
            align: 'right',
            render: (r) => `<span class="mono">${esc(formatBytes(r.size_bytes))}</span>`,
          },
          {
            key: 'sha256',
            label: 'SHA-256',
            render: (r) => r.sha256
              ? `<span class="mono" title="${esc(r.sha256)}" data-copy="${esc(r.sha256)}" style="cursor: pointer; color: var(--info);">${esc(shortHash(r.sha256, 12, 8))}</span>`
              : '-',
          },
          {
            key: 'timestamp',
            label: 'Time',
            render: (r) => `<span class="mono" style="color: var(--ink-muted);">${esc(fmtTime(r.timestamp))}</span>`,
          },
        ],
        rows: viewState.downloadEntries,
        emptyText: 'No downloads captured for this tab',
      });

      body.querySelectorAll('[data-copy]').forEach((el) => {
        el.addEventListener('click', async () => {
          const ok = await copyToClipboard(el.dataset.copy);
          if (ok) showToast('SHA-256 copied to clipboard', 'ok', 2000);
        });
      });
    }
  }

  async function safeRpc(command, args = {}) {
    try {
      return await ctx.rpc(command, args);
    } catch (err) {
      return { ok: false, error: { message: err && err.message ? err.message : String(err) } };
    }
  }

  async function refreshSessionsAndTabs() {
    const sessRes = await safeRpc('browser.sessions', {});
    if (sessRes && sessRes.ok && sessRes.data && Array.isArray(sessRes.data.sessions)) {
      viewState.sessions = sessRes.data.sessions;
      if (
        viewState.sessions.length > 0 &&
        !viewState.sessions.some((s) => s.session_id === viewState.sessionId)
      ) {
        viewState.sessionId = viewState.sessions[0].session_id;
      }
    }
    renderSessionSelect();

    const tabsRes = await safeRpc('browser.tabs', { session_id: viewState.sessionId });
    if (tabsRes && tabsRes.ok && tabsRes.data && Array.isArray(tabsRes.data.tabs)) {
      viewState.tabs = tabsRes.data.tabs;
      const active = viewState.tabs.find((t) => t.active) || viewState.tabs[0] || null;
      viewState.activeTabId = active ? active.tab_id : null;
      viewState.currentUrl = active ? active.url || '' : '';
      viewState.currentTitle = active ? active.title || '' : '';
      const urlInput = $('#browser-url-input');
      if (urlInput && document.activeElement !== urlInput && viewState.currentUrl && viewState.currentUrl !== 'about:blank') {
        urlInput.value = viewState.currentUrl;
      }
    } else {
      viewState.tabs = [];
      viewState.activeTabId = null;
    }
    renderTabStrip();
  }

  async function loadViewportFrame() {
    const metaEl = $('#browser-page-meta');
    const somBadgeEl = $('#browser-som-badge');
    if (!viewState.activeTabId) {
      if (metaEl) metaEl.textContent = '';
      if (somBadgeEl) somBadgeEl.innerHTML = '';
      showViewportEmpty('No active page — enter a URL above and click Go', 'Open a URL or create a new tab to inspect live Chromium frames.');
      return;
    }

    const params = new URLSearchParams({
      session_id: viewState.sessionId,
      tab_id: viewState.activeTabId,
      annotate: viewState.somAnnotate ? '1' : '0',
      t: String(Date.now()),
    });

    try {
      const resp = await fetch(`/v1/browser/frame?${params.toString()}`, {
        method: 'GET',
        credentials: 'same-origin',
      });
      if (!resp.ok) {
        let detail = `HTTP ${resp.status}`;
        try {
          const j = await resp.json();
          if (j && j.detail) detail = j.detail;
        } catch (_) {
          // ignore
        }
        if (resp.status === 404) {
          showViewportEmpty('No active page — enter a URL above and click Go', detail);
        } else {
          showViewportEmpty('Unable to capture browser frame', detail);
        }
        return;
      }

      const annotatedRefs = resp.headers.get('X-AIOS-Annotated-Refs');
      const blob = await resp.blob();
      const objUrl = URL.createObjectURL(blob);
      revokeFrameUrl();
      viewState.frameObjectUrl = objUrl;

      const img = $('#browser-viewport-img');
      const emptyEl = $('#browser-viewport-empty');
      if (img) {
        img.src = objUrl;
        img.style.display = 'block';
      }
      if (emptyEl) emptyEl.style.display = 'none';

      if (metaEl) {
        const titlePart = viewState.currentTitle ? `${viewState.currentTitle} — ` : '';
        metaEl.textContent = `${titlePart}${viewState.currentUrl || ''}`;
      }
      if (somBadgeEl) {
        somBadgeEl.innerHTML = viewState.somAnnotate
          ? badge(`SoM ON${annotatedRefs ? ` · ${annotatedRefs} refs` : ''}`, 'info')
          : badge('SoM OFF', 'neutral');
      }
    } catch (err) {
      showViewportEmpty('Frame fetch error', err && err.message ? err.message : String(err));
    }
  }

  async function refreshA11y() {
    if (!viewState.activeTabId) {
      viewState.snapshot = null;
      renderA11yTree();
      return;
    }
    const res = await safeRpc('browser.a11y', {
      session_id: viewState.sessionId,
      tab_id: viewState.activeTabId,
      interactive_only: viewState.interactiveOnly,
      diff: viewState.diffMode,
    });
    if (res && res.ok && res.data) {
      viewState.snapshot = res.data;
      if (res.data.url) viewState.currentUrl = res.data.url;
      if (res.data.title) viewState.currentTitle = res.data.title;
      const urlInput = $('#browser-url-input');
      if (urlInput && document.activeElement !== urlInput && res.data.url && res.data.url !== 'about:blank') {
        urlInput.value = res.data.url;
      }
      renderA11yTree();
    } else {
      showToast(`ARIA snapshot failed: ${getErrorMessage(res)}`, 'err');
    }
  }

  async function refreshInspectorLogs() {
    if (!viewState.activeTabId) {
      viewState.consoleEntries = [];
      viewState.networkEntries = [];
      viewState.downloadEntries = [];
      renderInspectorPanel();
      return;
    }
    const baseArgs = { session_id: viewState.sessionId, tab_id: viewState.activeTabId, limit: 100 };
    const [cRes, nRes, dRes] = await Promise.all([
      safeRpc('browser.console', baseArgs),
      safeRpc('browser.network', baseArgs),
      safeRpc('browser.downloads', baseArgs),
    ]);
    viewState.consoleEntries = cRes && cRes.ok && cRes.data && Array.isArray(cRes.data.entries) ? cRes.data.entries : [];
    viewState.networkEntries = nRes && nRes.ok && nRes.data && Array.isArray(nRes.data.entries) ? nRes.data.entries : [];
    viewState.downloadEntries = dRes && dRes.ok && dRes.data && Array.isArray(dRes.data.entries) ? dRes.data.entries : [];
    renderInspectorPanel();
  }

  async function refreshPageState() {
    await refreshSessionsAndTabs();
    await Promise.all([refreshA11y(), loadViewportFrame(), refreshInspectorLogs()]);
  }

  async function navigateTo(rawUrl) {
    const url = normalizeUrlInput(rawUrl);
    if (!url) {
      showToast('Enter a URL to navigate', 'warn');
      return;
    }
    const goBtn = $('#browser-go-btn');
    if (goBtn) goBtn.disabled = true;
    try {
      const args = { url, session_id: viewState.sessionId };
      if (viewState.activeTabId) args.tab_id = viewState.activeTabId;
      const res = await safeRpc('browser.open', args);
      if (!res || !res.ok) {
        showToast(`Navigation failed: ${getErrorMessage(res)}`, 'err');
        return;
      }
      if (res.data && res.data.tab_id) viewState.activeTabId = res.data.tab_id;
      if (res.data && res.data.url) viewState.currentUrl = res.data.url;
      if (res.data && res.data.title) viewState.currentTitle = res.data.title;
      viewState.selectedRef = null;
      viewState.selectedNode = null;
      await refreshPageState();
    } finally {
      if (goBtn) goBtn.disabled = false;
    }
  }

  async function createTab() {
    const res = await safeRpc('browser.tab.new', { session_id: viewState.sessionId });
    if (!res || !res.ok) {
      showToast(`New tab failed: ${getErrorMessage(res)}`, 'err');
      return;
    }
    if (res.data && res.data.tab_id) viewState.activeTabId = res.data.tab_id;
    viewState.selectedRef = null;
    viewState.selectedNode = null;
    await refreshPageState();
  }

  async function switchTab(tabId) {
    const res = await safeRpc('browser.tab.switch', { session_id: viewState.sessionId, tab_id: tabId });
    if (!res || !res.ok) {
      showToast(`Tab switch failed: ${getErrorMessage(res)}`, 'err');
      return;
    }
    viewState.activeTabId = tabId;
    viewState.selectedRef = null;
    viewState.selectedNode = null;
    await refreshPageState();
  }

  async function closeTab(tabId) {
    const res = await safeRpc('browser.tab.close', { session_id: viewState.sessionId, tab_id: tabId });
    if (!res || !res.ok) {
      showToast(`Close tab failed: ${getErrorMessage(res)}`, 'err');
      return;
    }
    if (viewState.activeTabId === tabId) viewState.activeTabId = null;
    viewState.selectedRef = null;
    viewState.selectedNode = null;
    await refreshPageState();
  }

  async function runBrowserAction(command, extraArgs = {}, requireTarget = false) {
    if (!viewState.activeTabId) {
      showToast('No active browser tab. Open a URL first.', 'warn');
      return;
    }
    if (requireTarget && !viewState.selectedRef) {
      showToast('Select an @eN element in the WAI-ARIA tree first.', 'warn');
      return;
    }
    const args = {
      session_id: viewState.sessionId,
      tab_id: viewState.activeTabId,
      ...extraArgs,
    };
    const res = await safeRpc(command, args);
    if (!res || !res.ok) {
      showToast(`${command} failed: ${getErrorMessage(res)}`, 'err');
      return;
    }
    showToast(`${command} executed`, 'ok', 2000);
    await refreshPageState();
  }

  async function runExtract() {
    if (!viewState.activeTabId) {
      showToast('Open a page before running extract.', 'warn');
      return;
    }
    const args = {
      session_id: viewState.sessionId,
      tab_id: viewState.activeTabId,
      mode: viewState.extractMode,
    };
    if (viewState.extractSelector.trim()) {
      args.selector = viewState.extractSelector.trim();
    }
    const res = await safeRpc('browser.extract', args);
    if (!res || !res.ok) {
      showToast(`Extract failed: ${getErrorMessage(res)}`, 'err');
      return;
    }
    viewState.extractResult = res.data;
    renderInspectorPanel();
  }

  // Bind top navigation events
  $('#browser-url-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    const input = $('#browser-url-input');
    await navigateTo(input ? input.value : '');
  });

  $('#browser-session-select').addEventListener('change', async (e) => {
    viewState.sessionId = e.target.value || 'default';
    viewState.activeTabId = null;
    viewState.selectedRef = null;
    viewState.selectedNode = null;
    await refreshPageState();
  });

  $('#browser-session-new-btn').addEventListener('click', async () => {
    const newId = `sess-${Math.random().toString(36).slice(2, 7)}`;
    const res = await safeRpc('browser.session.new', { session_id: newId });
    if (!res || !res.ok) {
      showToast(`New session failed: ${getErrorMessage(res)}`, 'err');
      return;
    }
    viewState.sessionId = newId;
    viewState.activeTabId = null;
    showToast(`Session '${newId}' created`, 'ok', 2500);
    await refreshPageState();
  });

  $('#browser-back-btn').addEventListener('click', () => runBrowserAction('browser.back'));
  $('#browser-forward-btn').addEventListener('click', () => runBrowserAction('browser.forward'));
  $('#browser-reload-btn').addEventListener('click', () => runBrowserAction('browser.reload'));

  $('#browser-som-toggle').addEventListener('change', async (e) => {
    viewState.somAnnotate = Boolean(e.target.checked);
    await loadViewportFrame();
  });

  $('#browser-interactive-toggle').addEventListener('change', async (e) => {
    viewState.interactiveOnly = Boolean(e.target.checked);
    await refreshA11y();
  });

  $('#browser-diff-toggle').addEventListener('change', async (e) => {
    viewState.diffMode = Boolean(e.target.checked);
    await refreshA11y();
  });

  $('#browser-refresh-btn').addEventListener('click', () => refreshPageState());

  // Bind Action Bar events
  $('#browser-clear-ref-btn').addEventListener('click', () => {
    viewState.selectedRef = null;
    viewState.selectedNode = null;
    updateSelectedRefUI();
  });

  $('#act-click-btn').addEventListener('click', () =>
    runBrowserAction('browser.click', { target: viewState.selectedRef }, true),
  );
  $('#act-check-btn').addEventListener('click', () =>
    runBrowserAction('browser.check', { target: viewState.selectedRef }, true),
  );
  $('#act-uncheck-btn').addEventListener('click', () =>
    runBrowserAction('browser.uncheck', { target: viewState.selectedRef }, true),
  );
  $('#act-scroll-up-btn').addEventListener('click', () =>
    runBrowserAction('browser.scroll', {
      direction: 'up',
      amount: 500,
      target: viewState.selectedRef || undefined,
    }),
  );
  $('#act-scroll-down-btn').addEventListener('click', () =>
    runBrowserAction('browser.scroll', {
      direction: 'down',
      amount: 500,
      target: viewState.selectedRef || undefined,
    }),
  );

  $('#act-fill-btn').addEventListener('click', () => {
    const val = ($('#act-fill-input') && $('#act-fill-input').value) || '';
    runBrowserAction('browser.fill', { target: viewState.selectedRef, value: val }, true);
  });

  $('#act-press-btn').addEventListener('click', () => {
    const key = (($('#act-press-input') && $('#act-press-input').value) || '').trim();
    if (!key) {
      showToast('Enter a key name (e.g. Enter)', 'warn');
      return;
    }
    const extra = { key };
    if (viewState.selectedRef) extra.target = viewState.selectedRef;
    runBrowserAction('browser.press', extra, false);
  });

  // Bind Bottom Inspector tabs
  container.querySelectorAll('#browser-inspector-tabs [data-itab]').forEach((btn) => {
    btn.addEventListener('click', async () => {
      viewState.inspectorTab = btn.dataset.itab;
      renderInspectorPanel();
      if (viewState.inspectorTab !== 'extract') {
        await refreshInspectorLogs();
      }
    });
  });

  $('#browser-inspector-refresh-btn').addEventListener('click', () => refreshInspectorLogs());

  // Initial live load (avoid cold-starting Chromium unnecessarily if no sessions exist)
  renderInspectorPanel();
  const bootstrapBrowser = ctx && ctx.state && ctx.state.bootstrap && ctx.state.bootstrap.browser;
  if (bootstrapBrowser && bootstrapBrowser.sessions_count > 0) {
    await refreshPageState();
  } else {
    // Check live sessions without forcing a new tab open
    const sessRes = await safeRpc('browser.sessions', {});
    if (sessRes && sessRes.ok && sessRes.data && Array.isArray(sessRes.data.sessions) && sessRes.data.sessions.length > 0) {
      viewState.sessions = sessRes.data.sessions;
      viewState.sessionId = viewState.sessions[0].session_id;
      await refreshPageState();
    } else {
      renderSessionSelect();
      renderTabStrip();
      showViewportEmpty('No active page — enter a URL above and click Go', 'No active Playwright Chromium sessions yet. Enter a URL above to start.');
    }
  }
}
