/**
 * AIOS v4.0 — Box Workbench (#box)
 * Backed by real daemon endpoints:
 *   - GET /v1/boxes, GET /v1/boxes/{id}/egress
 *   - GET /v1/apps?box_id=..., GET /v1/apps/catalog
 *   - RPC box.create, box.start, box.stop, box.rm, box.exec, box.snapshots, box.snapshot, box.restore
 *   - RPC app.install, app.run, app.uninstall
 *   - RPC desktop.status, desktop.start, desktop.screenshot
 */

import { esc, fmtTime, fmtDuration } from '../lib/format.js';
import { badge, emptyState, openModal, closeModal, showToast } from '../lib/components.js';

function statusTone(status) {
  const s = String(status || '').toLowerCase();
  if (s === 'running' || s === 'active') return 'ok';
  if (s === 'stopped' || s === 'exited') return 'neutral';
  if (s === 'error' || s === 'failed') return 'err';
  return 'warn';
}

function stripAnsi(str) {
  return String(str || '').replace(
    // eslint-disable-next-line no-control-regex
    /\x1b\[[0-9;?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)|\r/g,
    ''
  );
}

export async function renderView(container, ctx) {
  let destroyed = false;

  const state = {
    boxes: [],
    selectedBoxId: null,
    activeTab: 'terminal', // 'terminal' | 'apps' | 'snapshots' | 'egress'
    // Terminal state per box (PTY WebSocket + box.exec fallback)
    termHistory: [], // { cmd, stdout, stderr, exit_code, duration_ms, ts }
    cmdRing: [],
    cmdRingIdx: -1,
    execBusy: false,
    pty: {
      ws: null,
      boxId: null,
      status: 'disconnected', // 'disconnected' | 'connecting' | 'connected' | 'fallback'
      mode: 'local',
      buffer: '',
      resizeObserver: null,
    },
    // Apps state
    installedApps: [],
    catalogApps: [],
    catalogFilter: '',
    appRunOutput: null,
    // Snapshots state
    snapshots: [],
    // Egress & Desktop state
    egressLogs: [],
    desktopStatus: null,
    desktopError: null,
    desktopScreenshot: null,
  };

  function disconnectPty() {
    if (state.pty.resizeObserver) {
      try {
        state.pty.resizeObserver.disconnect();
      } catch {
        // ignore
      }
      state.pty.resizeObserver = null;
    }
    if (state.pty.ws) {
      try {
        state.pty.ws.onopen = null;
        state.pty.ws.onmessage = null;
        state.pty.ws.onerror = null;
        state.pty.ws.onclose = null;
        state.pty.ws.close();
      } catch {
        // ignore
      }
      state.pty.ws = null;
    }
    state.pty.status = 'disconnected';
    state.pty.boxId = null;
  }

  function updatePtyDom() {
    if (destroyed) return;
    const statusEl = container.querySelector('#box-pty-status');
    if (statusEl) {
      const label =
        state.pty.status === 'connected'
          ? `PTY: connected (${state.pty.mode})`
          : state.pty.status === 'connecting'
            ? 'PTY: connecting...'
            : 'Fallback: box.exec';
      statusEl.textContent = label;
      statusEl.className = `badge mono badge-${state.pty.status === 'connected' ? 'ok' : state.pty.status === 'connecting' ? 'info' : 'warn'}`;
    }
    const streamEl = container.querySelector('#box-pty-stream');
    if (streamEl) {
      streamEl.textContent = state.pty.buffer;
      const outEl = container.querySelector('#box-term-output');
      if (outEl) outEl.scrollTop = outEl.scrollHeight;
    }
  }

  function sendPtyResize(el) {
    if (!state.pty.ws || state.pty.ws.readyState !== WebSocket.OPEN || !el) return;
    const cols = Math.max(40, Math.min(240, Math.floor((el.clientWidth || 640) / 7.8)));
    const rows = Math.max(10, Math.min(80, Math.floor((el.clientHeight || 320) / 17)));
    try {
      state.pty.ws.send(JSON.stringify({ type: 'resize', cols, rows }));
    } catch {
      // ignore
    }
  }

  function sendPtyInput(text) {
    if (!state.pty.ws || state.pty.ws.readyState !== WebSocket.OPEN) return false;
    try {
      state.pty.ws.send(JSON.stringify({ type: 'input', data: text }));
      return true;
    } catch {
      return false;
    }
  }

  function connectPty(boxId) {
    if (!boxId || destroyed) return;
    if (state.pty.ws && state.pty.boxId === boxId && (state.pty.status === 'connected' || state.pty.status === 'connecting')) {
      return;
    }
    disconnectPty();
    state.pty.boxId = boxId;
    state.pty.status = 'connecting';
    state.pty.buffer = '';
    updatePtyDom();

    try {
      const wsProto = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
      const wsUrl = `${wsProto}//${window.location.host}/v1/boxes/${encodeURIComponent(boxId)}/pty`;
      const ws = new WebSocket(wsUrl);
      state.pty.ws = ws;

      ws.onopen = () => {
        if (destroyed || state.pty.ws !== ws) return;
        state.pty.status = 'connected';
        updatePtyDom();
        const outEl = container.querySelector('#box-term-output');
        if (outEl) sendPtyResize(outEl);
      };

      ws.onmessage = (ev) => {
        if (destroyed || state.pty.ws !== ws) return;
        try {
          const msg = JSON.parse(ev.data);
          if (msg.type === 'ready') {
            state.pty.mode = msg.mode || 'local';
            state.pty.status = 'connected';
            updatePtyDom();
          } else if (msg.type === 'output' && typeof msg.data === 'string') {
            state.pty.buffer += stripAnsi(msg.data);
            if (state.pty.buffer.length > 65536) {
              state.pty.buffer = state.pty.buffer.slice(-65536);
            }
            updatePtyDom();
          } else if (msg.type === 'exit') {
            state.pty.buffer += `\n[pty exited with code ${msg.exit_code ?? 0}]\n`;
            state.pty.status = 'fallback';
            updatePtyDom();
          }
        } catch {
          state.pty.buffer += stripAnsi(String(ev.data || ''));
          updatePtyDom();
        }
      };

      ws.onerror = () => {
        if (destroyed || state.pty.ws !== ws) return;
        state.pty.status = 'fallback';
        updatePtyDom();
      };

      ws.onclose = () => {
        if (destroyed || state.pty.ws !== ws) return;
        state.pty.ws = null;
        if (state.pty.status !== 'disconnected') {
          state.pty.status = 'fallback';
          updatePtyDom();
        }
      };
    } catch {
      state.pty.status = 'fallback';
      updatePtyDom();
    }
  }

  function getSelectedBox() {
    return state.boxes.find((b) => b.box_id === state.selectedBoxId) || null;
  }

  async function loadBoxes() {
    try {
      const res = await ctx.apiGet('/v1/boxes');
      state.boxes = Array.isArray(res?.boxes) ? res.boxes : [];
      if (state.selectedBoxId && !state.boxes.some((b) => b.box_id === state.selectedBoxId)) {
        state.selectedBoxId = null;
      }
      if (!state.selectedBoxId && state.boxes.length > 0) {
        state.selectedBoxId = state.boxes[0].box_id;
      }
    } catch (err) {
      showToast(`Failed to load boxes: ${err?.message || err}`, 'err');
      state.boxes = [];
    }
  }

  async function loadTabData() {
    const boxId = state.selectedBoxId;
    if (!boxId) return;

    if (state.activeTab === 'apps') {
      const [instRes, catRes] = await Promise.allSettled([
        ctx.apiGet(`/v1/apps?box_id=${encodeURIComponent(boxId)}`),
        ctx.apiGet('/v1/apps/catalog'),
      ]);
      state.installedApps =
        instRes.status === 'fulfilled' && Array.isArray(instRes.value?.apps) ? instRes.value.apps : [];
      state.catalogApps =
        catRes.status === 'fulfilled' && Array.isArray(catRes.value?.apps) ? catRes.value.apps : [];
    } else if (state.activeTab === 'snapshots') {
      try {
        const res = await ctx.rpc('box.snapshots', { box_id: boxId });
        state.snapshots =
          res?.ok && Array.isArray(res.data?.snapshots) ? res.data.snapshots : [];
      } catch {
        state.snapshots = [];
      }
    } else if (state.activeTab === 'egress') {
      const [egRes, dtRes] = await Promise.allSettled([
        ctx.apiGet(`/v1/boxes/${encodeURIComponent(boxId)}/egress?limit=100`),
        ctx.rpc('desktop.status', { box_id: boxId }),
      ]);
      state.egressLogs =
        egRes.status === 'fulfilled' && Array.isArray(egRes.value?.logs) ? egRes.value.logs : [];
      if (dtRes.status === 'fulfilled' && dtRes.value?.ok) {
        state.desktopStatus = dtRes.value.data;
        state.desktopError = null;
      } else {
        state.desktopStatus = null;
        state.desktopError =
          dtRes.status === 'fulfilled'
            ? dtRes.value?.error?.message || 'Desktop subsystem not available on this daemon'
            : dtRes.reason?.message || 'Desktop status unavailable';
      }
    }
  }

  function openNewBoxModal() {
    const bodyHtml = `
      <form id="new-box-form" class="wizard-form">
        <div class="form-field">
          <label for="nb-name">Box Name</label>
          <input id="nb-name" class="input mono" placeholder="workspace-1" required />
        </div>
        <div class="form-field">
          <label for="nb-backend">Backend</label>
          <select id="nb-backend" class="select mono">
            <option value="">auto (daemon default)</option>
            <option value="local">local</option>
            <option value="docker">docker</option>
          </select>
        </div>
        <div class="form-field">
          <label for="nb-net">Network Mode</label>
          <select id="nb-net" class="select mono">
            <option value="logged" selected>logged (outbound allowed &amp; logged)</option>
            <option value="open">open (unrestricted outbound)</option>
            <option value="allowlist">allowlist (explicit domains only)</option>
            <option value="offline">offline (no network egress)</option>
          </select>
        </div>
        <div id="nb-allowlist-wrap" class="form-field hidden">
          <label for="nb-allowlist">Allowlist Domains (comma-separated)</label>
          <input id="nb-allowlist" class="input mono" placeholder="api.github.com, pypi.org" />
        </div>
        <label class="inline-check">
          <input type="checkbox" id="nb-allow-lan" />
          <span>Allow LAN / private IP access (off by default)</span>
        </label>
        <label class="inline-check">
          <input type="checkbox" id="nb-start" checked />
          <span>Start box immediately after creation</span>
        </label>
        <div id="nb-err" class="run-error-box hidden"></div>
        <div style="display:flex;justify-content:flex-end;gap:8px;margin-top:6px;">
          <button type="button" id="nb-cancel" class="btn btn-ghost">Cancel</button>
          <button type="submit" id="nb-submit" class="btn btn-primary">Create Box</button>
        </div>
      </form>
    `;

    openModal({
      title: 'Create New AIOS Box',
      bodyHtml,
      onMount(bodyEl) {
        const netSel = bodyEl.querySelector('#nb-net');
        const allowWrap = bodyEl.querySelector('#nb-allowlist-wrap');
        netSel?.addEventListener('change', () => {
          allowWrap.classList.toggle('hidden', netSel.value !== 'allowlist');
        });
        bodyEl.querySelector('#nb-cancel')?.addEventListener('click', () => closeModal());
        bodyEl.querySelector('#new-box-form')?.addEventListener('submit', async (e) => {
          e.preventDefault();
          const errEl = bodyEl.querySelector('#nb-err');
          const submitBtn = bodyEl.querySelector('#nb-submit');
          errEl.classList.add('hidden');
          submitBtn.disabled = true;
          submitBtn.textContent = 'Creating...';

          try {
            const args = {
              name: bodyEl.querySelector('#nb-name').value.trim(),
              network_mode: netSel.value,
              allow_lan: Boolean(bodyEl.querySelector('#nb-allow-lan').checked),
              start: Boolean(bodyEl.querySelector('#nb-start').checked),
            };
            const backend = bodyEl.querySelector('#nb-backend').value.trim();
            if (backend) args.backend = backend;
            if (netSel.value === 'allowlist') {
              const domains = bodyEl
                .querySelector('#nb-allowlist')
                .value.split(',')
                .map((d) => d.trim())
                .filter(Boolean);
              args.allowlist_domains = domains;
            }

            const res = await ctx.rpc('box.create', args);
            if (!res || !res.ok) {
              throw new Error(res?.error?.message || 'Failed to create box');
            }
            closeModal();
            const createdId = res.data?.box_id;
            showToast(`Box '${createdId || args.name}' created`, 'ok');
            await loadBoxes();
            if (createdId) state.selectedBoxId = createdId;
            await loadTabData();
            if (!destroyed) render();
          } catch (err) {
            errEl.textContent = err?.message || String(err);
            errEl.classList.remove('hidden');
            submitBtn.disabled = false;
            submitBtn.textContent = 'Create Box';
          }
        });
      },
    });
  }

  async function lifecycleAction(action) {
    const boxId = state.selectedBoxId;
    if (!boxId) return;
    if (action === 'rm' && !window.confirm(`Remove box '${boxId}'? This cannot be undone.`)) {
      return;
    }
    try {
      const cmd = action === 'start' ? 'box.start' : action === 'stop' ? 'box.stop' : 'box.rm';
      const args = action === 'rm' ? { box_id: boxId, force: true } : { box_id: boxId };
      const res = await ctx.rpc(cmd, args);
      if (!res || !res.ok) {
        throw new Error(res?.error?.message || `Failed to ${action} box`);
      }
      showToast(`Box ${action} succeeded`, 'ok');
      await loadBoxes();
      await loadTabData();
      if (!destroyed) render();
    } catch (err) {
      showToast(err?.message || String(err), 'err');
    }
  }

  async function runBoxCommand(rawCmd) {
    const cmd = (rawCmd || '').trim();
    const boxId = state.selectedBoxId;
    if (!cmd || !boxId || state.execBusy) return;

    state.execBusy = true;
    state.cmdRing.push(cmd);
    state.cmdRingIdx = state.cmdRing.length;
    render();

    try {
      const res = await ctx.rpc('box.exec', {
        box_id: boxId,
        argv: ['sh', '-c', cmd],
        timeout_s: 30,
      });
      if (!res || !res.ok) {
        state.termHistory.push({
          cmd,
          stdout: '',
          stderr: res?.error?.message || 'box.exec failed',
          exit_code: res?.exit_code ?? 1,
          duration_ms: null,
          ts: new Date().toISOString(),
        });
      } else {
        const d = res.data || {};
        state.termHistory.push({
          cmd,
          stdout: d.stdout || '',
          stderr: d.stderr || '',
          exit_code: d.exit_code ?? d.returncode ?? 0,
          duration_ms: d.duration_ms ?? null,
          ts: new Date().toISOString(),
        });
      }
    } catch (err) {
      state.termHistory.push({
        cmd,
        stdout: '',
        stderr: err?.message || String(err),
        exit_code: 1,
        duration_ms: null,
        ts: new Date().toISOString(),
      });
    } finally {
      state.execBusy = false;
      if (!destroyed) {
        render();
        const outEl = container.querySelector('#box-term-output');
        if (outEl) outEl.scrollTop = outEl.scrollHeight;
        container.querySelector('#box-term-input')?.focus();
      }
    }
  }

  function renderTerminalTab(box) {
    const ptyBadgeTone =
      state.pty.status === 'connected'
        ? 'ok'
        : state.pty.status === 'connecting'
          ? 'info'
          : 'warn';
    const ptyBadgeText =
      state.pty.status === 'connected'
        ? `PTY: connected (${state.pty.mode})`
        : state.pty.status === 'connecting'
          ? 'PTY: connecting...'
          : 'Fallback: box.exec';

    return `
      <div class="box-terminal-wrap">
        <div class="box-term-bar">
          <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap;">
            <span class="mono text-muted" style="font-size:11px;">PTY → ${esc(box.box_id)} (${esc(box.backend || 'local')})</span>
            <span id="box-pty-status" class="badge mono badge-${ptyBadgeTone}">${esc(ptyBadgeText)}</span>
          </div>
          <div style="display:flex;align-items:center;gap:6px;">
            <button type="button" id="box-pty-reconnect" class="btn btn-ghost btn-xs">Reconnect PTY</button>
            <button type="button" id="box-term-clear" class="btn btn-ghost btn-xs">Clear</button>
          </div>
        </div>
        <div id="box-term-output" class="box-term-output mono" tabindex="0" role="region" aria-label="Interactive Box PTY Terminal Output">
          <pre id="box-pty-stream" class="box-term-stdout">${esc(state.pty.buffer)}</pre>
          ${
            !state.pty.buffer && state.termHistory.length === 0
              ? `<div class="text-dim">Interactive PTY Terminal ready. Click here to type live keystrokes or enter a command below (falls back to <code class="mono">box.exec</code> if WebSocket is unavailable).</div>`
              : state.termHistory
                  .map(
                    (entry) => `
                  <div class="box-term-entry">
                    <div class="box-term-cmd">
                      <span class="terminal-prompt">$</span> ${esc(entry.cmd)}
                      <span class="box-term-exit ${entry.exit_code === 0 ? 'ok' : 'err'}">exit ${esc(entry.exit_code)}${entry.duration_ms !== null ? ` · ${esc(fmtDuration(entry.duration_ms))}` : ''}</span>
                    </div>
                    ${entry.stdout ? `<pre class="box-term-stdout">${esc(entry.stdout)}</pre>` : ''}
                    ${entry.stderr ? `<pre class="box-term-stderr">${esc(entry.stderr)}</pre>` : ''}
                  </div>
                `
                  )
                  .join('')
          }
        </div>
        <form id="box-term-form" class="box-term-input-row">
          <span class="terminal-prompt mono">$</span>
          <label for="box-term-input" class="sr-only">Box terminal command</label>
          <input
            type="text"
            id="box-term-input"
            class="terminal-input mono"
            placeholder="Send command to PTY (or fallback box.exec)..."
            autocomplete="off"
            ${state.execBusy ? 'disabled' : ''}
          />
          <button type="submit" class="btn btn-primary btn-xs" ${state.execBusy ? 'disabled' : ''}>
            ${state.execBusy ? 'Running...' : 'Run'}
          </button>
        </form>
      </div>
    `;
  }

  function resolveAppCommands(app) {
    if (!app) return [];
    const cmds = [];
    if (app.command) cmds.push(app.command);
    if (app.manifest?.commands && typeof app.manifest.commands === 'object') {
      cmds.push(...Object.keys(app.manifest.commands));
    }
    if (Array.isArray(app.commands)) {
      for (const c of app.commands) {
        const cname = typeof c === 'string' ? c : c?.name;
        if (cname) cmds.push(cname);
      }
    }
    if (Array.isArray(app.tools)) {
      for (const t of app.tools) {
        const tname = typeof t === 'string' ? t : t?.name;
        if (tname) cmds.push(tname);
      }
    }
    return Array.from(new Set(cmds.filter(Boolean)));
  }

  function renderAppsTab(box) {
    const installedNames = new Set(state.installedApps.map((a) => a.name || a.app_name));
    const q = (state.catalogFilter || '').trim().toLowerCase();
    const filteredCatalog = state.catalogApps.filter((a) => {
      if (!q) return true;
      return `${a.name || ''} ${a.description || ''} ${(a.installer || '')}`.toLowerCase().includes(q);
    });

    return `
      <div class="view-stack">
        <div class="panel" style="margin-bottom:0;">
          <div class="panel-header">
            <div class="panel-title">Installed Apps (${state.installedApps.length})</div>
          </div>
          <div class="panel-body">
            ${
              state.installedApps.length === 0
                ? emptyState('No apps installed in this box', 'Install tools from the curated catalog below.')
                : `<div class="detect-grid">
                    ${state.installedApps
                      .map((app) => {
                        const name = app.name || app.app_name || '';
                        const cmds = resolveAppCommands(app);
                        const cmdSelectHtml =
                          cmds.length > 1
                            ? `<select class="select select-sm mono" data-app-cmd="${esc(name)}" aria-label="Command for ${esc(name)}" style="max-width:120px;">
                                ${cmds.map((c) => `<option value="${esc(c)}">${esc(c)}</option>`).join('')}
                              </select>`
                            : '';
                        return `
                          <div class="detect-card">
                            <div class="detect-card-head">
                              <strong class="mono">${esc(name)}</strong>
                              ${badge(app.status || 'installed', 'ok')}
                            </div>
                            <div class="text-muted" style="font-size:11px;margin-bottom:10px;">${esc(app.description || app.version || '')}</div>
                            <div style="display:flex;gap:6px;margin-top:auto;flex-wrap:wrap;align-items:center;">
                              ${cmdSelectHtml}
                              <button type="button" class="btn btn-primary btn-xs" data-app-run="${esc(name)}">▶ Run</button>
                              <button type="button" class="btn btn-danger btn-xs" data-app-uninstall="${esc(name)}">Uninstall</button>
                            </div>
                          </div>
                        `;
                      })
                      .join('')}
                  </div>`
            }
            ${
              state.appRunOutput
                ? `<div style="margin-top:12px;">
                    <div class="mono text-muted" style="font-size:11px;margin-bottom:4px;">Last App Output (${esc(state.appRunOutput.name)}):</div>
                    <pre class="log-viewer mono">${esc(state.appRunOutput.text)}</pre>
                  </div>`
                : ''
            }
          </div>
        </div>

        <div class="panel" style="margin-bottom:0;">
          <div class="panel-header">
            <div class="panel-title">Curated App Catalog (${state.catalogApps.length})</div>
            <input
              type="search"
              id="app-catalog-filter"
              class="input select-sm mono"
              value="${esc(state.catalogFilter)}"
              placeholder="Filter catalog..."
              style="width:200px;"
            />
          </div>
          <div class="panel-body">
            ${
              filteredCatalog.length === 0
                ? emptyState('No matching catalog apps')
                : `<div class="detect-grid">
                    ${filteredCatalog
                      .map((app) => {
                        const isInst = installedNames.has(app.name);
                        return `
                          <div class="detect-card">
                            <div class="detect-card-head">
                              <strong class="mono">${esc(app.name)}</strong>
                              ${badge(app.installer || 'pkg', 'neutral')}
                            </div>
                            <div class="text-muted" style="font-size:11px;margin-bottom:10px;">${esc(app.description || '')}</div>
                            <div style="display:flex;justify-content:space-between;align-items:center;margin-top:auto;">
                              <span class="mono text-dim" style="font-size:10px;">v${esc(app.version || 'latest')}</span>
                              <button type="button" class="btn ${isInst ? 'btn-ghost' : 'btn-primary'} btn-xs" data-app-install="${esc(app.name)}" ${isInst ? 'disabled' : ''}>
                                ${isInst ? '✓ Installed' : '+ Install'}
                              </button>
                            </div>
                          </div>
                        `;
                      })
                      .join('')}
                  </div>`
            }
          </div>
        </div>
      </div>
    `;
  }

  function renderSnapshotsTab(box) {
    return `
      <div class="view-stack">
        <form id="box-snap-form" style="display:flex;gap:8px;align-items:center;flex-wrap:wrap;">
          <input id="box-snap-label" class="input mono" placeholder="Snapshot label (e.g. before-upgrade)" style="flex:1;min-width:200px;" />
          <button type="submit" class="btn btn-primary btn-sm">📸 Create Snapshot</button>
        </form>

        ${
          state.snapshots.length === 0
            ? emptyState('No snapshots yet', `Create a snapshot of '${box.name || box.box_id}' to enable 1-click rollback.`)
            : `<div class="data-table-container">
                <table class="data-table">
                  <thead>
                    <tr>
                      <th>Snapshot ID</th>
                      <th>Label</th>
                      <th>Created</th>
                      <th style="text-align:right;">Action</th>
                    </tr>
                  </thead>
                  <tbody>
                    ${state.snapshots
                      .map((s) => {
                        const sid = s.snap_id || s.id || '';
                        return `
                          <tr>
                            <td class="mono">${esc(sid)}</td>
                            <td>${esc(s.label || '-')}</td>
                            <td class="mono">${esc(fmtTime(s.created_at))}</td>
                            <td style="text-align:right;">
                              <button type="button" class="btn btn-sm" data-snap-restore="${esc(sid)}">↩ Restore</button>
                            </td>
                          </tr>
                        `;
                      })
                      .join('')}
                  </tbody>
                </table>
              </div>`
        }
      </div>
    `;
  }

  function renderEgressDesktopTab(box) {
    return `
      <div class="two-col-grid">
        <section class="panel" style="margin-bottom:0;">
          <div class="panel-header">
            <div class="panel-title">Network Egress Log (${state.egressLogs.length})</div>
            <span class="badge badge-neutral mono">${esc(box.network_mode || 'logged')}</span>
          </div>
          <div class="panel-body">
            ${
              state.egressLogs.length === 0
                ? emptyState('No egress events recorded', 'Outbound connections from this box will appear here.')
                : `<div class="data-table-container">
                    <table class="data-table">
                      <thead>
                        <tr>
                          <th>Time</th>
                          <th>Destination</th>
                          <th>Decision</th>
                          <th>Reason</th>
                        </tr>
                      </thead>
                      <tbody>
                        ${state.egressLogs
                          .map((log) => {
                            const decision = log.decision || log.action || (log.allowed ? 'allowed' : 'blocked');
                            const tone = decision === 'allowed' ? 'ok' : decision === 'blocked' || decision === 'denied' ? 'err' : 'info';
                            const dest = log.destination || log.domain || log.host || '-';
                            return `
                              <tr>
                                <td class="mono">${esc(fmtTime(log.timestamp || log.created_at))}</td>
                                <td class="mono">${esc(dest)}${log.port ? `:${esc(log.port)}` : ''}</td>
                                <td>${badge(decision, tone)}</td>
                                <td>${esc(log.reason || '-')}</td>
                              </tr>
                            `;
                          })
                          .join('')}
                      </tbody>
                    </table>
                  </div>`
            }
          </div>
        </section>

        <section class="panel" style="margin-bottom:0;">
          <div class="panel-header">
            <div class="panel-title">Virtual Desktop</div>
            ${(() => {
              const isRunning =
                state.desktopStatus?.status === 'running' || Boolean(state.desktopStatus?.running);
              return badge(
                isRunning ? 'RUNNING' : state.desktopError ? 'UNAVAILABLE' : 'STOPPED',
                isRunning ? 'ok' : 'neutral'
              );
            })()}
          </div>
          <div class="panel-body">
            ${
              state.desktopError
                ? `<div class="text-muted" style="font-size:12px;margin-bottom:12px;">${esc(state.desktopError)}</div>`
                : `<div class="kv-grid" style="margin-bottom:12px;">
                    <div class="kv-key">Display</div>
                    <div class="kv-val mono">${esc(state.desktopStatus?.display || '-')}</div>
                    <div class="kv-key">VNC / Stream</div>
                    <div class="kv-val mono">${esc(state.desktopStatus?.vnc_url || state.desktopStatus?.port || '-')}</div>
                    <div class="kv-key">noVNC URL</div>
                    <div class="kv-val mono">${esc(state.desktopStatus?.novnc_url || '-')}</div>
                  </div>`
            }
            <div style="display:flex;gap:8px;flex-wrap:wrap;margin-bottom:12px;">
              <button type="button" id="dt-start-btn" class="btn btn-primary btn-sm">▶ Start Desktop</button>
              <button type="button" id="dt-shot-btn" class="btn btn-sm">📷 Screenshot</button>
              <button type="button" id="dt-refresh-btn" class="btn btn-ghost btn-sm">↻ Status</button>
            </div>
            ${
              state.desktopScreenshot
                ? `<div class="desktop-preview-wrap">
                    <img src="${esc(state.desktopScreenshot)}" alt="Virtual Desktop Screenshot" class="desktop-preview-img" />
                  </div>`
                : ''
            }
          </div>
        </section>
      </div>
    `;
  }

  function render() {
    const box = getSelectedBox();

    const selectorHtml = `
      <div class="box-topbar">
        <div class="box-selector-group">
          <label for="box-select" class="sr-only">Select Box</label>
          <select id="box-select" class="select mono" aria-label="Select Box" style="min-width:220px;">
            ${
              state.boxes.length === 0
                ? '<option value="">-- No Boxes Yet --</option>'
                : state.boxes
                    .map(
                      (b) =>
                        `<option value="${esc(b.box_id)}"${b.box_id === state.selectedBoxId ? ' selected' : ''}>${esc(b.name || b.box_id)} [${esc(b.status || 'created')}]</option>`
                    )
                    .join('')
            }
          </select>
          <button type="button" id="box-new-btn" class="btn btn-primary btn-sm">+ New Box</button>
          <button type="button" id="box-refresh-btn" class="btn btn-ghost btn-sm" title="Refresh boxes">↻</button>
        </div>
        ${
          box
            ? `<div class="box-lifecycle-group">
                ${badge(box.status || 'unknown', statusTone(box.status))}
                <span class="badge badge-neutral mono">net:${esc(box.network_mode || 'logged')}</span>
                <span class="badge ${box.allow_lan ? 'badge-warn' : 'badge-neutral'} mono">lan:${box.allow_lan ? 'on' : 'off'}</span>
                <button type="button" id="box-start-btn" class="btn btn-sm">▶ Start</button>
                <button type="button" id="box-stop-btn" class="btn btn-sm">■ Stop</button>
                <button type="button" id="box-rm-btn" class="btn btn-danger btn-sm">Remove</button>
              </div>`
            : ''
        }
      </div>
    `;

    let bodyHtml = '';
    if (!box) {
      bodyHtml = `
        <section class="panel">
          <div class="panel-body">
            ${emptyState('No AIOS Boxes created yet', 'Create an isolated sandbox box to run shell commands, install apps, take snapshots, and monitor network egress.')}
            <div style="text-align:center;margin-top:8px;">
              <button type="button" id="box-empty-new-btn" class="btn btn-primary">+ Create First Box</button>
            </div>
          </div>
        </section>
      `;
    } else {
      const tabs = [
        { id: 'terminal', label: '>_ Terminal' },
        { id: 'apps', label: 'Apps' },
        { id: 'snapshots', label: 'Snapshots' },
        { id: 'egress', label: 'Egress & Desktop' },
      ];
      let tabContent = '';
      if (state.activeTab === 'terminal') tabContent = renderTerminalTab(box);
      else if (state.activeTab === 'apps') tabContent = renderAppsTab(box);
      else if (state.activeTab === 'snapshots') tabContent = renderSnapshotsTab(box);
      else tabContent = renderEgressDesktopTab(box);

      bodyHtml = `
        <section class="panel">
          <div class="panel-header">
            <div class="segmented-control" role="tablist" aria-label="Box workbench tabs">
              ${tabs
                .map(
                  (t) => `
                <button
                  type="button"
                  role="tab"
                  aria-selected="${state.activeTab === t.id ? 'true' : 'false'}"
                  class="btn btn-xs${state.activeTab === t.id ? ' btn-primary' : ' btn-ghost'}"
                  data-box-tab="${esc(t.id)}"
                >
                  ${esc(t.label)}
                </button>
              `
                )
                .join('')}
            </div>
            <span class="mono text-dim" style="font-size:11px;">id: ${esc(box.box_id)}</span>
          </div>
          <div class="panel-body">
            ${tabContent}
          </div>
        </section>
      `;
    }

    container.innerHTML = `<div class="view-stack">${selectorHtml}${bodyHtml}</div>`;

    // Wire topbar
    container.querySelector('#box-select')?.addEventListener('change', async (e) => {
      state.selectedBoxId = e.target.value || null;
      state.termHistory = [];
      state.appRunOutput = null;
      state.desktopScreenshot = null;
      await loadTabData();
      if (!destroyed) render();
    });
    container.querySelector('#box-new-btn')?.addEventListener('click', openNewBoxModal);
    container.querySelector('#box-empty-new-btn')?.addEventListener('click', openNewBoxModal);
    container.querySelector('#box-refresh-btn')?.addEventListener('click', async () => {
      await loadBoxes();
      await loadTabData();
      showToast('Boxes refreshed', 'ok', 1800);
      if (!destroyed) render();
    });
    container.querySelector('#box-start-btn')?.addEventListener('click', () => lifecycleAction('start'));
    container.querySelector('#box-stop-btn')?.addEventListener('click', () => lifecycleAction('stop'));
    container.querySelector('#box-rm-btn')?.addEventListener('click', () => lifecycleAction('rm'));

    // Wire tabs
    container.querySelectorAll('[data-box-tab]').forEach((btn) => {
      btn.addEventListener('click', async () => {
        const nextTab = btn.getAttribute('data-box-tab') || 'terminal';
        if (nextTab !== 'terminal') disconnectPty();
        state.activeTab = nextTab;
        await loadTabData();
        if (!destroyed) render();
      });
    });

    // Wire Terminal tab (PTY WebSocket + box.exec fallback)
    const termForm = container.querySelector('#box-term-form');
    const termInput = container.querySelector('#box-term-input');
    const termOut = container.querySelector('#box-term-output');

    if (state.activeTab === 'terminal' && state.selectedBoxId) {
      connectPty(state.selectedBoxId);
      if (termOut && typeof ResizeObserver === 'function') {
        if (state.pty.resizeObserver) {
          try { state.pty.resizeObserver.disconnect(); } catch { /* ignore */ }
        }
        state.pty.resizeObserver = new ResizeObserver(() => sendPtyResize(termOut));
        state.pty.resizeObserver.observe(termOut);
      }
    }

    termOut?.addEventListener('keydown', (e) => {
      if (state.pty.status !== 'connected') return;
      let seq = '';
      if (e.ctrlKey && !e.metaKey && !e.altKey) {
        const k = e.key.toLowerCase();
        if (k === 'c') seq = '\x03';
        else if (k === 'd') seq = '\x04';
        else if (k === 'l') seq = '\x0c';
      } else if (e.key === 'Enter') {
        seq = '\r';
      } else if (e.key === 'Backspace') {
        seq = '\x7f';
      } else if (e.key === 'Tab') {
        seq = '\t';
      } else if (e.key === 'ArrowUp') {
        seq = '\x1b[A';
      } else if (e.key === 'ArrowDown') {
        seq = '\x1b[B';
      } else if (e.key === 'ArrowRight') {
        seq = '\x1b[C';
      } else if (e.key === 'ArrowLeft') {
        seq = '\x1b[D';
      } else if (e.key.length === 1 && !e.metaKey && !e.altKey) {
        seq = e.key;
      }
      if (seq) {
        e.preventDefault();
        sendPtyInput(seq);
      }
    });

    termForm?.addEventListener('submit', (e) => {
      e.preventDefault();
      if (termInput) {
        const val = termInput.value;
        termInput.value = '';
        if (!val.trim()) return;
        state.cmdRing.push(val.trim());
        state.cmdRingIdx = state.cmdRing.length;
        if (state.pty.status === 'connected' && sendPtyInput(`${val}\n`)) {
          return;
        }
        runBoxCommand(val);
      }
    });
    termInput?.addEventListener('keydown', (e) => {
      if (e.key === 'ArrowUp' && state.cmdRing.length > 0) {
        e.preventDefault();
        state.cmdRingIdx = Math.max(0, state.cmdRingIdx - 1);
        termInput.value = state.cmdRing[state.cmdRingIdx] || '';
      } else if (e.key === 'ArrowDown' && state.cmdRing.length > 0) {
        e.preventDefault();
        state.cmdRingIdx = Math.min(state.cmdRing.length, state.cmdRingIdx + 1);
        termInput.value = state.cmdRing[state.cmdRingIdx] || '';
      }
    });
    container.querySelector('#box-pty-reconnect')?.addEventListener('click', () => {
      disconnectPty();
      if (state.selectedBoxId) connectPty(state.selectedBoxId);
    });
    container.querySelector('#box-term-clear')?.addEventListener('click', () => {
      state.termHistory = [];
      state.pty.buffer = '';
      render();
    });

    // Wire Apps tab
    container.querySelector('#app-catalog-filter')?.addEventListener('input', (e) => {
      state.catalogFilter = e.target.value;
      render();
      const inp = container.querySelector('#app-catalog-filter');
      if (inp) {
        inp.focus();
        inp.setSelectionRange(inp.value.length, inp.value.length);
      }
    });
    container.querySelectorAll('[data-app-install]').forEach((btn) => {
      btn.addEventListener('click', async () => {
        const appName = btn.getAttribute('data-app-install');
        btn.disabled = true;
        btn.textContent = 'Installing...';
        try {
          const res = await ctx.rpc('app.install', { box_id: state.selectedBoxId, app: appName });
          if (!res || !res.ok) throw new Error(res?.error?.message || 'Install failed');
          showToast(`Installed '${appName}'`, 'ok');
          await loadTabData();
        } catch (err) {
          showToast(err?.message || String(err), 'err');
        }
        if (!destroyed) render();
      });
    });
    container.querySelectorAll('[data-app-run]').forEach((btn) => {
      btn.addEventListener('click', async () => {
        const appName = btn.getAttribute('data-app-run');
        const app = state.installedApps.find((a) => (a.name || a.app_name) === appName);
        const cmdSelect = btn.closest('.detect-card')?.querySelector('[data-app-cmd]');
        const cmds = resolveAppCommands(app);
        const commandName =
          (cmdSelect && cmdSelect.value) ||
          app?.command ||
          cmds[0] ||
          'run';
        btn.disabled = true;
        try {
          const res = await ctx.rpc('app.run', {
            box_id: state.selectedBoxId,
            app_name: appName,
            command_name: commandName,
          });
          if (!res || !res.ok) throw new Error(res?.error?.message || 'App run failed');
          const d = res.data || {};
          state.appRunOutput = {
            name: `${appName}:${commandName}`,
            text: [d.stdout, d.stderr].filter(Boolean).join('\n') || JSON.stringify(d, null, 2),
          };
          showToast(`Ran '${appName}' (${commandName})`, 'ok');
        } catch (err) {
          showToast(err?.message || String(err), 'err');
        }
        if (!destroyed) render();
      });
    });
    container.querySelectorAll('[data-app-uninstall]').forEach((btn) => {
      btn.addEventListener('click', async () => {
        const appName = btn.getAttribute('data-app-uninstall');
        try {
          const res = await ctx.rpc('app.uninstall', { box_id: state.selectedBoxId, app_name: appName });
          if (!res || !res.ok) throw new Error(res?.error?.message || 'Uninstall failed');
          showToast(`Uninstalled '${appName}'`, 'ok');
          await loadTabData();
        } catch (err) {
          showToast(err?.message || String(err), 'err');
        }
        if (!destroyed) render();
      });
    });

    // Wire Snapshots tab
    container.querySelector('#box-snap-form')?.addEventListener('submit', async (e) => {
      e.preventDefault();
      const label = (container.querySelector('#box-snap-label')?.value || '').trim();
      try {
        const res = await ctx.rpc('box.snapshot', { box_id: state.selectedBoxId, label: label || undefined });
        if (!res || !res.ok) throw new Error(res?.error?.message || 'Snapshot failed');
        showToast('Snapshot created', 'ok');
        await loadTabData();
        if (!destroyed) render();
      } catch (err) {
        showToast(err?.message || String(err), 'err');
      }
    });
    container.querySelectorAll('[data-snap-restore]').forEach((btn) => {
      btn.addEventListener('click', async () => {
        const snapId = btn.getAttribute('data-snap-restore');
        try {
          const res = await ctx.rpc('box.restore', { box_id: state.selectedBoxId, snap_id: snapId });
          if (!res || !res.ok) throw new Error(res?.error?.message || 'Restore failed');
          showToast(`Restored snapshot '${snapId}'`, 'ok');
          await loadBoxes();
          await loadTabData();
          if (!destroyed) render();
        } catch (err) {
          showToast(err?.message || String(err), 'err');
        }
      });
    });

    // Wire Egress & Desktop tab
    container.querySelector('#dt-start-btn')?.addEventListener('click', async () => {
      try {
        const res = await ctx.rpc('desktop.start', { box_id: state.selectedBoxId });
        if (!res || !res.ok) throw new Error(res?.error?.message || 'desktop.start failed');
        showToast('Virtual desktop started', 'ok');
        await loadTabData();
        if (!destroyed) render();
      } catch (err) {
        showToast(err?.message || String(err), 'err');
      }
    });
    container.querySelector('#dt-shot-btn')?.addEventListener('click', async () => {
      try {
        const res = await ctx.rpc('desktop.screenshot', { box_id: state.selectedBoxId });
        if (!res || !res.ok) throw new Error(res?.error?.message || 'desktop.screenshot failed');
        const d = res.data || {};
        if (
          typeof d.data_url === 'string' &&
          /^data:image\/(png|jpeg|webp);base64,[A-Za-z0-9+/=\s]+$/.test(d.data_url)
        ) {
          state.desktopScreenshot = d.data_url;
        } else if (d.data_url) {
          showToast('Rejected invalid screenshot data URL', 'err');
        } else if (
          typeof (d.image_base64 || d.png_base64) === 'string' &&
          /^[A-Za-z0-9+/=\s]+$/.test(d.image_base64 || d.png_base64)
        ) {
          state.desktopScreenshot = `data:image/png;base64,${d.image_base64 || d.png_base64}`;
        } else {
          showToast('Screenshot captured (no image payload returned)', 'info');
        }
        if (!destroyed) render();
      } catch (err) {
        showToast(err?.message || String(err), 'err');
      }
    });
    container.querySelector('#dt-refresh-btn')?.addEventListener('click', async () => {
      await loadTabData();
      if (!destroyed) render();
    });
  }

  await loadBoxes();
  await loadTabData();
  if (!destroyed) {
    render();
    if (ctx.state.params?.action === 'new') {
      openNewBoxModal();
    }
  }

  return () => {
    destroyed = true;
    disconnectPty();
  };
}
