/**
 * Copyright (c) 2026 kivitas
 * SPDX-License-Identifier: MIT
 *
 * AIOS v5.0 — Box Workbench (#box)
 * Backed by real daemon endpoints:
 *   - GET /v1/boxes, GET /v1/boxes/{id}/egress
 *   - GET /v1/boxes/{id}/files, GET /v1/boxes/{id}/files/read, GET /v1/boxes/{id}/files/download
 *   - POST /v1/boxes/{id}/files/upload, DELETE /v1/boxes/{id}/files
 *   - WS /v1/boxes/{id}/pty (with AnsiTerminal VT100/ANSI color rendering)
 *   - GET /v1/apps?box_id=..., GET /v1/apps/catalog
 *   - RPC box.create, box.start, box.stop, box.rm, box.exec, box.snapshots, box.snapshot, box.restore
 *   - RPC app.install, app.run, app.uninstall
 *   - RPC desktop.status, desktop.start, desktop.screenshot, desktop.click, desktop.type, desktop.key
 */

import { esc, fmtTime, fmtDuration } from '../lib/format.js';
import { badge, emptyState, openModal, closeModal, showToast } from '../lib/components.js';
import { AnsiTerminal, stripAnsi } from '../lib/ansi_terminal.js';

async function safeCopyText(text) {
  if (navigator.clipboard && typeof navigator.clipboard.writeText === 'function') {
    try {
      await navigator.clipboard.writeText(text);
      return true;
    } catch {
      // Fallback to execCommand below
    }
  }
  try {
    const ta = document.createElement('textarea');
    ta.value = text;
    ta.style.position = 'fixed';
    ta.style.opacity = '0';
    document.body.appendChild(ta);
    ta.focus();
    ta.select();
    const ok = document.execCommand('copy');
    document.body.removeChild(ta);
    return Boolean(ok);
  } catch {
    return false;
  }
}

const MAX_UPLOAD_BYTES = 5 * 1024 * 1024; // 5 MiB

function statusTone(status) {
  const s = String(status || '').toLowerCase();
  if (s === 'running' || s === 'active') return 'ok';
  if (s === 'stopped' || s === 'exited') return 'neutral';
  if (s === 'error' || s === 'failed') return 'err';
  return 'warn';
}

function fmtBytes(bytes) {
  const n = Number(bytes) || 0;
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KiB`;
  return `${(n / (1024 * 1024)).toFixed(2)} MiB`;
}

function sanitizeFilename(name) {
  const base = String(name || 'upload').split(/[/\\]/).pop() || 'upload';
  const cleaned = base.replace(/\x00/g, '').trim();
  return cleaned || 'upload.bin';
}

function arrayBufferToBase64(buffer) {
  const bytes = new Uint8Array(buffer);
  const chunkSize = 0x8000;
  let binary = '';
  for (let i = 0; i < bytes.length; i += chunkSize) {
    const chunk = bytes.subarray(i, i + chunkSize);
    binary += String.fromCharCode.apply(null, chunk);
  }
  return btoa(binary);
}

export async function renderView(container, ctx) {
  let destroyed = false;

  const state = {
    boxes: [],
    selectedBoxId: null,
    activeTab: 'terminal', // 'terminal' | 'files' | 'apps' | 'snapshots' | 'egress'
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
      term: new AnsiTerminal({ cols: 100, rows: 28 }),
      hasOutput: false,
      resizeObserver: null,
    },
    // Files explorer state
    filesPath: '',
    filesEntries: [],
    filesLoading: false,
    filesError: null,
    filesPreview: null, // { path, size, is_binary, content, truncated, error? }
    filesPreviewLoading: false,
    filesUploading: false,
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
    desktopLastClick: null, // { x, y, pctX, pctY, ts }
    desktopAutoRefresh: false,
    desktopRefreshTimer: null,
    desktopBusyShot: false,
    desktopTypeDraft: '',
  };

  async function apiRequest(method, path, body = undefined) {
    const headers = { Accept: 'application/json, text/plain;q=0.9, */*;q=0.8' };
    const init = { method, credentials: 'same-origin', headers };
    if (body !== undefined) {
      headers['Content-Type'] = 'application/json';
      init.body = JSON.stringify(body);
    }
    const res = await fetch(path, init);
    if (res.status === 401) {
      try {
        await ctx.refreshBootstrap();
      } catch {
        // opens auth modal
      }
      throw new Error('Authentication required (HTTP 401)');
    }
    const ct = (res.headers.get('content-type') || '').toLowerCase();
    const parsed = ct.includes('application/json')
      ? await res.json().catch(() => null)
      : await res.text().catch(() => '');
    if (!res.ok) {
      const msg =
        (parsed && typeof parsed === 'object' && (parsed.detail || parsed.error?.message || parsed.message)) ||
        (typeof parsed === 'string' && parsed.trim()) ||
        `HTTP ${res.status}`;
      const err = new Error(String(msg));
      err.status = res.status;
      throw err;
    }
    return parsed;
  }

  function stopDesktopAutoRefresh() {
    if (state.desktopRefreshTimer) {
      clearInterval(state.desktopRefreshTimer);
      state.desktopRefreshTimer = null;
    }
  }

  function syncDesktopAutoRefreshTimer() {
    stopDesktopAutoRefresh();
    if (destroyed || !state.desktopAutoRefresh || state.activeTab !== 'egress' || !state.selectedBoxId) {
      return;
    }
    state.desktopRefreshTimer = setInterval(() => {
      if (destroyed || !state.desktopAutoRefresh || state.activeTab !== 'egress' || !state.selectedBoxId) {
        stopDesktopAutoRefresh();
        return;
      }
      captureDesktopScreenshot({ silent: true, preserveInputFocus: true });
    }, 2000);
  }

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
    const hintEl = container.querySelector('#box-term-empty-hint');
    if (hintEl) {
      hintEl.classList.toggle('hidden', state.pty.hasOutput || state.termHistory.length > 0);
    }
    const streamEl = container.querySelector('#box-pty-stream');
    if (streamEl && state.pty.term) {
      streamEl.innerHTML = state.pty.term.renderHtml();
      const outEl = container.querySelector('#box-term-output');
      if (outEl) outEl.scrollTop = outEl.scrollHeight;
    }
  }

  function sendPtyResize(el) {
    if (!el) return;
    const cols = Math.max(40, Math.min(240, Math.floor((el.clientWidth || 640) / 7.8)));
    const rows = Math.max(10, Math.min(80, Math.floor((el.clientHeight || 320) / 17)));
    if (state.pty.term) {
      state.pty.term.resize(cols, rows);
    }
    if (!state.pty.ws || state.pty.ws.readyState !== WebSocket.OPEN) return;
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
    if (
      state.pty.ws &&
      state.pty.boxId === boxId &&
      (state.pty.status === 'connected' || state.pty.status === 'connecting')
    ) {
      return;
    }
    disconnectPty();
    state.pty.boxId = boxId;
    state.pty.status = 'connecting';
    state.pty.term.clear();
    state.pty.hasOutput = false;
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
            if (msg.data.length > 0) state.pty.hasOutput = true;
            state.pty.term.write(msg.data);
            updatePtyDom();
          } else if (msg.type === 'exit') {
            state.pty.hasOutput = true;
            state.pty.term.write(`\r\n[pty exited with code ${msg.exit_code ?? 0}]\r\n`);
            state.pty.status = 'fallback';
            updatePtyDom();
          }
        } catch {
          const raw = String(ev.data || '');
          if (raw) state.pty.hasOutput = true;
          state.pty.term.write(raw);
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

  async function loadBoxFiles(relPath = state.filesPath) {
    const boxId = state.selectedBoxId;
    if (!boxId) return;
    state.filesLoading = true;
    state.filesError = null;
    try {
      const q = relPath ? `?path=${encodeURIComponent(relPath)}` : '';
      const res = await ctx.apiGet(`/v1/boxes/${encodeURIComponent(boxId)}/files${q}`);
      if (destroyed) return;
      state.filesPath = typeof res?.path === 'string' ? res.path : relPath || '';
      state.filesEntries = Array.isArray(res?.entries) ? res.entries : [];
      state.filesError = null;
    } catch (err) {
      if (destroyed) return;
      state.filesEntries = [];
      state.filesError = err?.message || 'Unable to list box workspace files';
    } finally {
      state.filesLoading = false;
    }
  }

  async function previewBoxFile(relPath) {
    const boxId = state.selectedBoxId;
    if (!boxId || !relPath) return;
    state.filesPreviewLoading = true;
    state.filesPreview = { path: relPath, size: 0, is_binary: false, content: '', truncated: false };
    render();
    try {
      const res = await ctx.apiGet(
        `/v1/boxes/${encodeURIComponent(boxId)}/files/read?path=${encodeURIComponent(relPath)}`
      );
      if (destroyed) return;
      state.filesPreview = {
        path: res?.path || relPath,
        size: Number(res?.size || 0),
        is_binary: Boolean(res?.is_binary),
        content: String(res?.content || ''),
        truncated: Boolean(res?.truncated),
      };
    } catch (err) {
      if (destroyed) return;
      state.filesPreview = {
        path: relPath,
        error: err?.message || 'Failed to read file preview',
      };
    } finally {
      state.filesPreviewLoading = false;
      if (!destroyed) render();
    }
  }

  async function downloadBoxFile(relPath = '', archive = false) {
    const boxId = state.selectedBoxId;
    if (!boxId) return;
    const sp = new URLSearchParams();
    sp.set('path', relPath || '');
    sp.set('archive', archive ? '1' : '0');
    const url = `/v1/boxes/${encodeURIComponent(boxId)}/files/download?${sp.toString()}`;

    try {
      const res = await fetch(url, { method: 'GET', credentials: 'same-origin' });
      if (res.status === 401) {
        await ctx.refreshBootstrap().catch(() => {});
        throw new Error('Authentication required (HTTP 401)');
      }
      if (!res.ok) {
        const errBody = await res.json().catch(() => null);
        throw new Error(errBody?.detail || errBody?.error?.message || `HTTP ${res.status}`);
      }
      const disp = res.headers.get('content-disposition') || '';
      const fnMatch = disp.match(/filename="([^"]+)"/i);
      const fallbackName = archive
        ? `${boxId}-work.zip`
        : (relPath ? relPath.split('/').pop() : `${boxId}-work.zip`) || 'download';
      const filename = (fnMatch && fnMatch[1]) || fallbackName;

      const blob = await res.blob();
      const blobUrl = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = blobUrl;
      a.download = filename;
      document.body.appendChild(a);
      a.click();
      document.body.removeChild(a);
      setTimeout(() => URL.revokeObjectURL(blobUrl), 2500);
      showToast(`Downloading ${filename}`, 'ok', 2000);
    } catch (err) {
      showToast(`Download failed: ${err?.message || err}`, 'err');
    }
  }

  async function uploadFilesToBox(fileList) {
    const boxId = state.selectedBoxId;
    const files = Array.from(fileList || []);
    if (!boxId || files.length === 0) return;

    state.filesUploading = true;
    render();
    let uploadedCount = 0;

    try {
      for (const file of files) {
        if (file.size > MAX_UPLOAD_BYTES) {
          showToast(`'${file.name}' exceeds 5 MiB upload limit`, 'warn');
          continue;
        }
        const safeName = sanitizeFilename(file.name);
        const relPath = state.filesPath ? `${state.filesPath}/${safeName}` : safeName;
        const buf = await file.arrayBuffer();
        const content_base64 = arrayBufferToBase64(buf);
        await ctx.apiPost(`/v1/boxes/${encodeURIComponent(boxId)}/files/upload`, {
          path: relPath,
          content_base64,
        });
        if (destroyed) return;
        uploadedCount += 1;
      }
      if (uploadedCount > 0) {
        showToast(
          `Uploaded ${uploadedCount} file${uploadedCount === 1 ? '' : 's'} to /work/${state.filesPath || ''}`,
          'ok',
          2500
        );
        await loadBoxFiles(state.filesPath);
      }
    } catch (err) {
      showToast(`Upload failed: ${err?.message || err}`, 'err');
    } finally {
      state.filesUploading = false;
      if (!destroyed) render();
    }
  }

  async function deleteBoxFile(relPath) {
    const boxId = state.selectedBoxId;
    if (!boxId || !relPath) return;
    try {
      await apiRequest(
        'DELETE',
        `/v1/boxes/${encodeURIComponent(boxId)}/files?path=${encodeURIComponent(relPath)}`
      );
      if (destroyed) return;
      if (state.filesPreview?.path === relPath) {
        state.filesPreview = null;
      }
      showToast(`Deleted '${relPath}'`, 'info', 2200);
      await loadBoxFiles(state.filesPath);
      if (!destroyed) render();
    } catch (err) {
      showToast(`Delete failed: ${err?.message || err}`, 'err');
    }
  }

  async function loadTabData() {
    const boxId = state.selectedBoxId;
    if (!boxId) return;

    if (state.activeTab === 'files') {
      await loadBoxFiles(state.filesPath);
    } else if (state.activeTab === 'apps') {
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

  async function captureDesktopScreenshot({ silent = false, preserveInputFocus = false } = {}) {
    const boxId = state.selectedBoxId;
    if (!boxId || state.desktopBusyShot) return;
    state.desktopBusyShot = true;
    try {
      const res = await ctx.rpc('desktop.screenshot', { box_id: boxId });
      if (destroyed) return;
      if (!res || !res.ok) throw new Error(res?.error?.message || 'desktop.screenshot failed');
      const d = res.data || {};
      let nextUrl = null;
      if (
        typeof d.data_url === 'string' &&
        /^data:image\/(png|jpeg|webp);base64,[A-Za-z0-9+/=\s]+$/.test(d.data_url)
      ) {
        nextUrl = d.data_url;
      } else if (d.data_url) {
        if (!silent) showToast('Rejected invalid screenshot data URL', 'err');
      } else if (
        typeof (d.image_base64 || d.png_base64) === 'string' &&
        /^[A-Za-z0-9+/=\s]+$/.test(d.image_base64 || d.png_base64)
      ) {
        nextUrl = `data:image/png;base64,${d.image_base64 || d.png_base64}`;
      } else if (!silent) {
        showToast('Screenshot captured (no image payload returned)', 'info');
      }

      if (nextUrl) {
        state.desktopScreenshot = nextUrl;
        const existingImg = container.querySelector('#dt-shot-img');
        if (preserveInputFocus && existingImg) {
          existingImg.src = nextUrl;
        } else if (!destroyed) {
          render();
        }
      }
    } catch (err) {
      if (!silent) {
        showToast(err?.message || String(err), 'err');
      }
    } finally {
      state.desktopBusyShot = false;
    }
  }

  function showDesktopClickIndicator(wrapEl, clickInfo) {
    if (!wrapEl || !clickInfo) return;
    wrapEl.querySelectorAll('.desktop-click-ripple, .desktop-click-badge').forEach((n) => n.remove());
    const ripple = document.createElement('span');
    ripple.className = 'desktop-click-ripple';
    ripple.style.left = `${clickInfo.pctX}%`;
    ripple.style.top = `${clickInfo.pctY}%`;
    const badgeEl = document.createElement('span');
    badgeEl.className = 'desktop-click-badge mono';
    badgeEl.style.left = `${clickInfo.pctX}%`;
    badgeEl.style.top = `${clickInfo.pctY}%`;
    badgeEl.textContent = `${clickInfo.x}, ${clickInfo.y}`;
    wrapEl.appendChild(ripple);
    wrapEl.appendChild(badgeEl);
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
            state.filesPath = '';
            state.filesPreview = null;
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
          stderr: stripAnsi(res?.error?.message || 'box.exec failed'),
          exit_code: res?.exit_code ?? 1,
          duration_ms: null,
          ts: new Date().toISOString(),
        });
      } else {
        const d = res.data || {};
        state.termHistory.push({
          cmd,
          stdout: stripAnsi(d.stdout || ''),
          stderr: stripAnsi(d.stderr || ''),
          exit_code: d.exit_code ?? d.returncode ?? 0,
          duration_ms: d.duration_ms ?? null,
          ts: new Date().toISOString(),
        });
      }
    } catch (err) {
      state.termHistory.push({
        cmd,
        stdout: '',
        stderr: stripAnsi(err?.message || String(err)),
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

    const showEmptyHint = !state.pty.hasOutput && state.termHistory.length === 0;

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
          <div id="box-pty-stream" class="box-term-stdout ansi-terminal">${state.pty.term ? state.pty.term.renderHtml() : ''}</div>
          <div id="box-term-empty-hint" class="text-dim${showEmptyHint ? '' : ' hidden'}">Interactive ANSI PTY Terminal ready. Click here to type live keystrokes (Ctrl+C/D/L/Z, arrows, paste) or enter a command below (falls back to <code class="mono">box.exec</code> if WebSocket is unavailable).</div>
          ${
            state.termHistory.length > 0
              ? state.termHistory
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
              : ''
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

  function renderFilesTab(box) {
    const parts = state.filesPath ? state.filesPath.split('/').filter(Boolean) : [];
    const breadcrumbsHtml = `
      <div class="box-files-breadcrumbs mono" aria-label="Workspace path breadcrumbs">
        <button type="button" class="box-crumb-btn${parts.length === 0 ? ' active' : ''}" data-files-dir="">/work</button>
        ${parts
          .map((seg, i) => {
            const subPath = parts.slice(0, i + 1).join('/');
            const isLast = i === parts.length - 1;
            return `<span class="box-crumb-sep">/</span><button type="button" class="box-crumb-btn${isLast ? ' active' : ''}" data-files-dir="${esc(subPath)}">${esc(seg)}</button>`;
          })
          .join('')}
      </div>
    `;

    const toolbarHtml = `
      <div class="box-files-toolbar">
        <div class="box-files-toolbar-left">
          ${breadcrumbsHtml}
          ${
            parts.length > 0
              ? `<button type="button" class="btn btn-ghost btn-xs mono" data-files-dir="${esc(parts.slice(0, -1).join('/'))}">↑ Up</button>`
              : ''
          }
        </div>
        <div class="box-files-toolbar-actions">
          <button type="button" id="box-files-refresh-btn" class="btn btn-ghost btn-xs">↻ Refresh</button>
          <button type="button" id="box-files-upload-btn" class="btn btn-primary btn-xs" ${state.filesUploading ? 'disabled' : ''}>
            ${state.filesUploading ? 'Uploading...' : '⬆ Upload File'}
          </button>
          <input type="file" id="box-files-upload-input" class="hidden" multiple />
          <button type="button" id="box-files-zip-btn" class="btn btn-xs">⬇ Download /work .zip</button>
        </div>
      </div>
    `;

    if (state.filesError) {
      return `
        <div class="box-files-wrap">
          ${toolbarHtml}
          <div class="box-files-empty">
            ${emptyState('Workspace directory unavailable', `${state.filesError}. Start the box or run a command to initialize /work.`)}
          </div>
        </div>
      `;
    }

    const sortedEntries = [...state.filesEntries].sort((a, b) => {
      if (Boolean(a.is_dir) !== Boolean(b.is_dir)) return a.is_dir ? -1 : 1;
      return String(a.name || '').localeCompare(String(b.name || ''));
    });

    const tableHtml = state.filesLoading
      ? `<div class="text-muted mono" style="padding:20px;">Loading /work/${esc(state.filesPath)}...</div>`
      : sortedEntries.length === 0
        ? emptyState('Directory is empty', 'Upload a file or run commands in Terminal to create workspace files.')
        : `<div class="data-table-container">
            <table class="data-table box-files-table">
              <thead>
                <tr>
                  <th>Name</th>
                  <th>Size</th>
                  <th>Modified</th>
                  <th style="text-align:right;">Actions</th>
                </tr>
              </thead>
              <tbody>
                ${sortedEntries
                  .map((entry) => {
                    const isDir = Boolean(entry.is_dir);
                    const ePath = entry.path || entry.name || '';
                    const isActive = state.filesPreview?.path === ePath;
                    return `
                      <tr class="${isActive ? 'active' : ''}">
                        <td>
                          ${
                            isDir
                              ? `<button type="button" class="box-file-link mono" data-files-dir="${esc(ePath)}">📁 ${esc(entry.name)}/</button>`
                              : `<button type="button" class="box-file-link mono" data-file-preview="${esc(ePath)}">📄 ${esc(entry.name)}</button>`
                          }
                        </td>
                        <td class="mono">${isDir ? '—' : esc(fmtBytes(entry.size))}</td>
                        <td class="mono">${esc(fmtTime(entry.modified_at))}</td>
                        <td style="text-align:right;white-space:nowrap;">
                          <div class="box-file-row-actions">
                            ${
                              isDir
                                ? `<button type="button" class="btn btn-ghost btn-xs" data-files-dir="${esc(ePath)}">Open</button>`
                                : `<button type="button" class="btn btn-ghost btn-xs" data-file-preview="${esc(ePath)}">Preview</button>`
                            }
                            <button type="button" class="btn btn-ghost btn-xs" data-file-download="${esc(ePath)}" data-file-dir="${isDir ? '1' : '0'}">Download</button>
                            ${
                              isDir
                                ? ''
                                : `<button type="button" class="btn btn-danger btn-xs" data-file-delete="${esc(ePath)}">Delete</button>`
                            }
                          </div>
                        </td>
                      </tr>
                    `;
                  })
                  .join('')}
              </tbody>
            </table>
          </div>`;

    let previewHtml = '';
    if (state.filesPreviewLoading) {
      previewHtml = `<div class="box-files-preview-empty text-muted mono">Loading preview...</div>`;
    } else if (!state.filesPreview) {
      previewHtml = emptyState('No file selected', 'Click any file in the list to preview its contents (up to 256 KiB).');
    } else if (state.filesPreview.error) {
      previewHtml = `
        <div class="box-files-preview-head">
          <strong class="mono">${esc(state.filesPreview.path)}</strong>
        </div>
        <div class="run-error-box">${esc(state.filesPreview.error)}</div>
      `;
    } else if (state.filesPreview.is_binary) {
      previewHtml = `
        <div class="box-files-preview-head">
          <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap;">
            <strong class="mono">${esc(state.filesPreview.path)}</strong>
            ${badge(fmtBytes(state.filesPreview.size), 'neutral')}
            ${badge('BINARY', 'warn')}
          </div>
          <button type="button" class="btn btn-xs" data-file-download="${esc(state.filesPreview.path)}" data-file-dir="0">⬇ Download</button>
        </div>
        <div class="box-files-preview-empty text-muted">Binary file (${esc(fmtBytes(state.filesPreview.size))}) — inline text preview is not available.</div>
      `;
    } else {
      previewHtml = `
        <div class="box-files-preview-head">
          <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap;">
            <strong class="mono">${esc(state.filesPreview.path)}</strong>
            ${badge(fmtBytes(state.filesPreview.size), 'neutral')}
            ${state.filesPreview.truncated ? badge('TRUNCATED (256 KiB)', 'warn') : ''}
          </div>
          <div style="display:flex;gap:6px;">
            <button type="button" id="box-file-copy-preview" class="btn btn-ghost btn-xs">Copy</button>
            <button type="button" class="btn btn-xs" data-file-download="${esc(state.filesPreview.path)}" data-file-dir="0">⬇ Download</button>
          </div>
        </div>
        <pre class="box-files-preview-pre mono">${esc(state.filesPreview.content)}</pre>
      `;
    }

    return `
      <div class="box-files-wrap">
        ${toolbarHtml}
        <div class="box-files-split">
          <div class="box-files-list-pane">${tableHtml}</div>
          <div id="box-files-preview" class="box-files-preview-pane">${previewHtml}</div>
        </div>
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
    const clickBadgeHtml = state.desktopLastClick
      ? `<span class="desktop-click-ripple" style="left:${state.desktopLastClick.pctX}%;top:${state.desktopLastClick.pctY}%;"></span>
         <span class="desktop-click-badge mono" style="left:${state.desktopLastClick.pctX}%;top:${state.desktopLastClick.pctY}%;">${esc(state.desktopLastClick.x)}, ${esc(state.desktopLastClick.y)}</span>`
      : '';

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
            <div style="display:flex;gap:8px;flex-wrap:wrap;align-items:center;margin-bottom:10px;">
              <button type="button" id="dt-start-btn" class="btn btn-primary btn-sm">▶ Start Desktop</button>
              <button type="button" id="dt-shot-btn" class="btn btn-sm">📷 Screenshot</button>
              <button type="button" id="dt-refresh-btn" class="btn btn-ghost btn-sm">↻ Status</button>
              <label class="inline-check" style="margin-left:auto;">
                <input type="checkbox" id="dt-autorefresh-check" ${state.desktopAutoRefresh ? 'checked' : ''} />
                <span>Auto-refresh (2s)</span>
              </label>
            </div>

            <div class="desktop-controls-bar">
              <form id="dt-type-form" class="desktop-type-form">
                <label for="dt-type-input" class="sr-only">Type text into desktop</label>
                <input
                  type="text"
                  id="dt-type-input"
                  class="input select-sm mono"
                  value="${esc(state.desktopTypeDraft)}"
                  placeholder="Type text into desktop..."
                />
                <button type="submit" id="dt-type-btn" class="btn btn-sm">Type Text</button>
              </form>
              <div class="desktop-key-group" role="group" aria-label="Send desktop keys">
                <span class="text-dim mono" style="font-size:10px;">Send Key:</span>
                <button type="button" class="btn btn-xs mono" data-dt-key="Return">Enter</button>
                <button type="button" class="btn btn-xs mono" data-dt-key="Tab">Tab</button>
                <button type="button" class="btn btn-xs mono" data-dt-key="Escape">Escape</button>
                <button type="button" class="btn btn-xs mono" data-dt-key="ctrl+l">Ctrl+L</button>
              </div>
            </div>

            ${
              state.desktopScreenshot
                ? `<div class="desktop-preview-wrap" id="dt-preview-wrap" title="Click anywhere on screenshot to send desktop.click">
                    <img
                      id="dt-shot-img"
                      src="${esc(state.desktopScreenshot)}"
                      alt="Virtual Desktop Screenshot"
                      class="desktop-preview-img desktop-preview-interactive"
                      style="cursor:crosshair;"
                    />
                    ${clickBadgeHtml}
                  </div>`
                : `<div class="text-dim mono" style="font-size:11px;margin-top:8px;">Capture a screenshot to interact with the virtual desktop canvas.</div>`
            }
          </div>
        </section>
      </div>
    `;
  }

  function render() {
    const existingDtInput = container.querySelector('#dt-type-input');
    if (existingDtInput) {
      state.desktopTypeDraft = existingDtInput.value;
    }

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
            ${emptyState('No AIOS Boxes created yet', 'Create an isolated sandbox box to run shell commands, browse /work files, install apps, take snapshots, and monitor network egress.')}
            <div style="text-align:center;margin-top:8px;">
              <button type="button" id="box-empty-new-btn" class="btn btn-primary">+ Create First Box</button>
            </div>
          </div>
        </section>
      `;
    } else {
      const tabs = [
        { id: 'terminal', label: '>_ Terminal' },
        { id: 'files', label: 'Files' },
        { id: 'apps', label: 'Apps' },
        { id: 'snapshots', label: 'Snapshots' },
        { id: 'egress', label: 'Egress & Desktop' },
      ];
      let tabContent = '';
      if (state.activeTab === 'terminal') tabContent = renderTerminalTab(box);
      else if (state.activeTab === 'files') tabContent = renderFilesTab(box);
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
      disconnectPty();
      stopDesktopAutoRefresh();
      state.selectedBoxId = e.target.value || null;
      state.termHistory = [];
      state.pty.term.clear();
      state.pty.hasOutput = false;
      state.filesPath = '';
      state.filesEntries = [];
      state.filesPreview = null;
      state.filesError = null;
      state.appRunOutput = null;
      state.desktopScreenshot = null;
      state.desktopLastClick = null;
      await loadTabData();
      if (!destroyed) {
        render();
        syncDesktopAutoRefreshTimer();
      }
    });
    container.querySelector('#box-new-btn')?.addEventListener('click', openNewBoxModal);
    container.querySelector('#box-empty-new-btn')?.addEventListener('click', openNewBoxModal);
    container.querySelector('#box-refresh-btn')?.addEventListener('click', async () => {
      await loadBoxes();
      await loadTabData();
      showToast('Boxes refreshed', 'ok', 1800);
      if (!destroyed) {
        render();
        syncDesktopAutoRefreshTimer();
      }
    });
    container.querySelector('#box-start-btn')?.addEventListener('click', () => lifecycleAction('start'));
    container.querySelector('#box-stop-btn')?.addEventListener('click', () => lifecycleAction('stop'));
    container.querySelector('#box-rm-btn')?.addEventListener('click', () => lifecycleAction('rm'));

    // Wire tabs
    container.querySelectorAll('[data-box-tab]').forEach((btn) => {
      btn.addEventListener('click', async () => {
        const nextTab = btn.getAttribute('data-box-tab') || 'terminal';
        if (nextTab !== 'terminal') disconnectPty();
        if (nextTab !== 'egress') stopDesktopAutoRefresh();
        state.activeTab = nextTab;
        await loadTabData();
        if (!destroyed) {
          render();
          syncDesktopAutoRefreshTimer();
        }
      });
    });

    // Wire Terminal tab (PTY WebSocket + AnsiTerminal + box.exec fallback)
    const termForm = container.querySelector('#box-term-form');
    const termInput = container.querySelector('#box-term-input');
    const termOut = container.querySelector('#box-term-output');

    if (state.activeTab === 'terminal' && state.selectedBoxId) {
      connectPty(state.selectedBoxId);
      if (termOut && typeof ResizeObserver === 'function') {
        if (state.pty.resizeObserver) {
          try {
            state.pty.resizeObserver.disconnect();
          } catch {
            // ignore
          }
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
        else if (k === 'z') seq = '\x1a';
        else if (k === 'a') seq = '\x01';
        else if (k === 'e') seq = '\x05';
        else if (k === 'u') seq = '\x15';
      } else if (e.key === 'Enter') {
        seq = '\r';
      } else if (e.key === 'Backspace') {
        seq = '\x7f';
      } else if (e.key === 'Delete') {
        seq = '\x1b[3~';
      } else if (e.key === 'Escape') {
        seq = '\x1b';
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
      } else if (e.key === 'Home') {
        seq = '\x1b[H';
      } else if (e.key === 'End') {
        seq = '\x1b[F';
      } else if (e.key === 'PageUp') {
        seq = '\x1b[5~';
      } else if (e.key === 'PageDown') {
        seq = '\x1b[6~';
      } else if (e.key.length === 1 && !e.ctrlKey && !e.metaKey && !e.altKey) {
        seq = e.key;
      }
      if (seq) {
        e.preventDefault();
        sendPtyInput(seq);
      }
    });

    termOut?.addEventListener('paste', (e) => {
      if (state.pty.status !== 'connected') return;
      const text = e.clipboardData?.getData('text/plain');
      if (text) {
        e.preventDefault();
        sendPtyInput(text);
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
      state.pty.term.clear();
      state.pty.hasOutput = false;
      render();
    });

    // Wire Files tab
    container.querySelector('#box-files-refresh-btn')?.addEventListener('click', async () => {
      await loadBoxFiles(state.filesPath);
      if (!destroyed) render();
    });
    const uploadBtn = container.querySelector('#box-files-upload-btn');
    const uploadInput = container.querySelector('#box-files-upload-input');
    uploadBtn?.addEventListener('click', () => uploadInput?.click());
    uploadInput?.addEventListener('change', (e) => {
      if (e.target.files?.length) {
        uploadFilesToBox(e.target.files);
        e.target.value = '';
      }
    });
    container.querySelector('#box-files-zip-btn')?.addEventListener('click', () => {
      downloadBoxFile('', true);
    });
    container.querySelectorAll('[data-files-dir]').forEach((el) => {
      el.addEventListener('click', async () => {
        const dir = el.getAttribute('data-files-dir') || '';
        await loadBoxFiles(dir);
        if (!destroyed) render();
      });
    });
    container.querySelectorAll('[data-file-preview]').forEach((el) => {
      el.addEventListener('click', () => {
        const p = el.getAttribute('data-file-preview');
        if (p) previewBoxFile(p);
      });
    });
    container.querySelectorAll('[data-file-download]').forEach((el) => {
      el.addEventListener('click', () => {
        const p = el.getAttribute('data-file-download') || '';
        const isDir = el.getAttribute('data-file-dir') === '1';
        downloadBoxFile(p, isDir);
      });
    });
    container.querySelectorAll('[data-file-delete]').forEach((el) => {
      el.addEventListener('click', () => {
        const p = el.getAttribute('data-file-delete');
        if (p) deleteBoxFile(p);
      });
    });
    container.querySelector('#box-file-copy-preview')?.addEventListener('click', async () => {
      if (!state.filesPreview?.content) return;
      const ok = await safeCopyText(state.filesPreview.content);
      showToast(ok ? 'File preview copied' : 'Copy failed', ok ? 'ok' : 'err', 1800);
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
    container.querySelector('#dt-shot-btn')?.addEventListener('click', () => {
      captureDesktopScreenshot({ silent: false });
    });
    container.querySelector('#dt-refresh-btn')?.addEventListener('click', async () => {
      await loadTabData();
      if (!destroyed) render();
    });

    container.querySelector('#dt-autorefresh-check')?.addEventListener('change', (e) => {
      state.desktopAutoRefresh = Boolean(e.target.checked);
      syncDesktopAutoRefreshTimer();
      if (state.desktopAutoRefresh) {
        captureDesktopScreenshot({ silent: true, preserveInputFocus: true });
      }
    });

    container.querySelector('#dt-type-input')?.addEventListener('input', (e) => {
      state.desktopTypeDraft = e.target.value;
    });

    container.querySelector('#dt-type-form')?.addEventListener('submit', async (e) => {
      e.preventDefault();
      const inp = container.querySelector('#dt-type-input');
      const text = inp ? inp.value : state.desktopTypeDraft;
      if (!text || !state.selectedBoxId) return;
      try {
        const res = await ctx.rpc('desktop.type', { box_id: state.selectedBoxId, text });
        if (!res || !res.ok) throw new Error(res?.error?.message || 'desktop.type failed');
        state.desktopTypeDraft = '';
        if (inp) inp.value = '';
        showToast('Typed text to virtual desktop', 'ok', 1800);
        await captureDesktopScreenshot({ silent: true });
      } catch (err) {
        showToast(err?.message || String(err), 'err');
      }
    });

    container.querySelectorAll('[data-dt-key]').forEach((btn) => {
      btn.addEventListener('click', async () => {
        const combo = btn.getAttribute('data-dt-key');
        if (!combo || !state.selectedBoxId) return;
        try {
          const res = await ctx.rpc('desktop.key', { box_id: state.selectedBoxId, combo });
          if (!res || !res.ok) throw new Error(res?.error?.message || 'desktop.key failed');
          showToast(`Sent key '${combo}'`, 'ok', 1600);
          await captureDesktopScreenshot({ silent: true });
        } catch (err) {
          showToast(err?.message || String(err), 'err');
        }
      });
    });

    const shotImg = container.querySelector('#dt-shot-img');
    const previewWrap = container.querySelector('#dt-preview-wrap');
    shotImg?.addEventListener('click', async (e) => {
      if (!state.selectedBoxId) return;
      const rect = shotImg.getBoundingClientRect();
      if (rect.width <= 0 || rect.height <= 0) return;
      const natW = shotImg.naturalWidth || state.desktopStatus?.width || Math.round(rect.width);
      const natH = shotImg.naturalHeight || state.desktopStatus?.height || Math.round(rect.height);
      const relX = Math.max(0, Math.min(1, (e.clientX - rect.left) / rect.width));
      const relY = Math.max(0, Math.min(1, (e.clientY - rect.top) / rect.height));
      const x = Math.max(0, Math.min(natW - 1, Math.round(relX * natW)));
      const y = Math.max(0, Math.min(natH - 1, Math.round(relY * natH)));

      state.desktopLastClick = {
        x,
        y,
        pctX: Number((relX * 100).toFixed(2)),
        pctY: Number((relY * 100).toFixed(2)),
        ts: Date.now(),
      };
      showDesktopClickIndicator(previewWrap, state.desktopLastClick);

      try {
        const res = await ctx.rpc('desktop.click', {
          box_id: state.selectedBoxId,
          x,
          y,
          button: 'left',
        });
        if (!res || !res.ok) throw new Error(res?.error?.message || 'desktop.click failed');
        showToast(`Clicked (${x}, ${y})`, 'ok', 1600);
        await captureDesktopScreenshot({ silent: true });
      } catch (err) {
        showToast(err?.message || String(err), 'err');
      }
    });
  }

  await loadBoxes();
  await loadTabData();
  if (!destroyed) {
    render();
    syncDesktopAutoRefreshTimer();
    if (ctx.state.params?.action === 'new') {
      openNewBoxModal();
    }
  }

  return () => {
    destroyed = true;
    disconnectPty();
    stopDesktopAutoRefresh();
  };
}
