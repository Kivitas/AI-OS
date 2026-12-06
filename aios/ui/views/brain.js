/**
 * AIOS v4.0 — Brain Knowledge Graph & Markdown Note Editor (#brain)
 * Backed by real daemon endpoints:
 *   - GET /v1/brain/recent, GET /v1/brain/search, GET /v1/brain/obsidian
 *   - RPC brain.query, brain.neighbors, brain.read, brain.write, brain.pin, brain.backlinks
 *   - RPC brain.obsidian.connect, brain.obsidian.sync
 */

import { esc, fmtTime } from '../lib/format.js';
import { badge, emptyState, openModal, closeModal, showToast } from '../lib/components.js';

const KIND_COLORS = {
  note: '#3b82f6',
  decision: '#f59e0b',
  fact: '#10b981',
  entity: '#8b5cf6',
  event: '#06b6d4',
  procedure: '#ec4899',
  task: '#f97316',
};

const KNOWN_KINDS = ['note', 'decision', 'fact', 'entity', 'event', 'procedure', 'task'];

function colorForKind(kind) {
  return KIND_COLORS[String(kind || 'note').toLowerCase()] || '#3b82f6';
}

/**
 * Safely renders basic markdown with escaped HTML and clickable [[wikilinks]].
 */
function renderSafeMarkdown(md) {
  const escaped = esc(String(md || '').replace(/\u0000/g, ''));
  const lines = escaped.split('\n');
  const out = [];
  let inCode = false;

  for (const line of lines) {
    if (line.startsWith('```')) {
      if (!inCode) {
        inCode = true;
        out.push('<pre class="md-code mono">');
      } else {
        inCode = false;
        out.push('</pre>');
      }
      continue;
    }
    if (inCode) {
      out.push(`${line}\n`);
      continue;
    }

    const wikiLinks = [];
    let html = line.replace(/\[\[([^\]]+)\]\]/g, (_, target) => {
      const idx = wikiLinks.length;
      wikiLinks.push(
        `<a href="#" class="md-wikilink mono" data-wikilink="${target}">[[${target}]]</a>`
      );
      return `\u0000WIKILINK_${idx}\u0000`;
    });

    html = html
      .replace(/`([^`]+)`/g, '<code class="mono">$1</code>')
      .replace(/\*\*([^*]+)\*\*/g, '<strong>$1</strong>')
      .replace(/\*([^*]+)\*/g, '<em>$1</em>')
      .replace(/\u0000WIKILINK_(\d+)\u0000/g, (_, idx) => wikiLinks[Number(idx)] || '');

    if (html.startsWith('### ')) {
      out.push(`<h4>${html.slice(4)}</h4>`);
    } else if (html.startsWith('## ')) {
      out.push(`<h3>${html.slice(3)}</h3>`);
    } else if (html.startsWith('# ')) {
      out.push(`<h2>${html.slice(2)}</h2>`);
    } else if (html.startsWith('- ') || html.startsWith('* ')) {
      out.push(`<div class="md-li">• ${html.slice(2)}</div>`);
    } else if (html.trim() === '') {
      out.push('<div style="height:6px;"></div>');
    } else {
      out.push(`<p>${html}</p>`);
    }
  }
  if (inCode) out.push('</pre>');
  return out.join('\n');
}

export async function renderView(container, ctx) {
  let destroyed = false;
  let rafId = null;

  const state = {
    nodes: [], // { node_id, title, space, kind, pinned, tags, x, y, vx, vy }
    edges: [], // { src, dst, rel }
    spaces: ['global'],
    spaceFilter: 'all',
    kindFilter: 'all',
    searchQuery: '',
    searchResults: null,
    selectedNodeId: null,
    activeNote: null, // full brain.read payload
    backlinks: [],
    previewMode: false,
    saving: false,
    obsidian: null,
    syncingObsidian: false,
    // Draft fields for editor
    draft: {
      title: '',
      space: 'global',
      kind: 'note',
      tags: '',
      body: '',
      pinned: false,
    },
    // Graph viewport
    cam: { x: 0, y: 0, scale: 1 },
  };

  async function loadGraphData() {
    let rawNotes = [];
    try {
      if (state.spaceFilter !== 'all' || state.kindFilter !== 'all') {
        const args = { limit: 120 };
        if (state.spaceFilter !== 'all') args.space = state.spaceFilter;
        if (state.kindFilter !== 'all') args.kind = state.kindFilter;
        const res = await ctx.rpc('brain.query', args);
        if (res && res.ok && res.data) {
          rawNotes = Array.isArray(res.data.notes)
            ? res.data.notes
            : Array.isArray(res.data.results)
              ? res.data.results
              : [];
        }
      } else {
        const res = await ctx.apiGet('/v1/brain/recent?limit=120');
        rawNotes = Array.isArray(res?.notes) ? res.notes : [];
      }
    } catch (err) {
      showToast(`Failed to load Brain notes: ${err?.message || err}`, 'err');
      rawNotes = [];
    }

    // Preserve existing positions for smooth layout updates
    const prevPos = new Map(state.nodes.map((n) => [n.node_id, { x: n.x, y: n.y }]));
    const spaceSet = new Set(['global']);

    state.nodes = rawNotes.map((n, idx) => {
      const nid = n.node_id || n.id || `node_${idx}`;
      const sp = n.space || 'global';
      spaceSet.add(sp);
      const prev = prevPos.get(nid);
      const angle = (idx / Math.max(1, rawNotes.length)) * Math.PI * 2;
      const radius = 90 + (idx % 4) * 38;
      return {
        node_id: nid,
        title: n.title || n.slug || nid,
        space: sp,
        kind: n.kind || 'note',
        pinned: Boolean(n.pinned),
        tags: Array.isArray(n.tags) ? n.tags : [],
        x: prev ? prev.x : Math.cos(angle) * radius,
        y: prev ? prev.y : Math.sin(angle) * radius,
        vx: 0,
        vy: 0,
      };
    });
    state.spaces = Array.from(spaceSet).sort();

    // Fetch real edges via brain.neighbors for up to 30 nodes (batched)
    const nodeIds = new Set(state.nodes.map((n) => n.node_id));
    const edgeMap = new Map();
    const sample = state.nodes.slice(0, 30);
    const neighborResults = await Promise.allSettled(
      sample.map((n) => ctx.rpc('brain.neighbors', { node_id: n.node_id, space: n.space, depth: 1 }))
    );

    for (const r of neighborResults) {
      if (r.status !== 'fulfilled' || !r.value?.ok || !r.value.data) continue;
      const edges = Array.isArray(r.value.data.edges) ? r.value.data.edges : [];
      for (const e of edges) {
        if (!e || !e.src || !e.dst) continue;
        if (!nodeIds.has(e.src) || !nodeIds.has(e.dst)) continue;
        const key = `${e.src}->${e.dst}:${e.rel || ''}`;
        if (!edgeMap.has(key)) {
          edgeMap.set(key, { src: e.src, dst: e.dst, rel: e.rel || 'link' });
        }
      }
    }
    state.edges = Array.from(edgeMap.values());
  }

  async function loadObsidianStatus() {
    try {
      state.obsidian = await ctx.apiGet('/v1/brain/obsidian');
    } catch {
      state.obsidian = null;
    }
  }

  async function openNote(nodeId, space = null) {
    if (!nodeId) return;
    try {
      const readArgs = { node_id: nodeId };
      if (space) readArgs.space = space;
      const [readRes, backRes] = await Promise.all([
        ctx.rpc('brain.read', readArgs),
        ctx.rpc('brain.backlinks', readArgs),
      ]);
      if (!readRes || !readRes.ok || !readRes.data) {
        throw new Error(readRes?.error?.message || `Note '${nodeId}' not found`);
      }
      const note = readRes.data;
      state.selectedNodeId = note.node_id || nodeId;
      state.activeNote = note;
      state.backlinks = backRes?.ok && Array.isArray(backRes.data?.backlinks) ? backRes.data.backlinks : [];
      state.draft = {
        title: note.title || '',
        space: note.space || 'global',
        kind: note.kind || 'note',
        tags: Array.isArray(note.tags) ? note.tags.join(', ') : '',
        body: note.body || '',
        pinned: Boolean(note.pinned),
      };
      if (!destroyed) render();
    } catch (err) {
      showToast(err?.message || String(err), 'err');
    }
  }

  function startNewNote() {
    state.selectedNodeId = null;
    state.activeNote = null;
    state.backlinks = [];
    state.previewMode = false;
    state.draft = {
      title: '',
      space: state.spaceFilter !== 'all' ? state.spaceFilter : 'global',
      kind: state.kindFilter !== 'all' ? state.kindFilter : 'note',
      tags: '',
      body: '',
      pinned: false,
    };
    render();
    setTimeout(() => container.querySelector('#brain-note-title')?.focus(), 20);
  }

  async function saveNote() {
    const title = (state.draft.title || '').trim();
    if (!title) {
      showToast('Note title is required', 'warn');
      return;
    }
    state.saving = true;
    render();
    try {
      const tags = (state.draft.tags || '')
        .split(',')
        .map((t) => t.trim())
        .filter(Boolean);
      const args = {
        title,
        body: state.draft.body || '',
        space: (state.draft.space || 'global').trim() || 'global',
        kind: state.draft.kind || 'note',
        tags,
        pinned: Boolean(state.draft.pinned),
      };
      if (state.activeNote?.slug) {
        args.slug = state.activeNote.slug;
      }
      const res = await ctx.rpc('brain.write', args);
      if (!res || !res.ok || !res.data) {
        throw new Error(res?.error?.message || 'Failed to save note');
      }
      showToast(`Saved '${title}'`, 'ok');
      const savedId = res.data.node_id || res.data.id;
      await loadGraphData();
      if (savedId) {
        await openNote(savedId, args.space);
      } else if (!destroyed) {
        render();
      }
    } catch (err) {
      showToast(`Save failed: ${err?.message || err}`, 'err');
    } finally {
      state.saving = false;
      if (!destroyed) render();
    }
  }

  async function togglePin() {
    if (!state.selectedNodeId) return;
    const nextPinned = !state.draft.pinned;
    try {
      const res = await ctx.rpc('brain.pin', {
        node_id: state.selectedNodeId,
        pinned: nextPinned,
        space: state.draft.space || 'global',
      });
      if (!res || !res.ok) {
        throw new Error(res?.error?.message || 'Failed to update pin');
      }
      state.draft.pinned = nextPinned;
      if (state.activeNote) state.activeNote.pinned = nextPinned;
      const node = state.nodes.find((n) => n.node_id === state.selectedNodeId);
      if (node) node.pinned = nextPinned;
      showToast(nextPinned ? 'Note pinned' : 'Note unpinned', 'ok', 2000);
      if (!destroyed) render();
    } catch (err) {
      showToast(err?.message || String(err), 'err');
    }
  }

  async function runHybridSearch(q) {
    const query = (q || '').trim();
    state.searchQuery = query;
    if (!query) {
      state.searchResults = null;
      render();
      return;
    }
    try {
      const sp = new URLSearchParams({ q: query, limit: '20' });
      if (state.spaceFilter !== 'all') sp.set('space', state.spaceFilter);
      if (state.kindFilter !== 'all') sp.set('kind', state.kindFilter);
      const res = await ctx.apiGet(`/v1/brain/search?${sp.toString()}`);
      state.searchResults = Array.isArray(res?.results) ? res.results : [];
      if (!destroyed) render();
    } catch (err) {
      showToast(`Search failed: ${err?.message || err}`, 'err');
    }
  }

  function openObsidianModal() {
    const obs = state.obsidian || {};
    const mcpCmdValue = Array.isArray(obs.mcp_command) ? obs.mcp_command.join(' ') : obs.mcp_command || '';
    const bodyHtml = `
      <form id="obs-connect-form" class="wizard-form">
        <div class="form-field">
          <label for="obs-mode">Mode</label>
          <select id="obs-mode" class="select mono">
            <option value="mirror"${obs.mode !== 'primary' ? ' selected' : ''}>mirror (Sync with AIOS Brain)</option>
            <option value="primary"${obs.mode === 'primary' ? ' selected' : ''}>primary (Obsidian Vault Primary)</option>
          </select>
        </div>
        <div class="form-field">
          <label for="obs-vault-path">Vault Path</label>
          <input id="obs-vault-path" class="input mono" value="${esc(obs.vault_path || '')}" placeholder="/home/user/ObsidianVault" />
        </div>
        <div class="form-field">
          <label for="obs-mcp-transport">MCP Transport (optional)</label>
          <select id="obs-mcp-transport" class="select mono">
            <option value="">-- auto / none --</option>
            <option value="stdio"${obs.mcp_transport === 'stdio' ? ' selected' : ''}>stdio</option>
            <option value="http"${obs.mcp_transport === 'http' ? ' selected' : ''}>http</option>
          </select>
        </div>
        <div class="form-field">
          <label for="obs-mcp-url">MCP URL (if HTTP)</label>
          <input id="obs-mcp-url" class="input mono" value="${esc(obs.mcp_url || '')}" placeholder="http://127.0.0.1:27123" />
        </div>
        <div class="form-field">
          <label for="obs-mcp-cmd">MCP Command (if stdio)</label>
          <input id="obs-mcp-cmd" class="input mono" value="${esc(mcpCmdValue)}" placeholder="npx -y @obsidian/mcp-server" />
        </div>
        <div class="form-field">
          <label for="obs-api-key">API Key (optional)</label>
          <input id="obs-api-key" type="password" class="input mono" placeholder="${obs.api_key_configured ? 'Already configured (leave blank to keep)' : 'Optional REST/MCP API key'}" />
        </div>
        <div id="obs-connect-err" class="run-error-box hidden"></div>
        <div style="display:flex;justify-content:flex-end;gap:8px;margin-top:6px;">
          <button type="button" id="obs-cancel-btn" class="btn btn-ghost">Cancel</button>
          <button type="submit" id="obs-save-btn" class="btn btn-primary">Connect Obsidian</button>
        </div>
      </form>
    `;

    openModal({
      title: 'Connect Obsidian Vault / MCP',
      bodyHtml,
      onMount(bodyEl) {
        bodyEl.querySelector('#obs-cancel-btn')?.addEventListener('click', () => closeModal());
        bodyEl.querySelector('#obs-connect-form')?.addEventListener('submit', async (e) => {
          e.preventDefault();
          const errEl = bodyEl.querySelector('#obs-connect-err');
          const saveBtn = bodyEl.querySelector('#obs-save-btn');
          errEl.classList.add('hidden');
          saveBtn.disabled = true;
          saveBtn.textContent = 'Connecting...';
          try {
            const modeVal = bodyEl.querySelector('#obs-mode').value;
            const args = { mode: modeVal === 'primary' ? 'primary' : 'mirror' };
            const vp = bodyEl.querySelector('#obs-vault-path').value.trim();
            const tr = bodyEl.querySelector('#obs-mcp-transport').value.trim();
            const url = bodyEl.querySelector('#obs-mcp-url').value.trim();
            const cmd = bodyEl.querySelector('#obs-mcp-cmd').value.trim();
            const cmdParts = cmd ? cmd.split(/\s+/).filter(Boolean) : [];
            const key = bodyEl.querySelector('#obs-api-key').value.trim();
            if (vp) args.vault_path = vp;
            if (tr) args.mcp_transport = tr;
            if (url) args.mcp_url = url;
            if (cmdParts.length > 0) args.mcp_command = cmdParts;
            if (key) args.api_key = key;

            const res = await ctx.rpc('brain.obsidian.connect', args);
            if (!res || !res.ok) {
              throw new Error(res?.error?.message || 'Obsidian connect failed');
            }
            closeModal();
            showToast('Obsidian Vault / MCP connected', 'ok');
            await loadObsidianStatus();
            if (!destroyed) render();
          } catch (err) {
            errEl.textContent = err?.message || String(err);
            errEl.classList.remove('hidden');
            saveBtn.disabled = false;
            saveBtn.textContent = 'Connect Obsidian';
          }
        });
      },
    });
  }

  async function syncObsidianNow() {
    state.syncingObsidian = true;
    render();
    try {
      const res = await ctx.rpc('brain.obsidian.sync', { direction: 'bidirectional' });
      if (!res || !res.ok) {
        throw new Error(res?.error?.message || 'Obsidian sync failed');
      }
      showToast('Obsidian sync completed', 'ok');
      await Promise.all([loadObsidianStatus(), loadGraphData()]);
    } catch (err) {
      showToast(`Sync failed: ${err?.message || err}`, 'err');
    } finally {
      state.syncingObsidian = false;
      if (!destroyed) render();
    }
  }

  function mountGraphCanvas() {
    if (rafId) {
      cancelAnimationFrame(rafId);
      rafId = null;
    }
    const canvas = container.querySelector('#brain-graph-canvas');
    if (!canvas) return;
    const gctx = canvas.getContext('2d');
    if (!gctx) return;

    let draggingNode = null;
    let panning = false;
    let panStart = { x: 0, y: 0 };
    let pointerDownPos = { x: 0, y: 0 };
    let moved = false;

    const nodeMap = new Map(state.nodes.map((n) => [n.node_id, n]));

    function resize() {
      const rect = canvas.getBoundingClientRect();
      const dpr = window.devicePixelRatio || 1;
      canvas.width = Math.max(1, Math.floor(rect.width * dpr));
      canvas.height = Math.max(1, Math.floor(rect.height * dpr));
      gctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    }
    resize();

    function screenToWorld(sx, sy) {
      const rect = canvas.getBoundingClientRect();
      const cx = rect.width / 2;
      const cy = rect.height / 2;
      return {
        x: (sx - cx - state.cam.x) / state.cam.scale,
        y: (sy - cy - state.cam.y) / state.cam.scale,
      };
    }

    function hitTest(wx, wy) {
      for (let i = state.nodes.length - 1; i >= 0; i--) {
        const n = state.nodes[i];
        const r = n.pinned ? 11 : 8;
        const dx = wx - n.x;
        const dy = wy - n.y;
        if (dx * dx + dy * dy <= (r + 5) * (r + 5)) return n;
      }
      return null;
    }

    canvas.onmousedown = (e) => {
      const rect = canvas.getBoundingClientRect();
      const sx = e.clientX - rect.left;
      const sy = e.clientY - rect.top;
      pointerDownPos = { x: sx, y: sy };
      moved = false;
      const w = screenToWorld(sx, sy);
      const hit = hitTest(w.x, w.y);
      if (hit) {
        draggingNode = hit;
      } else {
        panning = true;
        panStart = { x: sx - state.cam.x, y: sy - state.cam.y };
      }
    };

    canvas.onmousemove = (e) => {
      const rect = canvas.getBoundingClientRect();
      const sx = e.clientX - rect.left;
      const sy = e.clientY - rect.top;
      if (Math.hypot(sx - pointerDownPos.x, sy - pointerDownPos.y) > 4) moved = true;

      if (draggingNode) {
        const w = screenToWorld(sx, sy);
        draggingNode.x = w.x;
        draggingNode.y = w.y;
        draggingNode.vx = 0;
        draggingNode.vy = 0;
      } else if (panning) {
        state.cam.x = sx - panStart.x;
        state.cam.y = sy - panStart.y;
      } else {
        const w = screenToWorld(sx, sy);
        canvas.style.cursor = hitTest(w.x, w.y) ? 'pointer' : 'grab';
      }
    };

    const endPointer = (e) => {
      if (draggingNode && !moved) {
        const clicked = draggingNode;
        draggingNode = null;
        openNote(clicked.node_id, clicked.space);
        return;
      }
      draggingNode = null;
      panning = false;
    };
    canvas.onmouseup = endPointer;
    canvas.onmouseleave = () => {
      draggingNode = null;
      panning = false;
    };

    canvas.onwheel = (e) => {
      e.preventDefault();
      const factor = e.deltaY < 0 ? 1.12 : 0.89;
      state.cam.scale = Math.max(0.3, Math.min(3.0, state.cam.scale * factor));
    };

    function stepPhysics() {
      const nodes = state.nodes;
      const nLen = nodes.length;
      if (nLen === 0) return;

      // Repulsion
      for (let i = 0; i < nLen; i++) {
        for (let j = i + 1; j < nLen; j++) {
          const a = nodes[i];
          const b = nodes[j];
          let dx = b.x - a.x;
          let dy = b.y - a.y;
          const distSq = dx * dx + dy * dy + 16;
          const dist = Math.sqrt(distSq);
          const force = 1400 / distSq;
          const fx = (dx / dist) * force;
          const fy = (dy / dist) * force;
          a.vx -= fx;
          a.vy -= fy;
          b.vx += fx;
          b.vy += fy;
        }
      }

      // Spring attraction along edges
      for (const e of state.edges) {
        const a = nodeMap.get(e.src);
        const b = nodeMap.get(e.dst);
        if (!a || !b) continue;
        const dx = b.x - a.x;
        const dy = b.y - a.y;
        const dist = Math.sqrt(dx * dx + dy * dy) || 1;
        const diff = dist - 85;
        const k = 0.018 * diff;
        const fx = (dx / dist) * k;
        const fy = (dy / dist) * k;
        a.vx += fx;
        a.vy += fy;
        b.vx -= fx;
        b.vy -= fy;
      }

      // Center gravity + damping
      for (const n of nodes) {
        if (n === draggingNode) continue;
        n.vx += -n.x * 0.004;
        n.vy += -n.y * 0.004;
        n.vx *= 0.84;
        n.vy *= 0.84;
        n.x += n.vx;
        n.y += n.vy;
      }
    }

    function draw() {
      if (destroyed) return;
      const rect = canvas.getBoundingClientRect();
      const w = rect.width;
      const h = rect.height;
      const styles = getComputedStyle(document.documentElement);
      const inkColor = styles.getPropertyValue('--ink').trim() || '#e6edf3';
      const mutedColor = styles.getPropertyValue('--ink-muted').trim() || '#8b949e';
      const borderColor = styles.getPropertyValue('--border-strong').trim() || '#323b49';
      const accentColor = styles.getPropertyValue('--accent').trim() || '#3b82f6';

      stepPhysics();

      gctx.clearRect(0, 0, w, h);
      gctx.save();
      gctx.translate(w / 2 + state.cam.x, h / 2 + state.cam.y);
      gctx.scale(state.cam.scale, state.cam.scale);

      // Draw edges
      gctx.strokeStyle = borderColor;
      gctx.lineWidth = 1.2;
      for (const e of state.edges) {
        const a = nodeMap.get(e.src);
        const b = nodeMap.get(e.dst);
        if (!a || !b) continue;
        gctx.beginPath();
        gctx.moveTo(a.x, a.y);
        gctx.lineTo(b.x, b.y);
        gctx.stroke();
      }

      // Draw nodes
      for (const n of state.nodes) {
        const isSel = n.node_id === state.selectedNodeId;
        const r = n.pinned ? 10 : 7.5;
        gctx.beginPath();
        gctx.arc(n.x, n.y, r, 0, Math.PI * 2);
        gctx.fillStyle = colorForKind(n.kind);
        gctx.fill();

        if (isSel || n.pinned) {
          gctx.lineWidth = isSel ? 2.5 : 1.5;
          gctx.strokeStyle = isSel ? accentColor : inkColor;
          gctx.stroke();
        }

        // Label
        gctx.font = '11px ui-monospace, SFMono-Regular, Menlo, monospace';
        gctx.fillStyle = isSel ? inkColor : mutedColor;
        gctx.textAlign = 'center';
        const label = n.title.length > 22 ? `${n.title.slice(0, 20)}…` : n.title;
        gctx.fillText(label, n.x, n.y + r + 13);
      }

      gctx.restore();
      rafId = requestAnimationFrame(draw);
    }

    rafId = requestAnimationFrame(draw);
  }

  function render() {
    const obs = state.obsidian || {};
    const obsConnected = Boolean(obs.connected);

    const searchDropdownHtml =
      state.searchResults !== null
        ? `
      <div class="brain-search-results">
        <div class="brain-search-results-head">
          <span class="mono">Search results for "${esc(state.searchQuery)}" (${state.searchResults.length})</span>
          <button type="button" id="brain-clear-search" class="btn btn-ghost btn-xs">✕ Clear</button>
        </div>
        ${
          state.searchResults.length === 0
            ? `<div class="text-muted" style="padding:10px;font-size:12px;">No matching notes found.</div>`
            : state.searchResults
                .map(
                  (r) => `
              <button type="button" class="brain-search-hit" data-open-node="${esc(r.node_id)}" data-open-space="${esc(r.space || 'global')}">
                <div class="brain-search-hit-top">
                  <strong>${esc(r.title || r.node_id)}</strong>
                  <span class="mono text-dim" style="font-size:10px;">${esc(r.space || 'global')} · score ${Number(r.score || 0).toFixed(3)}</span>
                </div>
                ${r.snippet ? `<div class="brain-search-hit-snippet">${esc(r.snippet.slice(0, 140))}</div>` : ''}
              </button>
            `
                )
                .join('')
        }
      </div>
    `
        : '';

    const backlinksHtml =
      state.selectedNodeId
        ? `
      <div class="brain-backlinks">
        <div class="brain-backlinks-title">Backlinks (${state.backlinks.length})</div>
        ${
          state.backlinks.length === 0
            ? `<div class="text-dim" style="font-size:11px;">No incoming links yet. Reference this note with <code class="mono">[[${esc(state.draft.title || state.selectedNodeId)}]]</code>.</div>`
            : `<div class="chip-grid">
                ${state.backlinks
                  .map((b) => {
                    const bid = b.src || b.node_id || b.id || '';
                    const bspace = b.src_space || b.space || '';
                    const label = b.src_title || b.title || b.src || b.node_id || bid;
                    return `<button type="button" class="skill-chip mono" data-open-node="${esc(bid)}" data-open-space="${esc(bspace)}">← ${esc(label)}</button>`;
                  })
                  .join('')}
              </div>`
        }
      </div>
    `
        : '';

    container.innerHTML = `
      <div class="brain-shell">
        <div class="brain-toolbar">
          <form id="brain-search-form" class="brain-search-form">
            <input
              type="search"
              id="brain-search-input"
              class="input mono"
              value="${esc(state.searchQuery)}"
              placeholder="Hybrid search Brain (BM25 + vector + graph)..."
              aria-label="Search Brain notes"
            />
            <button type="submit" class="btn btn-sm">Search</button>
          </form>

          <div class="brain-filters">
            <select id="brain-space-filter" class="select select-sm mono" aria-label="Filter by space">
              <option value="all"${state.spaceFilter === 'all' ? ' selected' : ''}>Space: All</option>
              ${state.spaces
                .map((sp) => `<option value="${esc(sp)}"${state.spaceFilter === sp ? ' selected' : ''}>${esc(sp)}</option>`)
                .join('')}
            </select>

            <select id="brain-kind-filter" class="select select-sm mono" aria-label="Filter by kind">
              <option value="all"${state.kindFilter === 'all' ? ' selected' : ''}>Kind: All</option>
              ${KNOWN_KINDS.map(
                (k) => `<option value="${esc(k)}"${state.kindFilter === k ? ' selected' : ''}>${esc(k)}</option>`
              ).join('')}
            </select>

            <button type="button" id="brain-new-note-btn" class="btn btn-primary btn-sm">+ New Note</button>
            <button type="button" id="brain-refresh-btn" class="btn btn-ghost btn-sm" title="Refresh graph">↻</button>
          </div>
        </div>

        ${searchDropdownHtml}

        <div class="brain-split">
          <div class="brain-left-col">
            <section class="panel brain-graph-panel">
              <div class="panel-header">
                <div class="panel-title">Knowledge Graph <span class="mono text-dim" style="font-weight:400;">(${state.nodes.length} nodes · ${state.edges.length} edges)</span></div>
                <div style="display:flex;gap:4px;">
                  <button type="button" id="graph-zoom-in" class="btn btn-ghost btn-xs" title="Zoom in">+</button>
                  <button type="button" id="graph-zoom-out" class="btn btn-ghost btn-xs" title="Zoom out">−</button>
                  <button type="button" id="graph-zoom-reset" class="btn btn-ghost btn-xs" title="Reset view">Reset</button>
                </div>
              </div>
              <div class="brain-graph-stage">
                <canvas id="brain-graph-canvas" class="brain-canvas" aria-label="Brain knowledge graph"></canvas>
                ${
                  state.nodes.length === 0
                    ? `<div class="brain-graph-empty">
                        ${emptyState('Brain graph is empty', 'Create your first note or connect an Obsidian Vault to populate the graph.')}
                        <button type="button" id="brain-empty-new-btn" class="btn btn-primary btn-sm">+ Create First Note</button>
                      </div>`
                    : ''
                }
              </div>
            </section>

            <section class="panel">
              <div class="panel-header">
                <div class="panel-title">Obsidian Vault / MCP</div>
                ${badge(obsConnected ? 'CONNECTED' : 'NOT CONNECTED', obsConnected ? 'ok' : 'neutral')}
              </div>
              <div class="panel-body">
                <div class="kv-grid" style="margin-bottom:12px;">
                  <div class="kv-key">Mode</div>
                  <div class="kv-val mono">${esc(obs.mode || 'none')}</div>
                  <div class="kv-key">Vault Path</div>
                  <div class="kv-val mono">${esc(obs.vault_path || obs.active_vault_root || '-')}</div>
                  <div class="kv-key">MCP Server</div>
                  <div class="kv-val mono">${esc(obs.mcp_url || (Array.isArray(obs.mcp_command) ? obs.mcp_command.join(' ') : obs.mcp_command) || obs.mcp_server_id || '-')}</div>
                  <div class="kv-key">Last Sync</div>
                  <div class="kv-val mono">${obs.last_sync_at ? esc(fmtTime(obs.last_sync_at)) : 'Never'}</div>
                </div>
                <div style="display:flex;gap:8px;flex-wrap:wrap;">
                  <button type="button" id="obs-connect-btn" class="btn btn-sm">
                    ${obsConnected ? 'Configure Obsidian Vault / MCP' : 'Connect Obsidian Vault / MCP'}
                  </button>
                  <button type="button" id="obs-sync-btn" class="btn btn-primary btn-sm" ${!obsConnected || state.syncingObsidian ? 'disabled' : ''}>
                    ${state.syncingObsidian ? 'Syncing...' : '↻ Sync Now'}
                  </button>
                </div>
              </div>
            </section>
          </div>

          <section class="panel brain-editor-panel">
            <div class="panel-header">
              <div class="panel-title">
                ${state.selectedNodeId ? `Note Editor · <span class="mono text-dim">${esc(state.selectedNodeId)}</span>` : 'New Brain Note'}
              </div>
              <div style="display:flex;gap:6px;align-items:center;">
                <button type="button" id="brain-preview-toggle" class="btn btn-ghost btn-xs">
                  ${state.previewMode ? 'Edit' : 'Preview'}
                </button>
                ${
                  state.selectedNodeId
                    ? `<button type="button" id="brain-pin-btn" class="btn btn-xs${state.draft.pinned ? ' btn-primary' : ''}">
                        ${state.draft.pinned ? '📌 Pinned' : 'Pin'}
                      </button>`
                    : ''
                }
                <button type="button" id="brain-save-btn" class="btn btn-primary btn-xs" ${state.saving ? 'disabled' : ''}>
                  ${state.saving ? 'Saving...' : 'Save Note'}
                </button>
              </div>
            </div>
            <div class="panel-body brain-editor-body">
              <div class="brain-editor-meta-row">
                <input
                  id="brain-note-title"
                  class="input"
                  value="${esc(state.draft.title)}"
                  placeholder="Note title..."
                  aria-label="Note title"
                />
                <input
                  id="brain-note-space"
                  class="input mono"
                  style="width:120px;"
                  value="${esc(state.draft.space)}"
                  placeholder="space"
                  aria-label="Note space"
                />
                <select id="brain-note-kind" class="select mono" style="width:120px;" aria-label="Note kind">
                  ${KNOWN_KINDS.map(
                    (k) => `<option value="${esc(k)}"${state.draft.kind === k ? ' selected' : ''}>${esc(k)}</option>`
                  ).join('')}
                </select>
              </div>
              <input
                id="brain-note-tags"
                class="input mono"
                value="${esc(state.draft.tags)}"
                placeholder="Tags (comma-separated, e.g. architecture, decision)"
                aria-label="Note tags"
              />
              ${
                state.previewMode
                  ? `<div id="brain-md-preview" class="brain-md-preview">${renderSafeMarkdown(state.draft.body)}</div>`
                  : `<textarea
                      id="brain-note-body"
                      class="textarea mono brain-md-textarea"
                      placeholder="Write Markdown here... Use [[Note Title]] to create graph wikilinks."
                      aria-label="Note markdown body"
                    >${esc(state.draft.body)}</textarea>`
              }
              ${backlinksHtml}
            </div>
          </section>
        </div>
      </div>
    `;

    // Wire events
    container.querySelector('#brain-search-form')?.addEventListener('submit', (e) => {
      e.preventDefault();
      const val = container.querySelector('#brain-search-input')?.value || '';
      runHybridSearch(val);
    });

    container.querySelector('#brain-clear-search')?.addEventListener('click', () => {
      state.searchQuery = '';
      state.searchResults = null;
      render();
    });

    container.querySelector('#brain-space-filter')?.addEventListener('change', async (e) => {
      state.spaceFilter = e.target.value;
      await loadGraphData();
      if (!destroyed) render();
    });

    container.querySelector('#brain-kind-filter')?.addEventListener('change', async (e) => {
      state.kindFilter = e.target.value;
      await loadGraphData();
      if (!destroyed) render();
    });

    container.querySelector('#brain-new-note-btn')?.addEventListener('click', startNewNote);
    container.querySelector('#brain-empty-new-btn')?.addEventListener('click', startNewNote);

    container.querySelector('#brain-refresh-btn')?.addEventListener('click', async () => {
      await Promise.all([loadGraphData(), loadObsidianStatus()]);
      showToast('Brain graph refreshed', 'ok', 1800);
      if (!destroyed) render();
    });

    container.querySelector('#graph-zoom-in')?.addEventListener('click', () => {
      state.cam.scale = Math.min(3.0, state.cam.scale * 1.2);
    });
    container.querySelector('#graph-zoom-out')?.addEventListener('click', () => {
      state.cam.scale = Math.max(0.3, state.cam.scale * 0.82);
    });
    container.querySelector('#graph-zoom-reset')?.addEventListener('click', () => {
      state.cam = { x: 0, y: 0, scale: 1 };
    });

    container.querySelector('#obs-connect-btn')?.addEventListener('click', openObsidianModal);
    container.querySelector('#obs-sync-btn')?.addEventListener('click', syncObsidianNow);

    container.querySelector('#brain-preview-toggle')?.addEventListener('click', () => {
      state.previewMode = !state.previewMode;
      render();
    });
    container.querySelector('#brain-pin-btn')?.addEventListener('click', togglePin);
    container.querySelector('#brain-save-btn')?.addEventListener('click', saveNote);

    container.querySelector('#brain-note-title')?.addEventListener('input', (e) => {
      state.draft.title = e.target.value;
    });
    container.querySelector('#brain-note-space')?.addEventListener('input', (e) => {
      state.draft.space = e.target.value;
    });
    container.querySelector('#brain-note-kind')?.addEventListener('change', (e) => {
      state.draft.kind = e.target.value;
    });
    container.querySelector('#brain-note-tags')?.addEventListener('input', (e) => {
      state.draft.tags = e.target.value;
    });
    container.querySelector('#brain-note-body')?.addEventListener('input', (e) => {
      state.draft.body = e.target.value;
    });

    container.querySelectorAll('[data-open-node]').forEach((btn) => {
      btn.addEventListener('click', () => {
        const nid = btn.getAttribute('data-open-node');
        const sp = btn.getAttribute('data-open-space') || null;
        if (nid) openNote(nid, sp);
      });
    });

    container.querySelectorAll('[data-wikilink]').forEach((a) => {
      a.addEventListener('click', (e) => {
        e.preventDefault();
        const target = a.getAttribute('data-wikilink');
        if (!target) return;
        const match = state.nodes.find(
          (n) => n.node_id === target || n.title.toLowerCase() === target.toLowerCase()
        );
        if (match) {
          openNote(match.node_id, match.space);
        } else {
          runHybridSearch(target);
        }
      });
    });

    mountGraphCanvas();
  }

  await Promise.all([loadGraphData(), loadObsidianStatus()]);
  if (!destroyed) {
    if (ctx.state.params?.action === 'new') {
      startNewNote();
    } else if (state.nodes.length > 0 && !state.selectedNodeId) {
      await openNote(state.nodes[0].node_id, state.nodes[0].space);
    } else {
      render();
    }
  }

  return () => {
    destroyed = true;
    if (rafId) {
      cancelAnimationFrame(rafId);
      rafId = null;
    }
  };
}
