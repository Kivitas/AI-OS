/**
 * Copyright (c) 2026 kivitas
 * SPDX-License-Identifier: MIT
 *
 * AIOS v5.0 — Brain Knowledge Graph, Split Markdown Editor & Librarian Activity (#brain)
 * Backed by real daemon endpoints:
 *   - GET /v1/brain/recent, GET /v1/brain/search, GET /v1/brain/obsidian
 *   - GET /v1/brain/librarian/activity, POST /v1/brain/librarian/undo
 *   - RPC brain.query, brain.neighbors, brain.read, brain.write, brain.pin, brain.backlinks
 *   - RPC brain.obsidian.connect, brain.obsidian.sync, brain.librarian.activity, brain.librarian.undo
 */

import { esc, fmtTime, shortHash } from '../lib/format.js';
import { badge, emptyState, openModal, closeModal, showToast } from '../lib/components.js';
import { renderChatMarkdown } from '../lib/markdown.js';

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
 * Safely renders markdown with escaped HTML and clickable [[wikilinks]].
 */
function renderSafeMarkdown(md) {
  return renderChatMarkdown(md, { codeActions: false });
}

export async function renderView(container, ctx) {
  let destroyed = false;
  let rafId = null;
  let wikiDebounce = null;
  let wikiSearchSeq = 0;

  const state = {
    nodes: [], // { node_id, title, space, kind, pinned, tags, x, y, vx, vy }
    edges: [], // { src, dst, rel }
    spaces: ['global'],
    spaceFilter: 'all',
    kindFilter: 'all',
    hopFilter: 'all', // 'all' | '1hop' | '2hop'
    tagFilter: '',
    searchQuery: '',
    searchResults: null,
    selectedNodeId: null,
    activeNote: null, // full brain.read payload
    backlinks: [],
    editorMode: 'edit', // 'edit' | 'split' | 'preview'
    saving: false,
    obsidian: null,
    syncingObsidian: false,
    librarianActivity: [],
    librarianUndoneCount: 0,
    librarianError: null,
    librarianBusyId: null,
    // Draft fields for editor
    draft: {
      title: '',
      space: 'global',
      kind: 'note',
      tags: '',
      body: '',
      pinned: false,
    },
    // Wikilink [[ autocomplete state
    wikilink: {
      open: false,
      startIdx: -1,
      endIdx: -1,
      query: '',
      items: [],
      activeIdx: 0,
    },
    // Graph viewport
    cam: { x: 0, y: 0, scale: 1 },
  };

  function upsertNode(raw, idxHint = 0) {
    if (!raw || !raw.node_id) return;
    const nid = String(raw.node_id);
    const sp = String(raw.space || 'global');
    if (!state.spaces.includes(sp)) {
      state.spaces = Array.from(new Set([...state.spaces, sp])).sort();
    }
    const existing = state.nodes.find((n) => n.node_id === nid);
    if (existing) {
      if (raw.title) existing.title = raw.title;
      if (raw.kind) existing.kind = raw.kind;
      if (raw.pinned !== undefined) existing.pinned = Boolean(raw.pinned);
      if (Array.isArray(raw.tags)) existing.tags = raw.tags;
      return existing;
    }
    const angle = ((state.nodes.length + idxHint) / Math.max(1, state.nodes.length + 1)) * Math.PI * 2;
    const radius = 90 + (state.nodes.length % 4) * 38;
    const created = {
      node_id: nid,
      title: raw.title || raw.slug || nid,
      space: sp,
      kind: raw.kind || 'note',
      pinned: Boolean(raw.pinned),
      tags: Array.isArray(raw.tags) ? raw.tags : [],
      x: Math.cos(angle) * radius,
      y: Math.sin(angle) * radius,
      vx: 0,
      vy: 0,
    };
    state.nodes.push(created);
    return created;
  }

  function mergeEdges(edges) {
    if (!Array.isArray(edges) || edges.length === 0) return;
    const nodeIds = new Set(state.nodes.map((n) => n.node_id));
    const existingKeys = new Set(state.edges.map((e) => `${e.src}->${e.dst}:${e.rel || ''}`));
    for (const e of edges) {
      if (!e || !e.src || !e.dst) continue;
      if (!nodeIds.has(e.src) || !nodeIds.has(e.dst)) continue;
      const key = `${e.src}->${e.dst}:${e.rel || ''}`;
      if (!existingKeys.has(key)) {
        existingKeys.add(key);
        state.edges.push({ src: e.src, dst: e.dst, rel: e.rel || 'link' });
      }
    }
  }

  async function ensureNeighborhoodLoaded(nodeId, space, depth = 2) {
    if (!nodeId) return;
    try {
      const args = { node_id: nodeId, depth };
      if (space) args.space = space;
      const res = await ctx.rpc('brain.neighbors', args);
      if (destroyed || !res?.ok || !res.data) return;
      const neighbors = Array.isArray(res.data.neighbors) ? res.data.neighbors : [];
      neighbors.forEach((n, idx) => upsertNode(n, idx));
      mergeEdges(res.data.edges);
    } catch {
      // Non-fatal
    }
  }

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
    state.edges = [];
    const sample = state.nodes.slice(0, 30);
    const neighborResults = await Promise.allSettled(
      sample.map((n) => ctx.rpc('brain.neighbors', { node_id: n.node_id, space: n.space, depth: 1 }))
    );

    for (const r of neighborResults) {
      if (r.status !== 'fulfilled' || !r.value?.ok || !r.value.data) continue;
      mergeEdges(r.value.data.edges);
    }

    if (state.selectedNodeId && state.hopFilter !== 'all') {
      await ensureNeighborhoodLoaded(
        state.selectedNodeId,
        state.activeNote?.space,
        state.hopFilter === '2hop' ? 2 : 1
      );
    }
  }

  async function loadObsidianStatus() {
    try {
      state.obsidian = await ctx.apiGet('/v1/brain/obsidian');
    } catch {
      state.obsidian = null;
    }
  }

  async function loadLibrarianActivity() {
    state.librarianError = null;
    try {
      const res = await fetch('/v1/brain/librarian/activity?limit=15', {
        method: 'GET',
        credentials: 'same-origin',
        headers: { Accept: 'application/json' },
      });
      if (res.status === 401) {
        await ctx.refreshBootstrap().catch(() => {});
        return;
      }
      if (res.ok) {
        const data = await res.json();
        if (destroyed) return;
        state.librarianActivity = Array.isArray(data?.activity)
          ? data.activity
          : Array.isArray(data?.items)
            ? data.items
            : [];
        state.librarianUndoneCount = Number(data?.undone_count ?? 0);
        return;
      }
      if (res.status !== 404 && res.status !== 405) {
        const errBody = await res.json().catch(() => null);
        throw new Error(errBody?.detail || errBody?.error?.message || `HTTP ${res.status}`);
      }
    } catch (err) {
      if (err && !String(err.message || '').includes('404')) {
        state.librarianError = err.message || String(err);
      }
    }

    try {
      const rpcRes = await ctx.rpc('brain.librarian.activity', { limit: 15 });
      if (destroyed) return;
      if (rpcRes && rpcRes.ok && rpcRes.data) {
        state.librarianActivity = Array.isArray(rpcRes.data.activity) ? rpcRes.data.activity : [];
        state.librarianUndoneCount = Number(rpcRes.data.undone_count ?? 0);
        state.librarianError = null;
      } else if (rpcRes && !rpcRes.ok) {
        state.librarianError = rpcRes.error?.message || 'Unable to load Librarian activity';
      }
    } catch (rpcErr) {
      if (!destroyed) {
        state.librarianError = rpcErr?.message || String(rpcErr);
      }
    }
  }

  async function undoLibrarianNote(nodeId, space) {
    if (!nodeId || state.librarianBusyId) return;
    state.librarianBusyId = nodeId;
    render();
    try {
      let undonePayload = null;
      const body = { node_id: nodeId };
      if (space) body.space = space;

      const res = await fetch('/v1/brain/librarian/undo', {
        method: 'POST',
        credentials: 'same-origin',
        headers: {
          'Content-Type': 'application/json',
          Accept: 'application/json',
        },
        body: JSON.stringify(body),
      });
      if (res.status === 401) {
        await ctx.refreshBootstrap().catch(() => {});
        throw new Error('Authentication required (HTTP 401)');
      }
      if (res.ok) {
        undonePayload = await res.json();
      } else if (res.status === 404 || res.status === 405) {
        const rpcRes = await ctx.rpc('brain.librarian.undo', body);
        if (!rpcRes || !rpcRes.ok) {
          throw new Error(rpcRes?.error?.message || 'Undo failed');
        }
        undonePayload = rpcRes.data;
      } else {
        const errBody = await res.json().catch(() => null);
        throw new Error(errBody?.detail || errBody?.error?.message || `HTTP ${res.status}`);
      }

      if (destroyed) return;
      const targetId = undonePayload?.node_id || nodeId;
      showToast(`Undone Librarian note '${undonePayload?.title || targetId}'`, 'ok', 2800);
      if (state.selectedNodeId === targetId) {
        state.selectedNodeId = null;
        state.activeNote = null;
        state.backlinks = [];
        state.draft = {
          title: '',
          space: state.spaceFilter !== 'all' ? state.spaceFilter : 'global',
          kind: state.kindFilter !== 'all' ? state.kindFilter : 'note',
          tags: '',
          body: '',
          pinned: false,
        };
      }
      await Promise.all([loadGraphData(), loadLibrarianActivity()]);
    } catch (err) {
      showToast(`Undo failed: ${err?.message || err}`, 'err');
    } finally {
      state.librarianBusyId = null;
      if (!destroyed) render();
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
      upsertNode(note);
      if (state.hopFilter !== 'all') {
        await ensureNeighborhoodLoaded(
          state.selectedNodeId,
          note.space,
          state.hopFilter === '2hop' ? 2 : 1
        );
      }
      if (!destroyed) render();
    } catch (err) {
      showToast(err?.message || String(err), 'err');
    }
  }

  function startNewNote() {
    state.selectedNodeId = null;
    state.activeNote = null;
    state.backlinks = [];
    if (state.editorMode === 'preview') state.editorMode = 'edit';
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
      await Promise.all([loadGraphData(), loadLibrarianActivity()]);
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

  async function runHybridSearch(q, { renderNow = true } = {}) {
    const query = (q || '').trim();
    state.searchQuery = query;
    if (!query) {
      state.searchResults = null;
      if (renderNow) render();
      return [];
    }
    try {
      const sp = new URLSearchParams({ q: query, limit: '20' });
      if (state.spaceFilter !== 'all') sp.set('space', state.spaceFilter);
      if (state.kindFilter !== 'all') sp.set('kind', state.kindFilter);
      const res = await ctx.apiGet(`/v1/brain/search?${sp.toString()}`);
      const results = Array.isArray(res?.results) ? res.results : [];
      state.searchResults = results;
      if (!destroyed && renderNow) render();
      return results;
    } catch (err) {
      showToast(`Search failed: ${err?.message || err}`, 'err');
      return [];
    }
  }

  function getFilteredGraph() {
    let visibleNodes = state.nodes;
    const normTag = state.tagFilter.trim().toLowerCase();
    if (normTag) {
      visibleNodes = visibleNodes.filter(
        (n) =>
          Array.isArray(n.tags) &&
          n.tags.some((t) => String(t).trim().toLowerCase() === normTag)
      );
    }

    if (state.hopFilter !== 'all' && state.selectedNodeId) {
      const maxDepth = state.hopFilter === '2hop' ? 2 : 1;
      const adj = new Map();
      for (const e of state.edges) {
        if (!adj.has(e.src)) adj.set(e.src, new Set());
        if (!adj.has(e.dst)) adj.set(e.dst, new Set());
        adj.get(e.src).add(e.dst);
        adj.get(e.dst).add(e.src);
      }
      const allowedIds = new Set([state.selectedNodeId]);
      let frontier = [state.selectedNodeId];
      for (let hop = 0; hop < maxDepth; hop++) {
        const next = [];
        for (const cur of frontier) {
          const neighbors = adj.get(cur);
          if (!neighbors) continue;
          for (const nb of neighbors) {
            if (!allowedIds.has(nb)) {
              allowedIds.add(nb);
              next.push(nb);
            }
          }
        }
        frontier = next;
      }
      visibleNodes = visibleNodes.filter((n) => allowedIds.has(n.node_id));
      // Ensure selected node itself remains visible even if filtered by tag earlier
      if (!visibleNodes.some((n) => n.node_id === state.selectedNodeId)) {
        const selNode = state.nodes.find((n) => n.node_id === state.selectedNodeId);
        if (selNode) visibleNodes = [selNode, ...visibleNodes];
      }
    }

    const visibleIds = new Set(visibleNodes.map((n) => n.node_id));
    const visibleEdges = state.edges.filter((e) => visibleIds.has(e.src) && visibleIds.has(e.dst));
    return { nodes: visibleNodes, edges: visibleEdges };
  }

  function closeWikilinkPopover() {
    if (!state.wikilink.open) return;
    state.wikilink.open = false;
    state.wikilink.items = [];
    state.wikilink.activeIdx = 0;
    updateWikilinkPopoverDom();
  }

  function updateWikilinkPopoverDom() {
    const pop = container.querySelector('#brain-wikilink-popover');
    if (!pop) return;
    if (!state.wikilink.open) {
      pop.classList.add('hidden');
      pop.innerHTML = '';
      return;
    }
    pop.classList.remove('hidden');
    if (state.wikilink.items.length === 0) {
      pop.innerHTML = `<div class="wikilink-popover-empty mono">No matching notes</div>`;
      return;
    }
    pop.innerHTML = state.wikilink.items
      .map((item, idx) => {
        const active = idx === state.wikilink.activeIdx;
        return `
          <button
            type="button"
            role="option"
            aria-selected="${active ? 'true' : 'false'}"
            class="wikilink-popover-item${active ? ' active' : ''}"
            data-wiki-idx="${idx}"
          >
            <span class="wikilink-item-title">${esc(item.title || item.node_id)}</span>
            <span class="wikilink-item-meta mono">${esc(item.space || 'global')} · ${esc(item.kind || 'note')}</span>
          </button>
        `;
      })
      .join('');

    pop.querySelectorAll('[data-wiki-idx]').forEach((btn) => {
      btn.addEventListener('mousedown', (e) => {
        e.preventDefault();
        const idx = Number(btn.getAttribute('data-wiki-idx'));
        const item = state.wikilink.items[idx];
        if (item) acceptWikilinkSuggestion(item);
      });
    });
  }

  function wirePreviewWikilinks(scopeEl) {
    if (!scopeEl) return;
    scopeEl.querySelectorAll('[data-wikilink]').forEach((a) => {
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
  }

  function updateSplitPreviewDom() {
    if (state.editorMode !== 'split') return;
    const previewEl = container.querySelector('#brain-md-preview');
    if (previewEl) {
      previewEl.innerHTML = renderSafeMarkdown(state.draft.body);
      wirePreviewWikilinks(previewEl);
    }
  }

  function acceptWikilinkSuggestion(item) {
    const bodyEl = container.querySelector('#brain-note-body');
    if (!bodyEl || !item) return;
    const { startIdx, endIdx } = state.wikilink;
    const val = bodyEl.value;
    const safeStart = Math.max(0, Math.min(startIdx, val.length));
    let safeEnd = Math.max(safeStart, Math.min(endIdx, val.length));
    if (val.slice(safeEnd, safeEnd + 2) === ']]') {
      safeEnd += 2;
    }
    const title = String(item.title || item.node_id || '').trim();
    const insertion = `[[${title}]]`;
    bodyEl.value = val.slice(0, safeStart) + insertion + val.slice(safeEnd);
    const caret = safeStart + insertion.length;
    state.draft.body = bodyEl.value;
    bodyEl.focus();
    bodyEl.setSelectionRange(caret, caret);
    closeWikilinkPopover();
    updateSplitPreviewDom();
  }

  function filterLocalWikilinkNodes(prefix) {
    const q = prefix.trim().toLowerCase();
    return state.nodes
      .filter((n) => {
        if (!q) return true;
        return (
          String(n.title || '').toLowerCase().includes(q) ||
          String(n.node_id || '').toLowerCase().includes(q)
        );
      })
      .slice(0, 10);
  }

  function detectWikilinkTrigger(bodyEl) {
    if (!bodyEl) return;
    const pos = bodyEl.selectionStart ?? bodyEl.value.length;
    const before = bodyEl.value.slice(0, pos);
    const openIdx = before.lastIndexOf('[[');
    if (openIdx < 0) {
      closeWikilinkPopover();
      return;
    }
    const between = before.slice(openIdx + 2);
    if (between.includes(']]') || between.includes('\n')) {
      closeWikilinkPopover();
      return;
    }
    const localHits = filterLocalWikilinkNodes(between);
    state.wikilink.open = true;
    state.wikilink.startIdx = openIdx;
    state.wikilink.endIdx = pos;
    state.wikilink.query = between;
    state.wikilink.items = localHits;
    state.wikilink.activeIdx = 0;
    updateWikilinkPopoverDom();

    if (wikiDebounce) clearTimeout(wikiDebounce);
    const cleanQ = between.trim();
    if (cleanQ.length >= 2 && localHits.length < 6) {
      const seq = ++wikiSearchSeq;
      wikiDebounce = setTimeout(async () => {
        try {
          const res = await ctx.apiGet(`/v1/brain/search?q=${encodeURIComponent(cleanQ)}&limit=8`);
          if (destroyed || seq !== wikiSearchSeq || !state.wikilink.open) return;
          const remote = Array.isArray(res?.results) ? res.results : [];
          const seen = new Set(localHits.map((n) => n.node_id));
          const merged = [...localHits];
          for (const r of remote) {
            if (r?.node_id && !seen.has(r.node_id)) {
              seen.add(r.node_id);
              merged.push(r);
            }
          }
          state.wikilink.items = merged.slice(0, 10);
          state.wikilink.activeIdx = 0;
          updateWikilinkPopoverDom();
        } catch {
          // ignore live search errors while typing
        }
      }, 150);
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
      await Promise.all([loadObsidianStatus(), loadGraphData(), loadLibrarianActivity()]);
    } catch (err) {
      showToast(`Sync failed: ${err?.message || err}`, 'err');
    } finally {
      state.syncingObsidian = false;
      if (!destroyed) render();
    }
  }

  function mountGraphCanvas(graphSubset) {
    if (rafId) {
      cancelAnimationFrame(rafId);
      rafId = null;
    }
    const canvas = container.querySelector('#brain-graph-canvas');
    if (!canvas) return;
    const gctx = canvas.getContext('2d');
    if (!gctx) return;

    const visNodes = graphSubset?.nodes || state.nodes;
    const visEdges = graphSubset?.edges || state.edges;

    let draggingNode = null;
    let panning = false;
    let panStart = { x: 0, y: 0 };
    let pointerDownPos = { x: 0, y: 0 };
    let moved = false;

    const nodeMap = new Map(visNodes.map((n) => [n.node_id, n]));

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
      for (let i = visNodes.length - 1; i >= 0; i--) {
        const n = visNodes[i];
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

    const endPointer = () => {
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
      const nLen = visNodes.length;
      if (nLen === 0) return;

      for (let i = 0; i < nLen; i++) {
        for (let j = i + 1; j < nLen; j++) {
          const a = visNodes[i];
          const b = visNodes[j];
          const dx = b.x - a.x;
          const dy = b.y - a.y;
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

      for (const e of visEdges) {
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

      for (const n of visNodes) {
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

      gctx.strokeStyle = borderColor;
      gctx.lineWidth = 1.2;
      for (const e of visEdges) {
        const a = nodeMap.get(e.src);
        const b = nodeMap.get(e.dst);
        if (!a || !b) continue;
        gctx.beginPath();
        gctx.moveTo(a.x, a.y);
        gctx.lineTo(b.x, b.y);
        gctx.stroke();
      }

      for (const n of visNodes) {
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

  function renderEditorWorkspace() {
    const textareaHtml = `
      <div class="brain-textarea-wrap">
        <div id="brain-wikilink-popover" class="wikilink-popover hidden" role="listbox" aria-label="Wikilink note suggestions"></div>
        <textarea
          id="brain-note-body"
          class="textarea mono brain-md-textarea"
          placeholder="Write Markdown here... Type [[ to autocomplete graph wikilinks."
          aria-label="Note markdown body"
        >${esc(state.draft.body)}</textarea>
      </div>
    `;
    const previewHtml = `<div id="brain-md-preview" class="brain-md-preview">${renderSafeMarkdown(state.draft.body)}</div>`;

    if (state.editorMode === 'preview') {
      return previewHtml;
    }
    if (state.editorMode === 'split') {
      return `
        <div class="brain-editor-split">
          ${textareaHtml}
          ${previewHtml}
        </div>
      `;
    }
    return textareaHtml;
  }

  function renderLibrarianPanel() {
    return `
      <section class="panel brain-librarian-panel">
        <div class="panel-header">
          <div class="panel-title">
            Librarian Activity
            <span class="badge badge-neutral mono">${state.librarianActivity.length}</span>
            ${
              state.librarianUndoneCount > 0
                ? `<span class="badge badge-info mono">${state.librarianUndoneCount} undone</span>`
                : ''
            }
          </div>
          <button type="button" id="brain-librarian-refresh" class="btn btn-ghost btn-xs" title="Refresh Librarian activity">↻</button>
        </div>
        <div class="panel-body">
          ${
            state.librarianError
              ? `<div class="text-muted" style="font-size:11px;">${esc(state.librarianError)}</div>`
              : state.librarianActivity.length === 0
                ? `<div class="text-dim" style="font-size:11px;">No Librarian auto-extracted notes yet. Background passes extract facts &amp; decisions from conversations and runs.</div>`
                : `<div class="librarian-activity-list">
                    ${state.librarianActivity
                      .map((item) => {
                        const nid = item.node_id || '';
                        const sp = item.space || 'global';
                        const isBusy = state.librarianBusyId === nid;
                        return `
                          <div class="librarian-activity-item">
                            <div class="librarian-activity-head">
                              <div class="librarian-activity-title-row">
                                <strong class="librarian-activity-title">${esc(item.title || nid)}</strong>
                                ${badge(item.kind || 'note', item.kind === 'fact' ? 'ok' : item.kind === 'decision' ? 'warn' : 'info')}
                                <span class="badge badge-neutral mono">${esc(sp)}</span>
                                ${
                                  item.conflict_resolved
                                    ? badge(item.conflict_rel || 'conflict resolved', 'warn')
                                    : ''
                                }
                              </div>
                              <div class="librarian-activity-actions">
                                <button
                                  type="button"
                                  class="btn btn-ghost btn-xs"
                                  data-lib-view="${esc(nid)}"
                                  data-lib-space="${esc(sp)}"
                                >
                                  View
                                </button>
                                <button
                                  type="button"
                                  class="btn btn-danger btn-xs"
                                  data-lib-undo="${esc(nid)}"
                                  data-lib-space="${esc(sp)}"
                                  ${isBusy ? 'disabled' : ''}
                                >
                                  ${isBusy ? 'Undoing...' : 'Undo'}
                                </button>
                              </div>
                            </div>
                            <div class="librarian-activity-meta mono text-dim">
                              ${item.provenance_event_id ? `<span title="Provenance event ${esc(item.provenance_event_id)}">evt:${esc(shortHash(item.provenance_event_id, 8, 4))}</span>` : '<span>librarian</span>'}
                              <span>·</span>
                              <span>${esc(fmtTime(item.updated_at || item.created_at))}</span>
                            </div>
                            ${item.snippet ? `<div class="librarian-activity-snippet">${esc(item.snippet.slice(0, 180))}</div>` : ''}
                          </div>
                        `;
                      })
                      .join('')}
                  </div>`
          }
        </div>
      </section>
    `;
  }

  function render() {
    const obs = state.obsidian || {};
    const obsConnected = Boolean(obs.connected);
    const graphSubset = getFilteredGraph();

    const parsedDraftTags = (state.draft.tags || '')
      .split(',')
      .map((t) => t.trim())
      .filter(Boolean);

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

            ${
              state.tagFilter
                ? `<button type="button" id="brain-clear-tag-filter" class="btn btn-xs badge-info mono" title="Clear active tag filter">tag:#${esc(state.tagFilter)} ✕</button>`
                : ''
            }

            <button type="button" id="brain-new-note-btn" class="btn btn-primary btn-sm">+ New Note</button>
            <button type="button" id="brain-refresh-btn" class="btn btn-ghost btn-sm" title="Refresh graph">↻</button>
          </div>
        </div>

        ${searchDropdownHtml}

        <div class="brain-split">
          <div class="brain-left-col">
            <section class="panel brain-graph-panel">
              <div class="panel-header" style="flex-wrap:wrap;gap:8px;">
                <div class="panel-title">Knowledge Graph <span class="mono text-dim" style="font-weight:400;">(${graphSubset.nodes.length} nodes · ${graphSubset.edges.length} edges)</span></div>
                <div style="display:flex;gap:6px;align-items:center;flex-wrap:wrap;">
                  <div class="segmented-control" role="group" aria-label="Graph neighborhood filter">
                    <button type="button" class="btn btn-xs${state.hopFilter === 'all' ? ' btn-primary' : ' btn-ghost'}" data-hop-filter="all">All</button>
                    <button type="button" class="btn btn-xs${state.hopFilter === '1hop' ? ' btn-primary' : ' btn-ghost'}" data-hop-filter="1hop">1-Hop</button>
                    <button type="button" class="btn btn-xs${state.hopFilter === '2hop' ? ' btn-primary' : ' btn-ghost'}" data-hop-filter="2hop">2-Hop</button>
                  </div>
                  <button type="button" id="graph-zoom-in" class="btn btn-ghost btn-xs" title="Zoom in">+</button>
                  <button type="button" id="graph-zoom-out" class="btn btn-ghost btn-xs" title="Zoom out">−</button>
                  <button type="button" id="graph-zoom-reset" class="btn btn-ghost btn-xs" title="Reset view">Reset</button>
                </div>
              </div>
              <div class="brain-graph-stage">
                <canvas id="brain-graph-canvas" class="brain-canvas" aria-label="Brain knowledge graph"></canvas>
                ${
                  graphSubset.nodes.length === 0
                    ? `<div class="brain-graph-empty">
                        ${
                          state.nodes.length === 0
                            ? emptyState('Brain graph is empty', 'Create your first note or connect an Obsidian Vault to populate the graph.')
                            : emptyState('No nodes match current filter', 'Clear the active tag or neighborhood filter to view all notes.')
                        }
                        ${
                          state.nodes.length === 0
                            ? `<button type="button" id="brain-empty-new-btn" class="btn btn-primary btn-sm">+ Create First Note</button>`
                            : ''
                        }
                      </div>`
                    : ''
                }
              </div>
            </section>

            ${renderLibrarianPanel()}

            <section class="panel" style="margin-bottom:0;">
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
            <div class="panel-header" style="flex-wrap:wrap;gap:8px;">
              <div class="panel-title">
                ${state.selectedNodeId ? `Note Editor · <span class="mono text-dim">${esc(state.selectedNodeId)}</span>` : 'New Brain Note'}
              </div>
              <div style="display:flex;gap:6px;align-items:center;flex-wrap:wrap;">
                <div class="segmented-control brain-editor-mode-toggle" role="group" aria-label="Editor view mode">
                  <button type="button" class="btn btn-xs${state.editorMode === 'edit' ? ' btn-primary' : ' btn-ghost'}" data-editor-mode="edit">Edit</button>
                  <button type="button" class="btn btn-xs${state.editorMode === 'split' ? ' btn-primary' : ' btn-ghost'}" data-editor-mode="split">Split</button>
                  <button type="button" class="btn btn-xs${state.editorMode === 'preview' ? ' btn-primary' : ' btn-ghost'}" data-editor-mode="preview">Preview</button>
                </div>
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
                parsedDraftTags.length > 0
                  ? `<div class="brain-tag-chips">
                      ${parsedDraftTags
                        .map((t) => {
                          const isActive = state.tagFilter.toLowerCase() === t.toLowerCase();
                          return `<button type="button" class="brain-tag-chip mono${isActive ? ' active' : ''}" data-filter-tag="${esc(t)}" title="Filter graph by #${esc(t)}">#${esc(t)}</button>`;
                        })
                        .join('')}
                    </div>`
                  : ''
              }
              ${renderEditorWorkspace()}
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

    container.querySelector('#brain-clear-tag-filter')?.addEventListener('click', () => {
      state.tagFilter = '';
      render();
    });

    container.querySelectorAll('[data-filter-tag]').forEach((btn) => {
      btn.addEventListener('click', () => {
        const tag = btn.getAttribute('data-filter-tag') || '';
        state.tagFilter = state.tagFilter.toLowerCase() === tag.toLowerCase() ? '' : tag;
        render();
      });
    });

    container.querySelectorAll('[data-hop-filter]').forEach((btn) => {
      btn.addEventListener('click', async () => {
        const hop = btn.getAttribute('data-hop-filter') || 'all';
        state.hopFilter = hop;
        if (hop !== 'all' && state.selectedNodeId) {
          await ensureNeighborhoodLoaded(
            state.selectedNodeId,
            state.activeNote?.space,
            hop === '2hop' ? 2 : 1
          );
        }
        if (!destroyed) render();
      });
    });

    container.querySelector('#brain-new-note-btn')?.addEventListener('click', startNewNote);
    container.querySelector('#brain-empty-new-btn')?.addEventListener('click', startNewNote);

    container.querySelector('#brain-refresh-btn')?.addEventListener('click', async () => {
      await Promise.all([loadGraphData(), loadObsidianStatus(), loadLibrarianActivity()]);
      showToast('Brain graph refreshed', 'ok', 1800);
      if (!destroyed) render();
    });

    container.querySelector('#brain-librarian-refresh')?.addEventListener('click', async () => {
      await loadLibrarianActivity();
      if (!destroyed) render();
    });

    container.querySelectorAll('[data-lib-view]').forEach((btn) => {
      btn.addEventListener('click', () => {
        const nid = btn.getAttribute('data-lib-view');
        const sp = btn.getAttribute('data-lib-space') || null;
        if (nid) openNote(nid, sp);
      });
    });

    container.querySelectorAll('[data-lib-undo]').forEach((btn) => {
      btn.addEventListener('click', () => {
        const nid = btn.getAttribute('data-lib-undo');
        const sp = btn.getAttribute('data-lib-space') || null;
        if (nid) undoLibrarianNote(nid, sp);
      });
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

    container.querySelectorAll('[data-editor-mode]').forEach((btn) => {
      btn.addEventListener('click', () => {
        state.editorMode = btn.getAttribute('data-editor-mode') || 'edit';
        render();
      });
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

    const bodyEl = container.querySelector('#brain-note-body');
    bodyEl?.addEventListener('input', (e) => {
      state.draft.body = e.target.value;
      updateSplitPreviewDom();
      detectWikilinkTrigger(bodyEl);
    });
    bodyEl?.addEventListener('blur', () => {
      setTimeout(() => {
        if (!destroyed) closeWikilinkPopover();
      }, 150);
    });
    bodyEl?.addEventListener('keydown', (e) => {
      if (!state.wikilink.open || state.wikilink.items.length === 0) return;
      if (e.key === 'ArrowDown') {
        e.preventDefault();
        state.wikilink.activeIdx = (state.wikilink.activeIdx + 1) % state.wikilink.items.length;
        updateWikilinkPopoverDom();
      } else if (e.key === 'ArrowUp') {
        e.preventDefault();
        state.wikilink.activeIdx =
          (state.wikilink.activeIdx - 1 + state.wikilink.items.length) % state.wikilink.items.length;
        updateWikilinkPopoverDom();
      } else if (e.key === 'Enter' || e.key === 'Tab') {
        e.preventDefault();
        const item = state.wikilink.items[state.wikilink.activeIdx];
        if (item) acceptWikilinkSuggestion(item);
      } else if (e.key === 'Escape') {
        e.preventDefault();
        closeWikilinkPopover();
      }
    });

    container.querySelectorAll('[data-open-node]').forEach((btn) => {
      btn.addEventListener('click', () => {
        const nid = btn.getAttribute('data-open-node');
        const sp = btn.getAttribute('data-open-space') || null;
        if (nid) openNote(nid, sp);
      });
    });

    wirePreviewWikilinks(container.querySelector('#brain-md-preview'));

    mountGraphCanvas(graphSubset);
  }

  await Promise.all([loadGraphData(), loadObsidianStatus(), loadLibrarianActivity()]);
  if (!destroyed) {
    const params = ctx.state.params || {};
    if (params.action === 'new') {
      startNewNote();
    } else if (params.node) {
      await openNote(String(params.node).trim(), params.space ? String(params.space).trim() : null);
    } else if (params.search) {
      const q = String(params.search).trim();
      const exactLocal = state.nodes.find(
        (n) => n.node_id === q || String(n.title || '').toLowerCase() === q.toLowerCase()
      );
      if (exactLocal) {
        await openNote(exactLocal.node_id, exactLocal.space);
      } else {
        const hits = await runHybridSearch(q, { renderNow: false });
        const exactHit = hits.find(
          (r) => r.node_id === q || String(r.title || '').toLowerCase() === q.toLowerCase()
        );
        if (exactHit) {
          await openNote(exactHit.node_id, exactHit.space || null);
        } else if (hits.length === 1) {
          await openNote(hits[0].node_id, hits[0].space || null);
        } else {
          render();
        }
      }
    } else if (state.nodes.length > 0 && !state.selectedNodeId) {
      await openNote(state.nodes[0].node_id, state.nodes[0].space);
    } else {
      render();
    }
  }

  return () => {
    destroyed = true;
    if (wikiDebounce) clearTimeout(wikiDebounce);
    if (rafId) {
      cancelAnimationFrame(rafId);
      rafId = null;
    }
  };
}
