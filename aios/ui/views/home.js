/**
 * Copyright (c) 2026 kivitas
 * SPDX-License-Identifier: MIT
 *
 * AIOS v5.0 — Chat-First Daily Driver Home View (#home)
 * Backed by real daemon endpoints:
 *   - GET/POST /v1/chat/threads, GET/PATCH/DELETE /v1/chat/threads/{id}
 *   - POST /v1/chat/threads/{id}/messages
 *   - POST /v1/chat/context-preview
 *   - GET /v1/brain/search, GET /v1/brain/recent
 *   - POST /v1/boxes/{id}/files/upload
 *   - GET /v1/providers, GET /v1/models, GET /v1/boxes, GET /v1/runs
 *   - GET /v1/approvals/inbox + POST /v1/approvals/decide
 *   - POST /v1/chat/completions (SSE) & RPC runtime.chat / runtime.run / runtime.runs.show / box.exec / brain.write
 */

import { esc, fmtTime, shortHash } from '../lib/format.js';
import { badge, showToast } from '../lib/components.js';
import { openOnboardingWizard } from '../lib/palette.js';
import { renderChatMarkdown } from '../lib/markdown.js';

async function safeCopyText(text) {
  if (navigator.clipboard && typeof navigator.clipboard.writeText === 'function') {
    try {
      await navigator.clipboard.writeText(text);
      return true;
    } catch {
      // Fallback to execCommand below without spamming console.error in restricted contexts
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

const ACTIVE_THREAD_KEY = 'aios.activeThreadId';
const DEFAULT_TIER_KEY = 'aios.ui.defaultTier';
const VALID_ROUTING_TIERS = new Set([
  'tier:auto',
  'tier:planner',
  'tier:coder',
  'tier:fast',
  'tier:vision',
]);
const MAX_ATTACHMENT_BYTES = 2 * 1024 * 1024; // 2 MiB
const MAX_TEXT_PREVIEW_CHARS = 4000;

function getInitialModelOrTier() {
  try {
    const raw = localStorage.getItem(DEFAULT_TIER_KEY);
    if (!raw) return 'tier:auto';
    const trimmed = String(raw).trim();
    const normalized = trimmed.startsWith('tier:') ? trimmed : `tier:${trimmed}`;
    if (VALID_ROUTING_TIERS.has(normalized)) {
      return normalized;
    }
  } catch {
    // ignore storage failures
  }
  return 'tier:auto';
}

function normalizeList(res, key) {
  if (!res) return [];
  if (Array.isArray(res)) return res;
  if (Array.isArray(res[key])) return res[key];
  if (res.data && Array.isArray(res.data[key])) return res.data[key];
  if (Array.isArray(res.data)) return res.data;
  return [];
}

function sourceTone(source) {
  const s = String(source || '').toLowerCase();
  if (s === 'boundary') return 'warn';
  if (s === 'wallet') return 'err';
  if (s === 'task') return 'info';
  return 'neutral';
}

function fmtBytes(bytes) {
  const n = Number(bytes) || 0;
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KiB`;
  return `${(n / (1024 * 1024)).toFixed(2)} MiB`;
}

function deriveThreadTitle(text) {
  const clean = String(text || '').replace(/\s+/g, ' ').trim();
  if (!clean) return 'New chat';
  return clean.length > 56 ? `${clean.slice(0, 53)}...` : clean;
}

function deriveNoteTitle(text, precedingUserText) {
  const md = String(text || '');
  const headingMatch = md.match(/^\s{0,3}#{1,3}\s+(.+)$/m);
  if (headingMatch && headingMatch[1]) {
    const h = headingMatch[1].replace(/[*`#]/g, '').trim();
    if (h) return h.slice(0, 80);
  }
  if (precedingUserText && String(precedingUserText).trim()) {
    const u = String(precedingUserText).replace(/\s+/g, ' ').trim();
    return `Note: ${u.length > 64 ? `${u.slice(0, 61)}...` : u}`;
  }
  const firstLine = md.split('\n').map((l) => l.trim()).find(Boolean) || 'Saved Chat Note';
  return firstLine.length > 72 ? `${firstLine.slice(0, 69)}...` : firstLine;
}

function sanitizeFilename(name) {
  const base = String(name || 'attachment').split(/[/\\]/).pop() || 'attachment';
  const cleaned = base.replace(/[^a-zA-Z0-9._-]/g, '_').replace(/^\.+/, '');
  return cleaned || 'attachment.bin';
}

function isLikelyTextFile(file) {
  const type = String(file?.type || '').toLowerCase();
  if (type.startsWith('text/')) return true;
  if (type === 'application/json' || type === 'application/javascript' || type === 'application/xml') return true;
  const name = String(file?.name || '').toLowerCase();
  return /\.(txt|md|markdown|json|jsonl|yaml|yml|toml|ini|cfg|conf|py|js|mjs|ts|tsx|jsx|css|html|xml|csv|tsv|sh|bash|zsh|sql|rs|go|java|c|cpp|h|hpp|log|env|gitignore)$/.test(
    name
  );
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

function mergeRecalledNotes(...lists) {
  const out = [];
  const seen = new Set();
  for (const list of lists) {
    if (!Array.isArray(list)) continue;
    for (const n of list) {
      if (!n || typeof n !== 'object') continue;
      const nodeId = String(n.node_id || n.id || '').trim();
      const title = String(n.title || nodeId || '').trim();
      const space = String(n.space || 'global').trim() || 'global';
      const key = nodeId || `${space}:${title.toLowerCase()}`;
      if (!key || seen.has(key)) continue;
      seen.add(key);
      out.push({
        node_id: nodeId,
        title: title || nodeId,
        space,
        kind: String(n.kind || 'note'),
        snippet: n.snippet ? String(n.snippet) : undefined,
        score: n.score !== undefined ? Number(n.score) : undefined,
      });
    }
  }
  return out;
}

function getSavedThreadId() {
  try {
    return sessionStorage.getItem(ACTIVE_THREAD_KEY) || localStorage.getItem(ACTIVE_THREAD_KEY) || null;
  } catch {
    return null;
  }
}

function saveActiveThreadId(threadId) {
  try {
    if (threadId) {
      sessionStorage.setItem(ACTIVE_THREAD_KEY, String(threadId));
      localStorage.setItem(ACTIVE_THREAD_KEY, String(threadId));
    } else {
      sessionStorage.removeItem(ACTIVE_THREAD_KEY);
      localStorage.removeItem(ACTIVE_THREAD_KEY);
    }
  } catch {
    // ignore storage failures
  }
}

function renderToolCallCard(step, idx) {
  const toolName = step.tool_name || step.tool || step.name || step.command || `Step ${step.step_index ?? idx + 1}`;
  const kind = step.kind || step.type || 'tool';
  const status = step.ok === false || step.error ? 'err' : 'ok';
  const argsJson =
    step.tool_args !== undefined
      ? JSON.stringify(step.tool_args, null, 2)
      : step.args !== undefined
        ? JSON.stringify(step.args, null, 2)
        : '';
  const resultRaw =
    step.tool_result !== undefined
      ? step.tool_result
      : step.result !== undefined
        ? step.result
        : step.output !== undefined
          ? step.output
          : step.content !== undefined
            ? step.content
            : '';
  const resultStr = typeof resultRaw === 'string' ? resultRaw : JSON.stringify(resultRaw, null, 2);

  return `
    <details class="tool-call-card">
      <summary class="tool-call-summary">
        <span class="tool-call-left">
          ${badge(kind, status === 'err' ? 'err' : 'info')}
          <span class="mono tool-call-name">${esc(toolName)}</span>
        </span>
        <span class="tool-call-meta mono">
          ${step.duration_ms !== undefined ? `${Number(step.duration_ms).toFixed(0)}ms` : ''}
        </span>
      </summary>
      <div class="tool-call-body">
        ${argsJson ? `<div class="tool-call-section"><div class="tool-call-label">Arguments</div><pre class="tool-call-pre mono">${esc(argsJson)}</pre></div>` : ''}
        ${resultStr ? `<div class="tool-call-section"><div class="tool-call-label">Output</div><pre class="tool-call-pre mono">${esc(resultStr.slice(0, 4000))}</pre></div>` : ''}
      </div>
    </details>
  `;
}

export async function renderView(container, ctx) {
  let destroyed = false;
  let streamAbort = null;
  let mentionDebounce = null;
  let mentionFetchSeq = 0;

  const viewState = {
    agents: [],
    providers: [],
    models: [],
    boxes: [],
    inbox: [],
    recentRuns: [],
    threads: [],
    activeThreadId: null,
    activeThreadTitle: null,
    activeThreadAgentId: null,
    renamingThreadId: null,
    threadsCollapsed: false,
    activeRunId: null,
    mode: 'chat', // 'chat' | 'run'
    useTools: false,
    selectedAgent: ctx.state.agentId || 'root',
    selectedModelOrTier: getInitialModelOrTier(),
    sending: false,
    composerDraft: '',
    turns: [], // { role: 'user'|'assistant'|'error', text, streaming?, timestamp, meta, toolCalls, recalledNotes, attachments, savedToBrain? }
    pendingAttachments: [], // { name, size, box_id?, path?, uploaded, preview_text?, type? }
    attachedNotes: [], // { node_id, title, space, kind, snippet? }
    mention: {
      open: false,
      startIdx: -1,
      endIdx: -1,
      query: '',
      items: [],
      activeIdx: 0,
      loading: false,
    },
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
        // refreshBootstrap handles opening auth modal via app.js apiGet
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

  function getFirstRunningBox() {
    return viewState.boxes.find((b) => String(b.status || '').toLowerCase() === 'running') || null;
  }

  function getSelectedModelSpec() {
    const sel = viewState.selectedModelOrTier || 'tier:auto';
    return sel.startsWith('model:') ? sel.slice(6) : null;
  }

  async function loadAllData() {
    const [agentsRes, providersRes, modelsRes, boxesRes, inboxRes, runsRes] = await Promise.allSettled([
      ctx.rpc('agent.list', {}),
      ctx.apiGet('/v1/providers'),
      ctx.apiGet('/v1/models'),
      ctx.apiGet('/v1/boxes'),
      ctx.apiGet('/v1/approvals/inbox'),
      ctx.apiGet('/v1/runs?limit=8'),
    ]);

    if (destroyed) return;

    if (agentsRes.status === 'fulfilled') {
      viewState.agents = normalizeList(agentsRes.value, 'agents');
    } else if (ctx.state.bootstrap?.agents) {
      viewState.agents = normalizeList(ctx.state.bootstrap.agents, 'agents').concat(
        normalizeList(ctx.state.bootstrap.agents, 'list')
      );
    }
    if (viewState.agents.length === 0) {
      viewState.agents = [{ agent_id: ctx.state.agentId || 'root', name: ctx.state.agentId || 'root' }];
    }

    if (providersRes.status === 'fulfilled') {
      viewState.providers = normalizeList(providersRes.value, 'providers');
    }
    if (modelsRes.status === 'fulfilled') {
      viewState.models = normalizeList(modelsRes.value, 'models');
    }
    if (boxesRes.status === 'fulfilled') {
      viewState.boxes = normalizeList(boxesRes.value, 'boxes');
    }
    if (inboxRes.status === 'fulfilled') {
      viewState.inbox = normalizeList(inboxRes.value, 'items');
      if (typeof ctx.updateApprovalsBadge === 'function') {
        ctx.updateApprovalsBadge(viewState.inbox.length);
      }
    }
    if (runsRes.status === 'fulfilled') {
      viewState.recentRuns = normalizeList(runsRes.value, 'runs');
    }
  }

  async function refreshThreadsList() {
    try {
      const res = await ctx.apiGet('/v1/chat/threads?limit=50');
      if (destroyed) return;
      viewState.threads = Array.isArray(res?.threads) ? res.threads : [];
      if (viewState.activeThreadId) {
        const cur = viewState.threads.find((t) => t.thread_id === viewState.activeThreadId);
        if (cur) viewState.activeThreadTitle = cur.title;
      }
    } catch {
      // Non-fatal if thread store is temporarily unavailable or unauthorized
    }
  }

  function mapThreadMessageToTurn(msg) {
    return {
      message_id: msg.message_id,
      role: msg.role === 'user' || msg.role === 'error' ? msg.role : 'assistant',
      text: String(msg.content || ''),
      streaming: false,
      timestamp: msg.created_at,
      meta: {
        agent: viewState.selectedAgent,
        model: msg.model || undefined,
        tier: msg.tier || undefined,
        cost_usd: msg.cost_usd !== null && msg.cost_usd !== undefined ? msg.cost_usd : undefined,
        run_id: msg.run_id || undefined,
      },
      toolCalls: Array.isArray(msg.tool_calls) ? msg.tool_calls : [],
      recalledNotes: Array.isArray(msg.recalled_notes) ? msg.recalled_notes : [],
      attachments: Array.isArray(msg.attachments) ? msg.attachments : [],
    };
  }

  async function openThread(threadId, { silent = false } = {}) {
    if (!threadId) return false;
    try {
      const res = await ctx.apiGet(`/v1/chat/threads/${encodeURIComponent(threadId)}`);
      if (destroyed) return false;
      const thread = res?.thread || res;
      if (!thread || !thread.thread_id) return false;

      const prevThreadAgent = viewState.activeThreadAgentId;
      const threadAgent = thread.agent_id ? String(thread.agent_id) : null;

      viewState.activeThreadId = thread.thread_id;
      viewState.activeThreadTitle = thread.title || 'Chat';
      viewState.activeThreadAgentId = threadAgent;
      viewState.renamingThreadId = null;
      saveActiveThreadId(thread.thread_id);

      const msgs = Array.isArray(thread.messages) ? thread.messages : [];
      viewState.turns = msgs.map(mapThreadMessageToTurn);

      const differentAgent =
        (threadAgent && viewState.selectedAgent && threadAgent !== viewState.selectedAgent) ||
        (prevThreadAgent && threadAgent && prevThreadAgent !== threadAgent);
      if (differentAgent) {
        viewState.activeRunId = null;
      } else {
        let latestRunId = null;
        for (let i = msgs.length - 1; i >= 0; i--) {
          if (msgs[i]?.run_id) {
            latestRunId = msgs[i].run_id;
            break;
          }
        }
        viewState.activeRunId = latestRunId;
      }
      return true;
    } catch (err) {
      if (!silent) {
        showToast(`Failed to open thread: ${err?.message || err}`, 'err');
      }
      return false;
    }
  }

  async function createNewThread({ title = 'New chat', clearTurns = true } = {}) {
    try {
      const box = getFirstRunningBox();
      const payload = {
        title,
        agent_id: viewState.selectedAgent,
        model_spec: getSelectedModelSpec(),
        box_id: box ? box.box_id : null,
      };
      const res = await ctx.apiPost('/v1/chat/threads', payload);
      if (destroyed) return null;
      const thread = res?.thread || res;
      if (thread?.thread_id) {
        viewState.activeThreadId = thread.thread_id;
        viewState.activeThreadTitle = thread.title || title;
        viewState.activeThreadAgentId = thread.agent_id ? String(thread.agent_id) : viewState.selectedAgent;
        viewState.renamingThreadId = null;
        viewState.activeRunId = null;
        saveActiveThreadId(thread.thread_id);
        if (clearTurns) {
          viewState.turns = [];
        }
        await refreshThreadsList();
        return thread;
      }
    } catch (err) {
      viewState.activeRunId = null;
      if (clearTurns) {
        viewState.activeThreadId = null;
        viewState.activeThreadTitle = null;
        viewState.activeThreadAgentId = null;
        viewState.turns = [];
        saveActiveThreadId(null);
      }
      showToast(`Thread creation failed: ${err?.message || err}`, 'warn');
    }
    return null;
  }

  async function renameThread(threadId, newTitle) {
    const clean = String(newTitle || '').trim();
    if (!threadId || !clean) {
      viewState.renamingThreadId = null;
      render();
      return;
    }
    try {
      const res = await apiRequest('PATCH', `/v1/chat/threads/${encodeURIComponent(threadId)}`, {
        title: clean.slice(0, 256),
      });
      if (destroyed) return;
      const updated = res?.thread || res;
      viewState.renamingThreadId = null;
      if (viewState.activeThreadId === threadId && updated?.title) {
        viewState.activeThreadTitle = updated.title;
      }
      await refreshThreadsList();
      showToast('Thread renamed', 'ok', 2000);
      if (!destroyed) render();
    } catch (err) {
      showToast(`Rename failed: ${err?.message || err}`, 'err');
    }
  }

  async function deleteThread(threadId) {
    if (!threadId) return;
    try {
      await apiRequest('DELETE', `/v1/chat/threads/${encodeURIComponent(threadId)}`);
      if (destroyed) return;
      viewState.threads = viewState.threads.filter((t) => t.thread_id !== threadId);
      if (viewState.activeThreadId === threadId) {
        viewState.activeThreadId = null;
        viewState.activeThreadTitle = null;
        viewState.activeThreadAgentId = null;
        viewState.activeRunId = null;
        viewState.turns = [];
        saveActiveThreadId(null);
        if (viewState.threads.length > 0) {
          await openThread(viewState.threads[0].thread_id, { silent: true });
        }
      }
      showToast('Thread deleted', 'info', 2000);
      if (!destroyed) render();
    } catch (err) {
      showToast(`Delete failed: ${err?.message || err}`, 'err');
    }
  }

  async function persistThreadMessage(threadId, turn) {
    if (!threadId || !turn) return;
    const content = String(turn.text || '').slice(0, 200000);
    const payload = {
      role: turn.role === 'user' || turn.role === 'error' ? turn.role : 'assistant',
      content,
    };
    if (turn.meta?.model) payload.model = String(turn.meta.model);
    if (turn.meta?.tier) payload.tier = String(turn.meta.tier);
    if (
      turn.meta?.cost_usd !== undefined &&
      turn.meta?.cost_usd !== null &&
      Number.isFinite(Number(turn.meta.cost_usd)) &&
      Number(turn.meta.cost_usd) >= 0
    ) {
      payload.cost_usd = Number(turn.meta.cost_usd);
    }
    if (turn.meta?.run_id) payload.run_id = String(turn.meta.run_id);
    if (Array.isArray(turn.toolCalls) && turn.toolCalls.length > 0) {
      payload.tool_calls = turn.toolCalls;
    }
    if (Array.isArray(turn.recalledNotes) && turn.recalledNotes.length > 0) {
      payload.recalled_notes = turn.recalledNotes;
    }
    if (Array.isArray(turn.attachments) && turn.attachments.length > 0) {
      payload.attachments = turn.attachments;
    }
    try {
      await ctx.apiPost(`/v1/chat/threads/${encodeURIComponent(threadId)}/messages`, payload);
    } catch {
      // Non-fatal if persistence fails on transient error
    }
  }

  async function loadInitialThread() {
    await refreshThreadsList();
    if (destroyed) return;
    const paramThreadId = ctx.state.params?.thread ? String(ctx.state.params.thread).trim() : null;
    const savedId = getSavedThreadId();
    const candidates = [];
    if (paramThreadId) candidates.push(paramThreadId);
    if (savedId && savedId !== paramThreadId) candidates.push(savedId);
    if (viewState.threads.length > 0) {
      const mostRecent = viewState.threads[0].thread_id;
      if (mostRecent && !candidates.includes(mostRecent)) candidates.push(mostRecent);
    }
    for (const tid of candidates) {
      const ok = await openThread(tid, { silent: true });
      if (ok) return;
    }
    if (savedId) saveActiveThreadId(null);
  }

  async function refreshInbox() {
    try {
      const res = await ctx.apiGet('/v1/approvals/inbox');
      viewState.inbox = normalizeList(res, 'items');
      if (typeof ctx.updateApprovalsBadge === 'function') {
        ctx.updateApprovalsBadge(viewState.inbox.length);
      }
    } catch {
      // Keep current inbox on transient failure
    }
  }

  async function decideApproval(itemId, decision) {
    try {
      await ctx.apiPost('/v1/approvals/decide', {
        item_id: itemId,
        decision,
        reason: decision === 'approve' ? 'Approved from Home banner' : 'Rejected from Home banner',
      });
      showToast(`Approval ${decision}d (${shortHash(itemId, 8, 4)})`, decision === 'approve' ? 'ok' : 'warn');
      await refreshInbox();
      if (!destroyed) render();
    } catch (err) {
      showToast(`Decision failed: ${err?.message || err}`, 'err');
    }
  }

  async function loadRunHistory(runId) {
    try {
      const res = await ctx.rpc('runtime.runs.show', { run_id: runId, include_steps: true });
      if (!res || !res.ok || !res.data) {
        throw new Error(res?.error?.message || 'Unable to load run');
      }
      const run = res.data.run || res.data;
      const steps = Array.isArray(res.data.steps) ? res.data.steps : Array.isArray(run.steps) ? run.steps : [];

      viewState.activeThreadId = null;
      viewState.activeThreadTitle = null;
      viewState.activeThreadAgentId = null;
      viewState.activeRunId = run.run_id || runId;
      viewState.turns = [];
      if (run.goal || run.message) {
        viewState.turns.push({
          role: 'user',
          text: run.goal || run.message,
          timestamp: run.created_at,
          meta: { agent: run.agent_id },
        });
      }
      const toolCalls = steps.filter((s) => s.tool_name || s.tool || s.kind === 'tool_call' || s.kind === 'tool');
      const answer = run.final_answer || run.answer || run.response || run.output || '';
      const recalledNotes = Array.isArray(run.recalled_notes) ? run.recalled_notes : [];
      if (answer || toolCalls.length > 0 || run.error) {
        viewState.turns.push({
          role: run.error && !answer ? 'error' : 'assistant',
          text: answer || run.error || `Run status: ${run.status || 'completed'}`,
          timestamp: run.updated_at || run.completed_at,
          meta: {
            run_id: viewState.activeRunId,
            model: run.model || run.model_spec,
            status: run.status,
            cost_usd: run.cost_usd,
          },
          toolCalls,
          recalledNotes,
        });
      }
      render();
    } catch (err) {
      showToast(`Failed to load run: ${err?.message || err}`, 'err');
    }
  }

  async function fetchContextPreviewNotes(query) {
    const clean = String(query || '').trim();
    if (!clean) return [];
    try {
      const res = await ctx.apiPost('/v1/chat/context-preview', { query: clean, limit: 5 });
      return Array.isArray(res?.notes) ? res.notes : [];
    } catch {
      return [];
    }
  }

  async function handleFilesSelected(fileList) {
    const files = Array.from(fileList || []);
    if (files.length === 0) return;

    let runningBox = getFirstRunningBox();
    if (!runningBox) {
      try {
        const res = await ctx.apiGet('/v1/boxes');
        viewState.boxes = normalizeList(res, 'boxes');
        runningBox = getFirstRunningBox();
      } catch {
        // ignore
      }
    }

    for (const file of files) {
      if (file.size > MAX_ATTACHMENT_BYTES) {
        showToast(`'${file.name}' exceeds 2 MiB attachment limit`, 'warn');
        continue;
      }

      const safeName = sanitizeFilename(file.name);
      const isText = isLikelyTextFile(file);
      let previewText = '';

      if (isText) {
        try {
          const fullText = await file.text();
          previewText = fullText.slice(0, MAX_TEXT_PREVIEW_CHARS);
        } catch {
          previewText = '';
        }
      }

      if (runningBox) {
        try {
          const buf = await file.arrayBuffer();
          const b64 = arrayBufferToBase64(buf);
          const targetPath = `uploads/${safeName}`;
          const upRes = await ctx.apiPost(
            `/v1/boxes/${encodeURIComponent(runningBox.box_id)}/files/upload`,
            { path: targetPath, content_base64: b64 }
          );
          if (destroyed) return;
          viewState.pendingAttachments.push({
            name: file.name,
            size: file.size,
            box_id: runningBox.box_id,
            path: upRes?.path || targetPath,
            uploaded: true,
            preview_text: previewText || undefined,
          });
          showToast(`Uploaded '${file.name}' to ${runningBox.box_id}:${upRes?.path || targetPath}`, 'ok', 2500);
          continue;
        } catch (err) {
          showToast(`Box upload failed for '${file.name}', attaching locally: ${err?.message || err}`, 'warn');
        }
      }

      viewState.pendingAttachments.push({
        name: file.name,
        size: file.size,
        type: file.type || (isText ? 'text/plain' : 'application/octet-stream'),
        uploaded: false,
        preview_text: previewText || undefined,
      });
      showToast(
        isText
          ? `Attached text preview for '${file.name}'`
          : `Attached '${file.name}' metadata (start a Box to upload full binary files)`,
        'info',
        2500
      );
    }

    if (!destroyed) renderComposerChipsOnly();
  }

  function renderComposerChipsOnly() {
    const chipsEl = container.querySelector('#home-composer-chips');
    if (!chipsEl) {
      render();
      return;
    }
    const itemsHtml = [
      ...viewState.attachedNotes.map(
        (n, i) => `
          <span class="composer-chip composer-chip-note mono">
            <span>🧠 @${esc(n.title || n.node_id)}</span>
            <button type="button" class="composer-chip-remove" data-remove-note="${i}" aria-label="Remove note reference">×</button>
          </span>
        `
      ),
      ...viewState.pendingAttachments.map(
        (att, i) => `
          <span class="composer-chip composer-chip-file mono">
            <span>📎 ${esc(att.name)} (${esc(fmtBytes(att.size))})${att.uploaded ? ` → ${esc(att.path)}` : ''}</span>
            <button type="button" class="composer-chip-remove" data-remove-attachment="${i}" aria-label="Remove attachment">×</button>
          </span>
        `
      ),
    ].join('');

    chipsEl.innerHTML = itemsHtml;
    chipsEl.classList.toggle('hidden', !itemsHtml);

    chipsEl.querySelectorAll('[data-remove-note]').forEach((btn) => {
      btn.addEventListener('click', () => {
        const idx = Number(btn.getAttribute('data-remove-note'));
        if (!Number.isNaN(idx)) {
          viewState.attachedNotes.splice(idx, 1);
          renderComposerChipsOnly();
        }
      });
    });
    chipsEl.querySelectorAll('[data-remove-attachment]').forEach((btn) => {
      btn.addEventListener('click', () => {
        const idx = Number(btn.getAttribute('data-remove-attachment'));
        if (!Number.isNaN(idx)) {
          viewState.pendingAttachments.splice(idx, 1);
          renderComposerChipsOnly();
        }
      });
    });
  }

  function closeMentionPopover() {
    if (!viewState.mention.open) return;
    viewState.mention.open = false;
    viewState.mention.items = [];
    viewState.mention.activeIdx = 0;
    updateMentionPopoverDom();
  }

  function updateMentionPopoverDom() {
    const pop = container.querySelector('#home-mention-popover');
    if (!pop) return;
    if (!viewState.mention.open) {
      pop.classList.add('hidden');
      pop.innerHTML = '';
      return;
    }
    pop.classList.remove('hidden');
    if (viewState.mention.loading && viewState.mention.items.length === 0) {
      pop.innerHTML = `<div class="mention-popover-empty mono">Searching Brain notes...</div>`;
      return;
    }
    if (viewState.mention.items.length === 0) {
      pop.innerHTML = `<div class="mention-popover-empty mono">No matching Brain notes</div>`;
      return;
    }
    pop.innerHTML = viewState.mention.items
      .map((item, idx) => {
        const isActive = idx === viewState.mention.activeIdx;
        return `
          <button
            type="button"
            role="option"
            aria-selected="${isActive ? 'true' : 'false'}"
            class="mention-popover-item${isActive ? ' active' : ''}"
            data-mention-idx="${idx}"
          >
            <span class="mention-item-title">${esc(item.title || item.node_id)}</span>
            <span class="mention-item-meta mono">${esc(item.space || 'global')} · ${esc(item.kind || 'note')}</span>
          </button>
        `;
      })
      .join('');

    pop.querySelectorAll('[data-mention-idx]').forEach((btn) => {
      btn.addEventListener('mousedown', (e) => {
        e.preventDefault();
        const idx = Number(btn.getAttribute('data-mention-idx'));
        const item = viewState.mention.items[idx];
        if (item) acceptMentionSuggestion(item);
      });
    });
  }

  function acceptMentionSuggestion(item) {
    const inputEl = container.querySelector('#home-composer-input');
    if (!inputEl || !item) return;
    const { startIdx, endIdx } = viewState.mention;
    const val = inputEl.value;
    const safeStart = Math.max(0, Math.min(startIdx, val.length));
    const safeEnd = Math.max(safeStart, Math.min(endIdx, val.length));
    const title = String(item.title || item.node_id || 'Note').trim();
    const insertion = `@[${title}] `;
    inputEl.value = val.slice(0, safeStart) + insertion + val.slice(safeEnd);
    const caretPos = safeStart + insertion.length;
    viewState.composerDraft = inputEl.value;
    inputEl.focus();
    inputEl.setSelectionRange(caretPos, caretPos);

    if (!viewState.attachedNotes.some((n) => n.node_id === item.node_id)) {
      viewState.attachedNotes.push({
        node_id: item.node_id,
        title,
        space: item.space || 'global',
        kind: item.kind || 'note',
        snippet: item.snippet || '',
      });
      renderComposerChipsOnly();
    }
    closeMentionPopover();
  }

  async function queryMentionSuggestions(query) {
    const seq = ++mentionFetchSeq;
    viewState.mention.loading = true;
    updateMentionPopoverDom();
    try {
      let items = [];
      if (query.trim().length > 0) {
        const res = await ctx.apiGet(`/v1/brain/search?q=${encodeURIComponent(query.trim())}&limit=8`);
        items = Array.isArray(res?.results) ? res.results : [];
      } else {
        const res = await ctx.apiGet('/v1/brain/recent?limit=8');
        items = Array.isArray(res?.notes) ? res.notes : [];
      }
      if (destroyed || seq !== mentionFetchSeq) return;
      viewState.mention.items = items.slice(0, 8);
      viewState.mention.activeIdx = 0;
    } catch {
      if (destroyed || seq !== mentionFetchSeq) return;
      viewState.mention.items = [];
    } finally {
      if (!destroyed && seq === mentionFetchSeq) {
        viewState.mention.loading = false;
        updateMentionPopoverDom();
      }
    }
  }

  function detectMentionTrigger(inputEl) {
    if (!inputEl) return;
    const pos = inputEl.selectionStart ?? inputEl.value.length;
    const before = inputEl.value.slice(0, pos);
    const match = before.match(/(?:^|\s)@([^\s@\[]*)$/);
    if (!match) {
      closeMentionPopover();
      return;
    }
    const query = match[1] || '';
    const atOffset = before.lastIndexOf('@');
    viewState.mention.open = true;
    viewState.mention.startIdx = atOffset;
    viewState.mention.endIdx = pos;
    viewState.mention.query = query;
    updateMentionPopoverDom();

    if (mentionDebounce) clearTimeout(mentionDebounce);
    mentionDebounce = setTimeout(() => {
      if (!destroyed && viewState.mention.open) {
        queryMentionSuggestions(viewState.mention.query);
      }
    }, 140);
  }

  async function handleRunInBox(codeText, lang, triggerBtn) {
    const code = String(codeText || '');
    if (!code.trim()) return;

    let runningBox = getFirstRunningBox();
    if (!runningBox) {
      try {
        const res = await ctx.apiGet('/v1/boxes');
        viewState.boxes = normalizeList(res, 'boxes');
        runningBox = getFirstRunningBox();
      } catch {
        // ignore
      }
    }
    if (!runningBox) {
      showToast('No running Box available — opening Box workbench', 'warn', 3000);
      ctx.navigate('box');
      return;
    }

    const normLang = String(lang || '').trim().toLowerCase();
    const argv =
      normLang === 'python' || normLang === 'py' || normLang === 'python3'
        ? ['python3', '-c', code]
        : normLang === 'node' || normLang === 'js' || normLang === 'javascript'
          ? ['node', '-e', code]
          : ['sh', '-c', code];

    const origLabel = triggerBtn.textContent;
    triggerBtn.disabled = true;
    triggerBtn.textContent = 'Running...';

    const wrapper =
      triggerBtn.closest('.code-block, .md-code-block, .chat-code-block') ||
      triggerBtn.parentElement?.parentElement ||
      triggerBtn.parentElement;

    let resultBox = wrapper?.querySelector('.code-exec-result');
    if (!resultBox && wrapper) {
      resultBox = document.createElement('div');
      resultBox.className = 'code-exec-result mono';
      wrapper.appendChild(resultBox);
    }

    try {
      const res = await ctx.rpc(
        'box.exec',
        { box_id: runningBox.box_id, argv, timeout_s: 30 },
        { agentId: viewState.selectedAgent }
      );
      if (destroyed) return;
      if (!res || !res.ok) {
        const errMsg = res?.error?.message || 'box.exec failed';
        showToast(`Box exec failed: ${errMsg}`, 'err');
        if (resultBox) {
          resultBox.innerHTML = `<div class="code-exec-head err">Box ${esc(runningBox.box_id)} · error</div><pre class="code-exec-pre">${esc(errMsg)}</pre>`;
        }
      } else {
        const d = res.data || {};
        const rc = d.exit_code ?? d.returncode ?? 0;
        const combined = [d.stdout, d.stderr].filter(Boolean).join('\n').trim() || '(no output)';
        showToast(`Ran in ${runningBox.name || runningBox.box_id} (exit ${rc})`, rc === 0 ? 'ok' : 'warn', 2800);
        if (resultBox) {
          resultBox.innerHTML = `<div class="code-exec-head ${rc === 0 ? 'ok' : 'err'}">Box ${esc(runningBox.box_id)} · exit ${esc(rc)}</div><pre class="code-exec-pre">${esc(combined.slice(0, 6000))}</pre>`;
        }
      }
    } catch (err) {
      showToast(`Box exec failed: ${err?.message || err}`, 'err');
    } finally {
      if (!destroyed) {
        triggerBtn.disabled = false;
        triggerBtn.textContent = origLabel;
      }
    }
  }

  async function saveTurnToBrain(turnIdx, btnEl) {
    const turn = viewState.turns[turnIdx];
    if (!turn || !turn.text) return;
    let precedingUserText = '';
    for (let i = turnIdx - 1; i >= 0; i--) {
      if (viewState.turns[i]?.role === 'user') {
        precedingUserText = viewState.turns[i].text;
        break;
      }
    }
    const title = deriveNoteTitle(turn.text, precedingUserText);
    const origLabel = btnEl ? btnEl.textContent : '';
    if (btnEl) {
      btnEl.disabled = true;
      btnEl.textContent = 'Saving...';
    }
    try {
      const res = await ctx.rpc(
        'brain.write',
        {
          title,
          body: turn.text,
          kind: 'note',
          space: 'global',
          tags: ['chat-saved'],
        },
        { agentId: viewState.selectedAgent }
      );
      if (destroyed) return;
      if (!res || !res.ok) {
        throw new Error(res?.error?.message || 'brain.write failed');
      }
      turn.savedToBrain = true;
      showToast(`Saved to Brain: ${title}`, 'ok', 3000);
      if (btnEl) {
        btnEl.textContent = '✓ Saved to Brain';
      }
    } catch (err) {
      showToast(`Failed to save to Brain: ${err?.message || err}`, 'err');
      if (btnEl && !destroyed) {
        btnEl.disabled = false;
        btnEl.textContent = origLabel || '💾 Save to Brain';
      }
    }
  }

  async function streamChatSse(payload, assistantTurn) {
    streamAbort = new AbortController();
    const res = await fetch('/v1/chat/completions', {
      method: 'POST',
      credentials: 'same-origin',
      headers: {
        'Content-Type': 'application/json',
        Accept: 'text/event-stream, application/json',
      },
      body: JSON.stringify({ ...payload, stream: true }),
      signal: streamAbort.signal,
    });

    if (res.status === 401) {
      try {
        await ctx.refreshBootstrap();
      } catch {
        // ignore
      }
      throw new Error('Authentication required (HTTP 401)');
    }

    if (!res.ok) {
      let errMsg = `HTTP ${res.status}`;
      try {
        const errBody = await res.json();
        errMsg = errBody?.error?.message || errBody?.detail || errMsg;
      } catch {
        // ignore
      }
      const err = new Error(errMsg);
      err.status = res.status;
      throw err;
    }

    const ct = (res.headers.get('content-type') || '').toLowerCase();
    if (ct.includes('application/json')) {
      const data = await res.json();
      const choice = Array.isArray(data?.choices) ? data.choices[0] : null;
      assistantTurn.text = choice?.message?.content || '';
      assistantTurn.meta = {
        ...assistantTurn.meta,
        model: data?.model,
        cost_usd: data?.usage?.cost_usd,
        streamed: false,
      };
      assistantTurn.streaming = false;
      return;
    }

    if (!res.body || typeof res.body.getReader !== 'function') {
      throw new Error('Streaming response body unavailable');
    }

    const reader = res.body.getReader();
    const decoder = new TextDecoder('utf-8');
    let buffer = '';
    let eventName = 'message';

    const updateLiveDom = () => {
      const bodyEl = container.querySelector('#home-streaming-body');
      if (bodyEl) {
        bodyEl.textContent = assistantTurn.text;
        scrollChatToBottom();
      }
    };

    while (true) {
      const { value, done } = await reader.read();
      if (done) break;
      buffer += decoder.decode(value, { stream: true });

      let nlIdx;
      while ((nlIdx = buffer.indexOf('\n')) >= 0) {
        const rawLine = buffer.slice(0, nlIdx).replace(/\r$/, '');
        buffer = buffer.slice(nlIdx + 1);

        if (!rawLine) {
          eventName = 'message';
          continue;
        }
        if (rawLine.startsWith('event:')) {
          eventName = rawLine.slice(6).trim();
          continue;
        }
        if (!rawLine.startsWith('data:')) continue;

        const dataStr = rawLine.slice(5).trim();
        if (dataStr === '[DONE]') {
          assistantTurn.streaming = false;
          return;
        }
        let evt = null;
        try {
          evt = JSON.parse(dataStr);
        } catch {
          continue;
        }
        if (eventName === 'error' || evt?.error) {
          throw new Error(evt?.error?.message || 'SSE stream error');
        }
        const delta = evt?.choices?.[0]?.delta;
        if (delta && typeof delta.content === 'string') {
          assistantTurn.text += delta.content;
          updateLiveDom();
        }
        if (evt?.model) {
          assistantTurn.meta = { ...assistantTurn.meta, model: evt.model, streamed: true };
        }
        if (evt?.usage?.cost_usd !== undefined) {
          assistantTurn.meta = { ...assistantTurn.meta, cost_usd: evt.usage.cost_usd };
        }
      }
    }
    assistantTurn.streaming = false;
  }

  function buildContextAddendum(recalledNotes, attachments) {
    const blocks = [];
    if (Array.isArray(recalledNotes) && recalledNotes.length > 0) {
      const noteLines = recalledNotes.slice(0, 6).map((n) => {
        const snip = n.snippet ? `: ${String(n.snippet).slice(0, 260)}` : '';
        return `- [${n.title || n.node_id}] (${n.space || 'global'})${snip}`;
      });
      blocks.push(`Relevant Brain notes:\n${noteLines.join('\n')}`);
    }
    if (Array.isArray(attachments) && attachments.length > 0) {
      const attLines = attachments.map((a) => {
        const loc = a.uploaded && a.box_id && a.path ? `uploaded to box ${a.box_id} at /work/${a.path}` : 'attached metadata';
        const preview = a.preview_text ? `\n\`\`\`\n${a.preview_text.slice(0, 2000)}\n\`\`\`` : '';
        return `- ${a.name} (${fmtBytes(a.size)}, ${loc})${preview}`;
      });
      blocks.push(`Attached files:\n${attLines.join('\n')}`);
    }
    return blocks.join('\n\n');
  }

  async function sendMessage(rawText) {
    const text = (rawText || '').trim();
    if (!text || viewState.sending) return;

    closeMentionPopover();
    viewState.sending = true;
    viewState.composerDraft = '';

    const pendingAttachments = [...viewState.pendingAttachments];
    const attachedNotes = [...viewState.attachedNotes];
    viewState.pendingAttachments = [];
    viewState.attachedNotes = [];

    const isFirstTurnInThread = viewState.turns.length === 0;
    const derivedTitle = deriveThreadTitle(text);

    // Ensure a persistent thread exists before persisting messages
    let threadId = viewState.activeThreadId;
    if (!threadId) {
      const created = await createNewThread({ title: derivedTitle, clearTurns: false });
      if (destroyed) return;
      threadId = created?.thread_id || null;
    } else if (isFirstTurnInThread && (!viewState.activeThreadTitle || viewState.activeThreadTitle === 'New chat')) {
      try {
        await apiRequest('PATCH', `/v1/chat/threads/${encodeURIComponent(threadId)}`, { title: derivedTitle });
        viewState.activeThreadTitle = derivedTitle;
      } catch {
        // Non-fatal
      }
    }

    const userTurn = {
      role: 'user',
      text,
      timestamp: new Date().toISOString(),
      meta: { agent: viewState.selectedAgent, mode: viewState.mode },
      recalledNotes: attachedNotes,
      attachments: pendingAttachments,
    };
    viewState.turns.push(userTurn);
    render();
    scrollChatToBottom();

    // Fetch Brain context preview (in Chat mode or always for citations) & persist user turn concurrently
    const previewPromise =
      viewState.mode === 'chat' ? fetchContextPreviewNotes(text) : Promise.resolve([]);
    const persistUserPromise = persistThreadMessage(threadId, userTurn);

    const [previewNotes] = await Promise.all([previewPromise, persistUserPromise]);
    if (destroyed) return;

    let combinedRecalled = mergeRecalledNotes(attachedNotes, previewNotes);
    let finalOutcomeTurn = null;

    try {
      const sel = viewState.selectedModelOrTier || 'tier:auto';
      const args = { agent_id: viewState.selectedAgent };
      if (sel.startsWith('tier:')) {
        const tierVal = sel.slice(5);
        if (tierVal && tierVal !== 'auto') args.tier = tierVal;
      } else if (sel.startsWith('model:')) {
        args.model = sel.slice(6);
      }

      async function executeRuntimeChat(fallbackErr = null) {
        const attContext = buildContextAddendum(attachedNotes, pendingAttachments);
        const chatArgs = {
          ...args,
          message: attContext ? `${text}\n\n${attContext}` : text,
        };
        if (viewState.activeRunId) chatArgs.run_id = viewState.activeRunId;
        const res = await ctx.rpc('runtime.chat', chatArgs, { agentId: viewState.selectedAgent });
        if (destroyed) return null;
        if (!res || !res.ok) {
          const errMsg = res?.error?.message || fallbackErr?.message || 'Runtime request failed';
          const errTurn = {
            role: 'error',
            text: errMsg,
            timestamp: new Date().toISOString(),
            meta: { exit_code: res?.exit_code },
          };
          viewState.turns.push(errTurn);
          return errTurn;
        }
        const data = res.data || {};
        if (data.run_id) viewState.activeRunId = data.run_id;
        const reply =
          data.reply ||
          data.final_answer ||
          data.answer ||
          data.response ||
          data.message ||
          (typeof data === 'string' ? data : JSON.stringify(data, null, 2));
        const rawSteps = Array.isArray(data.tool_calls)
          ? data.tool_calls
          : Array.isArray(data.steps)
            ? data.steps.filter((s) => s.tool_name || s.tool || s.kind === 'tool_call' || s.kind === 'tool')
            : [];
        combinedRecalled = mergeRecalledNotes(combinedRecalled, data.recalled_notes);
        const turn = {
          role: 'assistant',
          text: reply,
          timestamp: new Date().toISOString(),
          meta: {
            run_id: data.run_id,
            model: data.model || data.model_spec,
            tier: data.tier,
            status: data.status,
            cost_usd: data.cost_usd,
          },
          toolCalls: rawSteps,
          recalledNotes: combinedRecalled,
        };
        viewState.turns.push(turn);
        return turn;
      }

      if (viewState.mode === 'chat') {
        if (viewState.useTools) {
          finalOutcomeTurn = await executeRuntimeChat();
          if (destroyed) return;
        } else {
          const historyMessages = viewState.turns
            .filter((t) => t.role === 'user' || t.role === 'assistant')
            .map((t) => ({ role: t.role, content: t.text }));

          const addendum = buildContextAddendum(combinedRecalled, pendingAttachments);
          if (addendum) {
            historyMessages.unshift({ role: 'system', content: addendum });
          }

          const assistantTurn = {
            role: 'assistant',
            text: '',
            streaming: true,
            timestamp: new Date().toISOString(),
            meta: {
              tier: args.tier,
              model: args.model,
              streamed: true,
            },
            toolCalls: [],
            recalledNotes: combinedRecalled,
          };
          viewState.turns.push(assistantTurn);
          render();
          scrollChatToBottom();

          try {
            await streamChatSse(
              {
                agent_id: viewState.selectedAgent,
                messages: historyMessages,
                model: args.model || null,
                tier: args.tier || null,
                run_id: viewState.activeRunId || null,
              },
              assistantTurn
            );
            if (destroyed) return;
            finalOutcomeTurn = assistantTurn;
          } catch (streamErr) {
            if (destroyed) return;
            if (streamErr?.name === 'AbortError') {
              assistantTurn.streaming = false;
              if (!assistantTurn.text) assistantTurn.text = '[stopped]';
              finalOutcomeTurn = assistantTurn;
            } else {
              if (!assistantTurn.text) {
                const idx = viewState.turns.indexOf(assistantTurn);
                if (idx >= 0) viewState.turns.splice(idx, 1);
              } else {
                assistantTurn.streaming = false;
              }
              finalOutcomeTurn = await executeRuntimeChat(streamErr);
              if (destroyed) return;
            }
          }
        }
      } else {
        const attContext = buildContextAddendum(attachedNotes, pendingAttachments);
        args.goal = attContext ? `${text}\n\n${attContext}` : text;
        const res = await ctx.rpc('runtime.run', args, { agentId: viewState.selectedAgent });
        if (destroyed) return;

        if (!res || !res.ok) {
          const errMsg = res?.error?.message || res?.message || 'Runtime request failed';
          finalOutcomeTurn = {
            role: 'error',
            text: errMsg,
            timestamp: new Date().toISOString(),
            meta: { exit_code: res?.exit_code },
          };
          viewState.turns.push(finalOutcomeTurn);
        } else {
          const data = res.data || {};
          if (data.run_id) viewState.activeRunId = data.run_id;
          const reply =
            data.reply ||
            data.final_answer ||
            data.answer ||
            data.response ||
            data.message ||
            (typeof data === 'string' ? data : JSON.stringify(data, null, 2));
          const rawSteps = Array.isArray(data.tool_calls)
            ? data.tool_calls
            : Array.isArray(data.steps)
              ? data.steps.filter((s) => s.tool_name || s.tool || s.kind === 'tool_call' || s.kind === 'tool')
              : [];
          combinedRecalled = mergeRecalledNotes(combinedRecalled, data.recalled_notes);

          finalOutcomeTurn = {
            role: 'assistant',
            text: reply,
            timestamp: new Date().toISOString(),
            meta: {
              run_id: data.run_id,
              model: data.model || data.model_spec,
              tier: data.tier,
              status: data.status,
              cost_usd: data.cost_usd,
            },
            toolCalls: rawSteps,
            recalledNotes: combinedRecalled,
          };
          viewState.turns.push(finalOutcomeTurn);
        }
      }

      if (finalOutcomeTurn) {
        await persistThreadMessage(threadId, finalOutcomeTurn);
      }
      await Promise.allSettled([refreshThreadsList(), refreshInbox()]);
      try {
        const runsRes = await ctx.apiGet('/v1/runs?limit=8');
        viewState.recentRuns = normalizeList(runsRes, 'runs');
      } catch {
        // Non-fatal
      }
    } catch (err) {
      if (!destroyed) {
        const errTurn = {
          role: 'error',
          text: err?.message || String(err),
          timestamp: new Date().toISOString(),
        };
        viewState.turns.push(errTurn);
        await persistThreadMessage(threadId, errTurn);
        await refreshThreadsList();
      }
    } finally {
      streamAbort = null;
      viewState.sending = false;
      if (!destroyed) {
        render();
        scrollChatToBottom();
      }
    }
  }

  function scrollChatToBottom() {
    const feed = container.querySelector('#home-chat-feed');
    if (feed) {
      feed.scrollTop = feed.scrollHeight;
    }
  }

  function renderThreadsPanel() {
    if (viewState.threadsCollapsed) {
      return '';
    }
    return `
      <aside id="home-threads-panel" class="home-threads-panel" aria-label="Chat thread history">
        <div class="home-threads-header">
          <div class="home-threads-title-row">
            <span class="panel-title">Threads</span>
            <span class="badge badge-neutral mono">${viewState.threads.length}</span>
          </div>
          <button type="button" id="home-threads-new-btn" class="btn btn-primary btn-xs" title="Create new thread">+ New</button>
        </div>
        <div class="home-threads-list">
          ${
            viewState.threads.length === 0
              ? `<div class="home-threads-empty text-dim">No threads yet. Send a message or click + New.</div>`
              : viewState.threads
                  .map((t) => {
                    const tid = t.thread_id;
                    const isActive = tid === viewState.activeThreadId;
                    if (viewState.renamingThreadId === tid) {
                      return `
                        <form class="home-thread-item active home-thread-rename-form" data-rename-form="${esc(tid)}">
                          <input
                            type="text"
                            class="input select-sm home-thread-rename-input"
                            value="${esc(t.title || '')}"
                            maxlength="256"
                            aria-label="Thread title"
                          />
                          <div class="home-thread-rename-actions">
                            <button type="submit" class="btn btn-primary btn-xs">Save</button>
                            <button type="button" class="btn btn-ghost btn-xs" data-rename-cancel>Cancel</button>
                          </div>
                        </form>
                      `;
                    }
                    return `
                      <div class="home-thread-item${isActive ? ' active' : ''}" data-thread-row="${esc(tid)}">
                        <button type="button" class="home-thread-select-btn" data-thread-id="${esc(tid)}" title="${esc(t.title || 'New chat')}">
                          <span class="home-thread-title">${esc(t.title || 'New chat')}</span>
                          <span class="home-thread-meta mono">${esc(t.agent_id || 'root')} · ${esc(fmtTime(t.updated_at || t.created_at))}</span>
                        </button>
                        <div class="home-thread-actions">
                          <button type="button" class="btn btn-ghost btn-xs" data-rename-thread="${esc(tid)}" title="Rename thread" aria-label="Rename thread">✎</button>
                          <button type="button" class="btn btn-ghost btn-xs" data-delete-thread="${esc(tid)}" title="Delete thread" aria-label="Delete thread">✕</button>
                        </div>
                      </div>
                    `;
                  })
                  .join('')
          }
        </div>
      </aside>
    `;
  }

  function render() {
    const existingInput = container.querySelector('#home-composer-input');
    if (existingInput && !viewState.sending) {
      viewState.composerDraft = existingInput.value;
    }

    const runningBoxes = viewState.boxes.filter((b) => String(b.status || '').toLowerCase() === 'running');
    const totalBoxes = viewState.boxes.length;
    const boxChipText =
      runningBoxes.length > 0
        ? `BOX: ${runningBoxes.length} running (${runningBoxes[0].name || runningBoxes[0].box_id})`
        : totalBoxes > 0
          ? `BOX: ${totalBoxes} stopped`
          : 'BOX: none';
    const boxChipTone = runningBoxes.length > 0 ? 'ok' : 'neutral';

    const approvalsBannerHtml =
      viewState.inbox.length > 0
        ? `
      <section class="approvals-banner" aria-label="Pending Approvals">
        <div class="approvals-banner-head">
          <div class="approvals-banner-title">
            <span class="badge badge-warn">${viewState.inbox.length} PENDING</span>
            <strong>Action Required — Unified Approvals</strong>
          </div>
          <button type="button" class="btn btn-ghost btn-xs" id="home-open-approvals-btn">Open Full Inbox →</button>
        </div>
        <div class="approvals-banner-list">
          ${viewState.inbox
            .slice(0, 3)
            .map((item) => {
              const id = item.item_id || item.id || '';
              const source = item.source || 'boundary';
              const summary = item.summary || item.action || item.title || item.reason || id;
              const target = item.target ? ` · ${item.target}` : '';
              return `
                <div class="approvals-banner-row">
                  <div class="approvals-banner-info">
                    ${badge(source, sourceTone(source))}
                    <span class="mono" style="font-size:11px;color:var(--ink-muted);">${esc(item.agent_id || 'root')}</span>
                    <span class="approvals-banner-summary">${esc(summary)}${esc(target)}</span>
                  </div>
                  <div class="approvals-banner-actions">
                    <button type="button" class="btn btn-primary btn-xs" data-decide="approve" data-item-id="${esc(id)}">Approve</button>
                    <button type="button" class="btn btn-danger btn-xs" data-decide="reject" data-item-id="${esc(id)}">Reject</button>
                  </div>
                </div>
              `;
            })
            .join('')}
        </div>
      </section>
    `
        : '';

    const noProvidersBannerHtml =
      viewState.providers.length === 0
        ? `
      <div class="home-onboarding-card">
        <div class="home-onboarding-icon" aria-hidden="true">▲</div>
        <h2 class="home-onboarding-title">Welcome to AIOS v5.0</h2>
        <p class="home-onboarding-desc">
          No LLM providers are configured yet. Run the First-Run Setup Wizard to add a provider key, sync models, spin up your default sandbox Box, and optionally connect Obsidian.
        </p>
        <div class="home-onboarding-actions">
          <button type="button" id="home-run-wizard-btn" class="btn btn-primary">✨ Run First-Run Setup Wizard</button>
          <button type="button" id="home-go-providers-btn" class="btn">Configure Providers Manually</button>
        </div>
      </div>
    `
        : '';

    const feedHtml =
      viewState.turns.length === 0
        ? `
      <div class="chat-empty">
        ${
          noProvidersBannerHtml ||
          `
          <div class="chat-welcome">
            <div class="chat-welcome-badge mono">AIOS RUNTIME READY</div>
            <h2>What would you like your agent to build or investigate?</h2>
            <p class="text-muted">Conversations persist in Threads with live tool calls, Brain <code class="mono">@</code> mentions, citations, and Box file uploads.</p>
            ${
              viewState.recentRuns.length > 0
                ? `
              <div class="recent-runs-strip">
                <div class="recent-runs-label">Recent Runs</div>
                <div class="recent-runs-chips">
                  ${viewState.recentRuns
                    .slice(0, 5)
                    .map(
                      (r) => `
                    <button type="button" class="recent-run-chip" data-run-id="${esc(r.run_id)}">
                      <span class="mono">${esc(shortHash(r.run_id, 6, 4))}</span>
                      <span class="recent-run-goal">${esc((r.goal || r.message || r.status || 'Run').slice(0, 42))}</span>
                    </button>
                  `
                    )
                    .join('')}
                </div>
              </div>
            `
                : ''
            }
          </div>
        `
        }
      </div>
    `
        : viewState.turns
            .map((turn, turnIdx) => {
              const roleLabel =
                turn.role === 'user'
                  ? `You → ${turn.meta?.agent || viewState.selectedAgent}`
                  : turn.role === 'error'
                    ? 'Runtime Error'
                    : `AIOS Agent`;
              const metaBits = [];
              if (turn.meta?.model) metaBits.push(turn.meta.model);
              if (turn.meta?.tier) metaBits.push(`tier:${turn.meta.tier}`);
              if (turn.meta?.run_id) metaBits.push(shortHash(turn.meta.run_id, 8, 4));
              if (turn.meta?.cost_usd !== undefined && turn.meta?.cost_usd !== null) {
                metaBits.push(`$${Number(turn.meta.cost_usd).toFixed(4)}`);
              }

              const toolsHtml =
                Array.isArray(turn.toolCalls) && turn.toolCalls.length > 0
                  ? `<div class="chat-tool-calls">${turn.toolCalls.map((s, i) => renderToolCallCard(s, i)).join('')}</div>`
                  : '';

              const attachmentsHtml =
                Array.isArray(turn.attachments) && turn.attachments.length > 0
                  ? `<div class="chat-turn-attachments">
                      ${turn.attachments
                        .map(
                          (a) =>
                            `<span class="chat-attachment-chip mono">📎 ${esc(a.name || 'file')}${a.size ? ` (${esc(fmtBytes(a.size))})` : ''}${a.path ? ` · ${esc(a.path)}` : ''}</span>`
                        )
                        .join('')}
                    </div>`
                  : '';

              let bodyHtml;
              if (turn.streaming) {
                bodyHtml = `<div class="chat-turn-body" id="home-streaming-body">${esc(turn.text)}</div>`;
              } else if (turn.role === 'assistant') {
                bodyHtml = `<div class="chat-turn-body chat-turn-markdown">${renderChatMarkdown(turn.text)}</div>`;
              } else {
                bodyHtml = `<div class="chat-turn-body">${esc(turn.text)}</div>`;
              }

              let footerHtml = '';
              if (turn.role === 'assistant' && !turn.streaming) {
                const notes = Array.isArray(turn.recalledNotes) ? turn.recalledNotes : [];
                const citationsHtml =
                  notes.length > 0
                    ? `<div class="chat-citations">
                        <span class="chat-citations-label mono">🧠 Used ${notes.length} Brain note${notes.length === 1 ? '' : 's'}</span>
                        <div class="chat-citations-chips">
                          ${notes
                            .map(
                              (n) => `
                            <button
                              type="button"
                              class="brain-citation-chip mono"
                              data-cite-node="${esc(n.node_id || '')}"
                              data-cite-space="${esc(n.space || 'global')}"
                              title="Open in Brain (${esc(n.space || 'global')})"
                            >
                              ${esc(n.title || n.node_id || 'Note')}
                            </button>
                          `
                            )
                            .join('')}
                        </div>
                      </div>`
                    : '<span></span>';

                footerHtml = `
                  <div class="chat-turn-footer">
                    ${citationsHtml}
                    <div class="chat-turn-actions">
                      <button
                        type="button"
                        class="btn btn-ghost btn-xs chat-save-brain-btn"
                        data-save-to-brain="${turnIdx}"
                        ${turn.savedToBrain ? 'disabled' : ''}
                      >
                        ${turn.savedToBrain ? '✓ Saved to Brain' : '💾 Save to Brain'}
                      </button>
                    </div>
                  </div>
                `;
              }

              return `
                <article class="chat-turn chat-turn-${esc(turn.role)}">
                  <div class="chat-turn-head">
                    <span class="chat-turn-role">${esc(roleLabel)}${turn.streaming ? ' · <span class="badge badge-info">STREAMING</span>' : ''}</span>
                    <span class="chat-turn-meta mono">${esc(metaBits.join(' · '))}${turn.timestamp ? ` · ${esc(fmtTime(turn.timestamp))}` : ''}</span>
                  </div>
                  ${toolsHtml}
                  ${attachmentsHtml}
                  ${bodyHtml}
                  ${footerHtml}
                </article>
              `;
            })
            .join('');

    const agentOptionsHtml = viewState.agents
      .map((ag) => {
        const id = ag.agent_id || ag.id || 'root';
        const label = ag.name && ag.name !== id ? `${id} (${ag.name})` : id;
        return `<option value="${esc(id)}"${id === viewState.selectedAgent ? ' selected' : ''}>${esc(label)}</option>`;
      })
      .join('');

    const modelOptionsHtml = `
      <optgroup label="Routing Tiers">
        <option value="tier:auto"${viewState.selectedModelOrTier === 'tier:auto' ? ' selected' : ''}>Tier: Auto</option>
        <option value="tier:planner"${viewState.selectedModelOrTier === 'tier:planner' ? ' selected' : ''}>Tier: Planner</option>
        <option value="tier:coder"${viewState.selectedModelOrTier === 'tier:coder' ? ' selected' : ''}>Tier: Coder</option>
        <option value="tier:fast"${viewState.selectedModelOrTier === 'tier:fast' ? ' selected' : ''}>Tier: Fast</option>
        <option value="tier:vision"${viewState.selectedModelOrTier === 'tier:vision' ? ' selected' : ''}>Tier: Vision</option>
      </optgroup>
      ${
        viewState.models.length > 0
          ? `
        <optgroup label="Configured Models (${viewState.models.length})">
          ${viewState.models
            .slice(0, 80)
            .map((m) => {
              const spec = m.model_spec || (m.provider_id ? `${m.provider_id}:${m.model_id}` : m.model_id || m.id);
              const val = `model:${spec}`;
              return `<option value="${esc(val)}"${viewState.selectedModelOrTier === val ? ' selected' : ''}>${esc(spec)}</option>`;
            })
            .join('')}
        </optgroup>
      `
          : ''
      }
    `;

    const hasPendingChips = viewState.attachedNotes.length > 0 || viewState.pendingAttachments.length > 0;

    container.innerHTML = `
      <div class="home-shell">
        ${approvalsBannerHtml}

        <div class="home-workspace-layout${viewState.threadsCollapsed ? ' threads-collapsed' : ''}">
          ${renderThreadsPanel()}

          <div class="home-chat-card">
            <div class="home-chat-topbar">
              <div class="home-chat-topbar-left">
                <button
                  type="button"
                  id="home-threads-toggle-btn"
                  class="btn btn-ghost btn-xs"
                  title="${viewState.threadsCollapsed ? 'Show threads sidebar' : 'Hide threads sidebar'}"
                  aria-label="Toggle threads sidebar"
                >
                  ☰
                </button>
                <span class="panel-title">${esc(viewState.activeThreadTitle || 'Chat Workspace')}</span>
                ${viewState.activeRunId ? `<span class="badge badge-info mono">run ${esc(shortHash(viewState.activeRunId, 8, 4))}</span>` : ''}
              </div>
              <div class="home-chat-topbar-right">
                <button type="button" id="home-box-chip" class="pill mono box-status-chip ${boxChipTone === 'ok' ? 'active' : ''}" title="Open Box Workbench">
                  <span class="pill-dot"></span>
                  <span>${esc(boxChipText)}</span>
                </button>
                <button type="button" id="home-new-chat-btn" class="btn btn-ghost btn-xs">+ New Thread</button>
              </div>
            </div>

            <div id="home-chat-feed" class="home-chat-feed" aria-live="polite">
              ${feedHtml}
              ${
                viewState.sending
                  ? `<div class="chat-turn chat-turn-assistant chat-typing mono">Thinking &amp; executing tools...</div>`
                  : ''
              }
            </div>

            <form id="home-composer-form" class="home-composer">
              <div class="home-composer-controls">
                <div class="composer-control-group">
                  <label for="home-agent-picker" class="sr-only">Agent</label>
                  <select id="home-agent-picker" class="select select-sm mono" aria-label="Select agent">
                    ${agentOptionsHtml}
                  </select>

                  <label for="home-model-picker" class="sr-only">Model or Tier</label>
                  <select id="home-model-picker" class="select select-sm mono" aria-label="Select model or tier">
                    ${modelOptionsHtml}
                  </select>

                  <div class="segmented-control" role="group" aria-label="Execution mode">
                    <button type="button" class="btn btn-xs${viewState.mode === 'chat' ? ' btn-primary' : ' btn-ghost'}" data-mode="chat">Chat</button>
                    <button type="button" class="btn btn-xs${viewState.mode === 'run' ? ' btn-primary' : ' btn-ghost'}" data-mode="run">Goal Run</button>
                  </div>

                  <label class="pill mono${viewState.useTools ? ' active' : ''}" style="display:inline-flex;align-items:center;gap:5px;cursor:pointer;font-size:11px;padding:3px 8px;" title="Route Chat through runtime.chat with AIOS kernel tools &amp; Brain recall">
                    <input type="checkbox" id="home-tools-toggle" ${viewState.useTools ? 'checked' : ''} style="margin:0;cursor:pointer;" />
                    <span>Tools</span>
                  </label>

                  <button type="button" id="home-attach-btn" class="btn btn-ghost btn-xs" title="Attach file (up to 2 MiB; uploads to running Box)">📎 Attach File</button>
                  <input type="file" id="home-file-input" class="hidden" multiple />
                </div>
                <span class="text-dim mono" style="font-size:10px;">@ to link Brain · Enter to send · Shift+Enter for newline</span>
              </div>

              <div id="home-composer-chips" class="home-composer-chips${hasPendingChips ? '' : ' hidden'}"></div>

              <div class="home-composer-input-wrap">
                <div id="home-mention-popover" class="mention-popover hidden" role="listbox" aria-label="Brain note suggestions"></div>
                <div class="home-composer-input-row">
                  <label for="home-composer-input" class="sr-only">Chat message</label>
                  <textarea
                    id="home-composer-input"
                    class="textarea home-composer-textarea"
                    rows="2"
                    aria-label="Chat message"
                    placeholder="${viewState.mode === 'run' ? 'Describe a multi-step goal for runtime.run...' : 'Message AIOS agent (use @ to cite Brain notes, or drop files)...'}"
                    ${viewState.sending ? 'disabled' : ''}
                  >${esc(viewState.composerDraft)}</textarea>
                  ${
                    viewState.sending && streamAbort
                      ? `<button type="button" id="home-stop-btn" class="btn btn-danger home-send-btn">Stop</button>`
                      : `<button type="submit" id="home-send-btn" class="btn btn-primary home-send-btn" ${viewState.sending ? 'disabled' : ''}>${viewState.sending ? 'Running...' : 'Send ↵'}</button>`
                  }
                </div>
              </div>
            </form>
          </div>
        </div>
      </div>
    `;

    if (hasPendingChips) {
      renderComposerChipsOnly();
    }

    // Wire approvals & onboarding
    container.querySelector('#home-open-approvals-btn')?.addEventListener('click', () => {
      ctx.navigate('approvals');
    });

    container.querySelectorAll('[data-decide]').forEach((btn) => {
      btn.addEventListener('click', () => {
        const decision = btn.getAttribute('data-decide');
        const itemId = btn.getAttribute('data-item-id');
        if (decision && itemId) decideApproval(itemId, decision);
      });
    });

    container.querySelector('#home-run-wizard-btn')?.addEventListener('click', () => {
      openOnboardingWizard(ctx, async () => {
        await loadAllData();
        if (!destroyed) render();
      });
    });

    container.querySelector('#home-go-providers-btn')?.addEventListener('click', () => {
      ctx.navigate('providers');
    });

    container.querySelector('#home-box-chip')?.addEventListener('click', () => {
      ctx.navigate('box');
    });

    // Wire thread sidebar controls
    container.querySelector('#home-threads-toggle-btn')?.addEventListener('click', () => {
      viewState.threadsCollapsed = !viewState.threadsCollapsed;
      render();
    });

    const onNewThread = async () => {
      await createNewThread({ title: 'New chat', clearTurns: true });
      if (!destroyed) {
        render();
        container.querySelector('#home-composer-input')?.focus();
      }
    };
    container.querySelector('#home-new-chat-btn')?.addEventListener('click', onNewThread);
    container.querySelector('#home-threads-new-btn')?.addEventListener('click', onNewThread);

    container.querySelectorAll('[data-thread-id]').forEach((btn) => {
      btn.addEventListener('click', async () => {
        const tid = btn.getAttribute('data-thread-id');
        if (!tid || tid === viewState.activeThreadId) return;
        await openThread(tid);
        if (!destroyed) render();
      });
    });

    container.querySelectorAll('[data-rename-thread]').forEach((btn) => {
      btn.addEventListener('click', (e) => {
        e.stopPropagation();
        viewState.renamingThreadId = btn.getAttribute('data-rename-thread');
        render();
        const inp = container.querySelector('.home-thread-rename-input');
        if (inp) {
          inp.focus();
          inp.select();
        }
      });
    });

    container.querySelectorAll('[data-rename-form]').forEach((form) => {
      const tid = form.getAttribute('data-rename-form');
      const inp = form.querySelector('.home-thread-rename-input');
      form.addEventListener('submit', (e) => {
        e.preventDefault();
        if (tid && inp) renameThread(tid, inp.value);
      });
      inp?.addEventListener('keydown', (e) => {
        if (e.key === 'Escape') {
          viewState.renamingThreadId = null;
          render();
        }
      });
    });

    container.querySelectorAll('[data-rename-cancel]').forEach((btn) => {
      btn.addEventListener('click', () => {
        viewState.renamingThreadId = null;
        render();
      });
    });

    container.querySelectorAll('[data-delete-thread]').forEach((btn) => {
      btn.addEventListener('click', (e) => {
        e.stopPropagation();
        const tid = btn.getAttribute('data-delete-thread');
        if (tid) deleteThread(tid);
      });
    });

    // Wire recent run chips
    container.querySelectorAll('[data-run-id]').forEach((btn) => {
      btn.addEventListener('click', () => {
        const rid = btn.getAttribute('data-run-id');
        if (rid) loadRunHistory(rid);
      });
    });

    // Wire markdown code copy, run in box, wikilinks, Brain citations, Save to Brain
    const feedEl = container.querySelector('#home-chat-feed');
    if (feedEl) {
      feedEl.querySelectorAll('[data-copy-code]').forEach((btn) => {
        btn.addEventListener('click', async () => {
          const wrapper =
            btn.closest('.code-block, .md-code-block, .chat-code-block') ||
            btn.parentElement?.parentElement ||
            btn.parentElement;
          const codeEl =
            wrapper?.querySelector('.code-block-pre code') ||
            wrapper?.querySelector('pre code') ||
            wrapper?.querySelector('code');
          const codeText = codeEl ? codeEl.textContent || '' : btn.getAttribute('data-code') || '';
          const ok = await safeCopyText(codeText);
          if (ok) {
            showToast('Code copied to clipboard', 'ok', 1800);
            const prev = btn.textContent;
            btn.textContent = '✓ Copied';
            setTimeout(() => {
              if (!destroyed && btn.isConnected) btn.textContent = prev;
            }, 1500);
          } else {
            showToast('Failed to copy code', 'err');
          }
        });
      });

      feedEl.querySelectorAll('[data-run-in-box]').forEach((btn) => {
        btn.addEventListener('click', () => {
          const wrapper =
            btn.closest('.code-block, .md-code-block, .chat-code-block') ||
            btn.parentElement?.parentElement ||
            btn.parentElement;
          const codeEl =
            wrapper?.querySelector('.code-block-pre code') ||
            wrapper?.querySelector('pre code') ||
            wrapper?.querySelector('code');
          const codeText = codeEl ? codeEl.textContent || '' : btn.getAttribute('data-code') || '';
          const classLang = codeEl?.className?.match(/language-([a-zA-Z0-9_+-]+)/)?.[1] || '';
          const lang =
            btn.getAttribute('data-code-lang') ||
            btn.getAttribute('data-lang') ||
            btn.getAttribute('data-run-in-box') ||
            classLang ||
            wrapper?.querySelector('.code-block-lang')?.textContent?.trim() ||
            '';
          handleRunInBox(codeText, lang, btn);
        });
      });

      feedEl.querySelectorAll('[data-wikilink]').forEach((a) => {
        a.addEventListener('click', (e) => {
          e.preventDefault();
          const target =
            a.getAttribute('data-wikilink') ||
            (a.textContent || '').replace(/^\[\[|\]\]$/g, '').trim();
          if (target) {
            ctx.navigate('brain', { search: target });
          }
        });
      });

      feedEl.querySelectorAll('[data-cite-node]').forEach((btn) => {
        btn.addEventListener('click', () => {
          const nodeId = btn.getAttribute('data-cite-node');
          const space = btn.getAttribute('data-cite-space') || 'global';
          if (nodeId) {
            ctx.navigate('brain', { node: nodeId, space });
          } else {
            const title = btn.textContent?.trim();
            if (title) ctx.navigate('brain', { search: title });
          }
        });
      });

      feedEl.querySelectorAll('[data-save-to-brain]').forEach((btn) => {
        btn.addEventListener('click', () => {
          const idx = Number(btn.getAttribute('data-save-to-brain'));
          if (!Number.isNaN(idx)) saveTurnToBrain(idx, btn);
        });
      });
    }

    // Wire composer controls
    container.querySelector('#home-agent-picker')?.addEventListener('change', (e) => {
      const nextAgent = e.target.value;
      const changed = nextAgent !== viewState.selectedAgent;
      viewState.selectedAgent = nextAgent;
      if (changed) {
        viewState.activeRunId = null;
      }
      ctx.setAgentId(viewState.selectedAgent);
      if (changed) {
        render();
      }
    });

    container.querySelector('#home-model-picker')?.addEventListener('change', (e) => {
      viewState.selectedModelOrTier = e.target.value;
    });

    container.querySelector('#home-tools-toggle')?.addEventListener('change', (e) => {
      viewState.useTools = Boolean(e.target.checked);
      render();
    });

    container.querySelectorAll('[data-mode]').forEach((btn) => {
      btn.addEventListener('click', () => {
        viewState.mode = btn.getAttribute('data-mode') || 'chat';
        render();
      });
    });

    // Wire attachment picker & drag-and-drop
    const attachBtn = container.querySelector('#home-attach-btn');
    const fileInput = container.querySelector('#home-file-input');
    const formEl = container.querySelector('#home-composer-form');

    attachBtn?.addEventListener('click', () => fileInput?.click());
    fileInput?.addEventListener('change', (e) => {
      if (e.target.files?.length) {
        handleFilesSelected(e.target.files);
        e.target.value = '';
      }
    });

    if (formEl) {
      formEl.addEventListener('dragenter', (e) => {
        e.preventDefault();
        formEl.classList.add('drag-over');
      });
      formEl.addEventListener('dragover', (e) => {
        e.preventDefault();
        formEl.classList.add('drag-over');
      });
      formEl.addEventListener('dragleave', (e) => {
        if (!formEl.contains(e.relatedTarget)) {
          formEl.classList.remove('drag-over');
        }
      });
      formEl.addEventListener('drop', (e) => {
        e.preventDefault();
        formEl.classList.remove('drag-over');
        if (e.dataTransfer?.files?.length) {
          handleFilesSelected(e.dataTransfer.files);
        }
      });
    }

    const inputEl = container.querySelector('#home-composer-input');

    inputEl?.addEventListener('input', () => {
      viewState.composerDraft = inputEl.value;
      detectMentionTrigger(inputEl);
    });

    inputEl?.addEventListener('blur', () => {
      setTimeout(() => {
        if (!destroyed) closeMentionPopover();
      }, 150);
    });

    inputEl?.addEventListener('keydown', (e) => {
      if (viewState.mention.open && viewState.mention.items.length > 0) {
        if (e.key === 'ArrowDown') {
          e.preventDefault();
          viewState.mention.activeIdx = (viewState.mention.activeIdx + 1) % viewState.mention.items.length;
          updateMentionPopoverDom();
          return;
        }
        if (e.key === 'ArrowUp') {
          e.preventDefault();
          viewState.mention.activeIdx =
            (viewState.mention.activeIdx - 1 + viewState.mention.items.length) % viewState.mention.items.length;
          updateMentionPopoverDom();
          return;
        }
        if (e.key === 'Tab' || (e.key === 'Enter' && !e.shiftKey)) {
          e.preventDefault();
          const chosen = viewState.mention.items[viewState.mention.activeIdx];
          if (chosen) acceptMentionSuggestion(chosen);
          return;
        }
        if (e.key === 'Escape') {
          e.preventDefault();
          closeMentionPopover();
          return;
        }
      }
      if (e.key === 'Enter' && !e.shiftKey) {
        e.preventDefault();
        sendMessage(inputEl.value);
      }
    });

    container.querySelector('#home-stop-btn')?.addEventListener('click', () => {
      if (streamAbort) streamAbort.abort();
    });

    formEl?.addEventListener('submit', (e) => {
      e.preventDefault();
      if (inputEl) sendMessage(inputEl.value);
    });
  }

  await Promise.all([loadAllData(), loadInitialThread()]);
  if (!destroyed) render();

  return () => {
    destroyed = true;
    if (mentionDebounce) clearTimeout(mentionDebounce);
    if (streamAbort) {
      try {
        streamAbort.abort();
      } catch {
        // ignore
      }
    }
  };
}
