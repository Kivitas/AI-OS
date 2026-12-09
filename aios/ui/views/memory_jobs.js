/**
 * AIOS Control Plane — Memory, Jobs & DAG Workflows View
 * 100% live backend calls via /v1/rpc (zero mock data).
 */

import { esc, shortHash, fmtTime } from '../lib/format.js';
import { badge, emptyState, dataTable, kvGrid, showToast, openModal } from '../lib/components.js';

/**
 * Resolve active agent ID from context or topbar selector.
 */
function getActiveAgent(ctx) {
  if (ctx && typeof ctx.getActiveAgent === 'function') {
    return ctx.getActiveAgent() || 'root';
  }
  if (ctx && ctx.activeAgent) return ctx.activeAgent;
  const sel = document.getElementById('agent-select');
  if (sel && sel.value) return sel.value;
  return 'root';
}

/**
 * Execute an AIOS kernel command via ctx.rpc or POST /v1/rpc.
 * Unwraps CommandResult.data and throws descriptive Error on failure.
 */
async function callRpc(ctx, command, args = {}, opts = {}) {
  const agentId = opts.agent_id || opts.agentId || getActiveAgent(ctx);
  const dryRun = Boolean(opts.dry_run || opts.dryRun);
  let res;

  if (ctx && typeof ctx.rpc === 'function') {
    res = await ctx.rpc(command, args, { agentId, agent_id: agentId, dryRun, ...opts });
  } else if (ctx && ctx.api && typeof ctx.api.rpc === 'function') {
    res = await ctx.api.rpc(command, args, { agent_id: agentId, dry_run: dryRun, ...opts });
  } else if (ctx && typeof ctx.apiPost === 'function') {
    res = await ctx.apiPost('/v1/rpc', {
      command,
      args,
      agent_id: agentId,
      dry_run: dryRun,
    });
  } else {
    const resp = await fetch('/v1/rpc', {
      method: 'POST',
      credentials: 'same-origin',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        command,
        args,
        agent_id: agentId,
        dry_run: dryRun,
      }),
    });
    if (resp.status === 401) {
      try {
        await ctx?.refreshBootstrap?.();
      } catch {
        // ignore
      }
      throw new Error('Authentication required (HTTP 401)');
    }
    if (!resp.ok) {
      const text = await resp.text().catch(() => resp.statusText);
      throw new Error(`HTTP ${resp.status}: ${text}`);
    }
    res = await resp.json();
  }

  if (res && typeof res === 'object' && 'ok' in res && ('data' in res || 'error' in res)) {
    if (!res.ok) {
      const msg = res.error?.message || res.error?.code || `Command ${command} failed (exit ${res.exit_code})`;
      throw new Error(msg);
    }
    return res.data;
  }
  return res;
}

function statusTone(status) {
  const s = String(status || '').toLowerCase();
  if (['completed', 'ok', 'done', 'succeeded', 'active', 'enabled'].includes(s)) return 'ok';
  if (['queued', 'pending', 'running', 'waiting', 'scheduled'].includes(s)) return 'info';
  if (['cancelled', 'canceled', 'skipped', 'paused', 'disabled'].includes(s)) return 'warn';
  if (['failed', 'error', 'denied', 'dead'].includes(s)) return 'err';
  return 'neutral';
}

function formatJsonPreview(val, maxLen = 96) {
  if (val === null || val === undefined) return 'null';
  const raw = typeof val === 'string' ? val : JSON.stringify(val);
  if (raw.length <= maxLen) return raw;
  return `${raw.slice(0, maxLen)}…`;
}

function parseJsonInput(raw, fallback) {
  const trimmed = String(raw || '').trim();
  if (!trimmed) return fallback;
  return JSON.parse(trimmed);
}

function parseKvValue(raw) {
  const trimmed = String(raw || '').trim();
  if (!trimmed) return '';
  try {
    return JSON.parse(trimmed);
  } catch {
    return raw;
  }
}

function fmtEpochOrIso(val) {
  if (val === null || val === undefined || val === '') return '-';
  if (typeof val === 'number' && Number.isFinite(val)) {
    // Epoch seconds vs ms
    const ms = val < 1e12 ? val * 1000 : val;
    return fmtTime(ms);
  }
  return fmtTime(val);
}

/**
 * Compute topological execution waves from a DAG's steps array.
 */
function computeDagWaves(steps) {
  if (!Array.isArray(steps) || steps.length === 0) return [];
  const byId = new Map();
  for (const s of steps) {
    byId.set(s.id, s);
  }
  const waveOf = new Map();
  const visiting = new Set();

  function getWave(id) {
    if (waveOf.has(id)) return waveOf.get(id);
    if (visiting.has(id)) return 0; // guard cycle
    visiting.add(id);
    const step = byId.get(id);
    const deps = Array.isArray(step?.depends_on) ? step.depends_on : [];
    let w = 0;
    for (const d of deps) {
      if (byId.has(d)) {
        w = Math.max(w, getWave(d) + 1);
      }
    }
    visiting.delete(id);
    waveOf.set(id, w);
    return w;
  }

  const waves = [];
  for (const s of steps) {
    const w = getWave(s.id);
    while (waves.length <= w) waves.push([]);
    waves[w].push(s);
  }
  return waves;
}

const DEFAULT_WORKFLOW_JSON = JSON.stringify(
  {
    name: 'diagnostic-dag',
    inputs: {},
    steps: [
      {
        id: 'status',
        command: 'system.status',
        args: {},
        depends_on: [],
      },
      {
        id: 'doctor',
        command: 'system.doctor',
        args: {},
        depends_on: ['status'],
      },
    ],
  },
  null,
  2
);

export async function renderView(container, ctx) {
  let activeTab = 'memory';
  let selectedWorkflowId = null;

  container.innerHTML = `
    <div style="display:flex;align-items:center;justify-content:space-between;margin-bottom:16px;gap:12px;flex-wrap:wrap;">
      <div>
        <h2 style="font-size:16px;font-weight:600;color:var(--ink);">Memory, Jobs &amp; DAG Workflows</h2>
        <div style="font-size:11px;color:var(--ink-muted);margin-top:2px;">
          Hybrid FTS5 + Vector RRF recall, KV &amp; episodic memory, background job queue, timers, and DAG orchestration.
        </div>
      </div>
      <div id="mj-tabs" style="display:flex;gap:6px;background:var(--bg-surface);padding:4px;border:1px solid var(--border);border-radius:6px;">
        <button class="btn btn-sm btn-primary" data-tab="memory">Hybrid Memory</button>
        <button class="btn btn-sm btn-ghost" data-tab="jobs">Jobs &amp; Timers</button>
        <button class="btn btn-sm btn-ghost" data-tab="workflows">DAG Workflows</button>
      </div>
    </div>
    <div id="mj-tab-root"></div>
  `;

  const tabRoot = container.querySelector('#mj-tab-root');
  const tabBtns = Array.from(container.querySelectorAll('#mj-tabs button[data-tab]'));

  function updateTabButtons() {
    for (const btn of tabBtns) {
      const isActive = btn.dataset.tab === activeTab;
      btn.className = isActive ? 'btn btn-sm btn-primary' : 'btn btn-sm btn-ghost';
    }
  }

  async function renderActiveTab() {
    updateTabButtons();
    if (activeTab === 'memory') {
      await renderMemoryTab();
    } else if (activeTab === 'jobs') {
      await renderJobsTab();
    } else {
      await renderWorkflowsTab();
    }
  }

  for (const btn of tabBtns) {
    btn.addEventListener('click', () => {
      if (btn.dataset.tab === activeTab) return;
      activeTab = btn.dataset.tab;
      renderActiveTab();
    });
  }

  // =========================================================================
  // TAB 1: HYBRID MEMORY (Recall + KV Store + Episodic Log)
  // =========================================================================
  async function renderMemoryTab() {
    tabRoot.innerHTML = `
      <!-- Hybrid Recall Panel -->
      <div class="panel">
        <div class="panel-header">
          <div class="panel-title">Hybrid Recall (FTS5 + Vector RRF)</div>
          <span id="recall-meta" class="mono" style="font-size:11px;color:var(--ink-muted);">Enter a query to search KV &amp; episodic memory</span>
        </div>
        <div class="panel-body">
          <form id="recall-form" style="display:flex;gap:8px;flex-wrap:wrap;align-items:center;">
            <input id="recall-query" class="input" style="flex:2;min-width:220px;" placeholder="Semantic or keyword query (e.g. wallet transfer, policy, invoice)..." required />
            <select id="recall-scope" class="select">
              <option value="all">Scope: all</option>
              <option value="episodes">Scope: episodes</option>
              <option value="kv">Scope: kv</option>
            </select>
            <input id="recall-ns" class="input mono" style="width:150px;" placeholder="namespace (optional)" />
            <input id="recall-limit" class="input mono" type="number" min="1" max="50" value="10" style="width:72px;" title="Max results" />
            <button type="submit" class="btn btn-primary">Recall</button>
          </form>
          <div id="recall-results" style="margin-top:14px;"></div>
        </div>
      </div>

      <!-- KV Store Panel -->
      <div class="panel">
        <div class="panel-header">
          <div class="panel-title">KV Memory Store</div>
          <div style="display:flex;gap:8px;align-items:center;">
            <input id="kv-filter-ns" class="input mono" style="width:140px;padding:4px 8px;font-size:11px;" placeholder="Filter namespace..." />
            <input id="kv-filter-search" class="input" style="width:160px;padding:4px 8px;font-size:11px;" placeholder="Search key/value..." />
            <button id="kv-refresh-btn" class="btn btn-sm">↻ Refresh</button>
          </div>
        </div>
        <div class="panel-body">
          <form id="kv-set-form" style="display:grid;grid-template-columns:150px 180px 1fr 90px auto;gap:8px;margin-bottom:14px;align-items:center;">
            <input id="kv-set-ns" class="input mono" placeholder="namespace" value="default" required />
            <input id="kv-set-key" class="input mono" placeholder="key" required />
            <input id="kv-set-val" class="input mono" placeholder='JSON or string value (e.g. {"status":"ok"})' required />
            <input id="kv-set-ttl" class="input mono" type="number" min="1" step="1" placeholder="TTL (s)" />
            <button type="submit" class="btn btn-primary btn-sm">Set KV</button>
          </form>
          <div id="kv-table-root">${emptyState('Loading KV store...')}</div>
        </div>
      </div>

      <!-- Episodic Log Panel -->
      <div class="panel">
        <div class="panel-header">
          <div class="panel-title">Episodic Memory Log</div>
          <div style="display:flex;gap:8px;align-items:center;">
            <label class="mono" style="font-size:11px;color:var(--ink-muted);">keep_recent:</label>
            <input id="ep-compact-keep" class="input mono" type="number" min="0" max="100" value="5" style="width:64px;padding:3px 6px;font-size:11px;" />
            <button id="ep-compact-btn" class="btn btn-sm">Compact Old Episodes</button>
            <button id="ep-refresh-btn" class="btn btn-sm">↻ Refresh</button>
          </div>
        </div>
        <div class="panel-body">
          <form id="ep-add-form" style="display:grid;grid-template-columns:140px 1fr 180px auto;gap:8px;margin-bottom:14px;align-items:center;">
            <input id="ep-kind" class="input mono" placeholder="kind (e.g. note)" value="note" required />
            <input id="ep-summary" class="input" placeholder="Episode summary..." required />
            <input id="ep-tags" class="input mono" placeholder="tags (comma-separated)" />
            <button type="submit" class="btn btn-primary btn-sm">Add Episode</button>
          </form>
          <div id="ep-table-root">${emptyState('Loading episodes...')}</div>
        </div>
      </div>
    `;

    // --- Hybrid Recall handler ---
    const recallForm = tabRoot.querySelector('#recall-form');
    const recallResultsEl = tabRoot.querySelector('#recall-results');
    const recallMetaEl = tabRoot.querySelector('#recall-meta');

    recallForm.addEventListener('submit', async (e) => {
      e.preventDefault();
      const query = tabRoot.querySelector('#recall-query').value.trim();
      const scope = tabRoot.querySelector('#recall-scope').value;
      const namespace = tabRoot.querySelector('#recall-ns').value.trim();
      const limit = Number(tabRoot.querySelector('#recall-limit').value) || 10;
      if (!query) return;

      recallResultsEl.innerHTML = emptyState('Searching hybrid index...');
      try {
        const args = { query, scope, limit };
        if (namespace) args.namespace = namespace;
        const data = await callRpc(ctx, 'memory.recall', args);
        const results = Array.isArray(data?.results) ? data.results : [];
        const ftsBadge = data?.fts5_enabled ? badge('FTS5 + VEC RRF', 'ok') : badge('VEC ONLY', 'warn');
        recallMetaEl.innerHTML = `${ftsBadge} <span style="margin-left:6px;">${results.length} hit(s)</span>`;

        if (results.length === 0) {
          recallResultsEl.innerHTML = emptyState('No matching memory records', `Query: "${query}" (scope: ${scope})`);
          return;
        }

        recallResultsEl.innerHTML = `
          <div style="display:flex;flex-direction:column;gap:10px;">
            ${results.map((hit, idx) => {
              const isKv = hit.type === 'kv';
              const item = hit.item || {};
              const scoreStr = typeof hit.score === 'number' ? hit.score.toFixed(5) : '-';
              const bm25Str = hit.bm25_rank !== null && hit.bm25_rank !== undefined ? `#${hit.bm25_rank}` : '—';
              const vecRankStr = hit.vector_rank !== null && hit.vector_rank !== undefined ? `#${hit.vector_rank}` : '—';
              const simStr = typeof hit.vector_similarity === 'number' ? hit.vector_similarity.toFixed(4) : '—';

              const titleHtml = isKv
                ? `<span class="mono" style="font-weight:600;color:var(--ink);">${esc(item.namespace)} / ${esc(item.key)}</span>`
                : `<span class="mono" style="font-weight:600;color:var(--ink);">#${esc(item.id)} [${esc(item.kind)}]</span>`;

              const contentHtml = isKv
                ? `<pre class="mono" style="margin-top:6px;padding:8px;background:var(--bg-canvas);border:1px solid var(--border);border-radius:4px;font-size:11px;overflow-x:auto;white-space:pre-wrap;">${esc(typeof item.value === 'string' ? item.value : JSON.stringify(item.value, null, 2))}</pre>`
                : `
                  <div style="margin-top:6px;color:var(--ink);font-size:12px;">${esc(item.summary || '')}</div>
                  ${Array.isArray(item.tags) && item.tags.length > 0
                    ? `<div style="margin-top:6px;display:flex;gap:4px;flex-wrap:wrap;">${item.tags.map((t) => badge(t, 'neutral')).join('')}</div>`
                    : ''}
                `;

              return `
                <div style="background:var(--bg-elevated);border:1px solid var(--border);border-radius:6px;padding:12px;">
                  <div style="display:flex;align-items:center;justify-content:space-between;gap:8px;flex-wrap:wrap;">
                    <div style="display:flex;align-items:center;gap:8px;">
                      <span class="mono" style="color:var(--ink-dim);font-size:11px;">#${idx + 1}</span>
                      ${badge(isKv ? 'KV' : 'EPISODE', isKv ? 'info' : 'ok')}
                      ${titleHtml}
                    </div>
                    <div style="display:flex;gap:6px;flex-wrap:wrap;align-items:center;font-size:11px;" class="mono">
                      ${badge(`RRF ${scoreStr}`, 'info')}
                      <span class="pill" title="BM25 FTS5 Rank">BM25: ${esc(bm25Str)}</span>
                      <span class="pill" title="Vector Rank">VEC: ${esc(vecRankStr)}</span>
                      <span class="pill" title="Cosine Similarity">SIM: ${esc(simStr)}</span>
                    </div>
                  </div>
                  ${contentHtml}
                  <div class="mono" style="margin-top:6px;font-size:10px;color:var(--ink-dim);display:flex;gap:12px;">
                    <span>agent: ${esc(item.agent_id || '-')}</span>
                    <span>time: ${esc(fmtTime(item.updated_at || item.created_at))}</span>
                  </div>
                </div>
              `;
            }).join('')}
          </div>
        `;
      } catch (err) {
        recallResultsEl.innerHTML = emptyState('Recall failed', err.message);
        showToast(`Recall failed: ${err.message}`, 'err');
      }
    });

    // --- KV Store loader & handlers ---
    const kvTableRoot = tabRoot.querySelector('#kv-table-root');

    async function loadKv() {
      const ns = tabRoot.querySelector('#kv-filter-ns').value.trim();
      const search = tabRoot.querySelector('#kv-filter-search').value.trim();
      try {
        const args = { limit: 100 };
        if (ns) args.namespace = ns;
        if (search) args.search = search;
        const rows = await callRpc(ctx, 'memory.list', args);
        const list = Array.isArray(rows) ? rows : (rows?.items || []);

        kvTableRoot.innerHTML = dataTable({
          columns: [
            { key: 'namespace', label: 'Namespace', render: (r) => badge(r.namespace, 'info') },
            { key: 'key', label: 'Key', render: (r) => `<span class="mono" style="font-weight:600;">${esc(r.key)}</span>` },
            {
              key: 'value',
              label: 'Value',
              render: (r) => `<code style="font-size:11px;color:var(--ink-muted);">${esc(formatJsonPreview(r.value, 80))}</code>`,
            },
            { key: 'agent_id', label: 'Agent' },
            { key: 'updated_at', label: 'Updated', render: (r) => esc(fmtTime(r.updated_at || r.created_at)) },
            {
              key: '_actions',
              label: 'Actions',
              align: 'right',
              render: (r) => `
                <button class="btn btn-danger btn-xs kv-del-btn" data-ns="${esc(r.namespace)}" data-key="${esc(r.key)}">Delete</button>
              `,
            },
          ],
          rows: list,
          emptyText: 'No KV entries stored',
        });

        kvTableRoot.querySelectorAll('.kv-del-btn').forEach((btn) => {
          btn.addEventListener('click', async () => {
            const namespace = btn.dataset.ns;
            const key = btn.dataset.key;
            try {
              await callRpc(ctx, 'memory.delete', { namespace, key });
              showToast(`Deleted KV ${namespace}/${key}`, 'ok');
              await loadKv();
            } catch (err) {
              showToast(`Delete failed: ${err.message}`, 'err');
            }
          });
        });
      } catch (err) {
        kvTableRoot.innerHTML = emptyState('Failed to load KV store', err.message);
      }
    }

    tabRoot.querySelector('#kv-set-form').addEventListener('submit', async (e) => {
      e.preventDefault();
      const namespace = tabRoot.querySelector('#kv-set-ns').value.trim();
      const key = tabRoot.querySelector('#kv-set-key').value.trim();
      const rawVal = tabRoot.querySelector('#kv-set-val').value;
      const ttlRaw = tabRoot.querySelector('#kv-set-ttl').value.trim();
      if (!namespace || !key) return;
      try {
        const args = { namespace, key, value: parseKvValue(rawVal) };
        if (ttlRaw) args.ttl_seconds = Number(ttlRaw);
        await callRpc(ctx, 'memory.set', args);
        showToast(`Saved KV ${namespace}/${key}`, 'ok');
        tabRoot.querySelector('#kv-set-key').value = '';
        tabRoot.querySelector('#kv-set-val').value = '';
        tabRoot.querySelector('#kv-set-ttl').value = '';
        await loadKv();
      } catch (err) {
        showToast(`Set KV failed: ${err.message}`, 'err');
      }
    });

    tabRoot.querySelector('#kv-refresh-btn').addEventListener('click', loadKv);
    tabRoot.querySelector('#kv-filter-ns').addEventListener('change', loadKv);
    tabRoot.querySelector('#kv-filter-search').addEventListener('change', loadKv);

    // --- Episodic Log loader & handlers ---
    const epTableRoot = tabRoot.querySelector('#ep-table-root');

    async function loadEpisodes() {
      try {
        const rows = await callRpc(ctx, 'memory.episode.list', { limit: 50 });
        const list = Array.isArray(rows) ? rows : (rows?.episodes || []);

        epTableRoot.innerHTML = dataTable({
          columns: [
            { key: 'id', label: 'ID', render: (r) => `<span class="mono">#${esc(r.id)}</span>` },
            { key: 'kind', label: 'Kind', render: (r) => badge(r.kind || 'event', 'neutral') },
            { key: 'summary', label: 'Summary', render: (r) => `<span style="font-family:var(--sans);">${esc(r.summary)}</span>` },
            {
              key: 'tags',
              label: 'Tags',
              render: (r) => (Array.isArray(r.tags) && r.tags.length > 0
                ? r.tags.map((t) => badge(t, 'info')).join(' ')
                : '<span style="color:var(--ink-dim);">—</span>'),
            },
            { key: 'agent_id', label: 'Agent' },
            { key: 'created_at', label: 'Created', render: (r) => esc(fmtTime(r.created_at)) },
          ],
          rows: list,
          emptyText: 'No episodes recorded yet',
        });
      } catch (err) {
        epTableRoot.innerHTML = emptyState('Failed to load episodes', err.message);
      }
    }

    tabRoot.querySelector('#ep-add-form').addEventListener('submit', async (e) => {
      e.preventDefault();
      const kind = tabRoot.querySelector('#ep-kind').value.trim() || 'note';
      const summary = tabRoot.querySelector('#ep-summary').value.trim();
      const tagsRaw = tabRoot.querySelector('#ep-tags').value.trim();
      if (!summary) return;
      const tags = tagsRaw ? tagsRaw.split(',').map((t) => t.trim()).filter(Boolean) : [];
      try {
        await callRpc(ctx, 'memory.episode.add', { kind, summary, tags, data: {} });
        showToast('Episode recorded', 'ok');
        tabRoot.querySelector('#ep-summary').value = '';
        tabRoot.querySelector('#ep-tags').value = '';
        await loadEpisodes();
      } catch (err) {
        showToast(`Add episode failed: ${err.message}`, 'err');
      }
    });

    tabRoot.querySelector('#ep-compact-btn').addEventListener('click', async () => {
      const keepRecent = Number(tabRoot.querySelector('#ep-compact-keep').value);
      try {
        const res = await callRpc(ctx, 'memory.compact', {
          keep_recent: Number.isFinite(keepRecent) ? keepRecent : 5,
          max_batch: 50,
        });
        const compacted = res?.compacted_count ?? res?.compacted ?? 0;
        showToast(`Compacted ${compacted} old episode(s)`, compacted > 0 ? 'ok' : 'info');
        await loadEpisodes();
      } catch (err) {
        showToast(`Compact failed: ${err.message}`, 'err');
      }
    });

    tabRoot.querySelector('#ep-refresh-btn').addEventListener('click', loadEpisodes);

    await Promise.all([loadKv(), loadEpisodes()]);
  }

  // =========================================================================
  // TAB 2: JOBS & TIMERS
  // =========================================================================
  async function renderJobsTab() {
    tabRoot.innerHTML = `
      <!-- Jobs Panel -->
      <div class="panel">
        <div class="panel-header">
          <div class="panel-title">Background Job Queue</div>
          <div style="display:flex;gap:8px;align-items:center;">
            <select id="job-status-filter" class="select select-sm">
              <option value="">All Statuses</option>
              <option value="queued">queued</option>
              <option value="running">running</option>
              <option value="completed">completed</option>
              <option value="failed">failed</option>
              <option value="cancelled">cancelled</option>
            </select>
            <button id="job-run-pending-btn" class="btn btn-primary btn-sm">▶ Run Pending</button>
            <button id="job-refresh-btn" class="btn btn-sm">↻ Refresh</button>
          </div>
        </div>
        <div class="panel-body">
          <form id="job-submit-form" style="display:grid;grid-template-columns:180px 1fr 78px 78px 78px auto;gap:8px;margin-bottom:14px;align-items:center;">
            <input id="job-cmd" class="input mono" placeholder="command (e.g. system.status)" required />
            <input id="job-args" class="input mono" placeholder='args JSON (default {})' value="{}" />
            <input id="job-priority" class="input mono" type="number" value="0" title="Priority (higher runs first)" placeholder="prio" />
            <input id="job-delay" class="input mono" type="number" min="0" step="0.5" value="0" title="Delay (s)" placeholder="delay s" />
            <input id="job-attempts" class="input mono" type="number" min="1" value="1" title="Max attempts" placeholder="retries" />
            <button type="submit" class="btn btn-primary btn-sm">Submit Job</button>
          </form>
          <div id="jobs-table-root">${emptyState('Loading jobs...')}</div>
        </div>
      </div>

      <!-- Timers Panel -->
      <div class="panel">
        <div class="panel-header">
          <div class="panel-title">Recurring Timers</div>
          <button id="timer-refresh-btn" class="btn btn-sm">↻ Refresh</button>
        </div>
        <div class="panel-body">
          <form id="timer-create-form" style="display:grid;grid-template-columns:150px 180px 95px 1fr auto auto;gap:8px;margin-bottom:14px;align-items:center;">
            <input id="timer-name" class="input" placeholder="timer name" required />
            <input id="timer-cmd" class="input mono" placeholder="command (e.g. system.status)" required />
            <input id="timer-interval" class="input mono" type="number" min="1" step="1" value="60" placeholder="interval (s)" required />
            <input id="timer-args" class="input mono" placeholder='args JSON (default {})' value="{}" />
            <label style="display:flex;align-items:center;gap:4px;font-size:11px;color:var(--ink-muted);white-space:nowrap;">
              <input id="timer-immediate" type="checkbox" /> Now
            </label>
            <button type="submit" class="btn btn-primary btn-sm">Create Timer</button>
          </form>
          <div id="timers-table-root">${emptyState('Loading timers...')}</div>
        </div>
      </div>
    `;

    const jobsTableRoot = tabRoot.querySelector('#jobs-table-root');
    const timersTableRoot = tabRoot.querySelector('#timers-table-root');

    async function loadJobs() {
      const status = tabRoot.querySelector('#job-status-filter').value;
      try {
        const args = { limit: 100 };
        if (status) args.status = status;
        const data = await callRpc(ctx, 'job.list', args);
        const jobs = Array.isArray(data) ? data : (data?.jobs || []);

        jobsTableRoot.innerHTML = dataTable({
          columns: [
            { key: 'job_id', label: 'Job ID', render: (r) => `<span class="mono" title="${esc(r.job_id)}">${esc(shortHash(r.job_id, 10, 6))}</span>` },
            { key: 'command', label: 'Command', render: (r) => `<span class="mono" style="font-weight:600;">${esc(r.command)}</span>` },
            { key: 'status', label: 'Status', render: (r) => badge(r.status, statusTone(r.status)) },
            { key: 'priority', label: 'Prio', align: 'right' },
            { key: 'attempt', label: 'Attempts', align: 'right', render: (r) => `${esc(r.attempt ?? 0)}/${esc(r.max_attempts ?? 1)}` },
            { key: 'agent_id', label: 'Agent' },
            { key: 'updated_at', label: 'Updated', render: (r) => esc(fmtTime(r.updated_at || r.created_at)) },
            {
              key: '_actions',
              label: 'Actions',
              align: 'right',
              render: (r) => {
                const canCancel = ['queued', 'pending', 'running'].includes(String(r.status || '').toLowerCase());
                return `
                  <div style="display:inline-flex;gap:4px;">
                    <button class="btn btn-xs job-inspect-btn" data-id="${esc(r.job_id)}">Inspect</button>
                    ${canCancel ? `<button class="btn btn-danger btn-xs job-cancel-btn" data-id="${esc(r.job_id)}">Cancel</button>` : ''}
                  </div>
                `;
              },
            },
          ],
          rows: jobs,
          emptyText: 'No jobs found',
        });

        const byId = new Map(jobs.map((j) => [j.job_id, j]));
        jobsTableRoot.querySelectorAll('.job-inspect-btn').forEach((btn) => {
          btn.addEventListener('click', () => {
            const job = byId.get(btn.dataset.id);
            if (!job) return;
            openModal({
              title: `Job ${job.job_id}`,
              bodyHtml: `
                ${kvGrid([
                  ['Job ID', job.job_id],
                  ['Command', job.command],
                  ['Status', job.status],
                  ['Agent', job.agent_id],
                  ['Priority', job.priority],
                  ['Attempts', `${job.attempt ?? 0} / ${job.max_attempts ?? 1}`],
                  ['Created', fmtTime(job.created_at)],
                  ['Updated', fmtTime(job.updated_at)],
                ])}
                <div style="margin-top:12px;">
                  <div style="font-size:11px;color:var(--ink-muted);margin-bottom:4px;">ARGS</div>
                  <pre class="mono" style="padding:8px;background:var(--bg-canvas);border:1px solid var(--border);border-radius:4px;font-size:11px;overflow-x:auto;">${esc(JSON.stringify(job.args ?? {}, null, 2))}</pre>
                </div>
                <div style="margin-top:12px;">
                  <div style="font-size:11px;color:var(--ink-muted);margin-bottom:4px;">RESULT / ERROR</div>
                  <pre class="mono" style="padding:8px;background:var(--bg-canvas);border:1px solid var(--border);border-radius:4px;font-size:11px;overflow-x:auto;">${esc(JSON.stringify(job.error ?? job.result ?? null, null, 2))}</pre>
                </div>
              `,
            });
          });
        });

        jobsTableRoot.querySelectorAll('.job-cancel-btn').forEach((btn) => {
          btn.addEventListener('click', async () => {
            const jobId = btn.dataset.id;
            try {
              await callRpc(ctx, 'job.cancel', { job_id: jobId });
              showToast(`Cancelled job ${shortHash(jobId)}`, 'warn');
              await loadJobs();
            } catch (err) {
              showToast(`Cancel failed: ${err.message}`, 'err');
            }
          });
        });
      } catch (err) {
        jobsTableRoot.innerHTML = emptyState('Failed to load jobs', err.message);
      }
    }

    async function loadTimers() {
      try {
        const data = await callRpc(ctx, 'timer.list', {});
        const timers = Array.isArray(data) ? data : (data?.timers || []);

        timersTableRoot.innerHTML = dataTable({
          columns: [
            { key: 'timer_id', label: 'Timer ID', render: (r) => `<span class="mono" title="${esc(r.timer_id)}">${esc(shortHash(r.timer_id, 10, 6))}</span>` },
            { key: 'name', label: 'Name', render: (r) => `<span style="font-weight:600;">${esc(r.name)}</span>` },
            { key: 'command', label: 'Command', render: (r) => `<span class="mono">${esc(r.command)}</span>` },
            { key: 'interval_s', label: 'Interval', align: 'right', render: (r) => `${esc(r.interval_s)}s` },
            { key: 'enabled', label: 'State', render: (r) => badge(r.enabled ? 'ENABLED' : 'DISABLED', r.enabled ? 'ok' : 'warn') },
            { key: 'next_run_at', label: 'Next Run', render: (r) => esc(fmtEpochOrIso(r.next_run_at)) },
            { key: 'last_run_at', label: 'Last Run', render: (r) => esc(fmtEpochOrIso(r.last_run_at)) },
            {
              key: '_actions',
              label: 'Actions',
              align: 'right',
              render: (r) => `<button class="btn btn-danger btn-xs timer-del-btn" data-id="${esc(r.timer_id)}">Delete</button>`,
            },
          ],
          rows: timers,
          emptyText: 'No timers configured',
        });

        timersTableRoot.querySelectorAll('.timer-del-btn').forEach((btn) => {
          btn.addEventListener('click', async () => {
            const timerId = btn.dataset.id;
            try {
              await callRpc(ctx, 'timer.delete', { timer_id: timerId });
              showToast(`Deleted timer ${shortHash(timerId)}`, 'ok');
              await loadTimers();
            } catch (err) {
              showToast(`Delete timer failed: ${err.message}`, 'err');
            }
          });
        });
      } catch (err) {
        timersTableRoot.innerHTML = emptyState('Failed to load timers', err.message);
      }
    }

    tabRoot.querySelector('#job-submit-form').addEventListener('submit', async (e) => {
      e.preventDefault();
      const command = tabRoot.querySelector('#job-cmd').value.trim();
      const argsRaw = tabRoot.querySelector('#job-args').value;
      const priority = Number(tabRoot.querySelector('#job-priority').value) || 0;
      const delay_s = Number(tabRoot.querySelector('#job-delay').value) || 0;
      const max_attempts = Math.max(1, Number(tabRoot.querySelector('#job-attempts').value) || 1);
      if (!command) return;
      let parsedArgs;
      try {
        parsedArgs = parseJsonInput(argsRaw, {});
      } catch (err) {
        showToast(`Invalid args JSON: ${err.message}`, 'err');
        return;
      }
      try {
        const res = await callRpc(ctx, 'job.submit', { command, args: parsedArgs, priority, delay_s, max_attempts });
        showToast(`Enqueued job ${shortHash(res?.job_id || '')}`, 'ok');
        tabRoot.querySelector('#job-cmd').value = '';
        await loadJobs();
      } catch (err) {
        showToast(`Submit job failed: ${err.message}`, 'err');
      }
    });

    tabRoot.querySelector('#job-run-pending-btn').addEventListener('click', async () => {
      try {
        const res = await callRpc(ctx, 'job.run_pending', { limit: 10 });
        const count = res?.processed ?? res?.executed ?? (Array.isArray(res?.jobs) ? res.jobs.length : 0);
        showToast(`Processed ${count} pending job(s)`, 'ok');
        await loadJobs();
      } catch (err) {
        showToast(`Run pending failed: ${err.message}`, 'err');
      }
    });

    tabRoot.querySelector('#job-refresh-btn').addEventListener('click', loadJobs);
    tabRoot.querySelector('#job-status-filter').addEventListener('change', loadJobs);

    tabRoot.querySelector('#timer-create-form').addEventListener('submit', async (e) => {
      e.preventDefault();
      const name = tabRoot.querySelector('#timer-name').value.trim();
      const command = tabRoot.querySelector('#timer-cmd').value.trim();
      const interval_s = Number(tabRoot.querySelector('#timer-interval').value);
      const argsRaw = tabRoot.querySelector('#timer-args').value;
      const start_immediately = tabRoot.querySelector('#timer-immediate').checked;
      if (!name || !command || !(interval_s > 0)) return;
      let parsedArgs;
      try {
        parsedArgs = parseJsonInput(argsRaw, {});
      } catch (err) {
        showToast(`Invalid timer args JSON: ${err.message}`, 'err');
        return;
      }
      try {
        const res = await callRpc(ctx, 'timer.create', {
          name,
          command,
          interval_s,
          args: parsedArgs,
          start_immediately,
        });
        showToast(`Created timer "${res?.name || name}"`, 'ok');
        tabRoot.querySelector('#timer-name').value = '';
        tabRoot.querySelector('#timer-cmd').value = '';
        await loadTimers();
      } catch (err) {
        showToast(`Create timer failed: ${err.message}`, 'err');
      }
    });

    tabRoot.querySelector('#timer-refresh-btn').addEventListener('click', loadTimers);

    await Promise.all([loadJobs(), loadTimers()]);
  }

  // =========================================================================
  // TAB 3: DAG WORKFLOWS
  // =========================================================================
  async function renderWorkflowsTab() {
    tabRoot.innerHTML = `
      <div style="display:grid;grid-template-columns:minmax(0,1.2fr) minmax(320px,1fr);gap:16px;align-items:start;">
        <!-- Left: Workflow Runs Table + Detail -->
        <div>
          <div class="panel">
            <div class="panel-header">
              <div class="panel-title">Workflow Runs</div>
              <button id="wf-refresh-btn" class="btn btn-sm">↻ Refresh</button>
            </div>
            <div class="panel-body" style="padding:0;">
              <div id="wf-table-root">${emptyState('Loading workflows...')}</div>
            </div>
          </div>

          <div class="panel">
            <div class="panel-header">
              <div class="panel-title">DAG Wave &amp; Step Inspector</div>
              <span id="wf-detail-id" class="mono" style="font-size:11px;color:var(--ink-muted);">Select a workflow run</span>
            </div>
            <div class="panel-body" id="wf-detail-root">
              ${emptyState('No workflow selected', 'Click any workflow run above to inspect its DAG waves and step results.')}
            </div>
          </div>
        </div>

        <!-- Right: Run Workflow JSON Editor -->
        <div class="panel">
          <div class="panel-header">
            <div class="panel-title">Run DAG Workflow</div>
            <button id="wf-reset-tpl-btn" class="btn btn-ghost btn-xs">Reset Template</button>
          </div>
          <div class="panel-body">
            <div style="font-size:11px;color:var(--ink-muted);margin-bottom:8px;">
              Provide a JSON payload with <code>name</code>, <code>steps</code> (each having <code>id</code>, <code>command</code>, <code>args</code>, <code>depends_on</code>), and optional <code>inputs</code>.
            </div>
            <textarea id="wf-json-editor" class="textarea mono" rows="18" style="width:100%;font-size:11px;line-height:1.5;resize:vertical;">${esc(DEFAULT_WORKFLOW_JSON)}</textarea>
            <div style="display:flex;justify-content:flex-end;gap:8px;margin-top:10px;">
              <button id="wf-run-btn" class="btn btn-primary">▶ Run Workflow</button>
            </div>
          </div>
        </div>
      </div>
    `;

    const wfTableRoot = tabRoot.querySelector('#wf-table-root');
    const wfDetailRoot = tabRoot.querySelector('#wf-detail-root');
    const wfDetailIdEl = tabRoot.querySelector('#wf-detail-id');
    const wfEditor = tabRoot.querySelector('#wf-json-editor');

    async function loadWorkflowDetail(runId) {
      selectedWorkflowId = runId;
      wfDetailIdEl.textContent = runId;
      wfDetailRoot.innerHTML = emptyState('Loading workflow run...');
      try {
        const wf = await callRpc(ctx, 'workflow.get', { run_id: runId });
        const steps = Array.isArray(wf?.dag?.steps) ? wf.dag.steps : [];
        const results = wf?.results || {};
        const waves = computeDagWaves(steps);

        wfDetailRoot.innerHTML = `
          ${kvGrid([
            ['Run ID', wf.run_id],
            ['Name', wf.name],
            ['Status', wf.status],
            ['Agent', wf.agent_id],
            ['Created', fmtTime(wf.created_at)],
            ['Updated', fmtTime(wf.updated_at)],
          ])}
          <div style="margin-top:14px;display:flex;flex-direction:column;gap:12px;">
            ${waves.length === 0 ? emptyState('No DAG steps defined') : waves.map((waveSteps, wIdx) => `
              <div style="border:1px solid var(--border);border-radius:6px;background:var(--bg-canvas);padding:10px;">
                <div class="mono" style="font-size:10px;text-transform:uppercase;letter-spacing:0.6px;color:var(--ink-muted);margin-bottom:8px;">
                  Wave ${wIdx + 1} (${waveSteps.length} step${waveSteps.length === 1 ? '' : 's'})
                </div>
                <div style="display:flex;flex-direction:column;gap:8px;">
                  ${waveSteps.map((step) => {
                    const res = results[step.id] || {};
                    const stStatus = res.status || (res.ok === true ? 'completed' : res.ok === false ? 'failed' : 'pending');
                    const deps = Array.isArray(step.depends_on) && step.depends_on.length > 0
                      ? `depends_on: ${step.depends_on.join(', ')}`
                      : 'root step';
                    return `
                      <div style="background:var(--bg-surface);border:1px solid var(--border);border-radius:4px;padding:10px;">
                        <div style="display:flex;align-items:center;justify-content:space-between;gap:8px;">
                          <div style="display:flex;align-items:center;gap:8px;">
                            <span class="mono" style="font-weight:600;color:var(--ink);">${esc(step.id)}</span>
                            <span class="mono" style="color:var(--info);font-size:11px;">${esc(step.command)}</span>
                          </div>
                          <div style="display:flex;align-items:center;gap:6px;">
                            ${res.attempts ? `<span class="mono" style="font-size:10px;color:var(--ink-dim);">attempts: ${esc(res.attempts)}</span>` : ''}
                            ${badge(stStatus, statusTone(stStatus))}
                          </div>
                        </div>
                        <div class="mono" style="font-size:10px;color:var(--ink-dim);margin-top:4px;">${esc(deps)}</div>
                        ${res.error ? `<pre class="mono" style="margin-top:6px;padding:6px;background:rgba(248,81,73,0.08);border:1px solid rgba(248,81,73,0.25);border-radius:4px;font-size:11px;color:var(--err);overflow-x:auto;">${esc(typeof res.error === 'string' ? res.error : JSON.stringify(res.error, null, 2))}</pre>` : ''}
                        ${res.data !== undefined ? `<pre class="mono" style="margin-top:6px;padding:6px;background:var(--bg-elevated);border:1px solid var(--border);border-radius:4px;font-size:11px;max-height:180px;overflow:auto;">${esc(JSON.stringify(res.data, null, 2))}</pre>` : ''}
                      </div>
                    `;
                  }).join('')}
                </div>
              </div>
            `).join('')}
          </div>
        `;
      } catch (err) {
        wfDetailRoot.innerHTML = emptyState('Failed to load workflow detail', err.message);
      }
    }

    async function loadWorkflows() {
      try {
        const data = await callRpc(ctx, 'workflow.list', { limit: 50 });
        const list = Array.isArray(data) ? data : (data?.workflows || []);

        wfTableRoot.innerHTML = dataTable({
          columns: [
            { key: 'run_id', label: 'Run ID', render: (r) => `<span class="mono" title="${esc(r.run_id)}">${esc(shortHash(r.run_id, 10, 6))}</span>` },
            { key: 'name', label: 'Name', render: (r) => `<span style="font-weight:600;">${esc(r.name)}</span>` },
            { key: 'status', label: 'Status', render: (r) => badge(r.status, statusTone(r.status)) },
            { key: '_steps', label: 'Steps', align: 'right', render: (r) => esc(Array.isArray(r.dag?.steps) ? r.dag.steps.length : Object.keys(r.results || {}).length) },
            { key: 'agent_id', label: 'Agent' },
            { key: 'created_at', label: 'Created', render: (r) => esc(fmtTime(r.created_at)) },
          ],
          rows: list,
          emptyText: 'No workflow runs yet',
          rowAttrs: (r) => `class="wf-row" data-run-id="${esc(r.run_id)}" style="cursor:pointer;${r.run_id === selectedWorkflowId ? 'background:var(--bg-elevated);' : ''}"`,
        });

        wfTableRoot.querySelectorAll('.wf-row').forEach((tr) => {
          tr.addEventListener('click', () => {
            const runId = tr.dataset.runId;
            if (runId) loadWorkflowDetail(runId);
          });
        });

        if (selectedWorkflowId && list.some((w) => w.run_id === selectedWorkflowId)) {
          await loadWorkflowDetail(selectedWorkflowId);
        } else if (list.length > 0 && !selectedWorkflowId) {
          await loadWorkflowDetail(list[0].run_id);
        }
      } catch (err) {
        wfTableRoot.innerHTML = emptyState('Failed to load workflows', err.message);
      }
    }

    tabRoot.querySelector('#wf-reset-tpl-btn').addEventListener('click', () => {
      wfEditor.value = DEFAULT_WORKFLOW_JSON;
    });

    tabRoot.querySelector('#wf-run-btn').addEventListener('click', async () => {
      let payload;
      try {
        payload = JSON.parse(wfEditor.value);
      } catch (err) {
        showToast(`Invalid workflow JSON: ${err.message}`, 'err');
        return;
      }
      if (!payload || !payload.name || !Array.isArray(payload.steps) || payload.steps.length === 0) {
        showToast('Workflow JSON requires "name" and non-empty "steps" array', 'warn');
        return;
      }
      try {
        const res = await callRpc(ctx, 'workflow.run', {
          name: payload.name,
          steps: payload.steps,
          inputs: payload.inputs || {},
        });
        showToast(`Workflow "${res?.name || payload.name}" finished (${res?.status || 'ok'})`, res?.status === 'failed' ? 'warn' : 'ok');
        if (res?.run_id) selectedWorkflowId = res.run_id;
        await loadWorkflows();
      } catch (err) {
        showToast(`Workflow run failed: ${err.message}`, 'err');
      }
    });

    tabRoot.querySelector('#wf-refresh-btn').addEventListener('click', loadWorkflows);

    await loadWorkflows();
  }

  await renderActiveTab();
}
