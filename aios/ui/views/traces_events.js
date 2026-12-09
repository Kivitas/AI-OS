/**
 * AIOS Control Plane — Distributed Traces Waterfall & Live EventBus SSE View
 * 100% live backend calls via /v1/rpc and EventSource /v1/events/stream.
 */

import { esc, shortHash, fmtTime, fmtDuration, exitCodeBadge } from '../lib/format.js';
import { badge, emptyState, dataTable, kvGrid, showToast, openModal } from '../lib/components.js';

function getActiveAgent(ctx) {
  if (ctx && typeof ctx.getActiveAgent === 'function') {
    return ctx.getActiveAgent() || 'root';
  }
  if (ctx && ctx.activeAgent) return ctx.activeAgent;
  const sel = document.getElementById('agent-select');
  if (sel && sel.value) return sel.value;
  return 'root';
}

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

const KNOWN_SSE_TOPICS = [
  'message',
  'command.started',
  'command.completed',
  'command.failed',
  'kernel.command',
  'kernel.command.completed',
  'agent.created',
  'agent.updated',
  'agent.deleted',
  'agent.spawned',
  'agent.stopped',
  'memory.set',
  'memory.deleted',
  'memory.episode.added',
  'memory.compacted',
  'job.submitted',
  'job.started',
  'job.completed',
  'job.failed',
  'job.cancelled',
  'timer.created',
  'timer.triggered',
  'timer.deleted',
  'workflow.started',
  'workflow.step.completed',
  'workflow.completed',
  'workflow.failed',
  'wallet.transfer',
  'wallet.approval.requested',
  'wallet.approval.decided',
  'wallet.escrow.created',
  'wallet.escrow.released',
  'browser.navigated',
  'browser.action',
  'policy.denied',
  'system.heartbeat',
];

function flattenSpanTree(roots, depth = 0, out = []) {
  if (!Array.isArray(roots)) return out;
  for (const node of roots) {
    out.push({ span: node, depth });
    if (Array.isArray(node.children) && node.children.length > 0) {
      flattenSpanTree(node.children, depth + 1, out);
    }
  }
  return out;
}

function previewArgs(args) {
  if (!args || typeof args !== 'object') return '';
  const keys = Object.keys(args);
  if (keys.length === 0) return '{}';
  const raw = JSON.stringify(args);
  return raw.length > 72 ? `${raw.slice(0, 72)}…` : raw;
}

export async function renderView(container, ctx) {
  let destroyed = false;
  let es = null;
  let paused = false;
  let pausedBufferCount = 0;
  let currentTopic = '*';
  let selectedTraceId = window.__aiosSelectedTraceId || sessionStorage.getItem('aios_selected_trace_id') || null;
  window.__aiosSelectedTraceId = null;
  try { sessionStorage.removeItem('aios_selected_trace_id'); } catch {}

  const seenEventKeys = new Set();
  const registeredTopics = new Set(KNOWN_SSE_TOPICS);
  let liveEvents = [];

  container.innerHTML = `
    <div style="display:flex;align-items:center;justify-content:space-between;margin-bottom:16px;gap:12px;flex-wrap:wrap;">
      <div>
        <h2 style="font-size:16px;font-weight:600;color:var(--ink);">Distributed Traces &amp; Live EventBus</h2>
        <div style="font-size:11px;color:var(--ink-muted);margin-top:2px;">
          Inspect parent-child span latency waterfalls, run deterministic trace replays, and tail live kernel SSE events.
        </div>
      </div>
    </div>

    <div style="display:grid;grid-template-columns:minmax(0,1.35fr) minmax(340px,1fr);gap:16px;align-items:start;">
      <!-- LEFT COLUMN: Distributed Traces & Latency Waterfall -->
      <div style="min-width:0;">
        <div class="panel">
          <div class="panel-header">
            <div class="panel-title">Distributed Traces</div>
            <div style="display:flex;gap:8px;align-items:center;">
              <input id="trace-agent-filter" class="input mono" style="width:130px;padding:4px 8px;font-size:11px;" placeholder="agent_id filter" />
              <button id="trace-refresh-btn" class="btn btn-sm">↻ Refresh</button>
            </div>
          </div>
          <div class="panel-body" style="padding:0;max-height:300px;overflow-y:auto;">
            <div id="trace-list-root">${emptyState('Loading traces...')}</div>
          </div>
        </div>

        <div class="panel">
          <div class="panel-header">
            <div>
              <div class="panel-title">Latency Waterfall</div>
              <div id="waterfall-subtitle" class="mono" style="font-size:10px;color:var(--ink-muted);margin-top:2px;">
                Select a trace above to inspect spans
              </div>
            </div>
            <div style="display:flex;gap:6px;align-items:center;">
              <button id="replay-dry-btn" class="btn btn-sm" disabled>Replay (Dry Run)</button>
              <button id="replay-live-btn" class="btn btn-primary btn-sm" disabled>Replay (Live)</button>
            </div>
          </div>
          <div class="panel-body" id="waterfall-root">
            ${emptyState('No trace selected', 'Click any trace row to load its Parent -> Child latency waterfall.')}
          </div>
        </div>

        <div id="replay-panel" class="panel" style="display:none;">
          <div class="panel-header">
            <div class="panel-title">Trace Replay Verification</div>
            <span id="replay-summary-badge"></span>
          </div>
          <div class="panel-body" id="replay-root"></div>
        </div>
      </div>

      <!-- RIGHT COLUMN: Live EventBus SSE Stream -->
      <div style="min-width:0;">
        <div class="panel">
          <div class="panel-header">
            <div style="display:flex;align-items:center;gap:8px;">
              <div class="panel-title">Live EventBus SSE</div>
              <span id="sse-status-pill" class="pill mono">
                <span class="pill-dot"></span>
                <span class="pill-text">CONNECTING</span>
              </span>
            </div>
            <div style="display:flex;gap:6px;">
              <button id="sse-pause-btn" class="btn btn-sm">Pause</button>
              <button id="sse-clear-btn" class="btn btn-ghost btn-sm">Clear</button>
            </div>
          </div>
          <div class="panel-body">
            <form id="sse-topic-form" style="display:flex;gap:6px;margin-bottom:12px;">
              <input id="sse-topic-input" class="input mono" style="flex:1;" value="*" placeholder="Topic filter (e.g. *, wallet.*, job.*)" />
              <button type="submit" class="btn btn-sm btn-primary">Subscribe</button>
            </form>

            <div id="sse-feed" style="max-height:360px;overflow-y:auto;display:flex;flex-direction:column;gap:8px;padding-right:2px;">
              ${emptyState('Waiting for live events...', 'Subscribed to /v1/events/stream')}
            </div>
          </div>
        </div>

        <div class="panel">
          <div class="panel-header">
            <div class="panel-title">Publish Event</div>
            <span class="mono" style="font-size:10px;color:var(--ink-dim);">bus.publish</span>
          </div>
          <div class="panel-body">
            <form id="bus-publish-form" style="display:flex;flex-direction:column;gap:8px;">
              <input id="pub-topic" class="input mono" placeholder="topic (e.g. demo.ping)" required />
              <textarea id="pub-payload" class="textarea mono" rows="4" style="width:100%;font-size:11px;">{"source": "control-plane", "ok": true}</textarea>
              <div style="display:flex;justify-content:flex-end;">
                <button type="submit" class="btn btn-primary btn-sm">Publish Event</button>
              </div>
            </form>
          </div>
        </div>
      </div>
    </div>
  `;

  // =========================================================================
  // LEFT: TRACES & WATERFALL
  // =========================================================================
  const traceListRoot = container.querySelector('#trace-list-root');
  const waterfallRoot = container.querySelector('#waterfall-root');
  const waterfallSubtitle = container.querySelector('#waterfall-subtitle');
  const replayDryBtn = container.querySelector('#replay-dry-btn');
  const replayLiveBtn = container.querySelector('#replay-live-btn');
  const replayPanel = container.querySelector('#replay-panel');
  const replayRoot = container.querySelector('#replay-root');
  const replaySummaryBadge = container.querySelector('#replay-summary-badge');

  async function loadTraceWaterfall(traceId) {
    if (!traceId) return;
    selectedTraceId = traceId;
    replayDryBtn.disabled = false;
    replayLiveBtn.disabled = false;
    replayPanel.style.display = 'none';
    waterfallSubtitle.textContent = `trace_id: ${traceId} — loading...`;
    waterfallRoot.innerHTML = emptyState('Loading span tree...');

    // Highlight active row in table
    traceListRoot.querySelectorAll('.trace-row').forEach((tr) => {
      tr.style.background = tr.dataset.traceId === traceId ? 'var(--bg-elevated)' : '';
    });

    try {
      const tree = await callRpc(ctx, 'trace.tree', { trace_id: traceId });
      const roots = Array.isArray(tree?.roots) ? tree.roots : [];
      const flat = flattenSpanTree(roots);
      const totalMs = Math.max(
        0.001,
        Number(tree?.total_duration_ms) || flat.reduce((acc, x) => Math.max(acc, Number(x.span.duration_ms) || 0), 0.001)
      );

      waterfallSubtitle.textContent = `${traceId} · ${tree?.span_count ?? flat.length} span(s) · total ${fmtDuration(totalMs)}`;

      if (flat.length === 0) {
        waterfallRoot.innerHTML = emptyState('No spans in trace', traceId);
        return;
      }

      // Compute earliest timestamp for proportional horizontal offset
      const startTimes = flat
        .map((x) => (x.span.started_at ? Date.parse(x.span.started_at) : NaN))
        .filter((t) => Number.isFinite(t));
      const minStart = startTimes.length > 0 ? Math.min(...startTimes) : NaN;

      const bySpanId = new Map();
      const rowsHtml = flat.map(({ span, depth }) => {
        bySpanId.set(span.span_id, span);
        const dur = Number(span.duration_ms) || 0;
        const widthPct = Math.min(100, Math.max(2, (dur / totalMs) * 100));
        let leftPct = 0;
        if (Number.isFinite(minStart) && span.started_at) {
          const offsetMs = Math.max(0, Date.parse(span.started_at) - minStart);
          leftPct = Math.min(100 - widthPct, Math.max(0, (offsetMs / totalMs) * 100));
        }

        const ec = exitCodeBadge(span.exit_code ?? (span.ok ? 0 : 1));
        const barColor = span.ok === false || Number(span.exit_code) > 0 ? 'var(--err)' : 'var(--accent)';
        const indentPx = depth * 16;
        const prefix = depth > 0 ? '<span style="color:var(--ink-dim);margin-right:4px;">└─</span>' : '';
        const argsStr = previewArgs(span.args);

        return `
          <div class="waterfall-span-item" data-span-id="${esc(span.span_id)}" style="padding:6px 8px;border:1px solid var(--border);border-radius:4px;background:var(--bg-elevated);cursor:pointer;">
            <div class="waterfall-row">
              <div class="waterfall-label mono" style="width:210px;padding-left:${indentPx}px;color:var(--ink);" title="${esc(span.command)}">
                ${prefix}<strong>${esc(span.command)}</strong>
              </div>
              ${badge(ec.label, ec.tone)}
              <div class="waterfall-track" title="${esc(fmtDuration(dur))} / ${esc(fmtDuration(totalMs))}">
                <div class="waterfall-bar" style="left:${leftPct.toFixed(2)}%;width:${widthPct.toFixed(2)}%;background-color:${barColor};"></div>
              </div>
              <div class="mono" style="width:70px;text-align:right;color:var(--ink-muted);flex-shrink:0;">
                ${esc(fmtDuration(dur))}
              </div>
            </div>
            <div class="mono" style="margin-top:4px;padding-left:${indentPx}px;font-size:10px;color:var(--ink-dim);display:flex;justify-content:space-between;gap:8px;overflow:hidden;">
              <span style="overflow:hidden;text-overflow:ellipsis;white-space:nowrap;">args: ${esc(argsStr)}</span>
              <span style="flex-shrink:0;">agent: ${esc(span.agent_id || '-')}</span>
            </div>
          </div>
        `;
      }).join('');

      waterfallRoot.innerHTML = `<div class="waterfall-container">${rowsHtml}</div>`;

      waterfallRoot.querySelectorAll('.waterfall-span-item').forEach((el) => {
        el.addEventListener('click', () => {
          const sp = bySpanId.get(el.dataset.spanId);
          if (!sp) return;
          openModal({
            title: `Span ${sp.span_id} — ${sp.command}`,
            bodyHtml: `
              ${kvGrid([
                ['Span ID', sp.span_id],
                ['Trace ID', sp.trace_id],
                ['Parent Span', sp.parent_span_id || '(root)'],
                ['Command', sp.command],
                ['Agent', sp.agent_id],
                ['Exit Code', sp.exit_code],
                ['Duration', fmtDuration(sp.duration_ms)],
                ['Started At', fmtTime(sp.started_at)],
              ])}
              <div style="margin-top:12px;">
                <div style="font-size:11px;color:var(--ink-muted);margin-bottom:4px;">REDACTED ARGS</div>
                <pre class="mono" style="padding:8px;background:var(--bg-canvas);border:1px solid var(--border);border-radius:4px;font-size:11px;overflow-x:auto;">${esc(JSON.stringify(sp.args ?? {}, null, 2))}</pre>
              </div>
              <div style="margin-top:12px;">
                <div style="font-size:11px;color:var(--ink-muted);margin-bottom:4px;">RESULT SUMMARY</div>
                <pre class="mono" style="padding:8px;background:var(--bg-canvas);border:1px solid var(--border);border-radius:4px;font-size:11px;overflow-x:auto;">${esc(JSON.stringify(sp.result_summary ?? null, null, 2))}</pre>
              </div>
            `,
          });
        });
      });
    } catch (err) {
      waterfallRoot.innerHTML = emptyState('Failed to load trace tree', err.message);
      showToast(`Trace tree error: ${err.message}`, 'err');
    }
  }

  async function runReplay(dryRun) {
    if (!selectedTraceId) return;
    replayPanel.style.display = 'block';
    replaySummaryBadge.innerHTML = badge(dryRun ? 'RUNNING DRY REPLAY...' : 'RUNNING LIVE REPLAY...', 'info');
    replayRoot.innerHTML = emptyState('Replaying trace spans...');
    try {
      const res = await callRpc(ctx, 'trace.replay', {
        trace_id: selectedTraceId,
        dry_run: Boolean(dryRun),
      });
      const steps = Array.isArray(res?.steps) ? res.steps : [];
      const matchedAll = Boolean(res?.all_matched);
      replaySummaryBadge.innerHTML = `
        ${badge(res?.dry_run ? 'DRY RUN' : 'LIVE', res?.dry_run ? 'info' : 'warn')}
        ${badge(matchedAll ? 'ALL MATCHED' : 'MISMATCH', matchedAll ? 'ok' : 'err')}
      `;

      replayRoot.innerHTML = `
        <div class="mono" style="font-size:11px;color:var(--ink-muted);margin-bottom:10px;">
          replay_trace_id: <strong>${esc(res?.replay_trace_id || '-')}</strong> · spans: ${esc(res?.span_count ?? steps.length)}
        </div>
        ${dataTable({
          columns: [
            { key: 'span_id', label: 'Span', render: (r) => `<span class="mono">${esc(shortHash(r.span_id, 8, 4))}</span>` },
            { key: 'command', label: 'Command', render: (r) => `<span class="mono" style="font-weight:600;">${esc(r.command)}</span>` },
            { key: 'original_exit_code', label: 'Orig Exit', align: 'right', render: (r) => { const b = exitCodeBadge(r.original_exit_code); return badge(b.label, b.tone); } },
            { key: 'replayed_exit_code', label: 'Replay Exit', align: 'right', render: (r) => { const b = exitCodeBadge(r.replayed_exit_code); return badge(b.label, b.tone); } },
            { key: 'matched', label: 'Match', render: (r) => badge(r.matched ? 'MATCH' : 'DIFF', r.matched ? 'ok' : 'err') },
            { key: 'error', label: 'Error', render: (r) => r.error ? `<span style="color:var(--err);">${esc(r.error)}</span>` : '<span style="color:var(--ink-dim);">—</span>' },
          ],
          rows: steps,
          emptyText: 'No spans replayed',
        })}
      `;
      showToast(
        `${dryRun ? 'Dry-run' : 'Live'} replay complete: ${matchedAll ? 'all spans matched' : 'differences detected'}`,
        matchedAll ? 'ok' : 'warn'
      );
      if (!dryRun) {
        await loadTraces();
      }
    } catch (err) {
      replaySummaryBadge.innerHTML = badge('FAILED', 'err');
      replayRoot.innerHTML = emptyState('Replay failed', err.message);
      showToast(`Replay failed: ${err.message}`, 'err');
    }
  }

  replayDryBtn.addEventListener('click', () => runReplay(true));
  replayLiveBtn.addEventListener('click', () => runReplay(false));

  async function loadTraces() {
    const agentFilter = container.querySelector('#trace-agent-filter').value.trim();
    try {
      const args = { limit: 50 };
      if (agentFilter) args.agent_id = agentFilter;
      const data = await callRpc(ctx, 'trace.list', args);
      const traces = Array.isArray(data) ? data : (data?.traces || []);

      traceListRoot.innerHTML = dataTable({
        columns: [
          { key: 'trace_id', label: 'Trace ID', render: (r) => `<span class="mono" title="${esc(r.trace_id)}">${esc(shortHash(r.trace_id, 10, 6))}</span>` },
          { key: 'root_command', label: 'Root Command', render: (r) => `<span class="mono" style="font-weight:600;">${esc(r.root_command || '-')}</span>` },
          { key: 'agent_id', label: 'Agent' },
          { key: 'span_count', label: 'Spans', align: 'right' },
          { key: 'total_duration_ms', label: 'Total', align: 'right', render: (r) => esc(fmtDuration(r.total_duration_ms)) },
          { key: 'ok', label: 'Status', render: (r) => badge(r.ok ? 'OK' : 'ERR', r.ok ? 'ok' : 'err') },
        ],
        rows: traces,
        emptyText: 'No traces recorded yet',
        rowAttrs: (r) => `class="trace-row" data-trace-id="${esc(r.trace_id)}" style="cursor:pointer;${r.trace_id === selectedTraceId ? 'background:var(--bg-elevated);' : ''}"`,
      });

      traceListRoot.querySelectorAll('.trace-row').forEach((tr) => {
        tr.addEventListener('click', () => {
          const tid = tr.dataset.traceId;
          if (tid) loadTraceWaterfall(tid);
        });
      });

      if (selectedTraceId) {
        await loadTraceWaterfall(selectedTraceId);
      } else if (traces.length > 0) {
        await loadTraceWaterfall(traces[0].trace_id);
      }
    } catch (err) {
      traceListRoot.innerHTML = emptyState('Failed to load traces', err.message);
    }
  }

  container.querySelector('#trace-refresh-btn').addEventListener('click', loadTraces);
  container.querySelector('#trace-agent-filter').addEventListener('change', loadTraces);

  // External deep-link listener (e.g. from Terminal Drawer clickable trace_id)
  const onExternalSelectTrace = (ev) => {
    const tid = ev?.detail?.traceId;
    if (tid) {
      loadTraceWaterfall(tid);
    }
  };
  window.addEventListener('aios:select-trace', onExternalSelectTrace);

  // =========================================================================
  // RIGHT: LIVE EVENTBUS SSE STREAM
  // =========================================================================
  const sseFeed = container.querySelector('#sse-feed');
  const sseStatusPill = container.querySelector('#sse-status-pill');
  const ssePauseBtn = container.querySelector('#sse-pause-btn');
  const sseClearBtn = container.querySelector('#sse-clear-btn');
  const sseTopicInput = container.querySelector('#sse-topic-input');

  function setSsePill(state, text) {
    sseStatusPill.classList.toggle('active', state === 'live');
    const txt = sseStatusPill.querySelector('.pill-text');
    if (txt) txt.textContent = text;
  }

  function renderEventFeed() {
    if (liveEvents.length === 0) {
      sseFeed.innerHTML = emptyState('No events yet', `Subscribed to topic "${currentTopic}"`);
      return;
    }
    sseFeed.innerHTML = liveEvents.map((ev) => `
      <div style="background:var(--bg-elevated);border:1px solid var(--border);border-radius:5px;padding:8px 10px;">
        <div style="display:flex;align-items:center;justify-content:space-between;gap:6px;flex-wrap:wrap;">
          <div style="display:flex;align-items:center;gap:6px;">
            <span class="mono" style="font-size:10px;color:var(--ink-dim);">#${esc(ev.id ?? '-')}</span>
            ${badge(ev.topic || 'event', 'info')}
          </div>
          <div class="mono" style="font-size:10px;color:var(--ink-dim);">
            ${esc(ev.agent_id || 'root')} · ${esc(fmtTime(ev.created_at || ev.timestamp))}
          </div>
        </div>
        <pre class="mono" style="margin-top:6px;padding:6px;background:var(--bg-canvas);border:1px solid var(--border);border-radius:4px;font-size:10px;max-height:110px;overflow:auto;white-space:pre-wrap;">${esc(JSON.stringify(ev.payload ?? {}, null, 2))}</pre>
      </div>
    `).join('');
  }

  function pushEvent(ev, fromHistory = false) {
    if (!ev || typeof ev !== 'object') return;
    const key = ev.id !== undefined && ev.id !== null
      ? `id:${ev.id}`
      : `${ev.topic}:${ev.created_at || ''}:${JSON.stringify(ev.payload || {})}`;
    if (seenEventKeys.has(key)) return;
    seenEventKeys.add(key);

    if (!fromHistory && paused) {
      pausedBufferCount += 1;
      ssePauseBtn.textContent = `Resume (${pausedBufferCount})`;
      return;
    }

    liveEvents.unshift(ev);
    if (liveEvents.length > 200) liveEvents.length = 200;
    renderEventFeed();
  }

  function handleSseMessage(msgEv) {
    try {
      const parsed = JSON.parse(msgEv.data);
      pushEvent(parsed, false);
    } catch {
      pushEvent({
        id: msgEv.lastEventId || null,
        topic: msgEv.type || 'message',
        agent_id: 'system',
        created_at: new Date().toISOString(),
        payload: { raw: msgEv.data },
      }, false);
    }
  }

  function attachTopicListener(topicName) {
    if (!topicName || !es) return;
    if (topicName.includes('*') || topicName.includes('?')) return;
    registeredTopics.add(topicName);
    es.addEventListener(topicName, handleSseMessage);
  }

  async function connectSse(topic) {
    if (es) {
      es.close();
      es = null;
    }
    currentTopic = (topic || '*').trim() || '*';
    setSsePill('connecting', 'CONNECTING');

    // Load recent history first so the panel is immediately populated & topic names are discovered
    try {
      const histArgs = { limit: 25 };
      if (currentTopic !== '*') histArgs.topic = currentTopic;
      const hist = await callRpc(ctx, 'bus.history', histArgs);
      const list = Array.isArray(hist) ? hist : (hist?.events || []);
      // History is typically newest-first or oldest-first; sort ascending before unshifting
      const sorted = [...list].sort((a, b) => (Number(a.id) || 0) - (Number(b.id) || 0));
      for (const ev of sorted) {
        if (ev.topic) registeredTopics.add(ev.topic);
        pushEvent(ev, true);
      }
      renderEventFeed();
    } catch {
      // Non-fatal if bus.history fails; SSE still connects
    }

    const url = `/v1/events/stream?topic=${encodeURIComponent(currentTopic)}`;
    es = new EventSource(url);

    es.onopen = () => {
      if (!paused) setSsePill('live', 'LIVE');
    };

    es.onmessage = handleSseMessage;

    // Register listeners for known & discovered named SSE event types
    for (const t of registeredTopics) {
      if (t !== 'message') {
        es.addEventListener(t, handleSseMessage);
      }
    }
    if (currentTopic !== '*' && !currentTopic.includes('*') && !currentTopic.includes('?')) {
      attachTopicListener(currentTopic);
    }

    let authCheckInFlight = false;
    const currentEs = es;
    es.onerror = async () => {
      if (destroyed || !currentEs) return;
      const wasClosed = currentEs.readyState === EventSource.CLOSED;
      setSsePill(wasClosed ? 'offline' : 'warn', wasClosed ? 'CLOSED' : 'RECONNECTING');
      if (authCheckInFlight) return;
      authCheckInFlight = true;
      try {
        const probe = await fetch('/v1/auth/session', {
          method: 'GET',
          credentials: 'same-origin',
          headers: { Accept: 'application/json' },
        });
        let unauthenticated = probe.status === 401;
        if (!unauthenticated && probe.ok) {
          const data = await probe.json().catch(() => null);
          if (data && data.authenticated === false) {
            unauthenticated = true;
          }
        }
        if (unauthenticated) {
          currentEs.close();
          if (es === currentEs) {
            es = null;
          }
          if (!destroyed) {
            setSsePill('offline', 'AUTH REQUIRED');
          }
          try {
            await ctx?.refreshBootstrap?.();
          } catch {
            // refreshBootstrap handles opening auth modal
          }
        }
      } catch {
        // Network error — allow EventSource default reconnect
      } finally {
        authCheckInFlight = false;
      }
    };
  }

  container.querySelector('#sse-topic-form').addEventListener('submit', (e) => {
    e.preventDefault();
    const nextTopic = sseTopicInput.value.trim() || '*';
    liveEvents = [];
    seenEventKeys.clear();
    renderEventFeed();
    connectSse(nextTopic);
  });

  ssePauseBtn.addEventListener('click', () => {
    paused = !paused;
    if (paused) {
      pausedBufferCount = 0;
      ssePauseBtn.textContent = 'Resume';
      setSsePill('paused', 'PAUSED');
    } else {
      pausedBufferCount = 0;
      ssePauseBtn.textContent = 'Pause';
      setSsePill('live', 'LIVE');
      renderEventFeed();
    }
  });

  sseClearBtn.addEventListener('click', () => {
    liveEvents = [];
    seenEventKeys.clear();
    renderEventFeed();
  });

  container.querySelector('#bus-publish-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    const topic = container.querySelector('#pub-topic').value.trim();
    const payloadRaw = container.querySelector('#pub-payload').value;
    if (!topic) return;
    let payload;
    try {
      payload = payloadRaw.trim() ? JSON.parse(payloadRaw) : {};
    } catch (err) {
      showToast(`Invalid event payload JSON: ${err.message}`, 'err');
      return;
    }
    // Ensure our live EventSource listens for this exact custom topic before publishing
    attachTopicListener(topic);
    try {
      const published = await callRpc(ctx, 'bus.publish', { topic, payload });
      showToast(`Published event on "${topic}"`, 'ok');
      // If paused or custom topic not matching filter, still reflect if it matches currentTopic
      if (published && typeof published === 'object' && published.topic) {
        pushEvent(published, false);
      }
    } catch (err) {
      showToast(`Publish failed: ${err.message}`, 'err');
    }
  });

  await Promise.all([loadTraces(), connectSse(currentTopic)]);

  // Cleanup function called by app.js when navigating away
  return () => {
    destroyed = true;
    if (es) {
      es.close();
      es = null;
    }
    window.removeEventListener('aios:select-trace', onExternalSelectTrace);
  };
}
