/**
 * AIOS v5.0 — Chat-First Home View (#home)
 * Backed by real daemon endpoints:
 *   - agent.list (or bootstrap agents)
 *   - GET /v1/providers, GET /v1/models, GET /v1/boxes, GET /v1/runs
 *   - GET /v1/approvals/inbox + POST /v1/approvals/decide
 *   - RPC runtime.chat / runtime.run / runtime.runs.show
 */

import { esc, fmtTime, shortHash } from '../lib/format.js';
import { badge, showToast } from '../lib/components.js';
import { openOnboardingWizard } from '../lib/palette.js';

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

  const viewState = {
    agents: [],
    providers: [],
    models: [],
    boxes: [],
    inbox: [],
    recentRuns: [],
    activeRunId: null,
    mode: 'chat', // 'chat' | 'run'
    selectedAgent: ctx.state.agentId || 'root',
    selectedModelOrTier: 'tier:auto',
    sending: false,
    turns: [], // { role: 'user'|'assistant'|'error', text, streaming?, timestamp, meta, toolCalls }
  };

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
        });
      }
      render();
    } catch (err) {
      showToast(`Failed to load run: ${err?.message || err}`, 'err');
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
    // Clean fallback if server returned non-streaming JSON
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

  async function sendMessage(rawText) {
    const text = (rawText || '').trim();
    if (!text || viewState.sending) return;

    viewState.sending = true;
    viewState.turns.push({
      role: 'user',
      text,
      timestamp: new Date().toISOString(),
      meta: { agent: viewState.selectedAgent, mode: viewState.mode },
    });
    render();
    scrollChatToBottom();

    try {
      const sel = viewState.selectedModelOrTier || 'tier:auto';
      const args = { agent_id: viewState.selectedAgent };
      if (sel.startsWith('tier:')) {
        const tierVal = sel.slice(5);
        if (tierVal && tierVal !== 'auto') args.tier = tierVal;
      } else if (sel.startsWith('model:')) {
        args.model = sel.slice(6);
      }

      if (viewState.mode === 'chat') {
        const historyMessages = viewState.turns
          .filter((t) => t.role === 'user' || t.role === 'assistant')
          .map((t) => ({ role: t.role, content: t.text }));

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
        } catch (streamErr) {
          if (destroyed) return;
          if (streamErr?.name === 'AbortError') {
            assistantTurn.streaming = false;
            if (!assistantTurn.text) assistantTurn.text = '[stopped]';
          } else {
            // Remove empty streaming placeholder and fall back to RPC runtime.chat
            if (!assistantTurn.text) {
              const idx = viewState.turns.indexOf(assistantTurn);
              if (idx >= 0) viewState.turns.splice(idx, 1);
            } else {
              assistantTurn.streaming = false;
            }
            const chatArgs = { ...args, message: text };
            if (viewState.activeRunId) chatArgs.run_id = viewState.activeRunId;
            const res = await ctx.rpc('runtime.chat', chatArgs, { agentId: viewState.selectedAgent });
            if (destroyed) return;
            if (!res || !res.ok) {
              const errMsg = res?.error?.message || streamErr?.message || 'Runtime request failed';
              viewState.turns.push({
                role: 'error',
                text: errMsg,
                timestamp: new Date().toISOString(),
                meta: { exit_code: res?.exit_code },
              });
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
              viewState.turns.push({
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
              });
            }
          }
        }
      } else {
        args.goal = text;
        const res = await ctx.rpc('runtime.run', args, { agentId: viewState.selectedAgent });
        if (destroyed) return;

        if (!res || !res.ok) {
          const errMsg = res?.error?.message || res?.message || 'Runtime request failed';
          viewState.turns.push({
            role: 'error',
            text: errMsg,
            timestamp: new Date().toISOString(),
            meta: { exit_code: res?.exit_code },
          });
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

          viewState.turns.push({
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
          });
        }
      }

      // Refresh inbox & runs in background in case the turn triggered an approval or new run
      await refreshInbox();
      try {
        const runsRes = await ctx.apiGet('/v1/runs?limit=8');
        viewState.recentRuns = normalizeList(runsRes, 'runs');
      } catch {
        // Non-fatal
      }
    } catch (err) {
      if (!destroyed) {
        viewState.turns.push({
          role: 'error',
          text: err?.message || String(err),
          timestamp: new Date().toISOString(),
        });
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

  function render() {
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
        ${noProvidersBannerHtml || `
          <div class="chat-welcome">
            <div class="chat-welcome-badge mono">AIOS RUNTIME READY</div>
            <h2>What would you like your agent to build or investigate?</h2>
            <p class="text-muted">Conversations run directly against your daemon runtime with live tool calls, Brain memory, and Box sandboxes.</p>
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
        `}
      </div>
    `
        : viewState.turns
            .map((turn) => {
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

              return `
                <article class="chat-turn chat-turn-${esc(turn.role)}">
                  <div class="chat-turn-head">
                    <span class="chat-turn-role">${esc(roleLabel)}${turn.streaming ? ' · <span class="badge badge-info">STREAMING</span>' : ''}</span>
                    <span class="chat-turn-meta mono">${esc(metaBits.join(' · '))}${turn.timestamp ? ` · ${esc(fmtTime(turn.timestamp))}` : ''}</span>
                  </div>
                  ${toolsHtml}
                  <div class="chat-turn-body"${turn.streaming ? ' id="home-streaming-body"' : ''}>${esc(turn.text)}</div>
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
        <option value="tier:fast"${viewState.selectedModelOrTier === 'tier:fast' ? ' selected' : ''}>Tier: Fast</option>
        <option value="tier:balanced"${viewState.selectedModelOrTier === 'tier:balanced' ? ' selected' : ''}>Tier: Balanced</option>
        <option value="tier:reasoning"${viewState.selectedModelOrTier === 'tier:reasoning' ? ' selected' : ''}>Tier: Reasoning</option>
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

    container.innerHTML = `
      <div class="home-shell">
        ${approvalsBannerHtml}

        <div class="home-chat-card">
          <div class="home-chat-topbar">
            <div class="home-chat-topbar-left">
              <span class="panel-title">Chat Workspace</span>
              ${viewState.activeRunId ? `<span class="badge badge-info mono">run ${esc(shortHash(viewState.activeRunId, 8, 4))}</span>` : ''}
            </div>
            <div class="home-chat-topbar-right">
              <button type="button" id="home-box-chip" class="pill mono box-status-chip ${boxChipTone === 'ok' ? 'active' : ''}" title="Open Box Workbench">
                <span class="pill-dot"></span>
                <span>${esc(boxChipText)}</span>
              </button>
              ${
                viewState.turns.length > 0
                  ? `<button type="button" id="home-new-chat-btn" class="btn btn-ghost btn-xs">+ New Thread</button>`
                  : ''
              }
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
              </div>
              <span class="text-dim mono" style="font-size:10px;">Enter to send · Shift+Enter for newline</span>
            </div>

            <div class="home-composer-input-row">
              <label for="home-composer-input" class="sr-only">Chat message</label>
              <textarea
                id="home-composer-input"
                class="textarea home-composer-textarea"
                rows="2"
                aria-label="Chat message"
                placeholder="${viewState.mode === 'run' ? 'Describe a multi-step goal for runtime.run...' : 'Message AIOS agent (SSE live streaming)...'}"
                ${viewState.sending ? 'disabled' : ''}
              ></textarea>
              ${
                viewState.sending && streamAbort
                  ? `<button type="button" id="home-stop-btn" class="btn btn-danger home-send-btn">Stop</button>`
                  : `<button type="submit" id="home-send-btn" class="btn btn-primary home-send-btn" ${viewState.sending ? 'disabled' : ''}>${viewState.sending ? 'Running...' : 'Send ↵'}</button>`
              }
            </div>
          </form>
        </div>
      </div>
    `;

    // Wire event listeners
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

    container.querySelector('#home-new-chat-btn')?.addEventListener('click', () => {
      viewState.activeRunId = null;
      viewState.turns = [];
      render();
    });

    container.querySelectorAll('[data-run-id]').forEach((btn) => {
      btn.addEventListener('click', () => {
        const rid = btn.getAttribute('data-run-id');
        if (rid) loadRunHistory(rid);
      });
    });

    container.querySelector('#home-agent-picker')?.addEventListener('change', (e) => {
      viewState.selectedAgent = e.target.value;
      ctx.setAgentId(viewState.selectedAgent);
    });

    container.querySelector('#home-model-picker')?.addEventListener('change', (e) => {
      viewState.selectedModelOrTier = e.target.value;
    });

    container.querySelectorAll('[data-mode]').forEach((btn) => {
      btn.addEventListener('click', () => {
        viewState.mode = btn.getAttribute('data-mode') || 'chat';
        render();
      });
    });

    const inputEl = container.querySelector('#home-composer-input');
    const formEl = container.querySelector('#home-composer-form');

    inputEl?.addEventListener('keydown', (e) => {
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

  await loadAllData();
  if (!destroyed) render();

  return () => {
    destroyed = true;
    if (streamAbort) {
      try { streamAbort.abort(); } catch { /* ignore */ }
    }
  };
}
