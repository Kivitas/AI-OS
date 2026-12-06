/**
 * AIOS Control Plane — Missions & Agent Runtime View
 * Live goal execution (runtime.run), multi-turn chat (runtime.chat),
 * tool-call step timelines (runtime.runs.show), and run history (GET /v1/runs).
 */

import { esc, shortHash, fmtTime } from '../lib/format.js';
import { badge, dataTable, emptyState, showToast } from '../lib/components.js';

function runStatusTone(status) {
  switch (String(status || '').toLowerCase()) {
    case 'completed':
      return 'ok';
    case 'running':
      return 'info';
    case 'paused':
    case 'max_steps':
    case 'budget_exceeded':
      return 'warn';
    case 'failed':
    case 'cancelled':
      return 'err';
    default:
      return 'neutral';
  }
}

function fmtUsd(val) {
  const n = Number(val);
  if (!Number.isFinite(n)) return '$0.0000';
  return `$${n.toFixed(4)}`;
}

function fmtTokens(nIn, nOut) {
  const a = Number(nIn) || 0;
  const b = Number(nOut) || 0;
  return `${a.toLocaleString()} in / ${b.toLocaleString()} out`;
}

function extractAgents(ctx) {
  const slice = ctx.state.bootstrap?.agents || {};
  const list = Array.isArray(slice.list)
    ? slice.list
    : Array.isArray(slice.agents)
      ? slice.agents
      : [];
  const ids = [];
  const seen = new Set();
  for (const ag of list) {
    if (ag && ag.agent_id && !seen.has(ag.agent_id)) {
      seen.add(ag.agent_id);
      ids.push({ id: ag.agent_id, label: ag.name ? `${ag.agent_id} (${ag.name})` : ag.agent_id });
    }
  }
  const active = ctx.state.agentId || 'root';
  if (!seen.has(active)) {
    ids.unshift({ id: active, label: active });
  }
  return ids;
}

function renderStepContent(step) {
  const content = step.content ?? step.content_json ?? {};
  if (typeof content === 'string') {
    return esc(content);
  }
  if (content && typeof content === 'object') {
    if (typeof content.text === 'string' && Object.keys(content).length === 1) {
      return esc(content.text);
    }
    try {
      const pretty = JSON.stringify(content, null, 2);
      return esc(pretty.length > 1600 ? `${pretty.slice(0, 1600)}\n... (truncated)` : pretty);
    } catch {
      return esc(String(content));
    }
  }
  return esc(String(content ?? ''));
}

export async function renderView(container, ctx) {
  const localState = {
    mode: 'run', // 'run' | 'chat'
    models: [],
    skills: [],
    runs: [],
    statusFilter: '',
    selectedRun: null,
    submitting: false,
  };

  const agents = extractAgents(ctx);

  container.innerHTML = `
    <div style="display:flex;align-items:center;justify-content:space-between;margin-bottom:16px;">
      <div>
        <h2 style="font-size:16px;font-weight:600;color:var(--ink);">Missions &amp; Agent Runtime</h2>
        <div style="font-size:11px;color:var(--ink-muted);margin-top:2px;">
          Execute multi-step autonomous missions or interactive chat turns against live configured models and kernel tools.
        </div>
      </div>
      <div style="display:flex;gap:8px;align-items:center;">
        <div class="segmented-control" id="mission-mode-toggle">
          <button type="button" class="btn btn-sm btn-primary" data-mode="run">Mission Run</button>
          <button type="button" class="btn btn-sm btn-ghost" data-mode="chat">Chat Turn</button>
        </div>
        <button id="missions-refresh-btn" class="btn btn-sm">↻ Refresh</button>
      </div>
    </div>

    <div class="missions-layout">
      <!-- Composer Panel -->
      <div class="panel" style="margin-bottom:0;">
        <div class="panel-header">
          <div class="panel-title" id="mission-composer-title">Launch Mission (<code class="mono">runtime.run</code>)</div>
          <span id="mission-models-count" class="badge badge-neutral mono">0 models</span>
        </div>
        <div class="panel-body">
          <form id="mission-composer-form" style="display:flex;flex-direction:column;gap:12px;">
            <div style="display:flex;flex-direction:column;gap:4px;">
              <label class="kpi-label" for="mission-prompt-input" id="mission-prompt-label">Mission Goal</label>
              <textarea
                id="mission-prompt-input"
                class="textarea"
                rows="4"
                style="width:100%;resize:vertical;"
                placeholder="Describe the objective for the agent to plan and execute..."
                required
              ></textarea>
            </div>

            <div style="display:grid;grid-template-columns:repeat(auto-fit, minmax(170px, 1fr));gap:10px;">
              <div style="display:flex;flex-direction:column;gap:4px;">
                <label class="kpi-label" for="mission-agent-select">Agent</label>
                <select id="mission-agent-select" class="select mono">
                  ${agents
                    .map(
                      (a) =>
                        `<option value="${esc(a.id)}"${a.id === (ctx.state.agentId || 'root') ? ' selected' : ''}>${esc(a.label)}</option>`
                    )
                    .join('')}
                </select>
              </div>

              <div style="display:flex;flex-direction:column;gap:4px;">
                <label class="kpi-label" for="mission-model-select">Model / Tier</label>
                <select id="mission-model-select" class="select mono">
                  <option value="">Auto (Agent Default Route)</option>
                  <optgroup label="Routing Tiers">
                    <option value="tier:planner">tier:planner</option>
                    <option value="tier:coder">tier:coder</option>
                    <option value="tier:fast">tier:fast</option>
                  </optgroup>
                </select>
              </div>

              <div style="display:flex;flex-direction:column;gap:4px;">
                <label class="kpi-label" for="mission-max-steps">Max Steps</label>
                <input id="mission-max-steps" type="number" min="1" max="100" value="15" class="input mono" />
              </div>

              <div style="display:flex;flex-direction:column;gap:4px;">
                <label class="kpi-label" for="mission-budget-usd">Budget Cap (USD)</label>
                <input id="mission-budget-usd" type="number" min="0" step="0.01" placeholder="Optional" class="input mono" />
              </div>
            </div>

            <div id="mission-chat-run-wrap" style="display:none;flex-direction:column;gap:4px;">
              <label class="kpi-label" for="mission-continue-run-id">Continue Run ID (optional)</label>
              <input id="mission-continue-run-id" type="text" class="input mono" placeholder="Leave blank for new chat run, or paste run_..." />
            </div>

            <div id="mission-skills-section" style="display:flex;flex-direction:column;gap:6px;">
              <label class="kpi-label">Optional Skills</label>
              <div id="mission-skills-list" class="chip-grid">
                <span style="font-size:11px;color:var(--ink-dim);">Loading skills...</span>
              </div>
            </div>

            <div style="display:flex;align-items:center;justify-content:space-between;gap:8px;padding-top:4px;">
              <div id="mission-composer-hint" style="font-size:11px;color:var(--ink-muted);"></div>
              <button type="submit" id="mission-submit-btn" class="btn btn-primary">Run Mission</button>
            </div>
          </form>
        </div>
      </div>

      <!-- Active Run Output & Steps Timeline -->
      <div class="panel" style="margin-bottom:0;">
        <div class="panel-header">
          <div class="panel-title">Run Inspector &amp; Step Timeline</div>
          <div id="mission-inspector-actions" style="display:flex;gap:6px;align-items:center;"></div>
        </div>
        <div class="panel-body" id="mission-inspector-body">
          ${emptyState('No run selected', 'Launch a mission or select a run from history below to inspect its answer and tool-call timeline.')}
        </div>
      </div>
    </div>

    <!-- Run History Panel -->
    <div class="panel" style="margin-top:16px;">
      <div class="panel-header">
        <div class="panel-title">Run History (<code class="mono">GET /v1/runs</code>)</div>
        <div style="display:flex;align-items:center;gap:8px;">
          <select id="runs-status-filter" class="select select-sm mono">
            <option value="">All Statuses</option>
            <option value="completed">completed</option>
            <option value="running">running</option>
            <option value="failed">failed</option>
            <option value="cancelled">cancelled</option>
            <option value="max_steps">max_steps</option>
            <option value="budget_exceeded">budget_exceeded</option>
          </select>
        </div>
      </div>
      <div class="panel-body">
        <div id="missions-runs-table">${emptyState('Loading runs...')}</div>
      </div>
    </div>
  `;

  const modeToggle = container.querySelector('#mission-mode-toggle');
  const composerTitle = container.querySelector('#mission-composer-title');
  const promptLabel = container.querySelector('#mission-prompt-label');
  const promptInput = container.querySelector('#mission-prompt-input');
  const agentSelect = container.querySelector('#mission-agent-select');
  const modelSelect = container.querySelector('#mission-model-select');
  const modelsCountBadge = container.querySelector('#mission-models-count');
  const maxStepsInput = container.querySelector('#mission-max-steps');
  const budgetInput = container.querySelector('#mission-budget-usd');
  const chatRunWrap = container.querySelector('#mission-chat-run-wrap');
  const continueRunInput = container.querySelector('#mission-continue-run-id');
  const skillsSection = container.querySelector('#mission-skills-section');
  const skillsListEl = container.querySelector('#mission-skills-list');
  const composerHint = container.querySelector('#mission-composer-hint');
  const submitBtn = container.querySelector('#mission-submit-btn');
  const inspectorBody = container.querySelector('#mission-inspector-body');
  const inspectorActions = container.querySelector('#mission-inspector-actions');
  const runsTableWrap = container.querySelector('#missions-runs-table');
  const statusFilterSelect = container.querySelector('#runs-status-filter');

  function syncModeUI() {
    modeToggle.querySelectorAll('button[data-mode]').forEach((btn) => {
      const active = btn.getAttribute('data-mode') === localState.mode;
      btn.className = active ? 'btn btn-sm btn-primary' : 'btn btn-sm btn-ghost';
    });
    if (localState.mode === 'chat') {
      composerTitle.innerHTML = 'Send Chat Turn (<code class="mono">runtime.chat</code>)';
      promptLabel.textContent = 'Message';
      promptInput.placeholder = 'Send a message to the agent...';
      submitBtn.textContent = 'Send Message';
      chatRunWrap.style.display = 'flex';
      skillsSection.style.display = 'none';
    } else {
      composerTitle.innerHTML = 'Launch Mission (<code class="mono">runtime.run</code>)';
      promptLabel.textContent = 'Mission Goal';
      promptInput.placeholder = 'Describe the objective for the agent to plan and execute...';
      submitBtn.textContent = 'Run Mission';
      chatRunWrap.style.display = 'none';
      skillsSection.style.display = 'flex';
    }
  }

  function renderModelOptions() {
    const prev = modelSelect.value;
    const modelOpts = localState.models
      .map((m) => {
        const spec = m.spec || `${m.provider_id}:${m.model_id}`;
        const flags = [
          m.tools_supported ? 'tools' : null,
          m.vision_supported ? 'vision' : null,
          m.local ? 'local' : null,
        ]
          .filter(Boolean)
          .join(',');
        const suffix = flags ? ` [${flags}]` : '';
        return `<option value="${esc(spec)}">${esc(spec)}${esc(suffix)}</option>`;
      })
      .join('');

    modelSelect.innerHTML = `
      <option value="">Auto (Agent Default Route)</option>
      <optgroup label="Routing Tiers">
        <option value="tier:planner">tier:planner</option>
        <option value="tier:coder">tier:coder</option>
        <option value="tier:fast">tier:fast</option>
      </optgroup>
      ${
        localState.models.length > 0
          ? `<optgroup label="Synced Models (${localState.models.length})">${modelOpts}</optgroup>`
          : ''
      }
    `;
    if (prev) modelSelect.value = prev;
    modelsCountBadge.textContent = `${localState.models.length} synced model${localState.models.length === 1 ? '' : 's'}`;
    if (localState.models.length === 0) {
      composerHint.innerHTML = `No models synced yet. <a href="#providers" style="color:var(--accent);text-decoration:none;">Configure a provider →</a>`;
    } else {
      composerHint.textContent = '';
    }
  }

  function renderSkillsSelector() {
    if (!localState.skills.length) {
      skillsListEl.innerHTML = `<span style="font-size:11px;color:var(--ink-dim);">No enabled skills installed.</span>`;
      return;
    }
    skillsListEl.innerHTML = localState.skills
      .map(
        (sk) => `
        <label class="skill-chip">
          <input type="checkbox" class="mission-skill-cb" value="${esc(sk.name)}" />
          <span class="mono">${esc(sk.name)}</span>
        </label>
      `
      )
      .join('');
  }

  function renderInspector(run) {
    if (!run) {
      inspectorActions.innerHTML = '';
      inspectorBody.innerHTML = emptyState(
        'No run selected',
        'Launch a mission or select a run from history below to inspect its answer and tool-call timeline.'
      );
      return;
    }

    const status = String(run.status || 'unknown');
    const canCancel = status === 'running';
    inspectorActions.innerHTML = `
      ${badge(status, runStatusTone(status))}
      ${
        canCancel
          ? `<button type="button" id="mission-cancel-run-btn" class="btn btn-danger btn-xs" data-run-id="${esc(run.run_id)}">Cancel Run</button>`
          : ''
      }
      <button type="button" id="mission-use-chat-btn" class="btn btn-ghost btn-xs" data-run-id="${esc(run.run_id)}">Continue in Chat</button>
    `;

    const steps = Array.isArray(run.steps) ? run.steps : [];
    const stepsHtml =
      steps.length > 0
        ? `<div class="step-timeline">
            ${steps
              .map((st, idx) => {
                const kind = String(st.kind || 'step');
                const tone =
                  kind.includes('error')
                    ? 'err'
                    : kind.includes('tool')
                      ? 'info'
                      : kind.includes('final') || kind.includes('assistant')
                        ? 'ok'
                        : 'neutral';
                return `
                  <div class="step-item">
                    <div class="step-item-head">
                      <span class="mono" style="color:var(--ink-muted);">#${esc(st.step_index ?? idx)}</span>
                      ${badge(kind, tone)}
                      ${st.tool_name ? `<code class="mono" style="color:var(--accent);font-size:11px;">${esc(st.tool_name)}</code>` : ''}
                      <span class="mono" style="margin-left:auto;color:var(--ink-dim);font-size:10px;">${esc(fmtTime(st.created_at))}</span>
                    </div>
                    <pre class="step-item-body mono">${renderStepContent(st)}</pre>
                  </div>
                `;
              })
              .join('')}
          </div>`
        : `<div style="font-size:11px;color:var(--ink-dim);padding:8px 0;">No tool-call steps recorded for this run.</div>`;

    inspectorBody.innerHTML = `
      <div class="run-meta-strip mono">
        <div><span class="text-dim">RUN:</span> ${esc(run.run_id)}</div>
        <div><span class="text-dim">AGENT:</span> ${esc(run.agent_id || '-')}</div>
        <div><span class="text-dim">MODEL:</span> ${esc(run.model_spec || run.model || 'auto')}</div>
        <div><span class="text-dim">STEPS:</span> ${esc(run.step_count ?? 0)} / ${esc(run.max_steps ?? '-')}</div>
        <div><span class="text-dim">TOKENS:</span> ${esc(fmtTokens(run.tokens_in, run.tokens_out))}</div>
        <div><span class="text-dim">COST:</span> ${esc(fmtUsd(run.cost_usd))}${run.budget_usd != null ? ` / ${esc(fmtUsd(run.budget_usd))}` : ''}</div>
      </div>

      ${
        run.error_text
          ? `<div class="run-error-box mono">${esc(run.error_text)}</div>`
          : ''
      }

      <div style="margin-top:12px;">
        <div class="kpi-label" style="margin-bottom:6px;">Final Answer</div>
        <div class="run-answer-box">${run.final_answer ? esc(run.final_answer) : '<span style="color:var(--ink-dim);">(no final answer recorded)</span>'}</div>
      </div>

      <div style="margin-top:14px;">
        <div class="kpi-label" style="margin-bottom:6px;">Execution Timeline (${steps.length} ${steps.length === 1 ? 'step' : 'steps'})</div>
        ${stepsHtml}
      </div>
    `;

    const cancelBtn = inspectorActions.querySelector('#mission-cancel-run-btn');
    if (cancelBtn) {
      cancelBtn.addEventListener('click', async () => {
        cancelBtn.disabled = true;
        try {
          const res = await ctx.rpc('runtime.runs.cancel', { run_id: run.run_id });
          if (!res.ok) {
            showToast(res.error?.message || 'Cancel failed', 'err');
          } else {
            showToast(`Cancelled run ${run.run_id}`, 'ok');
            await inspectRun(run.run_id);
            await loadRuns();
          }
        } catch (err) {
          showToast(`Cancel error: ${err?.message || err}`, 'err');
        } finally {
          cancelBtn.disabled = false;
        }
      });
    }

    const useChatBtn = inspectorActions.querySelector('#mission-use-chat-btn');
    if (useChatBtn) {
      useChatBtn.addEventListener('click', () => {
        localState.mode = 'chat';
        syncModeUI();
        continueRunInput.value = run.run_id;
        promptInput.focus();
        showToast(`Continuing run ${shortHash(run.run_id, 8, 4)} in Chat mode`, 'info', 2500);
      });
    }
  }

  async function inspectRun(runId) {
    if (!runId) return;
    inspectorBody.innerHTML = `<div class="mono" style="color:var(--ink-muted);padding:12px;">Loading run ${esc(runId)}...</div>`;
    try {
      const res = await ctx.rpc('runtime.runs.show', { run_id: runId, include_steps: true });
      if (!res.ok) {
        inspectorBody.innerHTML = emptyState('Failed to load run', res.error?.message || 'Unknown error');
        return;
      }
      localState.selectedRun = res.data || null;
      renderInspector(localState.selectedRun);
    } catch (err) {
      inspectorBody.innerHTML = emptyState('Failed to load run', err?.message || String(err));
    }
  }

  function renderRunsTable() {
    if (!localState.runs.length) {
      runsTableWrap.innerHTML = emptyState(
        'No mission runs recorded yet',
        'Use the Mission Composer above to run your first autonomous task or chat turn.'
      );
      return;
    }

    runsTableWrap.innerHTML = dataTable({
      columns: [
        {
          key: 'run_id',
          label: 'Run ID',
          render: (row) =>
            `<button type="button" class="btn btn-ghost btn-xs mono run-inspect-btn" data-run-id="${esc(row.run_id)}" style="color:var(--accent);padding:2px 4px;">${esc(shortHash(row.run_id, 10, 4))}</button>`,
        },
        { key: 'agent_id', label: 'Agent' },
        {
          key: 'goal',
          label: 'Goal / Prompt',
          render: (row) => {
            const g = String(row.goal || row.prompt || '');
            return `<span title="${esc(g)}">${esc(g.length > 72 ? `${g.slice(0, 72)}…` : g || '-')}</span>`;
          },
        },
        {
          key: 'status',
          label: 'Status',
          render: (row) => badge(row.status || 'unknown', runStatusTone(row.status)),
        },
        {
          key: 'step_count',
          label: 'Steps',
          align: 'right',
          render: (row) => `${esc(row.step_count ?? 0)}/${esc(row.max_steps ?? '-')}`,
        },
        {
          key: 'tokens',
          label: 'Tokens',
          align: 'right',
          render: (row) => esc(((Number(row.tokens_in) || 0) + (Number(row.tokens_out) || 0)).toLocaleString()),
        },
        {
          key: 'cost_usd',
          label: 'Cost',
          align: 'right',
          render: (row) => esc(fmtUsd(row.cost_usd)),
        },
        {
          key: 'created_at',
          label: 'Created',
          render: (row) => `<span style="color:var(--ink-muted);">${esc(fmtTime(row.created_at))}</span>`,
        },
        {
          key: 'actions',
          label: 'Actions',
          render: (row) => `
            <div style="display:flex;gap:4px;">
              <button type="button" class="btn btn-xs run-inspect-btn" data-run-id="${esc(row.run_id)}">Inspect</button>
              ${
                row.status === 'running'
                  ? `<button type="button" class="btn btn-danger btn-xs run-cancel-btn" data-run-id="${esc(row.run_id)}">Cancel</button>`
                  : ''
              }
            </div>
          `,
        },
      ],
      rows: localState.runs,
      emptyText: 'No mission runs recorded yet',
    });

    runsTableWrap.querySelectorAll('.run-inspect-btn').forEach((btn) => {
      btn.addEventListener('click', () => {
        const runId = btn.getAttribute('data-run-id');
        if (runId) inspectRun(runId);
      });
    });

    runsTableWrap.querySelectorAll('.run-cancel-btn').forEach((btn) => {
      btn.addEventListener('click', async () => {
        const runId = btn.getAttribute('data-run-id');
        if (!runId) return;
        btn.disabled = true;
        try {
          const res = await ctx.rpc('runtime.runs.cancel', { run_id: runId });
          if (!res.ok) {
            showToast(res.error?.message || 'Cancel failed', 'err');
          } else {
            showToast(`Cancelled run ${runId}`, 'ok');
            await loadRuns();
            if (localState.selectedRun?.run_id === runId) {
              await inspectRun(runId);
            }
          }
        } catch (err) {
          showToast(`Cancel error: ${err?.message || err}`, 'err');
        } finally {
          btn.disabled = false;
        }
      });
    });
  }

  async function loadRuns() {
    try {
      const qs = new URLSearchParams({ limit: '50' });
      if (localState.statusFilter) qs.set('status', localState.statusFilter);
      const data = await ctx.apiGet(`/v1/runs?${qs.toString()}`);
      localState.runs = Array.isArray(data?.runs) ? data.runs : [];
      renderRunsTable();
    } catch (err) {
      runsTableWrap.innerHTML = emptyState('Failed to load runs', err?.message || String(err));
    }
  }

  async function loadModelsAndSkills() {
    const [modelsRes, skillsRes] = await Promise.allSettled([
      ctx.apiGet('/v1/models'),
      ctx.apiGet('/v1/skills?enabled_only=true'),
    ]);
    if (modelsRes.status === 'fulfilled') {
      localState.models = Array.isArray(modelsRes.value?.models) ? modelsRes.value.models : [];
    } else {
      localState.models = [];
    }
    if (skillsRes.status === 'fulfilled') {
      localState.skills = Array.isArray(skillsRes.value?.skills) ? skillsRes.value.skills : [];
    } else {
      localState.skills = [];
    }
    renderModelOptions();
    renderSkillsSelector();
  }

  // Wire events
  modeToggle.addEventListener('click', (e) => {
    const btn = e.target.closest('button[data-mode]');
    if (!btn) return;
    localState.mode = btn.getAttribute('data-mode') || 'run';
    syncModeUI();
  });

  statusFilterSelect.addEventListener('change', () => {
    localState.statusFilter = statusFilterSelect.value;
    loadRuns();
  });

  container.querySelector('#missions-refresh-btn').addEventListener('click', async () => {
    await Promise.all([loadModelsAndSkills(), loadRuns()]);
    if (localState.selectedRun?.run_id) {
      await inspectRun(localState.selectedRun.run_id);
    }
    showToast('Missions refreshed', 'ok', 2000);
  });

  container.querySelector('#mission-composer-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    if (localState.submitting) return;
    const text = promptInput.value.trim();
    if (!text) return;

    const selectedAgent = agentSelect.value || ctx.state.agentId || 'root';
    const rawModelVal = modelSelect.value;
    let model = null;
    let tier = null;
    if (rawModelVal.startsWith('tier:')) {
      tier = rawModelVal.slice(5);
    } else if (rawModelVal) {
      model = rawModelVal;
    }

    const maxStepsRaw = Number(maxStepsInput.value);
    const maxSteps = Number.isFinite(maxStepsRaw) && maxStepsRaw > 0 ? Math.floor(maxStepsRaw) : 15;
    const budgetRaw = budgetInput.value.trim();
    const budgetUsd = budgetRaw !== '' && Number.isFinite(Number(budgetRaw)) ? Number(budgetRaw) : null;

    localState.submitting = true;
    submitBtn.disabled = true;
    const origLabel = submitBtn.textContent;
    submitBtn.textContent = localState.mode === 'chat' ? 'Sending...' : 'Running...';

    try {
      let res;
      if (localState.mode === 'chat') {
        const args = {
          message: text,
          agent_id: selectedAgent,
          max_steps: maxSteps,
        };
        if (model) args.model = model;
        if (tier) args.tier = tier;
        if (budgetUsd !== null) args.budget_usd = budgetUsd;
        const contId = continueRunInput.value.trim();
        if (contId) args.run_id = contId;
        res = await ctx.rpc('runtime.chat', args, { agentId: selectedAgent });
      } else {
        const selectedSkills = Array.from(container.querySelectorAll('.mission-skill-cb:checked')).map(
          (cb) => cb.value
        );
        const args = {
          goal: text,
          agent_id: selectedAgent,
          max_steps: maxSteps,
        };
        if (model) args.model = model;
        if (tier) args.tier = tier;
        if (budgetUsd !== null) args.budget_usd = budgetUsd;
        if (selectedSkills.length > 0) args.skills = selectedSkills;
        res = await ctx.rpc('runtime.run', args, { agentId: selectedAgent });
      }

      if (!res.ok) {
        showToast(res.error?.message || 'Execution failed', 'err');
      } else {
        const runData = res.data || {};
        showToast(`Run ${runData.run_id || ''} finished (${runData.status || 'ok'})`, 'ok');
        if (localState.mode === 'chat' && runData.run_id) {
          continueRunInput.value = runData.run_id;
        }
        if (runData.run_id) {
          await inspectRun(runData.run_id);
        } else {
          renderInspector(runData);
        }
        await loadRuns();
      }
    } catch (err) {
      showToast(`Execution error: ${err?.message || err}`, 'err');
    } finally {
      localState.submitting = false;
      submitBtn.disabled = false;
      submitBtn.textContent = origLabel;
    }
  });

  syncModeUI();
  await Promise.all([loadModelsAndSkills(), loadRuns()]);
  if (ctx.state.params?.run_id) {
    await inspectRun(ctx.state.params.run_id);
  }
}
