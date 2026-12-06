/**
 * AIOS Control Plane — Providers, Models, Routing, Budgets & Usage View
 * Live management of LLM providers (GET /v1/providers, provider.presets/add/test/rotate/rm),
 * synced model catalog (GET /v1/models, model.sync), agent routing (route.show/set),
 * spending budgets (budget.show/set/reset), and live usage breakdown (GET /v1/usage).
 */

import { esc, fmtTime } from '../lib/format.js';
import { badge, dataTable, emptyState, openModal, closeModal, showToast } from '../lib/components.js';

function fmtUsd(val, digits = 4) {
  if (val === null || val === undefined || val === '') return '—';
  const n = Number(val);
  if (!Number.isFinite(n)) return '—';
  return `$${n.toFixed(digits)}`;
}

function fmtInt(val) {
  if (val === null || val === undefined || val === '') return '—';
  const n = Number(val);
  if (!Number.isFinite(n)) return '—';
  return Math.round(n).toLocaleString();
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
  if (!seen.has('root') && active !== 'root') {
    ids.unshift({ id: 'root', label: 'root' });
  }
  return ids;
}

export async function renderView(container, ctx) {
  const localState = {
    providers: [],
    presets: [],
    models: [],
    routes: [],
    rootRoute: null,
    budgets: [],
    usage: null,
    modelFilterProvider: '',
    modelToolsOnly: false,
    modelVisionOnly: false,
    modelLocalOnly: false,
    usageGroupBy: 'model',
    selectedRouteAgent: ctx.state.agentId || 'root',
  };

  const agents = extractAgents(ctx);

  container.innerHTML = `
    <div style="display:flex;align-items:center;justify-content:space-between;margin-bottom:16px;gap:12px;flex-wrap:wrap;">
      <div>
        <h2 style="font-size:16px;font-weight:600;color:var(--ink);">Providers, Models &amp; Cost Control</h2>
        <div style="font-size:11px;color:var(--ink-muted);margin-top:2px;">
          Configure encrypted LLM providers, sync model catalogs, assign per-agent routing tiers, enforce spending caps, and track live token usage.
        </div>
      </div>
      <div style="display:flex;gap:8px;align-items:center;">
        <button id="providers-add-btn" class="btn btn-primary btn-sm">+ Add Provider</button>
        <button id="models-sync-btn" class="btn btn-sm">⟳ Sync Models</button>
        <button id="providers-refresh-btn" class="btn btn-sm">↻ Refresh</button>
      </div>
    </div>

    <!-- Live Usage & Cost KPI Strip -->
    <div class="kpi-grid" id="providers-usage-kpis"></div>

    <!-- Configured Providers Panel -->
    <div class="panel">
      <div class="panel-header">
        <div class="panel-title">Configured Providers (<code class="mono">GET /v1/providers</code>)</div>
        <span id="providers-count-badge" class="badge badge-neutral mono">0 providers</span>
      </div>
      <div class="panel-body" id="providers-table-wrap">
        ${emptyState('Loading providers...')}
      </div>
    </div>

    <!-- Synced Model Catalog Panel -->
    <div class="panel">
      <div class="panel-header" style="flex-wrap:wrap;gap:8px;">
        <div class="panel-title">Synced Model Catalog (<code class="mono">GET /v1/models</code>)</div>
        <div style="display:flex;align-items:center;gap:10px;flex-wrap:wrap;">
          <select id="models-provider-filter" class="select select-sm mono">
            <option value="">All Providers</option>
          </select>
          <label class="inline-check"><input type="checkbox" id="models-tools-only" /><span>Tools</span></label>
          <label class="inline-check"><input type="checkbox" id="models-vision-only" /><span>Vision</span></label>
          <label class="inline-check"><input type="checkbox" id="models-local-only" /><span>Local</span></label>
          <span id="models-count-badge" class="badge badge-neutral mono">0 models</span>
        </div>
      </div>
      <div class="panel-body" id="models-table-wrap">
        ${emptyState('Loading model catalog...')}
      </div>
    </div>

    <!-- Routing & Budgets Two-Column Grid -->
    <div class="two-col-grid">
      <!-- Agent Model Routing -->
      <div class="panel" style="margin-bottom:0;">
        <div class="panel-header">
          <div class="panel-title">Agent Model Routing (<code class="mono">route.show</code> / <code class="mono">route.set</code>)</div>
          <select id="route-agent-select" class="select select-sm mono">
            ${agents
              .map(
                (a) =>
                  `<option value="${esc(a.id)}"${a.id === localState.selectedRouteAgent ? ' selected' : ''}>${esc(a.label)}</option>`
              )
              .join('')}
          </select>
        </div>
        <div class="panel-body">
          <form id="route-config-form" style="display:flex;flex-direction:column;gap:10px;">
            <div style="display:flex;flex-direction:column;gap:4px;">
              <label class="kpi-label" for="route-default-model">Default Model Spec</label>
              <input id="route-default-model" type="text" class="input mono" list="synced-models-datalist" placeholder="e.g. openai:gpt-4o or ollama:llama3.2" />
            </div>
            <div style="display:grid;grid-template-columns:repeat(3, 1fr);gap:8px;">
              <div style="display:flex;flex-direction:column;gap:4px;">
                <label class="kpi-label" for="route-tier-planner">tier:planner</label>
                <input id="route-tier-planner" type="text" class="input mono" list="synced-models-datalist" placeholder="provider:model" />
              </div>
              <div style="display:flex;flex-direction:column;gap:4px;">
                <label class="kpi-label" for="route-tier-coder">tier:coder</label>
                <input id="route-tier-coder" type="text" class="input mono" list="synced-models-datalist" placeholder="provider:model" />
              </div>
              <div style="display:flex;flex-direction:column;gap:4px;">
                <label class="kpi-label" for="route-tier-fast">tier:fast</label>
                <input id="route-tier-fast" type="text" class="input mono" list="synced-models-datalist" placeholder="provider:model" />
              </div>
            </div>
            <div style="display:flex;flex-direction:column;gap:4px;">
              <label class="kpi-label" for="route-fallbacks">Fallback Chain (comma-separated specs)</label>
              <input id="route-fallbacks" type="text" class="input mono" placeholder="e.g. anthropic:claude-3-5-haiku-20241022, ollama:qwen2.5" />
            </div>
            <div style="display:flex;align-items:center;justify-content:space-between;gap:8px;padding-top:4px;">
              <label class="inline-check">
                <input type="checkbox" id="route-local-only" />
                <span>Enforce Local-Only Models</span>
              </label>
              <button type="submit" id="route-save-btn" class="btn btn-primary btn-sm">Save Route</button>
            </div>
          </form>
          <datalist id="synced-models-datalist"></datalist>

          <div style="margin-top:14px;">
            <div class="kpi-label" style="margin-bottom:6px;">Configured Routing Profiles</div>
            <div id="routes-summary-wrap">${emptyState('Loading routing profiles...')}</div>
          </div>
        </div>
      </div>

      <!-- Spending Budgets -->
      <div class="panel" style="margin-bottom:0;">
        <div class="panel-header">
          <div class="panel-title">Spending Budgets (<code class="mono">budget.show</code> / <code class="mono">budget.set</code>)</div>
          <button id="budget-add-btn" class="btn btn-primary btn-xs">+ Set Budget</button>
        </div>
        <div class="panel-body" id="budgets-table-wrap">
          ${emptyState('Loading budgets...')}
        </div>
      </div>
    </div>

    <!-- Live Usage & Cost Breakdown Panel -->
    <div class="panel" style="margin-top:16px;">
      <div class="panel-header">
        <div class="panel-title">Live Usage &amp; Cost Breakdown (<code class="mono">GET /v1/usage</code>)</div>
        <div style="display:flex;align-items:center;gap:8px;">
          <label class="kpi-label" for="usage-groupby-select">Group By</label>
          <select id="usage-groupby-select" class="select select-sm mono">
            <option value="model">model</option>
            <option value="provider">provider</option>
            <option value="agent">agent</option>
            <option value="day">day</option>
          </select>
        </div>
      </div>
      <div class="panel-body" id="usage-table-wrap">
        ${emptyState('Loading usage telemetry...')}
      </div>
    </div>
  `;

  const usageKpisEl = container.querySelector('#providers-usage-kpis');
  const providersCountBadge = container.querySelector('#providers-count-badge');
  const providersTableWrap = container.querySelector('#providers-table-wrap');
  const modelsCountBadge = container.querySelector('#models-count-badge');
  const modelsTableWrap = container.querySelector('#models-table-wrap');
  const modelsProviderFilter = container.querySelector('#models-provider-filter');
  const modelsToolsOnly = container.querySelector('#models-tools-only');
  const modelsVisionOnly = container.querySelector('#models-vision-only');
  const modelsLocalOnly = container.querySelector('#models-local-only');
  const modelsDatalist = container.querySelector('#synced-models-datalist');
  const routeAgentSelect = container.querySelector('#route-agent-select');
  const routeDefaultInput = container.querySelector('#route-default-model');
  const routePlannerInput = container.querySelector('#route-tier-planner');
  const routeCoderInput = container.querySelector('#route-tier-coder');
  const routeFastInput = container.querySelector('#route-tier-fast');
  const routeFallbacksInput = container.querySelector('#route-fallbacks');
  const routeLocalOnlyInput = container.querySelector('#route-local-only');
  const routesSummaryWrap = container.querySelector('#routes-summary-wrap');
  const budgetsTableWrap = container.querySelector('#budgets-table-wrap');
  const usageGroupSelect = container.querySelector('#usage-groupby-select');
  const usageTableWrap = container.querySelector('#usage-table-wrap');

  function renderUsageKpis() {
    const totals = localState.usage?.totals || {};
    const kpis = [
      { label: 'Configured Providers', value: String(localState.providers.length), sub: `${localState.providers.filter((p) => p.enabled).length} enabled` },
      { label: 'Synced Models', value: String(localState.models.length), sub: 'Local Catalog' },
      { label: 'LLM Calls', value: fmtInt(totals.calls ?? 0), sub: 'Tracked Usage' },
      { label: 'Total Tokens', value: fmtInt(totals.total_tokens ?? 0), sub: `${fmtInt(totals.tokens_in ?? 0)} in / ${fmtInt(totals.tokens_out ?? 0)} out` },
      { label: 'Cumulative Spend', value: fmtUsd(totals.cost_usd ?? 0, 4), sub: 'USD (Live Meter)' },
    ];
    usageKpisEl.innerHTML = kpis
      .map(
        (k) => `
          <div class="kpi-card">
            <div class="kpi-label">${esc(k.label)}</div>
            <div class="kpi-value mono">${esc(k.value)}</div>
            <div class="kpi-sub">${esc(k.sub)}</div>
          </div>
        `
      )
      .join('');
  }

  function renderProviders() {
    providersCountBadge.textContent = `${localState.providers.length} provider${localState.providers.length === 1 ? '' : 's'}`;

    // Keep provider filter dropdown synchronized
    const prevFilter = modelsProviderFilter.value;
    modelsProviderFilter.innerHTML = `
      <option value="">All Providers</option>
      ${localState.providers.map((p) => `<option value="${esc(p.provider_id)}">${esc(p.provider_id)}</option>`).join('')}
    `;
    if (prevFilter) modelsProviderFilter.value = prevFilter;

    if (!localState.providers.length) {
      providersTableWrap.innerHTML = `
        <div class="empty-state">
          <div class="empty-state-title">No LLM providers configured</div>
          <div class="empty-state-subtitle">Add an OpenAI, Anthropic, Gemini, DeepSeek, Ollama, or custom OpenAI-compatible provider to begin.</div>
          <button type="button" id="providers-empty-add-btn" class="btn btn-primary btn-sm" style="margin-top:8px;">+ Add Provider</button>
        </div>
      `;
      const btn = providersTableWrap.querySelector('#providers-empty-add-btn');
      if (btn) btn.addEventListener('click', () => openAddProviderModal());
      renderUsageKpis();
      return;
    }

    providersTableWrap.innerHTML = dataTable({
      columns: [
        {
          key: 'provider_id',
          label: 'Provider ID',
          render: (row) => `<code class="mono" style="color:var(--accent);">${esc(row.provider_id)}</code>`,
        },
        {
          key: 'kind',
          label: 'Kind',
          render: (row) => `${badge(row.kind || 'custom', row.local ? 'info' : 'neutral')}`,
        },
        {
          key: 'base_url',
          label: 'Base URL',
          render: (row) => `<span class="mono" style="color:var(--ink-muted);font-size:11px;">${esc(row.base_url || '—')}</span>`,
        },
        {
          key: 'key_hint',
          label: 'Key Hint',
          render: (row) => {
            if (row.key_hint) {
              return `<code class="mono" style="color:var(--ink);">${esc(row.key_hint)}</code>`;
            }
            if (row.local || row.requires_key === false) {
              return `<span style="color:var(--ink-dim);font-size:11px;">not required</span>`;
            }
            return badge('missing key', 'warn');
          },
        },
        {
          key: 'enabled',
          label: 'Enabled',
          render: (row) => badge(row.enabled ? 'enabled' : 'disabled', row.enabled ? 'ok' : 'neutral'),
        },
        {
          key: 'last_ok_at',
          label: 'Last OK',
          render: (row) =>
            row.last_ok_at
              ? `<span style="color:var(--ok);font-size:11px;">${esc(fmtTime(row.last_ok_at))}</span>`
              : `<span style="color:var(--ink-dim);font-size:11px;">never tested</span>`,
        },
        {
          key: 'actions',
          label: 'Actions',
          render: (row) => {
            const pid = esc(row.provider_id);
            return `
              <div style="display:flex;gap:4px;flex-wrap:wrap;">
                <button type="button" class="btn btn-xs prov-act-btn" data-act="test" data-pid="${pid}">Test</button>
                <button type="button" class="btn btn-xs prov-act-btn" data-act="rotate" data-pid="${pid}">Rotate Key</button>
                <button type="button" class="btn btn-xs prov-act-btn" data-act="sync" data-pid="${pid}">Sync</button>
                <button type="button" class="btn btn-danger btn-xs prov-act-btn" data-act="rm" data-pid="${pid}">Remove</button>
              </div>
            `;
          },
        },
      ],
      rows: localState.providers,
      emptyText: 'No providers configured',
    });

    providersTableWrap.querySelectorAll('.prov-act-btn').forEach((btn) => {
      btn.addEventListener('click', () => {
        const act = btn.getAttribute('data-act');
        const pid = btn.getAttribute('data-pid');
        if (act && pid) handleProviderAction(act, pid, btn);
      });
    });

    renderUsageKpis();
  }

  function renderModels() {
    modelsCountBadge.textContent = `${localState.models.length} model${localState.models.length === 1 ? '' : 's'}`;
    modelsDatalist.innerHTML = localState.models
      .map((m) => {
        const spec = m.spec || `${m.provider_id}:${m.model_id}`;
        return `<option value="${esc(spec)}"></option>`;
      })
      .join('');

    if (!localState.models.length) {
      modelsTableWrap.innerHTML = emptyState(
        'No models synced in catalog',
        'Configure a provider above and click "Sync Models" to populate the live model catalog.'
      );
      renderUsageKpis();
      return;
    }

    modelsTableWrap.innerHTML = dataTable({
      columns: [
        {
          key: 'spec',
          label: 'Model Spec',
          render: (row) => `<code class="mono" style="color:var(--accent);">${esc(row.spec || `${row.provider_id}:${row.model_id}`)}</code>`,
        },
        { key: 'provider_id', label: 'Provider' },
        {
          key: 'context_window',
          label: 'Context',
          align: 'right',
          render: (row) => esc(row.context_window ? fmtInt(row.context_window) : '—'),
        },
        {
          key: 'pricing',
          label: 'In / Out ($/1M)',
          align: 'right',
          render: (row) => {
            const pIn = row.price_in_per_m ?? row.input_cost_per_1m ?? row.price_in_per_1m;
            const pOut = row.price_out_per_m ?? row.output_cost_per_1m ?? row.price_out_per_1m;
            if (pIn == null && pOut == null) return '<span style="color:var(--ink-dim);">—</span>';
            return `<span class="mono">${esc(fmtUsd(pIn, 2))} / ${esc(fmtUsd(pOut, 2))}</span>`;
          },
        },
        {
          key: 'caps',
          label: 'Capabilities',
          render: (row) => {
            const tags = [];
            if (row.tools_supported) tags.push(badge('tools', 'ok'));
            if (row.vision_supported) tags.push(badge('vision', 'info'));
            if (row.local) tags.push(badge('local', 'neutral'));
            return tags.length ? `<div style="display:flex;gap:4px;flex-wrap:wrap;">${tags.join('')}</div>` : '<span style="color:var(--ink-dim);">text</span>';
          },
        },
      ],
      rows: localState.models,
      emptyText: 'No models match current filters',
    });

    renderUsageKpis();
  }

  function populateRouteFormForAgent(agentId) {
    const profile =
      localState.routes.find((r) => r.agent_id === agentId) ||
      (agentId === 'root' ? localState.rootRoute : null) ||
      {};
    const tiers = profile.tiers || {};
    const fallback = Array.isArray(profile.fallback) ? profile.fallback : [];

    routeDefaultInput.value = profile.default_model || '';
    routePlannerInput.value = tiers.planner || '';
    routeCoderInput.value = tiers.coder || '';
    routeFastInput.value = tiers.fast || '';
    routeFallbacksInput.value = fallback.join(', ');
    routeLocalOnlyInput.checked = Boolean(profile.local_only);
  }

  function renderRoutes() {
    populateRouteFormForAgent(localState.selectedRouteAgent);
    const profiles = localState.routes.length
      ? localState.routes
      : localState.rootRoute && (localState.rootRoute.default_model || Object.keys(localState.rootRoute.tiers || {}).length)
        ? [localState.rootRoute]
        : [];

    if (!profiles.length) {
      routesSummaryWrap.innerHTML = `<div style="font-size:11px;color:var(--ink-dim);padding:6px 0;">No custom agent routes configured yet. Use the form above to set default models and tiers.</div>`;
      return;
    }

    routesSummaryWrap.innerHTML = dataTable({
      columns: [
        { key: 'agent_id', label: 'Agent', render: (r) => `<code class="mono">${esc(r.agent_id)}</code>` },
        { key: 'default_model', label: 'Default', render: (r) => `<span class="mono">${esc(r.default_model || 'auto')}</span>` },
        {
          key: 'tiers',
          label: 'Tiers',
          render: (r) => {
            const entries = Object.entries(r.tiers || {});
            if (!entries.length) return '<span style="color:var(--ink-dim);">—</span>';
            return entries.map(([k, v]) => `<span class="badge badge-neutral mono" style="margin-right:4px;">${esc(k)}=${esc(v)}</span>`).join('');
          },
        },
        {
          key: 'local_only',
          label: 'Policy',
          render: (r) => (r.local_only ? badge('local-only', 'warn') : badge('hybrid', 'neutral')),
        },
      ],
      rows: profiles,
      emptyText: 'No routes configured',
    });
  }

  function renderBudgets() {
    if (!localState.budgets.length) {
      budgetsTableWrap.innerHTML = `
        <div class="empty-state">
          <div class="empty-state-title">No spending budgets configured</div>
          <div class="empty-state-subtitle">Set global, per-agent, or per-provider USD/token caps to prevent runaway spend.</div>
          <button type="button" id="budget-empty-add-btn" class="btn btn-primary btn-sm" style="margin-top:8px;">+ Set Budget</button>
        </div>
      `;
      const btn = budgetsTableWrap.querySelector('#budget-empty-add-btn');
      if (btn) btn.addEventListener('click', () => openBudgetModal());
      return;
    }

    budgetsTableWrap.innerHTML = dataTable({
      columns: [
        {
          key: 'scope',
          label: 'Scope',
          render: (r) => `<code class="mono" style="color:var(--accent);">${esc(r.scope_type)}:${esc(r.scope_id)}</code>`,
        },
        {
          key: 'max_usd_day',
          label: 'Daily USD',
          align: 'right',
          render: (r) => esc(r.max_usd_day != null ? fmtUsd(r.max_usd_day, 2) : '—'),
        },
        {
          key: 'max_usd_total',
          label: 'Total USD',
          align: 'right',
          render: (r) => esc(r.max_usd_total != null ? fmtUsd(r.max_usd_total, 2) : '—'),
        },
        {
          key: 'spent',
          label: 'Spent (Day / Total)',
          align: 'right',
          render: (r) => {
            const d = r.spent_usd_day ?? r.day_usd;
            const t = r.spent_usd_total ?? r.total_usd;
            if (d == null && t == null) return '<span style="color:var(--ink-dim);">—</span>';
            return `<span class="mono">${esc(fmtUsd(d ?? 0, 4))} / ${esc(fmtUsd(t ?? 0, 4))}</span>`;
          },
        },
        {
          key: 'hard_stop',
          label: 'Mode',
          render: (r) => badge(r.hard_stop ? 'hard-stop' : 'soft-warn', r.hard_stop ? 'err' : 'warn'),
        },
        {
          key: 'actions',
          label: 'Actions',
          render: (r) =>
            `<button type="button" class="btn btn-danger btn-xs budget-reset-btn" data-stype="${esc(r.scope_type)}" data-sid="${esc(r.scope_id)}">Reset</button>`,
        },
      ],
      rows: localState.budgets,
      emptyText: 'No budgets configured',
    });

    budgetsTableWrap.querySelectorAll('.budget-reset-btn').forEach((btn) => {
      btn.addEventListener('click', async () => {
        const stype = btn.getAttribute('data-stype');
        const sid = btn.getAttribute('data-sid');
        btn.disabled = true;
        try {
          const res = await ctx.rpc('budget.reset', { scope_type: stype, scope_id: sid });
          if (!res.ok) {
            showToast(res.error?.message || 'Budget reset failed', 'err');
          } else {
            showToast(`Reset budget ${stype}:${sid}`, 'ok');
            await loadBudgets();
          }
        } catch (err) {
          showToast(`Budget reset error: ${err?.message || err}`, 'err');
        } finally {
          btn.disabled = false;
        }
      });
    });
  }

  function renderUsage() {
    renderUsageKpis();
    const groups = Array.isArray(localState.usage?.groups) ? localState.usage.groups : [];
    if (!groups.length) {
      usageTableWrap.innerHTML = emptyState(
        'No LLM usage recorded yet',
        'Token counts and USD costs will appear here in real time once missions or agent runs execute.'
      );
      return;
    }

    usageTableWrap.innerHTML = dataTable({
      columns: [
        {
          key: 'key',
          label: localState.usageGroupBy.toUpperCase(),
          render: (r) => `<code class="mono" style="color:var(--accent);">${esc(r.key ?? r.group ?? r.model ?? r.provider ?? r.agent_id ?? r.day ?? '—')}</code>`,
        },
        { key: 'calls', label: 'Calls', align: 'right', render: (r) => esc(fmtInt(r.calls)) },
        { key: 'tokens_in', label: 'Tokens In', align: 'right', render: (r) => esc(fmtInt(r.tokens_in)) },
        { key: 'tokens_out', label: 'Tokens Out', align: 'right', render: (r) => esc(fmtInt(r.tokens_out)) },
        {
          key: 'total_tokens',
          label: 'Total Tokens',
          align: 'right',
          render: (r) => esc(fmtInt(r.total_tokens ?? (Number(r.tokens_in || 0) + Number(r.tokens_out || 0)))),
        },
        { key: 'cost_usd', label: 'Cost (USD)', align: 'right', render: (r) => esc(fmtUsd(r.cost_usd, 4)) },
      ],
      rows: groups,
      emptyText: 'No usage recorded',
    });
  }

  async function handleProviderAction(act, providerId, btn) {
    if (act === 'rotate') {
      openRotateKeyModal(providerId);
      return;
    }
    btn.disabled = true;
    try {
      let res;
      if (act === 'test') {
        res = await ctx.rpc('provider.test', { provider_id: providerId });
        if (!res.ok) {
          showToast(res.error?.message || `Provider '${providerId}' test failed`, 'err');
        } else {
          const ok = res.data?.ok !== false;
          showToast(
            ok
              ? `Provider '${providerId}' healthy${res.data?.latency_ms != null ? ` (${Math.round(res.data.latency_ms)}ms)` : ''}`
              : `Provider '${providerId}' check failed: ${res.data?.error || 'unhealthy'}`,
            ok ? 'ok' : 'warn'
          );
          await loadProviders();
        }
      } else if (act === 'sync') {
        res = await ctx.rpc('model.sync', { provider_id: providerId });
        if (!res.ok) {
          showToast(res.error?.message || `Model sync failed for '${providerId}'`, 'err');
        } else {
          showToast(`Synced models for '${providerId}'`, 'ok');
          await loadModels();
        }
      } else if (act === 'rm') {
        res = await ctx.rpc('provider.rm', { provider_id: providerId });
        if (!res.ok) {
          showToast(res.error?.message || `Failed to remove '${providerId}'`, 'err');
        } else {
          showToast(`Removed provider '${providerId}'`, 'ok');
          await Promise.all([loadProviders(), loadModels()]);
        }
      }
    } catch (err) {
      showToast(`Provider action error: ${err?.message || err}`, 'err');
    } finally {
      btn.disabled = false;
    }
  }

  function openAddProviderModal() {
    const presetOpts = localState.presets
      .map(
        (p) =>
          `<option value="${esc(p.provider_id)}">${esc(p.provider_id)} (${esc(p.kind)}${p.local ? ' · local' : ''})</option>`
      )
      .join('');

    openModal({
      title: 'Add LLM Provider',
      bodyHtml: `
        <form id="add-provider-form" style="display:flex;flex-direction:column;gap:12px;">
          <div style="display:flex;flex-direction:column;gap:4px;">
            <label class="kpi-label" for="ap-preset">Preset (optional)</label>
            <select id="ap-preset" class="select mono">
              <option value="">— Custom Provider —</option>
              ${presetOpts}
            </select>
          </div>
          <div style="display:grid;grid-template-columns:1fr 1fr;gap:10px;">
            <div style="display:flex;flex-direction:column;gap:4px;">
              <label class="kpi-label" for="ap-id">Provider ID</label>
              <input id="ap-id" type="text" class="input mono" required placeholder="e.g. openai, anthropic, ollama" />
            </div>
            <div style="display:flex;flex-direction:column;gap:4px;">
              <label class="kpi-label" for="ap-kind">Kind</label>
              <select id="ap-kind" class="select mono">
                <option value="openai_compat">openai_compat</option>
                <option value="anthropic">anthropic</option>
                <option value="gemini">gemini</option>
              </select>
            </div>
          </div>
          <div style="display:flex;flex-direction:column;gap:4px;">
            <label class="kpi-label" for="ap-url">Base URL</label>
            <input id="ap-url" type="url" class="input mono" placeholder="https://api.openai.com/v1" />
          </div>
          <div style="display:flex;flex-direction:column;gap:4px;">
            <label class="kpi-label" for="ap-key">API Key (encrypted at rest; never displayed again)</label>
            <input id="ap-key" type="password" class="input mono" autocomplete="off" placeholder="sk-... (optional for local providers)" />
            <div id="ap-key-hint" style="font-size:10px;color:var(--ink-dim);"></div>
          </div>
          <div style="display:flex;align-items:center;justify-content:space-between;">
            <label class="inline-check">
              <input type="checkbox" id="ap-enabled" checked />
              <span>Enabled</span>
            </label>
            <div style="display:flex;gap:8px;">
              <button type="button" id="ap-cancel" class="btn btn-ghost btn-sm">Cancel</button>
              <button type="submit" id="ap-submit" class="btn btn-primary btn-sm">Save Provider</button>
            </div>
          </div>
        </form>
      `,
      onMount(bodyEl) {
        const presetSel = bodyEl.querySelector('#ap-preset');
        const idInput = bodyEl.querySelector('#ap-id');
        const kindSel = bodyEl.querySelector('#ap-kind');
        const urlInput = bodyEl.querySelector('#ap-url');
        const keyInput = bodyEl.querySelector('#ap-key');
        const keyHintEl = bodyEl.querySelector('#ap-key-hint');
        const enabledCb = bodyEl.querySelector('#ap-enabled');

        presetSel.addEventListener('change', () => {
          const p = localState.presets.find((item) => item.provider_id === presetSel.value);
          if (!p) {
            keyHintEl.textContent = '';
            return;
          }
          idInput.value = p.provider_id || '';
          if (p.kind) {
            if (!Array.from(kindSel.options).some((o) => o.value === p.kind)) {
              const opt = document.createElement('option');
              opt.value = p.kind;
              opt.textContent = p.kind;
              kindSel.appendChild(opt);
            }
            kindSel.value = p.kind;
          }
          urlInput.value = p.base_url || '';
          keyHintEl.textContent = p.requires_key
            ? `Requires API key${p.env_var ? ` (env: ${p.env_var})` : ''}.`
            : 'Local provider — API key optional.';
        });

        bodyEl.querySelector('#ap-cancel').addEventListener('click', () => closeModal());
        bodyEl.querySelector('#add-provider-form').addEventListener('submit', async (e) => {
          e.preventDefault();
          const providerId = idInput.value.trim();
          if (!providerId) return;
          const args = {
            provider_id: providerId,
            kind: kindSel.value || undefined,
            base_url: urlInput.value.trim() || undefined,
            enabled: enabledCb.checked,
          };
          const apiKey = keyInput.value.trim();
          if (apiKey) args.api_key = apiKey;

          const submitBtn = bodyEl.querySelector('#ap-submit');
          submitBtn.disabled = true;
          try {
            const res = await ctx.rpc('provider.add', args);
            if (!res.ok) {
              showToast(res.error?.message || 'Failed to add provider', 'err');
            } else {
              closeModal();
              showToast(`Provider '${providerId}' saved`, 'ok');
              await Promise.all([loadProviders(), loadModels()]);
            }
          } catch (err) {
            showToast(`Add provider error: ${err?.message || err}`, 'err');
          } finally {
            submitBtn.disabled = false;
          }
        });
      },
    });
  }

  function openRotateKeyModal(providerId) {
    openModal({
      title: `Rotate API Key — ${providerId}`,
      bodyHtml: `
        <form id="rotate-key-form" style="display:flex;flex-direction:column;gap:12px;">
          <p style="font-size:12px;color:var(--ink-muted);">
            Enter the new API key for <code class="mono">${esc(providerId)}</code>. It will be encrypted immediately in the AIOS key vault.
          </p>
          <div style="display:flex;flex-direction:column;gap:4px;">
            <label class="kpi-label" for="rk-key">New API Key</label>
            <input id="rk-key" type="password" class="input mono" required autocomplete="off" placeholder="sk-..." />
          </div>
          <div style="display:flex;justify-content:flex-end;gap:8px;">
            <button type="button" id="rk-cancel" class="btn btn-ghost btn-sm">Cancel</button>
            <button type="submit" id="rk-submit" class="btn btn-primary btn-sm">Rotate Key</button>
          </div>
        </form>
      `,
      onMount(bodyEl) {
        bodyEl.querySelector('#rk-cancel').addEventListener('click', () => closeModal());
        bodyEl.querySelector('#rotate-key-form').addEventListener('submit', async (e) => {
          e.preventDefault();
          const apiKey = bodyEl.querySelector('#rk-key').value.trim();
          if (!apiKey) return;
          const submitBtn = bodyEl.querySelector('#rk-submit');
          submitBtn.disabled = true;
          try {
            const res = await ctx.rpc('provider.rotate', { provider_id: providerId, api_key: apiKey });
            if (!res.ok) {
              showToast(res.error?.message || 'Key rotation failed', 'err');
            } else {
              closeModal();
              showToast(`Rotated key for '${providerId}'`, 'ok');
              await loadProviders();
            }
          } catch (err) {
            showToast(`Rotate error: ${err?.message || err}`, 'err');
          } finally {
            submitBtn.disabled = false;
          }
        });
      },
    });
  }

  function openBudgetModal() {
    openModal({
      title: 'Set Spending Budget',
      bodyHtml: `
        <form id="budget-modal-form" style="display:flex;flex-direction:column;gap:12px;">
          <div style="display:grid;grid-template-columns:1fr 1fr;gap:10px;">
            <div style="display:flex;flex-direction:column;gap:4px;">
              <label class="kpi-label" for="bm-scope-type">Scope Type</label>
              <select id="bm-scope-type" class="select mono">
                <option value="global">global</option>
                <option value="agent">agent</option>
                <option value="provider">provider</option>
                <option value="task">task</option>
              </select>
            </div>
            <div style="display:flex;flex-direction:column;gap:4px;">
              <label class="kpi-label" for="bm-scope-id">Scope ID</label>
              <input id="bm-scope-id" type="text" class="input mono" value="*" placeholder="* or agent/provider id" />
            </div>
          </div>
          <div style="display:grid;grid-template-columns:1fr 1fr;gap:10px;">
            <div style="display:flex;flex-direction:column;gap:4px;">
              <label class="kpi-label" for="bm-usd-day">Max USD / Day</label>
              <input id="bm-usd-day" type="number" min="0" step="0.01" class="input mono" placeholder="e.g. 5.00" />
            </div>
            <div style="display:flex;flex-direction:column;gap:4px;">
              <label class="kpi-label" for="bm-usd-total">Max USD Total</label>
              <input id="bm-usd-total" type="number" min="0" step="0.01" class="input mono" placeholder="e.g. 50.00" />
            </div>
          </div>
          <div style="display:grid;grid-template-columns:1fr 1fr;gap:10px;">
            <div style="display:flex;flex-direction:column;gap:4px;">
              <label class="kpi-label" for="bm-tok-day">Max Tokens / Day</label>
              <input id="bm-tok-day" type="number" min="0" step="1000" class="input mono" placeholder="Optional" />
            </div>
            <div style="display:flex;align-items:flex-end;padding-bottom:6px;">
              <label class="inline-check">
                <input type="checkbox" id="bm-hard-stop" checked />
                <span>Hard Stop on Exceed</span>
              </label>
            </div>
          </div>
          <div style="display:flex;justify-content:flex-end;gap:8px;">
            <button type="button" id="bm-cancel" class="btn btn-ghost btn-sm">Cancel</button>
            <button type="submit" id="bm-submit" class="btn btn-primary btn-sm">Save Budget</button>
          </div>
        </form>
      `,
      onMount(bodyEl) {
        const stypeSel = bodyEl.querySelector('#bm-scope-type');
        const sidInput = bodyEl.querySelector('#bm-scope-id');
        stypeSel.addEventListener('change', () => {
          if (stypeSel.value === 'global') {
            sidInput.value = '*';
          } else if (sidInput.value === '*') {
            sidInput.value = stypeSel.value === 'agent' ? (ctx.state.agentId || 'root') : '';
          }
        });
        bodyEl.querySelector('#bm-cancel').addEventListener('click', () => closeModal());
        bodyEl.querySelector('#budget-modal-form').addEventListener('submit', async (e) => {
          e.preventDefault();
          const scopeType = stypeSel.value;
          const scopeId = sidInput.value.trim() || (scopeType === 'global' ? '*' : '');
          if (!scopeId) {
            showToast('Scope ID is required', 'warn');
            return;
          }
          const args = {
            scope_type: scopeType,
            scope_id: scopeId,
            hard_stop: bodyEl.querySelector('#bm-hard-stop').checked,
          };
          const dayUsd = bodyEl.querySelector('#bm-usd-day').value.trim();
          const totUsd = bodyEl.querySelector('#bm-usd-total').value.trim();
          const dayTok = bodyEl.querySelector('#bm-tok-day').value.trim();
          if (dayUsd !== '' && Number.isFinite(Number(dayUsd))) args.max_usd_day = Number(dayUsd);
          if (totUsd !== '' && Number.isFinite(Number(totUsd))) args.max_usd_total = Number(totUsd);
          if (dayTok !== '' && Number.isFinite(Number(dayTok))) args.max_tokens_day = Math.floor(Number(dayTok));

          const submitBtn = bodyEl.querySelector('#bm-submit');
          submitBtn.disabled = true;
          try {
            const res = await ctx.rpc('budget.set', args);
            if (!res.ok) {
              showToast(res.error?.message || 'Failed to save budget', 'err');
            } else {
              closeModal();
              showToast(`Saved budget for ${scopeType}:${scopeId}`, 'ok');
              await loadBudgets();
            }
          } catch (err) {
            showToast(`Budget error: ${err?.message || err}`, 'err');
          } finally {
            submitBtn.disabled = false;
          }
        });
      },
    });
  }

  async function loadProviders() {
    try {
      const data = await ctx.apiGet('/v1/providers');
      localState.providers = Array.isArray(data?.providers) ? data.providers : [];
      renderProviders();
    } catch (err) {
      providersTableWrap.innerHTML = emptyState('Unable to load providers', err?.message || String(err));
    }
  }

  async function loadPresets() {
    try {
      const res = await ctx.rpc('provider.presets', {});
      localState.presets = res.ok && Array.isArray(res.data?.presets) ? res.data.presets : [];
    } catch {
      localState.presets = [];
    }
  }

  async function loadModels() {
    try {
      const qs = new URLSearchParams();
      if (localState.modelFilterProvider) qs.set('provider_id', localState.modelFilterProvider);
      if (localState.modelToolsOnly) qs.set('tools_only', 'true');
      if (localState.modelVisionOnly) qs.set('vision_only', 'true');
      if (localState.modelLocalOnly) qs.set('local_only', 'true');
      const url = qs.toString() ? `/v1/models?${qs.toString()}` : '/v1/models';
      const data = await ctx.apiGet(url);
      localState.models = Array.isArray(data?.models) ? data.models : [];
      renderModels();
    } catch (err) {
      modelsTableWrap.innerHTML = emptyState('Unable to load model catalog', err?.message || String(err));
    }
  }

  async function loadRoutes() {
    try {
      const res = await ctx.rpc('route.show', {});
      if (res.ok && res.data) {
        localState.routes = Array.isArray(res.data.profiles) ? res.data.profiles : [];
        localState.rootRoute = res.data.root || null;
      } else {
        localState.routes = [];
        localState.rootRoute = null;
      }
      renderRoutes();
    } catch (err) {
      routesSummaryWrap.innerHTML = emptyState('Unable to load routing profiles', err?.message || String(err));
    }
  }

  async function loadBudgets() {
    try {
      const res = await ctx.rpc('budget.show', {});
      localState.budgets = res.ok && Array.isArray(res.data?.budgets) ? res.data.budgets : [];
      renderBudgets();
    } catch (err) {
      budgetsTableWrap.innerHTML = emptyState('Unable to load budgets', err?.message || String(err));
    }
  }

  async function loadUsage() {
    try {
      const qs = new URLSearchParams({ by: localState.usageGroupBy });
      const data = await ctx.apiGet(`/v1/usage?${qs.toString()}`);
      localState.usage = data || null;
      renderUsage();
    } catch (err) {
      usageTableWrap.innerHTML = emptyState('Unable to load usage', err?.message || String(err));
    }
  }

  // Wire events
  container.querySelector('#providers-add-btn').addEventListener('click', () => openAddProviderModal());
  container.querySelector('#budget-add-btn').addEventListener('click', () => openBudgetModal());

  container.querySelector('#models-sync-btn').addEventListener('click', async (e) => {
    const btn = e.currentTarget;
    btn.disabled = true;
    const orig = btn.textContent;
    btn.textContent = 'Syncing...';
    try {
      const res = await ctx.rpc('model.sync', {});
      if (!res.ok) {
        showToast(res.error?.message || 'Model sync failed', 'err');
      } else {
        showToast('Model catalog synchronized', 'ok');
        await loadModels();
      }
    } catch (err) {
      showToast(`Sync error: ${err?.message || err}`, 'err');
    } finally {
      btn.disabled = false;
      btn.textContent = orig;
    }
  });

  container.querySelector('#providers-refresh-btn').addEventListener('click', async () => {
    await Promise.all([loadProviders(), loadModels(), loadRoutes(), loadBudgets(), loadUsage()]);
    showToast('Providers & cost control refreshed', 'ok', 2000);
  });

  modelsProviderFilter.addEventListener('change', () => {
    localState.modelFilterProvider = modelsProviderFilter.value;
    loadModels();
  });
  modelsToolsOnly.addEventListener('change', () => {
    localState.modelToolsOnly = modelsToolsOnly.checked;
    loadModels();
  });
  modelsVisionOnly.addEventListener('change', () => {
    localState.modelVisionOnly = modelsVisionOnly.checked;
    loadModels();
  });
  modelsLocalOnly.addEventListener('change', () => {
    localState.modelLocalOnly = modelsLocalOnly.checked;
    loadModels();
  });

  routeAgentSelect.addEventListener('change', () => {
    localState.selectedRouteAgent = routeAgentSelect.value || 'root';
    populateRouteFormForAgent(localState.selectedRouteAgent);
  });

  container.querySelector('#route-config-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    const saveBtn = container.querySelector('#route-save-btn');
    const agentId = routeAgentSelect.value || 'root';
    const tiers = {};
    if (routePlannerInput.value.trim()) tiers.planner = routePlannerInput.value.trim();
    if (routeCoderInput.value.trim()) tiers.coder = routeCoderInput.value.trim();
    if (routeFastInput.value.trim()) tiers.fast = routeFastInput.value.trim();
    const fallbacks = routeFallbacksInput.value
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean);

    const args = {
      agent_id: agentId,
      default_model: routeDefaultInput.value.trim() || null,
      tiers,
      fallback: fallbacks,
      local_only: routeLocalOnlyInput.checked,
    };

    saveBtn.disabled = true;
    try {
      const res = await ctx.rpc('route.set', args);
      if (!res.ok) {
        showToast(res.error?.message || 'Failed to save route', 'err');
      } else {
        showToast(`Saved model route for '${agentId}'`, 'ok');
        await loadRoutes();
      }
    } catch (err) {
      showToast(`Route error: ${err?.message || err}`, 'err');
    } finally {
      saveBtn.disabled = false;
    }
  });

  usageGroupSelect.addEventListener('change', () => {
    localState.usageGroupBy = usageGroupSelect.value || 'model';
    loadUsage();
  });

  await Promise.all([loadPresets(), loadProviders(), loadModels(), loadRoutes(), loadBudgets(), loadUsage()]);
}
