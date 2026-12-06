/**
 * AIOS Control Plane — Costs & Observability Dashboard
 * Wired 100% to real /v1/costs, /v1/metrics/prometheus, and /v1/traces/otlp endpoints.
 */

import { esc, copyToClipboard } from '../lib/format.js';
import { badge, dataTable, emptyState, openModal, showToast } from '../lib/components.js';

function num(val) {
  const n = Number(val);
  return Number.isFinite(n) ? n : 0;
}

function fmtUsd(val) {
  const n = num(val);
  if (n === 0) return '$0.00';
  if (n < 0.01) return `$${n.toFixed(6)}`;
  if (n < 1) return `$${n.toFixed(4)}`;
  return `$${n.toFixed(2)}`;
}

function fmtInt(val) {
  return Math.round(num(val)).toLocaleString('en-US');
}

/**
 * Parses a scalar gauge value from Prometheus exposition text.
 * @param {string} promText
 * @param {string} metricName
 * @returns {number|null}
 */
function parsePromGauge(promText, metricName) {
  if (typeof promText !== 'string' || !promText) return null;
  const lines = promText.split(/\r?\n/);
  for (const rawLine of lines) {
    const line = rawLine.trim();
    if (!line || line.startsWith('#')) continue;
    if (line.startsWith(metricName + ' ') || line.startsWith(metricName + '\t')) {
      const parts = line.split(/\s+/);
      if (parts.length >= 2) {
        const parsed = Number(parts[1]);
        if (Number.isFinite(parsed)) return parsed;
      }
    }
  }
  return null;
}

/**
 * Triggers a client-side file download with Blob URL cleanup.
 * @param {string} filename
 * @param {string} content
 * @param {string} mimeType
 */
function downloadTextFile(filename, content, mimeType) {
  const blob = new Blob([content], { type: mimeType });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

function renderShareBar(pct) {
  const clamped = Math.max(0, Math.min(100, num(pct)));
  return `
    <div style="display:flex;align-items:center;gap:8px;min-width:120px;">
      <div style="flex:1;height:8px;border-radius:4px;background:var(--surface-2, rgba(255,255,255,0.08));overflow:hidden;">
        <div style="width:${clamped.toFixed(1)}%;height:100%;background:var(--accent, #4f8cff);border-radius:4px;"></div>
      </div>
      <span class="mono" style="font-size:11px;color:var(--ink-muted);min-width:44px;text-align:right;">${esc(clamped.toFixed(1))}%</span>
    </div>
  `;
}

function openExportPreviewModal({ title, content, filename, mimeType }) {
  const bodyHtml = `
    <div style="display:flex;flex-direction:column;gap:12px;">
      <div style="display:flex;justify-content:flex-end;gap:8px;">
        <button id="export-copy-btn" class="btn btn-ghost btn-sm" type="button">Copy</button>
        <button id="export-download-btn" class="btn btn-primary btn-sm" type="button">Download ${esc(filename)}</button>
      </div>
      <pre class="mono" style="margin:0;padding:12px;border-radius:6px;background:var(--bg, #0b0d10);border:1px solid var(--border, rgba(255,255,255,0.1));max-height:420px;overflow:auto;font-size:11px;line-height:1.45;white-space:pre-wrap;word-break:break-word;">${esc(content)}</pre>
    </div>
  `;
  openModal({
    title,
    bodyHtml,
    onMount(bodyEl) {
      const copyBtn = bodyEl.querySelector('#export-copy-btn');
      const dlBtn = bodyEl.querySelector('#export-download-btn');
      if (copyBtn) {
        copyBtn.addEventListener('click', async () => {
          const ok = await copyToClipboard(content);
          showToast(ok ? 'Copied to clipboard' : 'Copy failed', ok ? 'ok' : 'err', 2500);
        });
      }
      if (dlBtn) {
        dlBtn.addEventListener('click', () => {
          downloadTextFile(filename, content, mimeType);
          showToast(`Downloaded ${filename}`, 'ok', 2500);
        });
      }
    },
  });
}

export async function renderView(container, ctx) {
  let disposed = false;
  let selectedGroupBy = ['provider', 'model', 'agent', 'day'].includes(ctx.state.params?.group_by)
    ? ctx.state.params.group_by
    : 'provider';
  let selectedDays = [7, 30, 90].includes(Number(ctx.state.params?.days))
    ? Number(ctx.state.params.days)
    : 30;

  let lastCostsData = null;
  let lastPromText = null;
  let promError = null;

  container.innerHTML = `
    <div style="display:flex;flex-direction:column;gap:16px;">
      <div class="panel">
        <div class="panel-header" style="display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:12px;">
          <div>
            <div class="panel-title">Costs &amp; Observability</div>
            <div style="font-size:12px;color:var(--ink-muted);margin-top:2px;">
              Real-time LLM spend, token analytics, Prometheus metrics, and OpenTelemetry OTLP trace exports.
            </div>
          </div>
          <div style="display:flex;flex-wrap:wrap;align-items:center;gap:8px;">
            <label for="costs-group-select" class="sr-only">Group By</label>
            <select id="costs-group-select" class="select select-sm mono" aria-label="Group costs by">
              <option value="provider"${selectedGroupBy === 'provider' ? ' selected' : ''}>Group: Provider</option>
              <option value="model"${selectedGroupBy === 'model' ? ' selected' : ''}>Group: Model</option>
              <option value="agent"${selectedGroupBy === 'agent' ? ' selected' : ''}>Group: Agent</option>
              <option value="day"${selectedGroupBy === 'day' ? ' selected' : ''}>Group: Day</option>
            </select>

            <label for="costs-days-select" class="sr-only">Lookback Window</label>
            <select id="costs-days-select" class="select select-sm mono" aria-label="Lookback window in days">
              <option value="7"${selectedDays === 7 ? ' selected' : ''}>Last 7 Days</option>
              <option value="30"${selectedDays === 30 ? ' selected' : ''}>Last 30 Days</option>
              <option value="90"${selectedDays === 90 ? ' selected' : ''}>Last 90 Days</option>
            </select>

            <button id="costs-prom-btn" class="btn btn-ghost btn-sm mono" type="button">Prometheus Metrics</button>
            <button id="costs-otlp-preview-btn" class="btn btn-ghost btn-sm mono" type="button">OTLP Traces Preview</button>
            <button id="costs-otlp-download-btn" class="btn btn-primary btn-sm mono" type="button">Download OTLP JSON</button>
          </div>
        </div>
      </div>

      <div id="costs-kpis" class="kpi-grid"></div>

      <div class="panel">
        <div class="panel-header" style="display:flex;align-items:center;justify-content:space-between;gap:8px;">
          <div id="costs-breakdown-title" class="panel-title">Spend Breakdown</div>
          <span id="costs-window-badge" class="badge badge-neutral mono"></span>
        </div>
        <div id="costs-breakdown-body" class="panel-body">
          <div class="text-muted mono" style="font-size:12px;">Loading cost data...</div>
        </div>
      </div>

      <div style="display:grid;grid-template-columns:repeat(auto-fit, minmax(320px, 1fr));gap:16px;">
        <div class="panel">
          <div class="panel-header">
            <div class="panel-title">Top Spenders (Agents)</div>
          </div>
          <div id="costs-spenders-body" class="panel-body"></div>
        </div>

        <div class="panel">
          <div class="panel-header">
            <div class="panel-title">Budget Utilization</div>
          </div>
          <div id="costs-budgets-body" class="panel-body"></div>
        </div>
      </div>
    </div>
  `;

  const groupSelect = container.querySelector('#costs-group-select');
  const daysSelect = container.querySelector('#costs-days-select');
  const promBtn = container.querySelector('#costs-prom-btn');
  const otlpPreviewBtn = container.querySelector('#costs-otlp-preview-btn');
  const otlpDownloadBtn = container.querySelector('#costs-otlp-download-btn');
  const kpisEl = container.querySelector('#costs-kpis');
  const breakdownTitleEl = container.querySelector('#costs-breakdown-title');
  const windowBadgeEl = container.querySelector('#costs-window-badge');
  const breakdownBodyEl = container.querySelector('#costs-breakdown-body');
  const spendersBodyEl = container.querySelector('#costs-spenders-body');
  const budgetsBodyEl = container.querySelector('#costs-budgets-body');

  function renderDashboard() {
    if (disposed) return;
    const data = lastCostsData || {};
    const totals = data.totals || {};
    const breakdown = Array.isArray(data.breakdown) ? data.breakdown : [];
    const topSpenders = Array.isArray(data.top_spenders) ? data.top_spenders : [];
    const budgets = Array.isArray(data.budgets) ? data.budgets : [];

    const activeBoxes = parsePromGauge(lastPromText, 'aios_boxes_active');
    const brainNotes = parsePromGauge(lastPromText, 'aios_brain_notes_total');
    const infraValue =
      activeBoxes !== null && brainNotes !== null
        ? `${fmtInt(activeBoxes)} / ${fmtInt(brainNotes)}`
        : promError
          ? 'Restricted'
          : '0 / 0';
    const infraSub =
      activeBoxes !== null && brainNotes !== null
        ? 'Active Boxes / Brain Notes'
        : promError
          ? 'Metrics scope required'
          : 'Active Boxes / Brain Notes';

    const kpis = [
      {
        label: 'Total Spend (USD)',
        value: fmtUsd(totals.cost_usd),
        sub: `Last ${selectedDays} days`,
      },
      {
        label: 'Total Tokens',
        value: fmtInt(totals.total_tokens),
        sub: `${fmtInt(totals.tokens_in)} in · ${fmtInt(totals.tokens_out)} out`,
      },
      {
        label: 'LLM Requests',
        value: fmtInt(totals.calls),
        sub: `${breakdown.length} ${selectedGroupBy}${breakdown.length === 1 ? '' : 's'} active`,
      },
      {
        label: 'Active Boxes / Notes',
        value: infraValue,
        sub: infraSub,
      },
    ];

    kpisEl.innerHTML = kpis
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

    const groupLabel = selectedGroupBy.charAt(0).toUpperCase() + selectedGroupBy.slice(1);
    breakdownTitleEl.textContent = `Spend Breakdown by ${groupLabel}`;
    windowBadgeEl.textContent = `${selectedDays}d · ${selectedGroupBy}`;

    if (breakdown.length === 0) {
      breakdownBodyEl.innerHTML = emptyState(
        'No LLM usage recorded',
        `No cost records found for the last ${selectedDays} days.`
      );
    } else {
      breakdownBodyEl.innerHTML = dataTable({
        columns: [
          {
            key: 'key',
            label: groupLabel,
            render: (row) => `<span class="mono" style="font-weight:600;">${esc(row.key)}</span>`,
          },
          {
            key: 'calls',
            label: 'Requests',
            align: 'right',
            render: (row) => `<span class="mono">${esc(fmtInt(row.calls))}</span>`,
          },
          {
            key: 'tokens_in',
            label: 'Tokens In',
            align: 'right',
            render: (row) => `<span class="mono">${esc(fmtInt(row.tokens_in))}</span>`,
          },
          {
            key: 'tokens_out',
            label: 'Tokens Out',
            align: 'right',
            render: (row) => `<span class="mono">${esc(fmtInt(row.tokens_out))}</span>`,
          },
          {
            key: 'cost_usd',
            label: 'Spend (USD)',
            align: 'right',
            render: (row) => `<span class="mono" style="font-weight:600;">${esc(fmtUsd(row.cost_usd))}</span>`,
          },
          {
            key: 'share_pct',
            label: 'Share',
            render: (row) => renderShareBar(row.share_pct),
          },
        ],
        rows: breakdown,
        emptyText: 'No breakdown data',
      });
    }

    if (topSpenders.length === 0) {
      spendersBodyEl.innerHTML = emptyState('No agent spend yet', 'Agent spend will appear once LLM calls are logged.');
    } else {
      spendersBodyEl.innerHTML = dataTable({
        columns: [
          {
            key: 'agent_id',
            label: 'Agent',
            render: (row) => `<span class="mono">${esc(row.agent_id)}</span>`,
          },
          {
            key: 'calls',
            label: 'Calls',
            align: 'right',
            render: (row) => `<span class="mono">${esc(fmtInt(row.calls))}</span>`,
          },
          {
            key: 'total_tokens',
            label: 'Tokens',
            align: 'right',
            render: (row) => `<span class="mono">${esc(fmtInt(row.total_tokens))}</span>`,
          },
          {
            key: 'cost_usd',
            label: 'Spend',
            align: 'right',
            render: (row) => `<span class="mono">${esc(fmtUsd(row.cost_usd))}</span>`,
          },
        ],
        rows: topSpenders,
        emptyText: 'No spenders',
      });
    }

    if (budgets.length === 0) {
      budgetsBodyEl.innerHTML = emptyState('No budgets configured', 'Configure budgets via CLI or provider settings.');
    } else {
      budgetsBodyEl.innerHTML = dataTable({
        columns: [
          {
            key: 'scope_id',
            label: 'Scope',
            render: (row) =>
              `<span class="mono">${esc(row.scope_type)}:${esc(row.scope_id)}</span> ${
                row.hard_stop ? badge('HARD', 'err') : badge('SOFT', 'warn')
              }`,
          },
          {
            key: 'spent_usd_today',
            label: 'Today',
            align: 'right',
            render: (row) =>
              `<span class="mono">${esc(fmtUsd(row.spent_usd_today))}${
                row.max_usd_day !== null && row.max_usd_day !== undefined
                  ? ` / ${esc(fmtUsd(row.max_usd_day))}`
                  : ''
              }</span>`,
          },
          {
            key: 'usd_day_utilization_pct',
            label: 'Daily Util',
            render: (row) =>
              row.usd_day_utilization_pct !== null && row.usd_day_utilization_pct !== undefined
                ? renderShareBar(row.usd_day_utilization_pct)
                : `<span class="text-muted mono">-</span>`,
          },
        ],
        rows: budgets,
        emptyText: 'No budgets',
      });
    }
  }

  async function loadData() {
    if (disposed) return;
    const qs = new URLSearchParams({
      days: String(selectedDays),
      group_by: selectedGroupBy,
      top_n: '10',
    });

    const [costsRes, promRes] = await Promise.allSettled([
      ctx.apiGet(`/v1/costs?${qs.toString()}`),
      ctx.apiGet('/v1/metrics/prometheus'),
    ]);

    if (disposed) return;

    if (costsRes.status === 'fulfilled') {
      lastCostsData = costsRes.value;
    } else {
      const msg = costsRes.reason?.message || String(costsRes.reason || 'Failed to load costs');
      breakdownBodyEl.innerHTML = emptyState('Unable to load cost summary', msg);
      spendersBodyEl.innerHTML = '';
      budgetsBodyEl.innerHTML = '';
      return;
    }

    if (promRes.status === 'fulfilled' && typeof promRes.value === 'string') {
      lastPromText = promRes.value;
      promError = null;
    } else {
      lastPromText = null;
      promError = promRes.status === 'rejected' ? promRes.reason?.message || 'Unavailable' : null;
    }

    renderDashboard();
  }

  groupSelect.addEventListener('change', () => {
    selectedGroupBy = groupSelect.value;
    loadData();
  });

  daysSelect.addEventListener('change', () => {
    selectedDays = Number(daysSelect.value) || 30;
    loadData();
  });

  promBtn.addEventListener('click', async () => {
    promBtn.disabled = true;
    try {
      const text = await ctx.apiGet('/v1/metrics/prometheus');
      lastPromText = typeof text === 'string' ? text : String(text || '');
      openExportPreviewModal({
        title: 'Prometheus Metrics (/v1/metrics/prometheus)',
        content: lastPromText,
        filename: 'aios-metrics.prom',
        mimeType: 'text/plain;charset=utf-8',
      });
    } catch (err) {
      showToast(`Prometheus export failed: ${err?.message || err}`, 'err');
    } finally {
      promBtn.disabled = false;
    }
  });

  otlpPreviewBtn.addEventListener('click', async () => {
    otlpPreviewBtn.disabled = true;
    try {
      const payload = await ctx.apiGet('/v1/traces/otlp?limit=100');
      const formatted = JSON.stringify(payload, null, 2);
      openExportPreviewModal({
        title: 'OTLP Traces JSON (/v1/traces/otlp)',
        content: formatted,
        filename: 'aios-traces-otlp.json',
        mimeType: 'application/json;charset=utf-8',
      });
    } catch (err) {
      showToast(`OTLP traces export failed: ${err?.message || err}`, 'err');
    } finally {
      otlpPreviewBtn.disabled = false;
    }
  });

  otlpDownloadBtn.addEventListener('click', async () => {
    otlpDownloadBtn.disabled = true;
    try {
      const payload = await ctx.apiGet('/v1/traces/otlp?limit=100');
      const formatted = JSON.stringify(payload, null, 2);
      downloadTextFile('aios-traces-otlp.json', formatted, 'application/json;charset=utf-8');
      showToast('Downloaded aios-traces-otlp.json', 'ok', 2500);
    } catch (err) {
      showToast(`OTLP download failed: ${err?.message || err}`, 'err');
    } finally {
      otlpDownloadBtn.disabled = false;
    }
  });

  await loadData();

  return () => {
    disposed = true;
  };
}
