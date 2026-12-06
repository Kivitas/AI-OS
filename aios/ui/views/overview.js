/**
 * AIOS Control Plane — Overview View
 * Renders live kernel KPIs, subsystem health, audit chain verification,
 * persisted trace telemetry, and recent activity directly from /v1/ui/bootstrap.
 */

import { esc, shortHash, fmtTime, fmtDuration, fmtUptime } from '../lib/format.js';
import { badge, dataTable, kvGrid, emptyState, showToast } from '../lib/components.js';

function num(val) {
  const n = Number(val);
  return Number.isFinite(n) ? n : 0;
}

function renderAuditChainBody(auditVerify) {
  if (!auditVerify) {
    return emptyState('No audit verification data');
  }
  if (auditVerify.forbidden) {
    return `<div style="display:flex;align-items:center;gap:10px;">
      ${badge('RESTRICTED', 'warn')}
      <span style="color:var(--ink-muted);font-size:12px;">Current token scope does not permit policy.audit.verify.</span>
    </div>`;
  }
  if (auditVerify.error) {
    return `<div style="display:flex;align-items:center;gap:10px;">
      ${badge('ERROR', 'err')}
      <span class="mono" style="color:var(--err);font-size:12px;">${esc(auditVerify.error)}</span>
    </div>`;
  }

  const isValid = Boolean(auditVerify.valid);
  const checked = num(auditVerify.checked);
  const brokenAt = auditVerify.broken_at_id;

  return `
    <div style="display:flex;align-items:center;gap:12px;margin-bottom:12px;">
      ${badge(isValid ? 'VALID' : 'BROKEN', isValid ? 'ok' : 'err')}
      <span style="color:var(--ink-muted);font-size:12px;">
        ${
          isValid
            ? `Hash chain verified across <strong class="mono" style="color:var(--ink);">${checked}</strong> audit ${checked === 1 ? 'entry' : 'entries'}.`
            : `Integrity break detected at audit entry <strong class="mono" style="color:var(--err);">#${esc(brokenAt)}</strong>.`
        }
      </span>
    </div>
    ${kvGrid([
      ['Chain Status', isValid ? 'VALID (SHA-256 intact)' : 'BROKEN'],
      ['Entries Checked', checked],
      ['Broken At ID', brokenAt !== null && brokenAt !== undefined ? `#${brokenAt}` : 'None'],
    ])}
  `;
}

export async function renderView(container, ctx) {
  if (!ctx.state.bootstrap) {
    await ctx.refreshBootstrap();
  }
  const b = ctx.state.bootstrap || {};
  const health = b.health || {};
  const counts = b.counts || {};
  const system = b.system || {};
  const sysStatus = system.status || {};
  const sysDoctor = system.doctor || {};
  const auditVerify = system.audit_verify || null;
  const metrics = b.metrics || {};
  const persisted = metrics.persisted || metrics.summary || metrics || {};
  const recent = b.recent || {};

  const agentsActive = num(counts.agents_active);
  const agentsTotal = num(counts.agents);
  const commandsRegistered = num(sysStatus.commands_registered);
  const approvalsPending = num(counts.approvals_pending);
  const jobsQueued = num(counts.jobs_queued);
  const jobsTotal = num(counts.jobs);
  const memoryKv = num(counts.memory_kv);
  const episodes = num(counts.episodes);
  const memoryEntries = memoryKv + episodes;
  const eventsLogged = num(counts.events);
  const auditEntries = num(counts.audit_log);
  const traceSpans = num(counts.trace_spans);

  const kpis = [
    {
      label: 'Registered Agents',
      value: `${agentsActive} / ${agentsTotal}`,
      sub: 'Active / Total',
    },
    {
      label: 'Commands Registered',
      value: `${commandsRegistered}`,
      sub: 'Kernel RPC Registry',
    },
    {
      label: 'Pending Approvals',
      value: `${approvalsPending}`,
      sub: `${num(counts.escrows_funded)} funded escrows`,
    },
    {
      label: 'Queued Jobs',
      value: `${jobsQueued}`,
      sub: `${jobsTotal} total · ${num(counts.workflows)} workflows`,
    },
    {
      label: 'Memory Entries',
      value: `${memoryEntries}`,
      sub: `${memoryKv} KV · ${episodes} Episodes`,
    },
    {
      label: 'Events Logged',
      value: `${eventsLogged}`,
      sub: 'Event Bus History',
    },
    {
      label: 'Audit Entries',
      value: `${auditEntries}`,
      sub: 'Tamper-Evident Log',
    },
    {
      label: 'Trace Spans',
      value: `${traceSpans}`,
      sub: `${num(persisted.total_traces)} traces · ${fmtDuration(persisted.avg_duration_ms)} avg`,
    },
  ];

  // Subsystems badges
  const subsystems = sysStatus.subsystems && typeof sysStatus.subsystems === 'object'
    ? Object.entries(sysStatus.subsystems)
    : [];

  const subsystemsHtml =
    subsystems.length > 0
      ? `<div style="display:flex;flex-wrap:wrap;gap:8px;margin-bottom:14px;">
          ${subsystems
            .map(
              ([name, enabled]) => `
                <div class="pill" style="padding:4px 10px;">
                  <span class="mono" style="color:var(--ink);">${esc(name)}</span>
                  ${badge(enabled ? 'ONLINE' : 'DISABLED', enabled ? 'ok' : 'neutral')}
                </div>
              `
            )
            .join('')}
        </div>`
      : '';

  const doctorChecks = Array.isArray(sysDoctor.checks) ? sysDoctor.checks : [];
  const doctorTableHtml = dataTable({
    columns: [
      { key: 'name', label: 'Check' },
      {
        key: 'ok',
        label: 'Status',
        render: (row) => badge(row.ok ? 'PASS' : 'FAIL', row.ok ? 'ok' : 'err'),
      },
      {
        key: 'detail',
        label: 'Detail',
        render: (row) => `<span class="mono" style="color:var(--ink-muted);">${esc(row.detail || '-')}</span>`,
      },
    ],
    rows: doctorChecks,
    emptyText: 'No system doctor checks reported',
  });

  // Persisted trace telemetry
  const topCommands = Array.isArray(persisted.top_commands) ? persisted.top_commands : [];
  const topCommandsHtml = dataTable({
    columns: [
      { key: 'command', label: 'Command' },
      { key: 'count', label: 'Calls', align: 'right' },
      {
        key: 'avg_ms',
        label: 'Avg Duration',
        align: 'right',
        render: (row) => esc(fmtDuration(row.avg_ms)),
      },
    ],
    rows: topCommands,
    emptyText: 'No persisted command traces yet',
  });

  // Recent traces
  const recentTraces = Array.isArray(recent.traces) ? recent.traces : [];
  const tracesTableHtml = dataTable({
    columns: [
      {
        key: 'trace_id',
        label: 'Trace ID',
        render: (row) =>
          `<button class="btn btn-ghost btn-xs mono overview-trace-link" data-trace-id="${esc(row.trace_id)}" title="${esc(row.trace_id)}" style="color:var(--accent);padding:2px 4px;">${esc(shortHash(row.trace_id, 10, 4))}</button>`,
      },
      { key: 'root_command', label: 'Command' },
      { key: 'agent_id', label: 'Agent' },
      { key: 'span_count', label: 'Spans', align: 'right' },
      {
        key: 'total_duration_ms',
        label: 'Duration',
        align: 'right',
        render: (row) => esc(fmtDuration(row.total_duration_ms)),
      },
      {
        key: 'ok',
        label: 'Result',
        render: (row) => badge(row.ok ? 'OK' : 'ERR', row.ok ? 'ok' : 'err'),
      },
      {
        key: 'started_at',
        label: 'Started',
        render: (row) => `<span style="color:var(--ink-muted);">${esc(fmtTime(row.started_at))}</span>`,
      },
    ],
    rows: recentTraces,
    emptyText: 'No recent traces recorded',
  });

  // Recent events
  const recentEvents = Array.isArray(recent.events) ? recent.events : [];
  const eventsTableHtml = dataTable({
    columns: [
      { key: 'id', label: 'ID', align: 'right' },
      { key: 'topic', label: 'Topic' },
      { key: 'agent_id', label: 'Agent' },
      {
        key: 'payload',
        label: 'Payload',
        render: (row) => {
          const raw =
            typeof row.payload === 'string'
              ? row.payload
              : JSON.stringify(row.payload ?? {});
          const clipped = raw.length > 90 ? `${raw.slice(0, 90)}…` : raw;
          return `<span class="mono" style="color:var(--ink-muted);">${esc(clipped)}</span>`;
        },
      },
      {
        key: 'timestamp',
        label: 'Time',
        render: (row) => `<span style="color:var(--ink-muted);">${esc(fmtTime(row.timestamp))}</span>`,
      },
    ],
    rows: recentEvents,
    emptyText: 'No events published yet',
  });

  container.innerHTML = `
    <div style="display:flex;align-items:center;justify-content:space-between;margin-bottom:16px;">
      <div>
        <h2 style="font-size:16px;font-weight:600;color:var(--ink);">Mission Control Overview</h2>
        <div class="mono" style="font-size:11px;color:var(--ink-muted);margin-top:2px;">
          Home: ${esc(health.home_dir || sysStatus.home_dir || '-')} · PID ${esc(health.pid ?? '-')} · Uptime ${esc(fmtUptime(health.uptime_s || 0))}
        </div>
      </div>
      <div style="display:flex;gap:8px;">
        <button id="overview-refresh-btn" class="btn btn-sm">↻ Refresh Snapshot</button>
      </div>
    </div>

    <div class="kpi-grid">
      ${kpis
        .map(
          (k) => `
            <div class="kpi-card">
              <div class="kpi-label">${esc(k.label)}</div>
              <div class="kpi-value mono">${esc(k.value)}</div>
              <div class="kpi-sub">${esc(k.sub)}</div>
            </div>
          `
        )
        .join('')}
    </div>

    <div style="display:grid;grid-template-columns:repeat(auto-fit, minmax(420px, 1fr));gap:16px;margin-bottom:16px;">
      <div class="panel" style="margin-bottom:0;">
        <div class="panel-header">
          <div class="panel-title">Subsystems &amp; Health</div>
          ${badge(sysDoctor.ok ? 'HEALTHY' : 'DEGRADED', sysDoctor.ok ? 'ok' : 'warn')}
        </div>
        <div class="panel-body">
          ${subsystemsHtml}
          ${doctorTableHtml}
        </div>
      </div>

      <div class="panel" style="margin-bottom:0;">
        <div class="panel-header">
          <div class="panel-title">Tamper-Evident Audit Chain</div>
          <button id="overview-reverify-btn" class="btn btn-sm btn-primary">Re-verify Chain</button>
        </div>
        <div class="panel-body" id="overview-audit-chain-body">
          ${renderAuditChainBody(auditVerify)}
        </div>
      </div>
    </div>

    <div class="panel">
      <div class="panel-header">
        <div class="panel-title">Persisted Trace Telemetry</div>
        <div style="display:flex;align-items:center;gap:8px;">
          ${badge(`SPANS: ${num(persisted.total_spans)}`, 'info')}
          ${badge(`ERRORS: ${num(persisted.error_spans)}`, num(persisted.error_spans) > 0 ? 'err' : 'ok')}
          ${badge(`AVG: ${fmtDuration(persisted.avg_duration_ms)}`, 'neutral')}
        </div>
      </div>
      <div class="panel-body">
        ${topCommandsHtml}
        <details id="overview-prom-details" style="margin-top:14px;">
          <summary class="mono" style="cursor:pointer;color:var(--ink-muted);font-size:11px;user-select:none;display:flex;align-items:center;justify-content:space-between;">
            <span>Raw Prometheus Metrics (/v1/metrics)</span>
            <button type="button" id="overview-fetch-prom-btn" class="btn btn-ghost btn-xs">Fetch Live /v1/metrics</button>
          </summary>
          <pre id="overview-prom-pre" class="mono" style="margin-top:10px;padding:12px;background:var(--bg-canvas);border:1px solid var(--border);border-radius:4px;overflow-x:auto;max-height:260px;font-size:11px;color:var(--ink-muted);white-space:pre;">${esc(metrics.prometheus || '# No metrics captured yet')}</pre>
        </details>
      </div>
    </div>

    <div style="display:grid;grid-template-columns:repeat(auto-fit, minmax(440px, 1fr));gap:16px;">
      <div class="panel" style="margin-bottom:0;">
        <div class="panel-header">
          <div class="panel-title">Recent Traces</div>
          <button id="overview-all-traces-btn" class="btn btn-ghost btn-xs">Open Traces →</button>
        </div>
        <div class="panel-body">
          ${tracesTableHtml}
        </div>
      </div>

      <div class="panel" style="margin-bottom:0;">
        <div class="panel-header">
          <div class="panel-title">Recent Events</div>
          <button id="overview-all-events-btn" class="btn btn-ghost btn-xs">Open Events →</button>
        </div>
        <div class="panel-body">
          ${eventsTableHtml}
        </div>
      </div>
    </div>
  `;

  // Wire Refresh button
  const refreshBtn = container.querySelector('#overview-refresh-btn');
  if (refreshBtn) {
    refreshBtn.addEventListener('click', async () => {
      refreshBtn.disabled = true;
      try {
        await ctx.refreshBootstrap();
        await renderView(container, ctx);
        showToast('Overview refreshed', 'ok', 2000);
      } catch (err) {
        showToast(`Refresh failed: ${err?.message || err}`, 'err');
      } finally {
        refreshBtn.disabled = false;
      }
    });
  }

  // Wire Re-verify Audit Chain button
  const reverifyBtn = container.querySelector('#overview-reverify-btn');
  const auditBody = container.querySelector('#overview-audit-chain-body');
  if (reverifyBtn && auditBody) {
    reverifyBtn.addEventListener('click', async () => {
      reverifyBtn.disabled = true;
      reverifyBtn.textContent = 'Verifying...';
      try {
        const res = await ctx.rpc('policy.audit.verify', {});
        if (!res.ok) {
          const msg = res.error?.message || 'Verification failed';
          auditBody.innerHTML = renderAuditChainBody({ error: msg });
          showToast(`Audit verify failed: ${msg}`, 'err');
        } else {
          const verifyData = res.data || {};
          if (ctx.state.bootstrap && ctx.state.bootstrap.system) {
            ctx.state.bootstrap.system.audit_verify = verifyData;
          }
          auditBody.innerHTML = renderAuditChainBody(verifyData);
          showToast(
            verifyData.valid
              ? `Audit chain VALID (${num(verifyData.checked)} entries checked)`
              : `Audit chain BROKEN at #${verifyData.broken_at_id}`,
            verifyData.valid ? 'ok' : 'err'
          );
        }
      } catch (err) {
        showToast(`Verification error: ${err?.message || err}`, 'err');
      } finally {
        reverifyBtn.disabled = false;
        reverifyBtn.textContent = 'Re-verify Chain';
      }
    });
  }

  // Wire live Prometheus fetch button
  const fetchPromBtn = container.querySelector('#overview-fetch-prom-btn');
  const promPre = container.querySelector('#overview-prom-pre');
  const promDetails = container.querySelector('#overview-prom-details');
  if (fetchPromBtn && promPre) {
    fetchPromBtn.addEventListener('click', async (e) => {
      e.preventDefault();
      e.stopPropagation();
      if (promDetails) promDetails.open = true;
      fetchPromBtn.disabled = true;
      fetchPromBtn.textContent = 'Fetching...';
      try {
        const raw = await ctx.apiGet('/v1/metrics');
        promPre.textContent = typeof raw === 'string' ? raw : JSON.stringify(raw, null, 2);
        showToast('Loaded live /v1/metrics', 'ok', 2000);
      } catch (err) {
        showToast(`Failed to fetch /v1/metrics: ${err?.message || err}`, 'err');
      } finally {
        fetchPromBtn.disabled = false;
        fetchPromBtn.textContent = 'Fetch Live /v1/metrics';
      }
    });
  }

  // Wire trace navigation buttons
  container.querySelectorAll('.overview-trace-link').forEach((btn) => {
    btn.addEventListener('click', () => {
      const traceId = btn.getAttribute('data-trace-id');
      if (traceId) {
        ctx.navigate('traces', { trace_id: traceId });
      }
    });
  });

  const allTracesBtn = container.querySelector('#overview-all-traces-btn');
  if (allTracesBtn) {
    allTracesBtn.addEventListener('click', () => ctx.navigate('traces', {}));
  }
  const allEventsBtn = container.querySelector('#overview-all-events-btn');
  if (allEventsBtn) {
    allEventsBtn.addEventListener('click', () => ctx.navigate('traces', { tab: 'events' }));
  }
}
