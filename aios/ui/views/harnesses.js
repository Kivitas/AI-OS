/**
 * AIOS Control Plane — Harnesses, External MCP Servers, Skills, Channels & Triggers View
 * Live external harness detection & supervision (harness.detect, GET /v1/harnesses,
 * harness.add/start/stop/logs/rm), external MCP servers (GET /v1/mcp/servers,
 * mcpclient.add/start/stop/rm), skills (GET /v1/skills, skill.enable/disable/install/rm),
 * and channels & triggers (GET /v1/channels, GET /v1/triggers with graceful RPC/404 fallback).
 */

import { esc, fmtTime } from '../lib/format.js';
import { badge, dataTable, emptyState, openModal, closeModal, showToast } from '../lib/components.js';

const HARNESS_LABELS = {
  hermes: 'Hermes',
  openclaw: 'OpenClaw',
  claude_code: 'Claude Code',
  codex: 'Codex',
  generic: 'Generic',
};

function harnessDisplayName(kind) {
  return HARNESS_LABELS[String(kind || '').toLowerCase()] || String(kind || 'Unknown');
}

function statusTone(status) {
  switch (String(status || '').toLowerCase()) {
    case 'running':
    case 'active':
    case 'connected':
    case 'enabled':
    case 'ok':
      return 'ok';
    case 'starting':
    case 'configured':
    case 'idle':
      return 'info';
    case 'stopped':
    case 'disabled':
    case 'paused':
      return 'neutral';
    case 'error':
    case 'failed':
    case 'crashed':
      return 'err';
    default:
      return 'neutral';
  }
}

export async function renderView(container, ctx) {
  const localState = {
    detected: [],
    harnesses: [],
    mcpServers: [],
    mcpPresets: [],
    skills: [],
    channels: [],
    triggers: [],
    channelsNote: '',
    triggersNote: '',
  };

  container.innerHTML = `
    <div style="display:flex;align-items:center;justify-content:space-between;margin-bottom:16px;gap:12px;flex-wrap:wrap;">
      <div>
        <h2 style="font-size:16px;font-weight:600;color:var(--ink);">Harnesses, MCP Tools, Skills &amp; Channels</h2>
        <div style="font-size:11px;color:var(--ink-muted);margin-top:2px;">
          Supervise external agent harnesses (Hermes, OpenClaw, Claude Code, Codex), connect external MCP servers, manage skills, and inspect channels &amp; triggers.
        </div>
      </div>
      <div style="display:flex;gap:8px;align-items:center;">
        <button id="harnesses-add-btn" class="btn btn-primary btn-sm">+ Add Harness</button>
        <button id="harnesses-refresh-btn" class="btn btn-sm">↻ Refresh All</button>
      </div>
    </div>

    <!-- External Harness Detection Panel -->
    <div class="panel">
      <div class="panel-header">
        <div class="panel-title">Detected External Agent Harnesses (<code class="mono">harness.detect</code>)</div>
        <button id="harnesses-redetect-btn" class="btn btn-xs">Re-scan Host</button>
      </div>
      <div class="panel-body" id="harness-detect-wrap">
        ${emptyState('Scanning host for Hermes, OpenClaw, Claude Code, Codex...')}
      </div>
    </div>

    <!-- Configured Harnesses Panel -->
    <div class="panel">
      <div class="panel-header">
        <div class="panel-title">Configured Harnesses (<code class="mono">GET /v1/harnesses</code>)</div>
        <div style="display:flex;align-items:center;gap:8px;">
          <span id="harnesses-count-badge" class="badge badge-neutral mono">0 harnesses</span>
        </div>
      </div>
      <div class="panel-body" id="harnesses-table-wrap">
        ${emptyState('Loading configured harnesses...')}
      </div>
    </div>

    <!-- External MCP Servers Panel -->
    <div class="panel">
      <div class="panel-header">
        <div class="panel-title">External MCP Servers (<code class="mono">GET /v1/mcp/servers</code>)</div>
        <div style="display:flex;align-items:center;gap:8px;">
          <span id="mcp-count-badge" class="badge badge-neutral mono">0 servers</span>
          <button id="mcp-add-btn" class="btn btn-primary btn-xs">+ Add MCP Server</button>
        </div>
      </div>
      <div class="panel-body" id="mcp-table-wrap">
        ${emptyState('Loading MCP servers...')}
      </div>
    </div>

    <!-- Skills Panel -->
    <div class="panel">
      <div class="panel-header">
        <div class="panel-title">Installed Skills (<code class="mono">GET /v1/skills</code>)</div>
        <div style="display:flex;align-items:center;gap:8px;">
          <span id="skills-count-badge" class="badge badge-neutral mono">0 skills</span>
          <button id="skill-install-btn" class="btn btn-primary btn-xs">+ Install Skill</button>
        </div>
      </div>
      <div class="panel-body" id="skills-table-wrap">
        ${emptyState('Loading skills...')}
      </div>
    </div>

    <!-- Channels & Triggers Two-Column Grid -->
    <div class="two-col-grid">
      <div class="panel" style="margin-bottom:0;">
        <div class="panel-header">
          <div class="panel-title">Messaging Channels (<code class="mono">GET /v1/channels</code>)</div>
          <span id="channels-count-badge" class="badge badge-neutral mono">0 channels</span>
        </div>
        <div class="panel-body" id="channels-table-wrap">
          ${emptyState('Loading channels...')}
        </div>
      </div>

      <div class="panel" style="margin-bottom:0;">
        <div class="panel-header">
          <div class="panel-title">Event Triggers (<code class="mono">GET /v1/triggers</code>)</div>
          <span id="triggers-count-badge" class="badge badge-neutral mono">0 triggers</span>
        </div>
        <div class="panel-body" id="triggers-table-wrap">
          ${emptyState('Loading triggers...')}
        </div>
      </div>
    </div>
  `;

  const detectWrap = container.querySelector('#harness-detect-wrap');
  const harnessesCountBadge = container.querySelector('#harnesses-count-badge');
  const harnessesTableWrap = container.querySelector('#harnesses-table-wrap');
  const mcpCountBadge = container.querySelector('#mcp-count-badge');
  const mcpTableWrap = container.querySelector('#mcp-table-wrap');
  const skillsCountBadge = container.querySelector('#skills-count-badge');
  const skillsTableWrap = container.querySelector('#skills-table-wrap');
  const channelsCountBadge = container.querySelector('#channels-count-badge');
  const channelsTableWrap = container.querySelector('#channels-table-wrap');
  const triggersCountBadge = container.querySelector('#triggers-count-badge');
  const triggersTableWrap = container.querySelector('#triggers-table-wrap');

  function renderDetected() {
    if (!localState.detected.length) {
      detectWrap.innerHTML = emptyState('No harness adapters reported by daemon');
      return;
    }

    detectWrap.innerHTML = `
      <div class="detect-grid">
        ${localState.detected
          .map((item) => {
            const kind = String(item.kind || 'generic');
            const installed = Boolean(item.installed);
            const cmd = item.install_instructions || '';
            return `
              <div class="detect-card">
                <div class="detect-card-head">
                  <span style="font-weight:600;color:var(--ink);font-size:13px;">${esc(harnessDisplayName(kind))}</span>
                  ${badge(installed ? 'installed' : 'not found', installed ? 'ok' : 'neutral')}
                </div>
                <div class="mono" style="font-size:10px;color:var(--ink-muted);margin-bottom:6px;word-break:break-all;">
                  <div><span class="text-dim">KIND:</span> ${esc(kind)}</div>
                  <div><span class="text-dim">BIN:</span> ${esc(item.binary || '—')}</div>
                  ${
                    item.default_config_path
                      ? `<div><span class="text-dim">CFG:</span> ${esc(item.default_config_path)}</div>`
                      : ''
                  }
                </div>
                ${
                  cmd
                    ? `<div class="detect-cmd mono" title="${esc(cmd)}">${esc(cmd)}</div>`
                    : ''
                }
                <div style="display:flex;justify-content:flex-end;margin-top:8px;">
                  <button type="button" class="btn btn-xs harness-quick-add-btn" data-kind="${esc(kind)}">+ Configure ${esc(harnessDisplayName(kind))}</button>
                </div>
              </div>
            `;
          })
          .join('')}
      </div>
    `;

    detectWrap.querySelectorAll('.harness-quick-add-btn').forEach((btn) => {
      btn.addEventListener('click', () => {
        openAddHarnessModal(btn.getAttribute('data-kind') || 'hermes');
      });
    });
  }

  function renderHarnesses() {
    harnessesCountBadge.textContent = `${localState.harnesses.length} harness${localState.harnesses.length === 1 ? '' : 'es'}`;
    if (!localState.harnesses.length) {
      harnessesTableWrap.innerHTML = emptyState(
        'No external harnesses configured',
        'Configure Hermes, OpenClaw, Claude Code, Codex, or a generic CLI harness above to supervise it under AIOS.'
      );
      return;
    }

    harnessesTableWrap.innerHTML = dataTable({
      columns: [
        {
          key: 'harness_id',
          label: 'Harness ID',
          render: (r) => `<code class="mono" style="color:var(--accent);">${esc(r.harness_id)}</code>`,
        },
        {
          key: 'kind',
          label: 'Kind',
          render: (r) => badge(harnessDisplayName(r.kind), 'info'),
        },
        { key: 'agent_id', label: 'Scoped Agent', render: (r) => `<span class="mono">${esc(r.agent_id || '—')}</span>` },
        { key: 'model_spec', label: 'Model', render: (r) => `<span class="mono" style="color:var(--ink-muted);">${esc(r.model_spec || 'default')}</span>` },
        {
          key: 'status',
          label: 'Status',
          render: (r) => badge(r.status || 'stopped', statusTone(r.status)),
        },
        {
          key: 'pid',
          label: 'PID',
          align: 'right',
          render: (r) => esc(r.pid != null ? String(r.pid) : '—'),
        },
        {
          key: 'actions',
          label: 'Actions',
          render: (r) => {
            const id = esc(r.harness_id);
            const running = String(r.status || '').toLowerCase() === 'running';
            return `
              <div style="display:flex;gap:4px;flex-wrap:wrap;">
                ${
                  running
                    ? `<button type="button" class="btn btn-xs harness-act-btn" data-act="stop" data-id="${id}">Stop</button>`
                    : `<button type="button" class="btn btn-primary btn-xs harness-act-btn" data-act="start" data-id="${id}">Start</button>`
                }
                <button type="button" class="btn btn-xs harness-act-btn" data-act="logs" data-id="${id}">Logs</button>
                <button type="button" class="btn btn-danger btn-xs harness-act-btn" data-act="rm" data-id="${id}">Remove</button>
              </div>
            `;
          },
        },
      ],
      rows: localState.harnesses,
      emptyText: 'No harnesses configured',
    });

    harnessesTableWrap.querySelectorAll('.harness-act-btn').forEach((btn) => {
      btn.addEventListener('click', () => {
        const act = btn.getAttribute('data-act');
        const id = btn.getAttribute('data-id');
        if (act && id) handleHarnessAction(act, id, btn);
      });
    });
  }

  function renderMcpServers() {
    mcpCountBadge.textContent = `${localState.mcpServers.length} server${localState.mcpServers.length === 1 ? '' : 's'}`;
    if (!localState.mcpServers.length) {
      mcpTableWrap.innerHTML = emptyState(
        'No external MCP servers configured',
        'Connect stdio or HTTP MCP servers to expose external tools as capability-gated ext.<server>.<tool> commands.'
      );
      return;
    }

    mcpTableWrap.innerHTML = dataTable({
      columns: [
        {
          key: 'server_id',
          label: 'Server ID',
          render: (r) => `<code class="mono" style="color:var(--accent);">${esc(r.server_id)}</code>`,
        },
        {
          key: 'transport',
          label: 'Transport',
          render: (r) => badge(r.transport || 'stdio', 'neutral'),
        },
        {
          key: 'target',
          label: 'Command / URL',
          render: (r) => {
            const target = r.transport === 'http' ? (r.url || '—') : [r.command, ...(Array.isArray(r.args) ? r.args : [])].filter(Boolean).join(' ');
            return `<span class="mono" style="color:var(--ink-muted);font-size:11px;" title="${esc(target)}">${esc(target.length > 56 ? `${target.slice(0, 56)}…` : target || '—')}</span>`;
          },
        },
        {
          key: 'running',
          label: 'Status',
          render: (r) => {
            const st = r.status || (r.running ? 'running' : 'stopped');
            return badge(st, statusTone(st));
          },
        },
        {
          key: 'tool_count',
          label: 'Tools',
          align: 'right',
          render: (r) => esc(String(r.tool_count ?? (Array.isArray(r.tools) ? r.tools.length : 0))),
        },
        {
          key: 'actions',
          label: 'Actions',
          render: (r) => {
            const id = esc(r.server_id);
            const isRunning = Boolean(r.running) || String(r.status || '').toLowerCase() === 'running';
            return `
              <div style="display:flex;gap:4px;flex-wrap:wrap;">
                ${
                  isRunning
                    ? `<button type="button" class="btn btn-xs mcp-act-btn" data-act="stop" data-id="${id}">Stop</button>`
                    : `<button type="button" class="btn btn-primary btn-xs mcp-act-btn" data-act="start" data-id="${id}">Start</button>`
                }
                <button type="button" class="btn btn-danger btn-xs mcp-act-btn" data-act="rm" data-id="${id}">Remove</button>
              </div>
            `;
          },
        },
      ],
      rows: localState.mcpServers,
      emptyText: 'No external MCP servers configured',
    });

    mcpTableWrap.querySelectorAll('.mcp-act-btn').forEach((btn) => {
      btn.addEventListener('click', async () => {
        const act = btn.getAttribute('data-act');
        const id = btn.getAttribute('data-id');
        if (!act || !id) return;
        btn.disabled = true;
        try {
          const res = await ctx.rpc(`mcpclient.${act}`, { server_id: id });
          if (!res.ok) {
            showToast(res.error?.message || `MCP ${act} failed`, 'err');
          } else {
            showToast(`MCP server '${id}': ${act} succeeded`, 'ok');
            await loadMcpServers();
          }
        } catch (err) {
          showToast(`MCP error: ${err?.message || err}`, 'err');
        } finally {
          btn.disabled = false;
        }
      });
    });
  }

  function renderSkills() {
    skillsCountBadge.textContent = `${localState.skills.length} skill${localState.skills.length === 1 ? '' : 's'}`;
    if (!localState.skills.length) {
      skillsTableWrap.innerHTML = emptyState(
        'No skills installed',
        'Install a SKILL.md package from a local directory or safe git repository to inject domain workflows into missions.'
      );
      return;
    }

    skillsTableWrap.innerHTML = dataTable({
      columns: [
        {
          key: 'name',
          label: 'Skill Name',
          render: (r) => `<code class="mono" style="color:var(--accent);">${esc(r.name)}</code>`,
        },
        { key: 'version', label: 'Version', render: (r) => `<span class="mono">${esc(r.version || '—')}</span>` },
        {
          key: 'description',
          label: 'Description',
          render: (r) => {
            const d = String(r.description || '');
            return `<span title="${esc(d)}">${esc(d.length > 64 ? `${d.slice(0, 64)}…` : d || '—')}</span>`;
          },
        },
        {
          key: 'tags',
          label: 'Tags',
          render: (r) => {
            const tags = Array.isArray(r.tags) ? r.tags : [];
            return tags.length
              ? tags.map((t) => `<span class="badge badge-neutral mono" style="margin-right:3px;">${esc(t)}</span>`).join('')
              : '<span style="color:var(--ink-dim);">—</span>';
          },
        },
        {
          key: 'enabled',
          label: 'Status',
          render: (r) => badge(r.enabled ? 'enabled' : 'disabled', r.enabled ? 'ok' : 'neutral'),
        },
        {
          key: 'actions',
          label: 'Actions',
          render: (r) => {
            const name = esc(r.name);
            return `
              <div style="display:flex;gap:4px;">
                ${
                  r.enabled
                    ? `<button type="button" class="btn btn-xs skill-act-btn" data-act="disable" data-name="${name}">Disable</button>`
                    : `<button type="button" class="btn btn-primary btn-xs skill-act-btn" data-act="enable" data-name="${name}">Enable</button>`
                }
                <button type="button" class="btn btn-danger btn-xs skill-act-btn" data-act="rm" data-name="${name}">Remove</button>
              </div>
            `;
          },
        },
      ],
      rows: localState.skills,
      emptyText: 'No skills installed',
    });

    skillsTableWrap.querySelectorAll('.skill-act-btn').forEach((btn) => {
      btn.addEventListener('click', async () => {
        const act = btn.getAttribute('data-act');
        const name = btn.getAttribute('data-name');
        if (!act || !name) return;
        btn.disabled = true;
        try {
          const res = await ctx.rpc(`skill.${act}`, { name });
          if (!res.ok) {
            showToast(res.error?.message || `Skill ${act} failed`, 'err');
          } else {
            showToast(`Skill '${name}': ${act} succeeded`, 'ok');
            await loadSkills();
          }
        } catch (err) {
          showToast(`Skill error: ${err?.message || err}`, 'err');
        } finally {
          btn.disabled = false;
        }
      });
    });
  }

  function renderChannels() {
    channelsCountBadge.textContent = `${localState.channels.length} channel${localState.channels.length === 1 ? '' : 's'}`;
    if (!localState.channels.length) {
      channelsTableWrap.innerHTML = emptyState(
        'No messaging channels configured',
        localState.channelsNote || 'Configure Telegram, Discord, Slack, Webhook, or Email channels via `aios channel add`.'
      );
      return;
    }

    channelsTableWrap.innerHTML = dataTable({
      columns: [
        { key: 'channel_id', label: 'Channel ID', render: (r) => `<code class="mono" style="color:var(--accent);">${esc(r.channel_id || r.id || '—')}</code>` },
        { key: 'kind', label: 'Kind', render: (r) => badge(r.kind || 'webhook', 'info') },
        { key: 'agent_id', label: 'Agent', render: (r) => `<span class="mono">${esc(r.agent_id || 'root')}</span>` },
        {
          key: 'enabled',
          label: 'Status',
          render: (r) => badge(r.enabled !== false ? 'enabled' : 'disabled', r.enabled !== false ? 'ok' : 'neutral'),
        },
      ],
      rows: localState.channels,
      emptyText: 'No channels configured',
    });
  }

  function renderTriggers() {
    triggersCountBadge.textContent = `${localState.triggers.length} trigger${localState.triggers.length === 1 ? '' : 's'}`;
    if (!localState.triggers.length) {
      triggersTableWrap.innerHTML = emptyState(
        'No event triggers configured',
        localState.triggersNote || 'Configure cron, webhook, or event-bus triggers via `aios trigger add`.'
      );
      return;
    }

    triggersTableWrap.innerHTML = dataTable({
      columns: [
        { key: 'trigger_id', label: 'Trigger ID', render: (r) => `<code class="mono" style="color:var(--accent);">${esc(r.trigger_id || r.id || '—')}</code>` },
        { key: 'kind', label: 'Kind', render: (r) => badge(r.kind || r.event_type || 'trigger', 'info') },
        {
          key: 'target',
          label: 'Target / Command',
          render: (r) => `<span class="mono" style="color:var(--ink-muted);">${esc(r.action?.command || r.action?.type || r.condition?.schedule || r.condition?.topic || r.condition?.path || r.command || r.goal || r.schedule || '—')}</span>`,
        },
        {
          key: 'enabled',
          label: 'Status',
          render: (r) => badge(r.enabled !== false ? 'active' : 'paused', r.enabled !== false ? 'ok' : 'neutral'),
        },
      ],
      rows: localState.triggers,
      emptyText: 'No triggers configured',
    });
  }

  async function handleHarnessAction(act, harnessId, btn) {
    if (act === 'logs') {
      await openHarnessLogsModal(harnessId);
      return;
    }
    btn.disabled = true;
    try {
      const res = await ctx.rpc(`harness.${act}`, { harness_id: harnessId });
      if (!res.ok) {
        showToast(res.error?.message || `Harness ${act} failed`, 'err');
      } else {
        showToast(`Harness '${harnessId}': ${act} succeeded`, 'ok');
        await loadHarnesses();
      }
    } catch (err) {
      showToast(`Harness error: ${err?.message || err}`, 'err');
    } finally {
      btn.disabled = false;
    }
  }

  async function openHarnessLogsModal(harnessId) {
    openModal({
      title: `Harness Logs — ${harnessId}`,
      bodyHtml: `
        <div style="display:flex;align-items:center;justify-content:space-between;margin-bottom:10px;gap:8px;">
          <div id="hlogs-path" class="mono" style="font-size:10px;color:var(--ink-dim);overflow:hidden;text-overflow:ellipsis;"></div>
          <div style="display:flex;gap:6px;align-items:center;">
            <select id="hlogs-tail" class="select select-sm mono">
              <option value="100">Last 100 lines</option>
              <option value="250">Last 250 lines</option>
              <option value="500">Last 500 lines</option>
            </select>
            <button type="button" id="hlogs-refresh" class="btn btn-xs">↻ Refresh</button>
          </div>
        </div>
        <pre id="hlogs-content" class="log-viewer mono">Loading logs...</pre>
      `,
      onMount(bodyEl) {
        const pathEl = bodyEl.querySelector('#hlogs-path');
        const tailSel = bodyEl.querySelector('#hlogs-tail');
        const contentEl = bodyEl.querySelector('#hlogs-content');
        const refreshBtn = bodyEl.querySelector('#hlogs-refresh');

        async function fetchLogs() {
          contentEl.textContent = 'Loading logs...';
          try {
            const tail = Number(tailSel.value) || 100;
            const res = await ctx.rpc('harness.logs', { harness_id: harnessId, tail });
            if (!res.ok) {
              contentEl.textContent = `Error: ${res.error?.message || 'Failed to read logs'}`;
              return;
            }
            const d = res.data || {};
            if (d.log_path) pathEl.textContent = d.log_path;
            const txt = d.text || (Array.isArray(d.lines) ? d.lines.join('\n') : '');
            contentEl.textContent = txt || '(no log output captured yet)';
            contentEl.scrollTop = contentEl.scrollHeight;
          } catch (err) {
            contentEl.textContent = `Error: ${err?.message || err}`;
          }
        }

        tailSel.addEventListener('change', fetchLogs);
        refreshBtn.addEventListener('click', fetchLogs);
        fetchLogs();
      },
    });
  }

  function openAddHarnessModal(defaultKind = 'hermes') {
    openModal({
      title: 'Configure External Agent Harness',
      bodyHtml: `
        <form id="add-harness-form" style="display:flex;flex-direction:column;gap:12px;">
          <div style="display:grid;grid-template-columns:1fr 1fr;gap:10px;">
            <div style="display:flex;flex-direction:column;gap:4px;">
              <label class="kpi-label" for="ah-id">Harness ID</label>
              <input id="ah-id" type="text" class="input mono" required placeholder="e.g. hermes-dev" />
            </div>
            <div style="display:flex;flex-direction:column;gap:4px;">
              <label class="kpi-label" for="ah-kind">Kind</label>
              <select id="ah-kind" class="select mono">
                <option value="hermes"${defaultKind === 'hermes' ? ' selected' : ''}>hermes (Hermes)</option>
                <option value="openclaw"${defaultKind === 'openclaw' ? ' selected' : ''}>openclaw (OpenClaw)</option>
                <option value="claude_code"${defaultKind === 'claude_code' ? ' selected' : ''}>claude_code (Claude Code)</option>
                <option value="codex"${defaultKind === 'codex' ? ' selected' : ''}>codex (Codex)</option>
                <option value="generic"${defaultKind === 'generic' ? ' selected' : ''}>generic (Generic CLI)</option>
              </select>
            </div>
          </div>
          <div style="display:grid;grid-template-columns:1fr 1fr;gap:10px;">
            <div style="display:flex;flex-direction:column;gap:4px;">
              <label class="kpi-label" for="ah-name">Display Name (optional)</label>
              <input id="ah-name" type="text" class="input" placeholder="e.g. Hermes Coding Agent" />
            </div>
            <div style="display:flex;flex-direction:column;gap:4px;">
              <label class="kpi-label" for="ah-model">Model Spec (optional)</label>
              <input id="ah-model" type="text" class="input mono" placeholder="e.g. anthropic:claude-3-5-sonnet" />
            </div>
          </div>
          <div style="display:grid;grid-template-columns:1fr 1fr;gap:10px;">
            <div style="display:flex;flex-direction:column;gap:4px;">
              <label class="kpi-label" for="ah-cmd">Command Override (optional)</label>
              <input id="ah-cmd" type="text" class="input mono" placeholder="Auto-detected if blank" />
            </div>
            <div style="display:flex;flex-direction:column;gap:4px;">
              <label class="kpi-label" for="ah-workdir">Workdir (optional)</label>
              <input id="ah-workdir" type="text" class="input mono" placeholder="/path/to/workspace" />
            </div>
          </div>
          <div style="display:flex;justify-content:flex-end;gap:8px;margin-top:4px;">
            <button type="button" id="ah-cancel" class="btn btn-ghost btn-sm">Cancel</button>
            <button type="submit" id="ah-submit" class="btn btn-primary btn-sm">Add Harness</button>
          </div>
        </form>
      `,
      onMount(bodyEl) {
        bodyEl.querySelector('#ah-cancel').addEventListener('click', () => closeModal());
        bodyEl.querySelector('#add-harness-form').addEventListener('submit', async (e) => {
          e.preventDefault();
          const harnessId = bodyEl.querySelector('#ah-id').value.trim();
          const kind = bodyEl.querySelector('#ah-kind').value;
          if (!harnessId) return;

          const args = { harness_id: harnessId, kind };
          const name = bodyEl.querySelector('#ah-name').value.trim();
          const modelSpec = bodyEl.querySelector('#ah-model').value.trim();
          const command = bodyEl.querySelector('#ah-cmd').value.trim();
          const workdir = bodyEl.querySelector('#ah-workdir').value.trim();
          if (name) args.name = name;
          if (modelSpec) args.model_spec = modelSpec;
          if (command) args.command = command;
          if (workdir) args.workdir = workdir;

          const submitBtn = bodyEl.querySelector('#ah-submit');
          submitBtn.disabled = true;
          try {
            const res = await ctx.rpc('harness.add', args);
            if (!res.ok) {
              showToast(res.error?.message || 'Failed to add harness', 'err');
            } else {
              closeModal();
              showToast(`Harness '${harnessId}' configured`, 'ok');
              await loadHarnesses();
            }
          } catch (err) {
            showToast(`Harness add error: ${err?.message || err}`, 'err');
          } finally {
            submitBtn.disabled = false;
          }
        });
      },
    });
  }

  function openAddMcpModal() {
    const presetOpts = localState.mcpPresets
      .map((p) => `<option value="${esc(p.name)}">${esc(p.name)} (${esc(p.transport || 'stdio')})</option>`)
      .join('');

    openModal({
      title: 'Add External MCP Server',
      bodyHtml: `
        <form id="add-mcp-form" style="display:flex;flex-direction:column;gap:12px;">
          ${
            presetOpts
              ? `<div style="display:flex;flex-direction:column;gap:4px;">
                  <label class="kpi-label" for="am-preset">Preset (optional)</label>
                  <select id="am-preset" class="select mono">
                    <option value="">— Custom Server —</option>
                    ${presetOpts}
                  </select>
                </div>`
              : ''
          }
          <div style="display:grid;grid-template-columns:1fr 1fr;gap:10px;">
            <div style="display:flex;flex-direction:column;gap:4px;">
              <label class="kpi-label" for="am-id">Server ID</label>
              <input id="am-id" type="text" class="input mono" required placeholder="e.g. github, filesystem" />
            </div>
            <div style="display:flex;flex-direction:column;gap:4px;">
              <label class="kpi-label" for="am-transport">Transport</label>
              <select id="am-transport" class="select mono">
                <option value="stdio">stdio</option>
                <option value="http">http</option>
              </select>
            </div>
          </div>
          <div id="am-stdio-fields" style="display:flex;flex-direction:column;gap:10px;">
            <div style="display:flex;flex-direction:column;gap:4px;">
              <label class="kpi-label" for="am-cmd">Command</label>
              <input id="am-cmd" type="text" class="input mono" placeholder="e.g. npx" />
            </div>
            <div style="display:flex;flex-direction:column;gap:4px;">
              <label class="kpi-label" for="am-args">Args (space-separated)</label>
              <input id="am-args" type="text" class="input mono" placeholder="e.g. -y @modelcontextprotocol/server-filesystem /tmp" />
            </div>
          </div>
          <div id="am-http-fields" style="display:none;flex-direction:column;gap:4px;">
            <label class="kpi-label" for="am-url">Server URL</label>
            <input id="am-url" type="url" class="input mono" placeholder="https://mcp.example.com/sse" />
          </div>
          <div style="display:flex;align-items:center;justify-content:space-between;">
            <label class="inline-check">
              <input type="checkbox" id="am-start" />
              <span>Start immediately</span>
            </label>
            <div style="display:flex;gap:8px;">
              <button type="button" id="am-cancel" class="btn btn-ghost btn-sm">Cancel</button>
              <button type="submit" id="am-submit" class="btn btn-primary btn-sm">Add Server</button>
            </div>
          </div>
        </form>
      `,
      onMount(bodyEl) {
        const presetSel = bodyEl.querySelector('#am-preset');
        const idInput = bodyEl.querySelector('#am-id');
        const transportSel = bodyEl.querySelector('#am-transport');
        const stdioWrap = bodyEl.querySelector('#am-stdio-fields');
        const httpWrap = bodyEl.querySelector('#am-http-fields');
        const cmdInput = bodyEl.querySelector('#am-cmd');
        const argsInput = bodyEl.querySelector('#am-args');
        const urlInput = bodyEl.querySelector('#am-url');

        function syncTransport() {
          const isHttp = transportSel.value === 'http';
          stdioWrap.style.display = isHttp ? 'none' : 'flex';
          httpWrap.style.display = isHttp ? 'flex' : 'none';
        }
        transportSel.addEventListener('change', syncTransport);

        if (presetSel) {
          presetSel.addEventListener('change', () => {
            const p = localState.mcpPresets.find((x) => x.name === presetSel.value);
            if (!p) return;
            idInput.value = p.name;
            transportSel.value = p.transport || 'stdio';
            cmdInput.value = p.command || '';
            argsInput.value = Array.isArray(p.args) ? p.args.join(' ') : '';
            syncTransport();
          });
        }

        bodyEl.querySelector('#am-cancel').addEventListener('click', () => closeModal());
        bodyEl.querySelector('#add-mcp-form').addEventListener('submit', async (e) => {
          e.preventDefault();
          const serverId = idInput.value.trim();
          if (!serverId) return;
          const transport = transportSel.value;
          const args = {
            server_id: serverId,
            transport,
            start: bodyEl.querySelector('#am-start').checked,
          };
          if (transport === 'http') {
            if (urlInput.value.trim()) args.url = urlInput.value.trim();
            if (presetSel && presetSel.value && !args.url) args.preset = presetSel.value;
          } else {
            if (cmdInput.value.trim()) args.command = cmdInput.value.trim();
            const parsedArgs = argsInput.value.trim() ? argsInput.value.trim().split(/\s+/) : [];
            if (parsedArgs.length) args.args = parsedArgs;
            if (presetSel && presetSel.value && !args.command && !parsedArgs.length) {
              args.preset = presetSel.value;
            }
          }

          const submitBtn = bodyEl.querySelector('#am-submit');
          submitBtn.disabled = true;
          try {
            const res = await ctx.rpc('mcpclient.add', args);
            if (!res.ok) {
              showToast(res.error?.message || 'Failed to add MCP server', 'err');
            } else {
              closeModal();
              showToast(`MCP server '${serverId}' added`, 'ok');
              await loadMcpServers();
            }
          } catch (err) {
            showToast(`MCP add error: ${err?.message || err}`, 'err');
          } finally {
            submitBtn.disabled = false;
          }
        });
      },
    });
  }

  function openInstallSkillModal() {
    openModal({
      title: 'Install Skill (SKILL.md)',
      bodyHtml: `
        <form id="install-skill-form" style="display:flex;flex-direction:column;gap:12px;">
          <div style="display:flex;flex-direction:column;gap:4px;">
            <label class="kpi-label" for="is-source">Local Path or Safe Git URL</label>
            <input id="is-source" type="text" class="input mono" required placeholder="/path/to/skill-dir or https://github.com/org/skill.git" />
          </div>
          <div style="display:flex;justify-content:flex-end;gap:8px;">
            <button type="button" id="is-cancel" class="btn btn-ghost btn-sm">Cancel</button>
            <button type="submit" id="is-submit" class="btn btn-primary btn-sm">Install Skill</button>
          </div>
        </form>
      `,
      onMount(bodyEl) {
        bodyEl.querySelector('#is-cancel').addEventListener('click', () => closeModal());
        bodyEl.querySelector('#install-skill-form').addEventListener('submit', async (e) => {
          e.preventDefault();
          const source = bodyEl.querySelector('#is-source').value.trim();
          if (!source) return;
          const submitBtn = bodyEl.querySelector('#is-submit');
          submitBtn.disabled = true;
          try {
            const res = await ctx.rpc('skill.install', { source });
            if (!res.ok) {
              showToast(res.error?.message || 'Skill install failed', 'err');
            } else {
              closeModal();
              showToast(`Skill installed from ${source}`, 'ok');
              await loadSkills();
            }
          } catch (err) {
            showToast(`Install error: ${err?.message || err}`, 'err');
          } finally {
            submitBtn.disabled = false;
          }
        });
      },
    });
  }

  async function loadDetected() {
    try {
      const res = await ctx.rpc('harness.detect', {});
      localState.detected = res.ok && Array.isArray(res.data?.harnesses) ? res.data.harnesses : [];
      renderDetected();
    } catch (err) {
      detectWrap.innerHTML = emptyState('Harness detection failed', err?.message || String(err));
    }
  }

  async function loadHarnesses() {
    try {
      const data = await ctx.apiGet('/v1/harnesses');
      localState.harnesses = Array.isArray(data?.harnesses) ? data.harnesses : [];
      renderHarnesses();
    } catch (err) {
      harnessesTableWrap.innerHTML = emptyState('Unable to load harnesses', err?.message || String(err));
    }
  }

  async function loadMcpServers() {
    try {
      const data = await ctx.apiGet('/v1/mcp/servers');
      localState.mcpServers = Array.isArray(data?.servers) ? data.servers : [];
      renderMcpServers();
    } catch (err) {
      mcpTableWrap.innerHTML = emptyState('Unable to load MCP servers', err?.message || String(err));
    }
  }

  async function loadMcpPresets() {
    try {
      const res = await ctx.rpc('mcpclient.presets', {});
      localState.mcpPresets = res.ok && Array.isArray(res.data?.presets) ? res.data.presets : [];
    } catch {
      localState.mcpPresets = [];
    }
  }

  async function loadSkills() {
    try {
      const data = await ctx.apiGet('/v1/skills');
      localState.skills = Array.isArray(data?.skills) ? data.skills : [];
      renderSkills();
    } catch (err) {
      skillsTableWrap.innerHTML = emptyState('Unable to load skills', err?.message || String(err));
    }
  }

  async function loadChannels() {
    localState.channelsNote = '';
    try {
      const data = await ctx.apiGet('/v1/channels');
      localState.channels = Array.isArray(data?.channels) ? data.channels : Array.isArray(data) ? data : [];
    } catch {
      try {
        const res = await ctx.rpc('channel.list', {});
        if (res.ok) {
          const d = res.data;
          localState.channels = Array.isArray(d?.channels) ? d.channels : Array.isArray(d) ? d : [];
        } else {
          localState.channels = [];
          localState.channelsNote = res.error?.message || '';
        }
      } catch {
        localState.channels = [];
      }
    }
    renderChannels();
  }

  async function loadTriggers() {
    localState.triggersNote = '';
    try {
      const data = await ctx.apiGet('/v1/triggers');
      localState.triggers = Array.isArray(data?.triggers) ? data.triggers : Array.isArray(data) ? data : [];
    } catch {
      try {
        const res = await ctx.rpc('trigger.list', {});
        if (res.ok) {
          const d = res.data;
          localState.triggers = Array.isArray(d?.triggers) ? d.triggers : Array.isArray(d) ? d : [];
        } else {
          localState.triggers = [];
          localState.triggersNote = res.error?.message || '';
        }
      } catch {
        localState.triggers = [];
      }
    }
    renderTriggers();
  }

  // Wire events
  container.querySelector('#harnesses-add-btn').addEventListener('click', () => openAddHarnessModal('hermes'));
  container.querySelector('#harnesses-redetect-btn').addEventListener('click', async () => {
    await loadDetected();
    showToast('Host harness scan complete', 'ok', 2000);
  });
  container.querySelector('#mcp-add-btn').addEventListener('click', () => openAddMcpModal());
  container.querySelector('#skill-install-btn').addEventListener('click', () => openInstallSkillModal());
  container.querySelector('#harnesses-refresh-btn').addEventListener('click', async () => {
    await Promise.all([loadDetected(), loadHarnesses(), loadMcpServers(), loadSkills(), loadChannels(), loadTriggers()]);
    showToast('Harnesses & tools refreshed', 'ok', 2000);
  });

  await Promise.all([
    loadDetected(),
    loadHarnesses(),
    loadMcpPresets(),
    loadMcpServers(),
    loadSkills(),
    loadChannels(),
    loadTriggers(),
  ]);
}
