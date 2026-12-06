/**
 * AIOS Control Plane — Agents, Scoped Tokens & Policy View
 * Live registry & supervision tree, scoped agent token lifecycle,
 * JSON policy editor, dry-tester, and hash-chained audit log.
 */

import {
  esc,
  shortHash,
  fmtTime,
  fmtDuration,
  exitCodeBadge,
  copyToClipboard,
} from '../lib/format.js';
import { badge, dataTable, emptyState, showToast } from '../lib/components.js';

function statusBadgeTone(status) {
  switch (String(status || '').toLowerCase()) {
    case 'active':
      return 'ok';
    case 'paused':
      return 'warn';
    case 'terminated':
      return 'err';
    default:
      return 'neutral';
  }
}

/**
 * Flattens the supervision tree into a map of agent_id -> { depth, pid, process_alive, parent_agent_id }
 * and returns a tree-ordered list of agent IDs.
 */
function flattenTree(nodes, depth = 0, metaMap = new Map(), order = []) {
  if (!Array.isArray(nodes)) return { metaMap, order };
  for (const node of nodes) {
    if (!node || !node.agent_id) continue;
    metaMap.set(node.agent_id, {
      depth,
      pid: node.pid ?? null,
      process_alive: Boolean(node.process_alive),
      parent_agent_id: node.parent_agent_id ?? null,
      last_heartbeat: node.last_heartbeat ?? null,
    });
    order.push(node.agent_id);
    if (Array.isArray(node.children) && node.children.length > 0) {
      flattenTree(node.children, depth + 1, metaMap, order);
    }
  }
  return { metaMap, order };
}

function tokenStatusBadge(tok) {
  if (tok.revoked_at) {
    return badge('REVOKED', 'err');
  }
  if (tok.expires_at) {
    const exp = Date.parse(tok.expires_at);
    if (!Number.isNaN(exp) && exp < Date.now()) {
      return badge('EXPIRED', 'warn');
    }
  }
  return badge('ACTIVE', 'ok');
}

export async function renderView(container, ctx) {
  const localState = {
    agents: [],
    treeMeta: new Map(),
    tokens: [],
    selectedPolicyAgent: ctx.state.agentId || 'root',
    policyJson: null,
    policyError: null,
    auditFilterAgent: false,
    auditEntries: [],
    issuedToken: null,
  };

  container.innerHTML = `
    <div style="display:flex;align-items:center;justify-content:space-between;margin-bottom:16px;">
      <div>
        <h2 style="font-size:16px;font-weight:600;color:var(--ink);">Agents, Tokens &amp; Policy</h2>
        <div style="font-size:11px;color:var(--ink-muted);margin-top:2px;">
          Manage agent supervision lifecycle, scoped <code class="mono">aios_ag_*</code> credentials, capability policies, and audit logs.
        </div>
      </div>
      <button id="agents-reload-all-btn" class="btn btn-sm">↻ Reload All</button>
    </div>

    <!-- One-time Issued Token Banner -->
    <div id="issued-token-banner" class="panel" style="display:none;border-color:var(--ok);background:rgba(46,160,67,0.06);"></div>

    <!-- Panel 1: Agents Registry & Supervision Tree -->
    <div class="panel">
      <div class="panel-header">
        <div class="panel-title">Agents Registry &amp; Supervision Tree</div>
        <button id="toggle-register-agent-btn" class="btn btn-sm btn-primary">+ Register Agent</button>
      </div>
      <div class="panel-body">
        <form id="register-agent-form" style="display:none;margin-bottom:16px;padding:12px;background:var(--bg-elevated);border:1px solid var(--border);border-radius:6px;">
          <div style="display:grid;grid-template-columns:repeat(auto-fit, minmax(180px, 1fr));gap:10px;margin-bottom:10px;">
            <div style="display:flex;flex-direction:column;gap:4px;">
              <label class="kpi-label" for="reg-agent-id">Agent ID</label>
              <input id="reg-agent-id" class="input mono" placeholder="e.g. trader-1" required />
            </div>
            <div style="display:flex;flex-direction:column;gap:4px;">
              <label class="kpi-label" for="reg-agent-name">Display Name</label>
              <input id="reg-agent-name" class="input" placeholder="e.g. Autonomous Trader" required />
            </div>
            <div style="display:flex;flex-direction:column;gap:4px;">
              <label class="kpi-label" for="reg-agent-role">Role</label>
              <input id="reg-agent-role" class="input mono" value="worker" placeholder="worker" />
            </div>
          </div>
          <div style="display:flex;justify-content:flex-end;gap:8px;">
            <button type="button" id="cancel-register-agent-btn" class="btn btn-ghost btn-sm">Cancel</button>
            <button type="submit" id="submit-register-agent-btn" class="btn btn-primary btn-sm">Register Agent</button>
          </div>
        </form>
        <div id="agents-table-wrap">${emptyState('Loading agents...')}</div>
      </div>
    </div>

    <!-- Panel 2: Scoped Agent Tokens -->
    <div class="panel">
      <div class="panel-header">
        <div class="panel-title">Scoped Agent Tokens (<code class="mono">aios_ag_*</code>)</div>
        <button id="toggle-issue-token-btn" class="btn btn-sm btn-primary">+ Issue Scoped Token</button>
      </div>
      <div class="panel-body">
        <form id="issue-token-form" style="display:none;margin-bottom:16px;padding:12px;background:var(--bg-elevated);border:1px solid var(--border);border-radius:6px;">
          <div style="display:grid;grid-template-columns:repeat(auto-fit, minmax(180px, 1fr));gap:10px;margin-bottom:10px;">
            <div style="display:flex;flex-direction:column;gap:4px;">
              <label class="kpi-label" for="tok-agent-select">Agent</label>
              <select id="tok-agent-select" class="select mono"></select>
            </div>
            <div style="display:flex;flex-direction:column;gap:4px;">
              <label class="kpi-label" for="tok-scopes">Scopes (comma-separated)</label>
              <input id="tok-scopes" class="input mono" value="*" placeholder="*, browser.read, wallet.read" />
            </div>
            <div style="display:flex;flex-direction:column;gap:4px;">
              <label class="kpi-label" for="tok-ttl">TTL Seconds (optional)</label>
              <input id="tok-ttl" type="number" min="1" step="1" class="input mono" placeholder="Leave blank for no expiry" />
            </div>
          </div>
          <div style="display:flex;justify-content:flex-end;gap:8px;">
            <button type="button" id="cancel-issue-token-btn" class="btn btn-ghost btn-sm">Cancel</button>
            <button type="submit" id="submit-issue-token-btn" class="btn btn-primary btn-sm">Issue Token</button>
          </div>
        </form>
        <div id="tokens-table-wrap">${emptyState('Loading tokens...')}</div>
      </div>
    </div>

    <!-- Panel 3: Policy Editor & Dry-Tester -->
    <div style="display:grid;grid-template-columns:repeat(auto-fit, minmax(420px, 1fr));gap:16px;margin-bottom:16px;">
      <div class="panel" style="margin-bottom:0;">
        <div class="panel-header">
          <div class="panel-title">Policy Editor</div>
          <div style="display:flex;align-items:center;gap:8px;">
            <select id="policy-agent-select" class="select select-sm mono"></select>
            <button id="policy-save-btn" class="btn btn-primary btn-sm">Save Policy</button>
          </div>
        </div>
        <div class="panel-body">
          <textarea
            id="policy-json-editor"
            class="textarea mono"
            rows="16"
            style="width:100%;resize:vertical;line-height:1.45;"
            spellcheck="false"
            placeholder="Select an agent to inspect and edit its policy JSON..."
          ></textarea>
          <div id="policy-editor-status" style="margin-top:8px;font-size:11px;color:var(--ink-muted);"></div>
        </div>
      </div>

      <div class="panel" style="margin-bottom:0;">
        <div class="panel-header">
          <div class="panel-title">Live Policy Check (Dry-Tester)</div>
          <span id="policy-check-agent-badge" class="badge badge-info mono"></span>
        </div>
        <div class="panel-body">
          <form id="policy-check-form" style="display:flex;flex-direction:column;gap:10px;">
            <div style="display:flex;flex-direction:column;gap:4px;">
              <label class="kpi-label" for="pcheck-capability">Capability</label>
              <input id="pcheck-capability" class="input mono" placeholder="e.g. browser.read, wallet.send, fs.write" />
            </div>
            <div style="display:flex;flex-direction:column;gap:4px;">
              <label class="kpi-label" for="pcheck-domain">URL or Host (optional)</label>
              <input id="pcheck-domain" class="input mono" placeholder="e.g. https://example.com or 169.254.169.254" />
            </div>
            <div style="display:flex;flex-direction:column;gap:4px;">
              <label class="kpi-label" for="pcheck-path">Filesystem Path (optional)</label>
              <input id="pcheck-path" class="input mono" placeholder="e.g. /home/antigravity/aios/README.md" />
            </div>
            <div style="display:flex;flex-direction:column;gap:4px;">
              <label class="kpi-label" for="pcheck-resource">Resource Identifier (optional)</label>
              <input id="pcheck-resource" class="input mono" placeholder="e.g. memory namespace or bus topic" />
            </div>
            <div style="display:flex;justify-content:flex-end;gap:8px;margin-top:4px;">
              <button type="submit" id="pcheck-submit-btn" class="btn btn-primary btn-sm">Run Policy Check</button>
            </div>
          </form>
          <div id="policy-check-result" style="margin-top:14px;"></div>
        </div>
      </div>
    </div>

    <!-- Panel 4: Audit Log -->
    <div class="panel">
      <div class="panel-header">
        <div class="panel-title">Policy Audit Log</div>
        <div style="display:flex;align-items:center;gap:10px;">
          <label style="display:flex;align-items:center;gap:6px;font-size:11px;color:var(--ink-muted);cursor:pointer;">
            <input type="checkbox" id="audit-filter-agent-cb" />
            <span>Filter by selected agent (<span id="audit-filter-agent-label" class="mono"></span>)</span>
          </label>
          <button id="audit-refresh-btn" class="btn btn-ghost btn-sm">↻ Refresh</button>
        </div>
      </div>
      <div class="panel-body">
        <div id="audit-table-wrap">${emptyState('Loading audit log...')}</div>
      </div>
    </div>
  `;

  // DOM refs
  const issuedBanner = container.querySelector('#issued-token-banner');
  const agentsWrap = container.querySelector('#agents-table-wrap');
  const tokensWrap = container.querySelector('#tokens-table-wrap');
  const tokAgentSelect = container.querySelector('#tok-agent-select');
  const policyAgentSelect = container.querySelector('#policy-agent-select');
  const policyEditor = container.querySelector('#policy-json-editor');
  const policyEditorStatus = container.querySelector('#policy-editor-status');
  const policyCheckBadge = container.querySelector('#policy-check-agent-badge');
  const policyCheckResult = container.querySelector('#policy-check-result');
  const auditFilterCb = container.querySelector('#audit-filter-agent-cb');
  const auditFilterLabel = container.querySelector('#audit-filter-agent-label');
  const auditWrap = container.querySelector('#audit-table-wrap');

  function syncAgentSelectors() {
    const ids = localState.agents.map((a) => a.agent_id).filter(Boolean);
    if (!ids.includes('root')) ids.unshift('root');
    if (!ids.includes(localState.selectedPolicyAgent)) {
      localState.selectedPolicyAgent = ids[0] || 'root';
    }

    const optsHtml = ids
      .map((id) => `<option value="${esc(id)}">${esc(id)}</option>`)
      .join('');

    if (tokAgentSelect) {
      const prev = tokAgentSelect.value;
      tokAgentSelect.innerHTML = optsHtml;
      tokAgentSelect.value = ids.includes(prev) ? prev : localState.selectedPolicyAgent;
    }
    if (policyAgentSelect) {
      policyAgentSelect.innerHTML = optsHtml;
      policyAgentSelect.value = localState.selectedPolicyAgent;
    }
    if (policyCheckBadge) {
      policyCheckBadge.textContent = `AGENT: ${localState.selectedPolicyAgent}`;
    }
    if (auditFilterLabel) {
      auditFilterLabel.textContent = localState.selectedPolicyAgent;
    }
  }

  function renderIssuedTokenBanner() {
    if (!localState.issuedToken) {
      issuedBanner.style.display = 'none';
      issuedBanner.innerHTML = '';
      return;
    }
    const t = localState.issuedToken;
    issuedBanner.style.display = 'block';
    issuedBanner.innerHTML = `
      <div class="panel-header" style="background:transparent;">
        <div class="panel-title" style="color:var(--ok);">
          One-Time Scoped Token Issued (${esc(t.token_id)}) for <code class="mono">${esc(t.agent_id)}</code>
        </div>
        <button id="dismiss-issued-token-btn" class="btn btn-ghost btn-xs">Dismiss ✕</button>
      </div>
      <div class="panel-body">
        <div style="font-size:11px;color:var(--ink-muted);margin-bottom:8px;">
          Copy this secret token now. It is hashed in the kernel store and will not be shown again.
        </div>
        <div style="display:flex;gap:8px;align-items:center;">
          <input type="text" readonly class="input mono" value="${esc(t.token)}" style="flex:1;color:var(--ok);" />
          <button id="copy-issued-token-btn" class="btn btn-primary btn-sm">Copy Token</button>
        </div>
      </div>
    `;

    issuedBanner.querySelector('#copy-issued-token-btn').addEventListener('click', async () => {
      const ok = await copyToClipboard(t.token);
      showToast(ok ? 'Token copied to clipboard' : 'Failed to copy token', ok ? 'ok' : 'err');
    });
    issuedBanner.querySelector('#dismiss-issued-token-btn').addEventListener('click', () => {
      localState.issuedToken = null;
      renderIssuedTokenBanner();
    });
  }

  function renderAgentsTable() {
    const rows = localState.agents.map((ag) => {
      const tm = localState.treeMeta.get(ag.agent_id) || {
        depth: 0,
        pid: null,
        process_alive: false,
        parent_agent_id: null,
      };
      return { ...ag, ...tm };
    });

    agentsWrap.innerHTML = dataTable({
      columns: [
        {
          key: 'agent_id',
          label: 'Agent ID',
          render: (row) => {
            const pad = row.depth > 0 ? `<span style="color:var(--ink-dim);margin-right:4px;">${'└─ '.repeat(row.depth)}</span>` : '';
            return `${pad}<strong class="mono">${esc(row.agent_id)}</strong>`;
          },
        },
        { key: 'name', label: 'Name' },
        {
          key: 'role',
          label: 'Role',
          render: (row) => badge(row.role || 'worker', 'neutral'),
        },
        {
          key: 'status',
          label: 'Status',
          render: (row) => badge(row.status || 'unknown', statusBadgeTone(row.status)),
        },
        {
          key: 'pid',
          label: 'Process',
          render: (row) => {
            const pidPart = row.pid ? `<span class="mono" style="margin-right:6px;">pid ${esc(row.pid)}</span>` : '';
            return `${pidPart}${badge(row.process_alive ? 'ALIVE' : 'IDLE', row.process_alive ? 'ok' : 'neutral')}`;
          },
        },
        {
          key: 'last_heartbeat',
          label: 'Last Heartbeat',
          render: (row) => `<span style="color:var(--ink-muted);">${esc(fmtTime(row.last_heartbeat))}</span>`,
        },
        {
          key: 'actions',
          label: 'Actions',
          render: (row) => {
            const isRoot = row.agent_id === 'root';
            const status = String(row.status || '').toLowerCase();
            const btns = [];
            if (!isRoot && status === 'active') {
              btns.push(
                `<button class="btn btn-xs agent-action-btn" data-action="pause" data-agent-id="${esc(row.agent_id)}">Pause</button>`
              );
            }
            if (!isRoot && status !== 'active') {
              btns.push(
                `<button class="btn btn-xs agent-action-btn" data-action="resume" data-agent-id="${esc(row.agent_id)}">Resume</button>`
              );
            }
            if (!isRoot && status !== 'terminated') {
              btns.push(
                `<button class="btn btn-danger btn-xs agent-action-btn" data-action="kill" data-agent-id="${esc(row.agent_id)}">Kill</button>`
              );
            }
            btns.push(
              `<button class="btn btn-ghost btn-xs agent-action-btn" data-action="policy" data-agent-id="${esc(row.agent_id)}">Policy</button>`
            );
            return `<div style="display:flex;gap:4px;flex-wrap:wrap;">${btns.join('')}</div>`;
          },
        },
      ],
      rows,
      emptyText: 'No agents registered',
    });

    agentsWrap.querySelectorAll('.agent-action-btn').forEach((btn) => {
      btn.addEventListener('click', async () => {
        const action = btn.getAttribute('data-action');
        const targetId = btn.getAttribute('data-agent-id');
        if (!targetId) return;

        if (action === 'policy') {
          localState.selectedPolicyAgent = targetId;
          syncAgentSelectors();
          await loadPolicy(targetId);
          if (localState.auditFilterAgent) {
            await loadAudit();
          }
          policyEditor.scrollIntoView({ behavior: 'smooth', block: 'center' });
          return;
        }

        btn.disabled = true;
        try {
          let res;
          if (action === 'pause') {
            res = await ctx.rpc('agent.status', { agent_id: targetId, status: 'paused' });
          } else if (action === 'resume') {
            res = await ctx.rpc('agent.status', { agent_id: targetId, status: 'active' });
          } else if (action === 'kill') {
            res = await ctx.rpc('agent.kill', { agent_id: targetId });
          }
          if (res && !res.ok) {
            showToast(res.error?.message || `Action '${action}' failed`, 'err');
          } else {
            showToast(`Agent '${targetId}' updated (${action})`, 'ok');
            await ctx.refreshBootstrap();
            await loadAgents();
          }
        } catch (err) {
          showToast(`Action failed: ${err?.message || err}`, 'err');
        } finally {
          btn.disabled = false;
        }
      });
    });
  }

  function renderTokensTable() {
    tokensWrap.innerHTML = dataTable({
      columns: [
        { key: 'token_id', label: 'Token ID' },
        { key: 'agent_id', label: 'Agent' },
        {
          key: 'scopes',
          label: 'Scopes',
          render: (row) => {
            const scopes = Array.isArray(row.scopes) ? row.scopes : [];
            if (scopes.length === 0) return badge('none', 'neutral');
            return `<div style="display:flex;gap:4px;flex-wrap:wrap;">${scopes
              .map((s) => badge(s, 'info'))
              .join('')}</div>`;
          },
        },
        {
          key: 'status',
          label: 'Status',
          render: (row) => tokenStatusBadge(row),
        },
        {
          key: 'created_at',
          label: 'Created',
          render: (row) => `<span style="color:var(--ink-muted);">${esc(fmtTime(row.created_at))}</span>`,
        },
        {
          key: 'expires_at',
          label: 'Expires',
          render: (row) =>
            `<span style="color:var(--ink-muted);">${row.expires_at ? esc(fmtTime(row.expires_at)) : 'Never'}</span>`,
        },
        {
          key: 'actions',
          label: 'Actions',
          render: (row) => {
            if (row.revoked_at) {
              return `<span style="color:var(--ink-dim);font-size:11px;">Revoked ${esc(fmtTime(row.revoked_at))}</span>`;
            }
            return `<button class="btn btn-danger btn-xs token-revoke-btn" data-token-id="${esc(row.token_id)}">Revoke</button>`;
          },
        },
      ],
      rows: localState.tokens,
      emptyText: 'No scoped agent tokens issued yet',
    });

    tokensWrap.querySelectorAll('.token-revoke-btn').forEach((btn) => {
      btn.addEventListener('click', async () => {
        const tokenId = btn.getAttribute('data-token-id');
        if (!tokenId) return;
        btn.disabled = true;
        try {
          const res = await ctx.rpc('agent.token.revoke', { token_id: tokenId });
          if (!res.ok) {
            showToast(res.error?.message || 'Failed to revoke token', 'err');
          } else {
            showToast(`Revoked token ${tokenId}`, 'ok');
            await loadTokens();
          }
        } catch (err) {
          showToast(`Revoke error: ${err?.message || err}`, 'err');
        } finally {
          btn.disabled = false;
        }
      });
    });
  }

  function renderAuditTable() {
    auditWrap.innerHTML = dataTable({
      columns: [
        { key: 'id', label: 'ID', align: 'right' },
        {
          key: 'timestamp',
          label: 'Time',
          render: (row) => `<span style="color:var(--ink-muted);">${esc(fmtTime(row.timestamp))}</span>`,
        },
        { key: 'agent_id', label: 'Agent' },
        { key: 'command', label: 'Command' },
        {
          key: 'exit_code',
          label: 'Result',
          render: (row) => {
            const b = exitCodeBadge(row.exit_code);
            return badge(b.label, b.tone);
          },
        },
        {
          key: 'duration_ms',
          label: 'Duration',
          align: 'right',
          render: (row) => esc(fmtDuration(row.duration_ms)),
        },
        {
          key: 'trace_id',
          label: 'Trace',
          render: (row) =>
            row.trace_id
              ? `<button class="btn btn-ghost btn-xs mono audit-trace-link" data-trace-id="${esc(row.trace_id)}" style="color:var(--accent);padding:2px 4px;">${esc(shortHash(row.trace_id, 8, 4))}</button>`
              : '-',
        },
        {
          key: 'entry_hash',
          label: 'Hash',
          render: (row) => `<span class="mono" style="color:var(--ink-dim);" title="${esc(row.entry_hash || '')}">${esc(shortHash(row.entry_hash, 8, 6))}</span>`,
        },
      ],
      rows: localState.auditEntries,
      emptyText: 'No audit log entries found',
    });

    auditWrap.querySelectorAll('.audit-trace-link').forEach((btn) => {
      btn.addEventListener('click', () => {
        const traceId = btn.getAttribute('data-trace-id');
        if (traceId) ctx.navigate('traces', { trace_id: traceId });
      });
    });
  }

  async function loadAgents() {
    try {
      const [listRes, treeRes] = await Promise.all([
        ctx.rpc('agent.list', {}),
        ctx.rpc('agent.tree', {}),
      ]);

      const rawAgents =
        listRes.ok && listRes.data && Array.isArray(listRes.data.agents)
          ? listRes.data.agents
          : [];
      const rawTree =
        treeRes.ok && treeRes.data && Array.isArray(treeRes.data.tree)
          ? treeRes.data.tree
          : [];

      const { metaMap, order } = flattenTree(rawTree);
      localState.treeMeta = metaMap;

      const byId = new Map(rawAgents.map((a) => [a.agent_id, a]));
      const ordered = [];
      for (const id of order) {
        if (byId.has(id)) {
          ordered.push(byId.get(id));
          byId.delete(id);
        }
      }
      for (const ag of byId.values()) {
        ordered.push(ag);
      }

      localState.agents = ordered;
      syncAgentSelectors();
      renderAgentsTable();
    } catch (err) {
      agentsWrap.innerHTML = emptyState('Failed to load agents', err?.message || String(err));
    }
  }

  async function loadTokens() {
    try {
      const res = await ctx.rpc('agent.token.list', {});
      if (!res.ok) {
        tokensWrap.innerHTML = emptyState(
          'Unable to list tokens',
          res.error?.message || 'Permission denied'
        );
        return;
      }
      localState.tokens = Array.isArray(res.data?.tokens) ? res.data.tokens : [];
      renderTokensTable();
    } catch (err) {
      tokensWrap.innerHTML = emptyState('Failed to load tokens', err?.message || String(err));
    }
  }

  async function loadPolicy(agentId) {
    if (!agentId) return;
    policyEditorStatus.textContent = `Loading policy for '${agentId}'...`;
    policyEditorStatus.style.color = 'var(--ink-muted)';
    try {
      const res = await ctx.rpc('policy.get', { agent_id: agentId });
      if (!res.ok) {
        localState.policyJson = null;
        localState.policyError = res.error?.message || 'Failed to load policy';
        policyEditor.value = '';
        policyEditorStatus.textContent = localState.policyError;
        policyEditorStatus.style.color = 'var(--err)';
        return;
      }
      localState.policyJson = res.data || {};
      localState.policyError = null;
      policyEditor.value = JSON.stringify(localState.policyJson, null, 2);
      policyEditorStatus.textContent = `Loaded live policy for '${agentId}'. Edit JSON and click Save Policy.`;
      policyEditorStatus.style.color = 'var(--ink-muted)';
    } catch (err) {
      policyEditorStatus.textContent = `Error: ${err?.message || err}`;
      policyEditorStatus.style.color = 'var(--err)';
    }
  }

  async function loadAudit() {
    try {
      const args = { limit: 50 };
      if (localState.auditFilterAgent && localState.selectedPolicyAgent) {
        args.agent_id = localState.selectedPolicyAgent;
      }
      const res = await ctx.rpc('policy.audit', args);
      if (!res.ok) {
        auditWrap.innerHTML = emptyState(
          'Unable to load audit log',
          res.error?.message || 'Permission denied'
        );
        return;
      }
      localState.auditEntries = Array.isArray(res.data?.entries) ? res.data.entries : [];
      renderAuditTable();
    } catch (err) {
      auditWrap.innerHTML = emptyState('Failed to load audit log', err?.message || String(err));
    }
  }

  // Wire Register Agent form
  const regToggleBtn = container.querySelector('#toggle-register-agent-btn');
  const regForm = container.querySelector('#register-agent-form');
  const regCancelBtn = container.querySelector('#cancel-register-agent-btn');
  regToggleBtn.addEventListener('click', () => {
    regForm.style.display = regForm.style.display === 'none' ? 'block' : 'none';
  });
  regCancelBtn.addEventListener('click', () => {
    regForm.style.display = 'none';
  });
  regForm.addEventListener('submit', async (e) => {
    e.preventDefault();
    const agentId = container.querySelector('#reg-agent-id').value.trim();
    const name = container.querySelector('#reg-agent-name').value.trim();
    const role = container.querySelector('#reg-agent-role').value.trim() || 'worker';
    if (!agentId || !name) return;

    const btn = container.querySelector('#submit-register-agent-btn');
    btn.disabled = true;
    try {
      const res = await ctx.rpc('agent.register', {
        agent_id: agentId,
        name,
        role,
        metadata: {},
      });
      if (!res.ok) {
        showToast(res.error?.message || 'Failed to register agent', 'err');
      } else {
        showToast(`Registered agent '${agentId}'`, 'ok');
        regForm.reset();
        container.querySelector('#reg-agent-role').value = 'worker';
        regForm.style.display = 'none';
        await ctx.refreshBootstrap();
        await loadAgents();
      }
    } catch (err) {
      showToast(`Register error: ${err?.message || err}`, 'err');
    } finally {
      btn.disabled = false;
    }
  });

  // Wire Issue Token form
  const tokToggleBtn = container.querySelector('#toggle-issue-token-btn');
  const tokForm = container.querySelector('#issue-token-form');
  const tokCancelBtn = container.querySelector('#cancel-issue-token-btn');
  tokToggleBtn.addEventListener('click', () => {
    tokForm.style.display = tokForm.style.display === 'none' ? 'block' : 'none';
  });
  tokCancelBtn.addEventListener('click', () => {
    tokForm.style.display = 'none';
  });
  tokForm.addEventListener('submit', async (e) => {
    e.preventDefault();
    const agentId = tokAgentSelect.value;
    const rawScopes = container.querySelector('#tok-scopes').value;
    const scopes = rawScopes
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean);
    const rawTtl = container.querySelector('#tok-ttl').value.trim();
    const args = {
      agent_id: agentId,
      scopes: scopes.length > 0 ? scopes : ['*'],
    };
    if (rawTtl !== '') {
      const ttlNum = Number(rawTtl);
      if (Number.isFinite(ttlNum) && ttlNum > 0) {
        args.ttl = ttlNum;
      }
    }

    const btn = container.querySelector('#submit-issue-token-btn');
    btn.disabled = true;
    try {
      const res = await ctx.rpc('agent.token.issue', args);
      if (!res.ok) {
        showToast(res.error?.message || 'Failed to issue token', 'err');
      } else {
        localState.issuedToken = res.data || null;
        renderIssuedTokenBanner();
        tokForm.style.display = 'none';
        showToast(`Issued scoped token for '${agentId}'`, 'ok');
        await loadTokens();
      }
    } catch (err) {
      showToast(`Token issue error: ${err?.message || err}`, 'err');
    } finally {
      btn.disabled = false;
    }
  });

  // Wire Policy selector & Save button
  policyAgentSelect.addEventListener('change', async () => {
    localState.selectedPolicyAgent = policyAgentSelect.value;
    syncAgentSelectors();
    policyCheckResult.innerHTML = '';
    await loadPolicy(localState.selectedPolicyAgent);
    if (localState.auditFilterAgent) {
      await loadAudit();
    }
  });

  const policySaveBtn = container.querySelector('#policy-save-btn');
  policySaveBtn.addEventListener('click', async () => {
    let parsed;
    try {
      parsed = JSON.parse(policyEditor.value);
    } catch (err) {
      policyEditorStatus.textContent = `Invalid JSON: ${err.message}`;
      policyEditorStatus.style.color = 'var(--err)';
      showToast('Policy JSON is invalid', 'err');
      return;
    }
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      showToast('Policy must be a JSON object', 'err');
      return;
    }

    const targetAgent = localState.selectedPolicyAgent;
    const args = { ...parsed, agent_id: targetAgent };

    policySaveBtn.disabled = true;
    policySaveBtn.textContent = 'Saving...';
    try {
      const res = await ctx.rpc('policy.set', args);
      if (!res.ok) {
        const msg = res.error?.message || 'Failed to save policy';
        policyEditorStatus.textContent = msg;
        policyEditorStatus.style.color = 'var(--err)';
        showToast(msg, 'err');
      } else {
        showToast(`Saved policy for '${targetAgent}'`, 'ok');
        await loadPolicy(targetAgent);
        await loadAudit();
      }
    } catch (err) {
      showToast(`Policy save error: ${err?.message || err}`, 'err');
    } finally {
      policySaveBtn.disabled = false;
      policySaveBtn.textContent = 'Save Policy';
    }
  });

  // Wire Policy Check Dry-Tester
  const pcheckForm = container.querySelector('#policy-check-form');
  pcheckForm.addEventListener('submit', async (e) => {
    e.preventDefault();
    const capability = container.querySelector('#pcheck-capability').value.trim();
    const urlOrHost = container.querySelector('#pcheck-domain').value.trim();
    const path = container.querySelector('#pcheck-path').value.trim();
    const resource = container.querySelector('#pcheck-resource').value.trim();

    if (!capability && !urlOrHost && !path) {
      showToast('Enter at least a capability, URL/host, or path to test', 'warn');
      return;
    }

    const args = { agent_id: localState.selectedPolicyAgent };
    if (capability) args.capability = capability;
    if (urlOrHost) args.url_or_host = urlOrHost;
    if (path) args.path = path;
    if (resource) args.resource = resource;

    const btn = container.querySelector('#pcheck-submit-btn');
    btn.disabled = true;
    try {
      const res = await ctx.rpc('policy.check', args);
      if (res.ok && res.data && res.data.allowed) {
        const d = res.data;
        policyCheckResult.innerHTML = `
          <div style="padding:10px 12px;border-radius:6px;border:1px solid rgba(46,160,67,0.35);background:rgba(46,160,67,0.08);">
            <div style="display:flex;align-items:center;gap:8px;margin-bottom:4px;">
              ${badge('ALLOWED', 'ok')}
              <span class="mono" style="font-size:12px;">${esc(d.agent_id)}</span>
            </div>
            <div class="mono" style="font-size:11px;color:var(--ink-muted);">
              ${d.capability ? `capability=${esc(d.capability)} ` : ''}
              ${d.url_or_host ? `host=${esc(d.url_or_host)} ` : ''}
              ${d.resolved_path ? `path=${esc(d.resolved_path)}` : ''}
            </div>
          </div>
        `;
      } else {
        const reason = res.error?.message || res.data?.reason || 'Policy check denied';
        policyCheckResult.innerHTML = `
          <div style="padding:10px 12px;border-radius:6px;border:1px solid rgba(248,81,73,0.35);background:rgba(248,81,73,0.08);">
            <div style="display:flex;align-items:center;gap:8px;margin-bottom:4px;">
              ${badge('DENIED', 'err')}
              <span class="mono" style="font-size:12px;">${esc(localState.selectedPolicyAgent)}</span>
            </div>
            <div class="mono" style="font-size:11px;color:var(--err);">${esc(reason)}</div>
          </div>
        `;
      }
    } catch (err) {
      policyCheckResult.innerHTML = `
        <div style="color:var(--err);font-size:12px;" class="mono">${esc(err?.message || String(err))}</div>
      `;
    } finally {
      btn.disabled = false;
    }
  });

  // Wire Audit Log controls
  auditFilterCb.addEventListener('change', async () => {
    localState.auditFilterAgent = auditFilterCb.checked;
    await loadAudit();
  });
  container.querySelector('#audit-refresh-btn').addEventListener('click', loadAudit);

  // Wire Reload All button
  container.querySelector('#agents-reload-all-btn').addEventListener('click', async () => {
    await Promise.all([
      loadAgents(),
      loadTokens(),
      loadPolicy(localState.selectedPolicyAgent),
      loadAudit(),
    ]);
    showToast('Agents & Policy data reloaded', 'ok', 2000);
  });

  // Initial parallel load
  await Promise.all([
    loadAgents(),
    loadTokens(),
    loadPolicy(localState.selectedPolicyAgent),
    loadAudit(),
  ]);
}
