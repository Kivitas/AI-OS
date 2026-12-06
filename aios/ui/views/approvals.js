/**
 * AIOS v4.0 — Unified Approvals Inbox & Agent Access Profiles (#approvals)
 * Backed by real daemon endpoints:
 *   - GET /v1/approvals/inbox (?source=boundary|task|wallet)
 *   - POST /v1/approvals/decide
 *   - GET /v1/profiles
 *   - RPC agent.list, profile.set
 */

import { esc, fmtTime, shortHash } from '../lib/format.js';
import { badge, emptyState, showToast } from '../lib/components.js';

const SOURCES = ['all', 'boundary', 'task', 'wallet'];
const PROFILE_NAMES = ['observer', 'operator', 'autonomous', 'root'];

function sourceTone(source) {
  const s = String(source || '').toLowerCase();
  if (s === 'boundary') return 'warn';
  if (s === 'wallet') return 'err';
  if (s === 'task') return 'info';
  return 'neutral';
}

function profileTone(name) {
  const p = String(name || '').toLowerCase();
  if (p === 'observer') return 'neutral';
  if (p === 'operator') return 'info';
  if (p === 'autonomous') return 'ok';
  if (p === 'root') return 'warn';
  return 'neutral';
}

export async function renderView(container, ctx) {
  let destroyed = false;

  const state = {
    sourceFilter: 'all',
    items: [],
    allCount: 0,
    profilesMeta: [],
    defaultProfile: 'autonomous',
    assignments: {},
    agents: [],
    busyItem: null,
  };

  async function loadInbox() {
    const query = state.sourceFilter !== 'all' ? `?source=${encodeURIComponent(state.sourceFilter)}` : '';
    const res = await ctx.apiGet(`/v1/approvals/inbox${query}`);
    state.items = Array.isArray(res?.items) ? res.items : [];
    if (state.sourceFilter === 'all') {
      state.allCount = state.items.length;
      if (typeof ctx.updateApprovalsBadge === 'function') {
        ctx.updateApprovalsBadge(state.allCount);
      }
    } else {
      try {
        const allRes = await ctx.apiGet('/v1/approvals/inbox');
        state.allCount = Array.isArray(allRes?.items) ? allRes.items.length : state.items.length;
        if (typeof ctx.updateApprovalsBadge === 'function') {
          ctx.updateApprovalsBadge(state.allCount);
        }
      } catch {
        // Ignore
      }
    }
  }

  async function loadProfiles() {
    const [profRes, agentRes] = await Promise.allSettled([
      ctx.apiGet('/v1/profiles'),
      ctx.rpc('agent.list', {}),
    ]);

    if (profRes.status === 'fulfilled' && profRes.value) {
      const p = profRes.value;
      state.defaultProfile = p.default_profile || 'autonomous';
      state.profilesMeta = Array.isArray(p.profiles) ? p.profiles : [];
      state.assignments = {};
      if (Array.isArray(p.assignments)) {
        for (const a of p.assignments) {
          if (a && a.agent_id) state.assignments[a.agent_id] = a.profile || state.defaultProfile;
        }
      } else if (p.assignments && typeof p.assignments === 'object') {
        Object.assign(state.assignments, p.assignments);
      }
    }

    if (agentRes.status === 'fulfilled' && agentRes.value?.ok) {
      const list = agentRes.value.data?.agents;
      state.agents = Array.isArray(list) ? list : [];
    } else if (ctx.state.bootstrap?.agents) {
      const slice = ctx.state.bootstrap.agents;
      state.agents = Array.isArray(slice.list) ? slice.list : Array.isArray(slice.agents) ? slice.agents : [];
    }

    // Ensure every assigned agent appears in the table
    const seen = new Set(state.agents.map((a) => a.agent_id));
    for (const agentId of Object.keys(state.assignments)) {
      if (!seen.has(agentId)) {
        state.agents.push({ agent_id: agentId, name: agentId, role: 'agent', status: 'active' });
      }
    }
    if (state.agents.length === 0) {
      state.agents.push({ agent_id: 'root', name: 'Root Operator', role: 'system', status: 'active' });
    }
  }

  async function handleDecide(itemId, decision) {
    state.busyItem = itemId;
    render();
    try {
      await ctx.apiPost('/v1/approvals/decide', {
        item_id: itemId,
        decision,
        reason: decision === 'approve' ? 'Approved via Control Plane' : 'Rejected via Control Plane',
      });
      showToast(`Item ${decision}d`, decision === 'approve' ? 'ok' : 'warn');
      await loadInbox();
    } catch (err) {
      showToast(`Decision failed: ${err?.message || err}`, 'err');
    } finally {
      state.busyItem = null;
      if (!destroyed) render();
    }
  }

  async function handleProfileChange(agentId, profile) {
    try {
      const res = await ctx.rpc('profile.set', { agent_id: agentId, profile });
      if (!res || !res.ok) {
        throw new Error(res?.error?.message || 'Failed to update access profile');
      }
      state.assignments[agentId] = profile;
      showToast(`Agent '${agentId}' profile set to ${profile}`, 'ok');
      if (!destroyed) render();
    } catch (err) {
      showToast(err?.message || String(err), 'err');
      await loadProfiles();
      if (!destroyed) render();
    }
  }

  function render() {
    const filterButtons = SOURCES.map(
      (src) => `
      <button
        type="button"
        class="btn btn-xs${state.sourceFilter === src ? ' btn-primary' : ' btn-ghost'}"
        data-source="${esc(src)}"
      >
        ${esc(src.toUpperCase())}${src === 'all' ? ` (${state.allCount})` : ''}
      </button>
    `
    ).join('');

    const inboxBody =
      state.items.length === 0
        ? emptyState(
            'No pending approvals',
            state.sourceFilter === 'all'
              ? 'All boundary, task, and wallet approval queues are clear.'
              : `No pending approvals in '${state.sourceFilter}' queue.`
          )
        : `
      <div class="approvals-list">
        ${state.items
          .map((item) => {
            const id = item.item_id || item.id || '';
            const source = item.source || 'boundary';
            const summary = item.summary || item.action || item.title || id;
            const target = item.target || '';
            const reason = item.reason || item.description || '';
            const busy = state.busyItem === id;
            return `
              <div class="approval-card">
                <div class="approval-card-main">
                  <div class="approval-card-meta">
                    ${badge(source, sourceTone(source))}
                    <span class="mono" style="font-size:11px;color:var(--ink-muted);">${esc(item.agent_id || 'root')}</span>
                    <span class="mono text-dim" style="font-size:11px;">${esc(shortHash(id, 10, 6))}</span>
                    ${item.tainted ? badge('TAINTED', 'err') : ''}
                    ${item.created_at ? `<span class="mono text-dim" style="font-size:11px;">${esc(fmtTime(item.created_at))}</span>` : ''}
                  </div>
                  <div class="approval-card-title">${esc(summary)}</div>
                  ${target ? `<div class="approval-card-target mono">Target: ${esc(target)}</div>` : ''}
                  ${reason ? `<div class="approval-card-reason">${esc(reason)}</div>` : ''}
                </div>
                <div class="approval-card-actions">
                  <button type="button" class="btn btn-primary btn-sm" data-decide="approve" data-item-id="${esc(id)}" ${busy ? 'disabled' : ''}>
                    ✓ Approve
                  </button>
                  <button type="button" class="btn btn-danger btn-sm" data-decide="reject" data-item-id="${esc(id)}" ${busy ? 'disabled' : ''}>
                    ✕ Reject
                  </button>
                </div>
              </div>
            `;
          })
          .join('')}
      </div>
    `;

    const profileLegendHtml =
      state.profilesMeta.length > 0
        ? `
      <div class="profile-legend-grid">
        ${state.profilesMeta
          .map(
            (p) => `
          <div class="profile-legend-card">
            <div class="profile-legend-head">
              ${badge(p.name, profileTone(p.name))}
              ${p.name === state.defaultProfile ? '<span class="mono text-dim" style="font-size:10px;">DEFAULT</span>' : ''}
            </div>
            <div class="profile-legend-summary">${esc(p.summary || '')}</div>
            <div class="profile-legend-caps mono">
              <span>write:${p.in_box_write ? 'yes' : 'no'}</span>
              <span>apps:${p.app_install ? 'yes' : 'no'}</span>
              <span>boundary:${esc(p.host_boundary || '-')}</span>
            </div>
          </div>
        `
          )
          .join('')}
      </div>
    `
        : '';

    const agentsRowsHtml = state.agents
      .map((ag) => {
        const aid = ag.agent_id || 'root';
        const currentProfile = state.assignments[aid] || (aid === 'root' ? 'root' : state.defaultProfile);
        const options = PROFILE_NAMES.map(
          (p) => `<option value="${esc(p)}"${p === currentProfile ? ' selected' : ''}>${esc(p)}</option>`
        ).join('');
        return `
          <tr>
            <td class="mono">${esc(aid)}</td>
            <td>${esc(ag.name || '-')}</td>
            <td>${badge(ag.role || 'agent', 'neutral')}</td>
            <td>${badge(ag.status || 'active', ag.status === 'active' ? 'ok' : 'neutral')}</td>
            <td>
              <select class="select select-sm mono" data-profile-agent="${esc(aid)}" aria-label="Access profile for ${esc(aid)}">
                ${options}
              </select>
            </td>
          </tr>
        `;
      })
      .join('');

    container.innerHTML = `
      <div class="view-stack">
        <section class="panel">
          <div class="panel-header">
            <div class="panel-title">Unified Approvals Inbox</div>
            <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap;">
              <div class="segmented-control" role="group" aria-label="Filter approvals by source">
                ${filterButtons}
              </div>
              <button type="button" id="approvals-refresh-btn" class="btn btn-ghost btn-xs">↻ Refresh</button>
            </div>
          </div>
          <div class="panel-body">
            ${inboxBody}
          </div>
        </section>

        <section class="panel">
          <div class="panel-header">
            <div class="panel-title">Agent Access Profiles</div>
            <span class="mono text-dim" style="font-size:11px;">Default profile: ${esc(state.defaultProfile)}</span>
          </div>
          <div class="panel-body">
            ${profileLegendHtml}
            <div class="data-table-container" style="margin-top:14px;">
              <table class="data-table">
                <thead>
                  <tr>
                    <th>Agent ID</th>
                    <th>Name</th>
                    <th>Role</th>
                    <th>Status</th>
                    <th>Access Profile</th>
                  </tr>
                </thead>
                <tbody>
                  ${agentsRowsHtml}
                </tbody>
              </table>
            </div>
          </div>
        </section>
      </div>
    `;

    container.querySelectorAll('[data-source]').forEach((btn) => {
      btn.addEventListener('click', async () => {
        state.sourceFilter = btn.getAttribute('data-source') || 'all';
        try {
          await loadInbox();
        } catch (err) {
          showToast(`Failed to filter inbox: ${err?.message || err}`, 'err');
        }
        if (!destroyed) render();
      });
    });

    container.querySelector('#approvals-refresh-btn')?.addEventListener('click', async () => {
      try {
        await Promise.all([loadInbox(), loadProfiles()]);
        showToast('Approvals & profiles refreshed', 'ok', 1800);
      } catch (err) {
        showToast(`Refresh failed: ${err?.message || err}`, 'err');
      }
      if (!destroyed) render();
    });

    container.querySelectorAll('[data-decide]').forEach((btn) => {
      btn.addEventListener('click', () => {
        const decision = btn.getAttribute('data-decide');
        const itemId = btn.getAttribute('data-item-id');
        if (decision && itemId) handleDecide(itemId, decision);
      });
    });

    container.querySelectorAll('[data-profile-agent]').forEach((sel) => {
      sel.addEventListener('change', () => {
        const agentId = sel.getAttribute('data-profile-agent');
        if (agentId) handleProfileChange(agentId, sel.value);
      });
    });
  }

  await Promise.all([loadInbox(), loadProfiles()]);
  if (!destroyed) render();

  return () => {
    destroyed = true;
  };
}
