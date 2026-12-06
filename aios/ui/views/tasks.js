/**
 * AIOS Control Plane — Task Board & Delegation View
 * Live task board/table from GET /v1/tasks, task creation (task.create),
 * subtask delegation (task.delegate), lifecycle actions (task.run/approve/reject/synthesize/pause/kill),
 * and expandable delegation tree (task.tree).
 */

import { esc, shortHash, fmtTime } from '../lib/format.js';
import { badge, dataTable, emptyState, openModal, closeModal, showToast } from '../lib/components.js';

function taskStatusTone(status) {
  switch (String(status || '').toLowerCase()) {
    case 'done':
      return 'ok';
    case 'running':
    case 'planning':
      return 'info';
    case 'queued':
    case 'assigned':
      return 'neutral';
    case 'awaiting_approval':
    case 'review':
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
      ids.push(ag.agent_id);
    }
  }
  if (!seen.has('root')) ids.unshift('root');
  return ids;
}

function renderTaskTreeNodes(node, depth = 0) {
  if (!node) return '';
  const indent = depth * 18;
  const children = Array.isArray(node.children) ? node.children : [];
  const spentStr =
    node.budget_usd != null
      ? `${fmtUsd(node.spent_usd)} / ${fmtUsd(node.budget_usd)}`
      : fmtUsd(node.spent_usd);
  return `
    <div class="tree-node-row" style="padding-left:${indent + 8}px;">
      <span class="mono" style="color:var(--ink-dim);">${depth > 0 ? '└─ ' : '● '}</span>
      <code class="mono" style="color:var(--accent);">${esc(shortHash(node.task_id, 10, 4))}</code>
      ${badge(node.status || 'queued', taskStatusTone(node.status))}
      <span style="flex:1;color:var(--ink);">${esc(node.goal || '')}</span>
      <span class="mono" style="color:var(--ink-muted);font-size:11px;">${esc(node.assignee_agent || 'unassigned')}</span>
      ${node.harness_id ? `<span class="badge badge-neutral mono">${esc(node.harness_id)}</span>` : ''}
      <span class="mono" style="color:var(--ink-dim);font-size:11px;">${esc(spentStr)}</span>
    </div>
    ${children.map((ch) => renderTaskTreeNodes(ch, depth + 1)).join('')}
  `;
}

export async function renderView(container, ctx) {
  const localState = {
    tasks: [],
    models: [],
    harnesses: [],
    statusFilter: '',
    layout: 'table', // 'table' | 'board'
    activeTreeTaskId: null,
    activeTreeData: null,
  };

  container.innerHTML = `
    <div style="display:flex;align-items:center;justify-content:space-between;margin-bottom:16px;">
      <div>
        <h2 style="font-size:16px;font-weight:600;color:var(--ink);">Task Board &amp; Delegation</h2>
        <div style="font-size:11px;color:var(--ink-muted);margin-top:2px;">
          Create tasks, delegate subtasks across agents or external harnesses, approve gates, and synthesize results.
        </div>
      </div>
      <div style="display:flex;gap:8px;align-items:center;">
        <div class="segmented-control" id="tasks-layout-toggle">
          <button type="button" class="btn btn-sm btn-primary" data-layout="table">Table</button>
          <button type="button" class="btn btn-sm btn-ghost" data-layout="board">Board</button>
        </div>
        <select id="tasks-status-filter" class="select select-sm mono">
          <option value="">All Statuses</option>
          <option value="queued">queued</option>
          <option value="planning">planning</option>
          <option value="assigned">assigned</option>
          <option value="running">running</option>
          <option value="awaiting_approval">awaiting_approval</option>
          <option value="review">review</option>
          <option value="done">done</option>
          <option value="failed">failed</option>
          <option value="cancelled">cancelled</option>
        </select>
        <button id="tasks-new-btn" class="btn btn-primary btn-sm">+ New Task</button>
        <button id="tasks-refresh-btn" class="btn btn-sm">↻ Refresh</button>
      </div>
    </div>

    <div class="kpi-grid" id="tasks-kpi-grid"></div>

    <div class="panel">
      <div class="panel-header">
        <div class="panel-title">Tasks (<code class="mono">GET /v1/tasks</code>)</div>
        <span id="tasks-count-badge" class="badge badge-neutral mono">0 tasks</span>
      </div>
      <div class="panel-body" id="tasks-main-wrap">
        ${emptyState('Loading tasks...')}
      </div>
    </div>

    <div class="panel" id="task-tree-panel" style="display:none;">
      <div class="panel-header">
        <div class="panel-title" id="task-tree-title">Delegation Tree</div>
        <button id="task-tree-close-btn" class="btn btn-ghost btn-xs">Close ✕</button>
      </div>
      <div class="panel-body" id="task-tree-body"></div>
    </div>
  `;

  const kpiGrid = container.querySelector('#tasks-kpi-grid');
  const mainWrap = container.querySelector('#tasks-main-wrap');
  const countBadge = container.querySelector('#tasks-count-badge');
  const layoutToggle = container.querySelector('#tasks-layout-toggle');
  const statusFilter = container.querySelector('#tasks-status-filter');
  const treePanel = container.querySelector('#task-tree-panel');
  const treeTitle = container.querySelector('#task-tree-title');
  const treeBody = container.querySelector('#task-tree-body');

  function buildTaskActionButtons(task) {
    const id = esc(task.task_id);
    const st = String(task.status || '').toLowerCase();
    const btns = [];
    if (st === 'queued' || st === 'planning' || st === 'assigned') {
      btns.push(`<button type="button" class="btn btn-primary btn-xs task-act-btn" data-act="run" data-task-id="${id}">Run</button>`);
    }
    if (st === 'awaiting_approval' || st === 'review') {
      btns.push(`<button type="button" class="btn btn-xs task-act-btn" data-act="approve" data-task-id="${id}" style="color:var(--ok);border-color:rgba(46,160,67,0.35);">Approve</button>`);
      btns.push(`<button type="button" class="btn btn-danger btn-xs task-act-btn" data-act="reject" data-task-id="${id}">Reject</button>`);
    }
    if (st === 'running' || st === 'queued' || st === 'planning' || st === 'assigned') {
      btns.push(`<button type="button" class="btn btn-xs task-act-btn" data-act="pause" data-task-id="${id}">Pause</button>`);
    }
    btns.push(`<button type="button" class="btn btn-xs task-act-btn" data-act="delegate" data-task-id="${id}">Delegate</button>`);
    btns.push(`<button type="button" class="btn btn-xs task-act-btn" data-act="synthesize" data-task-id="${id}">Synthesize</button>`);
    btns.push(`<button type="button" class="btn btn-ghost btn-xs task-act-btn" data-act="tree" data-task-id="${id}">Tree</button>`);
    if (st !== 'done' && st !== 'cancelled' && st !== 'failed') {
      btns.push(`<button type="button" class="btn btn-danger btn-xs task-act-btn" data-act="kill" data-task-id="${id}">Kill</button>`);
    }
    return `<div style="display:flex;gap:4px;flex-wrap:wrap;">${btns.join('')}</div>`;
  }

  function renderKPIs() {
    const tasks = localState.tasks;
    const total = tasks.length;
    const active = tasks.filter((t) => ['queued', 'planning', 'assigned', 'running'].includes(String(t.status || '').toLowerCase())).length;
    const waiting = tasks.filter((t) => ['awaiting_approval', 'review'].includes(String(t.status || '').toLowerCase())).length;
    const completed = tasks.filter((t) => String(t.status || '').toLowerCase() === 'done').length;
    const spent = tasks.reduce((acc, t) => acc + (Number(t.spent_usd) || 0), 0);

    const kpis = [
      { label: 'Total Tasks', value: String(total), sub: 'Tracked in Kernel' },
      { label: 'Active / Queued', value: String(active), sub: 'Queued, Planning, Assigned, Running' },
      { label: 'Needs Review', value: String(waiting), sub: 'Awaiting Approval / Review' },
      { label: 'Completed', value: String(completed), sub: 'Done Tasks' },
      { label: 'Total Spent', value: fmtUsd(spent), sub: 'Cumulative USD' },
    ];
    kpiGrid.innerHTML = kpis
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

  function renderTasks() {
    countBadge.textContent = `${localState.tasks.length} task${localState.tasks.length === 1 ? '' : 's'}`;
    renderKPIs();

    if (!localState.tasks.length) {
      mainWrap.innerHTML = `
        <div class="empty-state">
          <div class="empty-state-title">No tasks found</div>
          <div class="empty-state-subtitle">Create a task to assign work to an AIOS agent or external harness.</div>
          <button type="button" id="tasks-empty-create-btn" class="btn btn-primary btn-sm" style="margin-top:8px;">+ Create Task</button>
        </div>
      `;
      const cta = mainWrap.querySelector('#tasks-empty-create-btn');
      if (cta) cta.addEventListener('click', () => openTaskFormModal(null));
      return;
    }

    if (localState.layout === 'board') {
      const lanes = [
        { key: 'queued', title: 'Queued / Assigned', match: (s) => ['queued', 'planning', 'assigned'].includes(s) },
        { key: 'running', title: 'Running', match: (s) => s === 'running' },
        { key: 'review', title: 'Awaiting Approval / Review', match: (s) => s === 'awaiting_approval' || s === 'review' },
        { key: 'done', title: 'Done', match: (s) => s === 'done' },
        { key: 'closed', title: 'Failed / Cancelled', match: (s) => s === 'failed' || s === 'cancelled' },
      ];
      mainWrap.innerHTML = `
        <div class="kanban-grid">
          ${lanes
            .map((lane) => {
              const items = localState.tasks.filter((t) => lane.match(String(t.status || '').toLowerCase()));
              return `
                <div class="kanban-col">
                  <div class="kanban-col-head">
                    <span>${esc(lane.title)}</span>
                    <span class="badge badge-neutral mono">${items.length}</span>
                  </div>
                  <div class="kanban-col-body">
                    ${
                      items.length === 0
                        ? `<div style="font-size:11px;color:var(--ink-dim);padding:8px;">None</div>`
                        : items
                            .map(
                              (t) => `
                                <div class="kanban-card">
                                  <div style="display:flex;align-items:center;justify-content:space-between;gap:6px;margin-bottom:6px;">
                                    <code class="mono" style="color:var(--accent);font-size:11px;">${esc(shortHash(t.task_id, 8, 4))}</code>
                                    ${badge(t.status || 'queued', taskStatusTone(t.status))}
                                  </div>
                                  <div style="font-size:12px;color:var(--ink);margin-bottom:8px;line-height:1.4;">${esc(t.goal || '')}</div>
                                  <div class="mono" style="font-size:10px;color:var(--ink-muted);display:flex;flex-wrap:wrap;gap:8px;margin-bottom:8px;">
                                    <span>Agent: ${esc(t.assignee_agent || '-')}</span>
                                    ${t.harness_id ? `<span>Harness: ${esc(t.harness_id)}</span>` : ''}
                                    ${t.model_spec || t.tier ? `<span>Model: ${esc(t.model_spec || `tier:${t.tier}`)}</span>` : ''}
                                    <span>${esc(fmtUsd(t.spent_usd))}${t.budget_usd != null ? ` / ${esc(fmtUsd(t.budget_usd))}` : ''}</span>
                                  </div>
                                  ${buildTaskActionButtons(t)}
                                </div>
                              `
                            )
                            .join('')
                    }
                  </div>
                </div>
              `;
            })
            .join('')}
        </div>
      `;
    } else {
      mainWrap.innerHTML = dataTable({
        columns: [
          {
            key: 'task_id',
            label: 'Task ID',
            render: (row) => {
              const prefix = row.parent_id ? `<span style="color:var(--ink-dim);" title="Subtask of ${esc(row.parent_id)}">↳ </span>` : '';
              return `${prefix}<code class="mono" title="${esc(row.task_id)}">${esc(shortHash(row.task_id, 10, 4))}</code>`;
            },
          },
          {
            key: 'goal',
            label: 'Goal',
            render: (row) => {
              const g = String(row.goal || '');
              return `<span title="${esc(g)}">${esc(g.length > 68 ? `${g.slice(0, 68)}…` : g)}</span>`;
            },
          },
          {
            key: 'assignee_agent',
            label: 'Assignee',
            render: (row) => `<span class="mono">${esc(row.assignee_agent || '-')}</span>`,
          },
          {
            key: 'harness_id',
            label: 'Harness',
            render: (row) => (row.harness_id ? badge(row.harness_id, 'info') : '<span style="color:var(--ink-dim);">-</span>'),
          },
          {
            key: 'model_spec',
            label: 'Model / Tier',
            render: (row) =>
              `<span class="mono" style="color:var(--ink-muted);">${esc(row.model_spec || (row.tier ? `tier:${row.tier}` : 'auto'))}</span>`,
          },
          {
            key: 'spent_usd',
            label: 'Spent / Budget',
            align: 'right',
            render: (row) =>
              esc(
                row.budget_usd != null
                  ? `${fmtUsd(row.spent_usd)} / ${fmtUsd(row.budget_usd)}`
                  : fmtUsd(row.spent_usd)
              ),
          },
          {
            key: 'status',
            label: 'Status',
            render: (row) => badge(row.status || 'queued', taskStatusTone(row.status)),
          },
          {
            key: 'actions',
            label: 'Actions',
            render: (row) => buildTaskActionButtons(row),
          },
        ],
        rows: localState.tasks,
        emptyText: 'No tasks found',
      });
    }

    mainWrap.querySelectorAll('.task-act-btn').forEach((btn) => {
      btn.addEventListener('click', () => {
        const act = btn.getAttribute('data-act');
        const taskId = btn.getAttribute('data-task-id');
        if (act && taskId) handleTaskAction(act, taskId, btn);
      });
    });
  }

  async function loadTree(taskId) {
    treePanel.style.display = 'block';
    treeTitle.textContent = `Delegation Tree — ${taskId}`;
    treeBody.innerHTML = `<div class="mono" style="color:var(--ink-muted);">Loading delegation tree...</div>`;
    try {
      const res = await ctx.rpc('task.tree', { task_id: taskId });
      if (!res.ok) {
        treeBody.innerHTML = emptyState('Unable to load task tree', res.error?.message || 'Unknown error');
        return;
      }
      localState.activeTreeTaskId = taskId;
      localState.activeTreeData = res.data;
      const rootNode = res.data?.tree || res.data;
      treeBody.innerHTML = `<div class="tree-container">${renderTaskTreeNodes(rootNode, 0)}</div>`;
    } catch (err) {
      treeBody.innerHTML = emptyState('Failed to load task tree', err?.message || String(err));
    }
  }

  async function handleTaskAction(action, taskId, btn) {
    if (action === 'delegate') {
      openTaskFormModal(taskId);
      return;
    }
    if (action === 'tree') {
      await loadTree(taskId);
      treePanel.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
      return;
    }

    btn.disabled = true;
    try {
      let res;
      if (action === 'run') {
        res = await ctx.rpc('task.run', { task_id: taskId });
      } else if (action === 'approve') {
        res = await ctx.rpc('task.approve', { task_id: taskId, decision: 'approve' });
      } else if (action === 'reject') {
        res = await ctx.rpc('task.approve', { task_id: taskId, decision: 'reject' });
      } else if (action === 'synthesize') {
        res = await ctx.rpc('task.synthesize', { task_id: taskId });
      } else if (action === 'pause') {
        res = await ctx.rpc('task.pause', { task_id: taskId });
      } else if (action === 'kill') {
        res = await ctx.rpc('task.kill', { task_id: taskId });
      }

      if (res && !res.ok) {
        showToast(res.error?.message || `Task action '${action}' failed`, 'err');
      } else {
        showToast(`Task ${shortHash(taskId, 8, 4)}: ${action} succeeded`, 'ok');
        await loadTasks();
        if (localState.activeTreeTaskId) {
          await loadTree(localState.activeTreeTaskId);
        }
      }
    } catch (err) {
      showToast(`Task action error: ${err?.message || err}`, 'err');
    } finally {
      btn.disabled = false;
    }
  }

  function openTaskFormModal(parentTaskId = null) {
    const isDelegate = Boolean(parentTaskId);
    const agents = extractAgents(ctx);
    const modelOpts = localState.models
      .map((m) => {
        const spec = m.spec || `${m.provider_id}:${m.model_id}`;
        return `<option value="${esc(spec)}">${esc(spec)}</option>`;
      })
      .join('');
    const harnessOpts = localState.harnesses
      .map((h) => `<option value="${esc(h.harness_id)}">${esc(h.harness_id)} (${esc(h.kind)})</option>`)
      .join('');

    openModal({
      title: isDelegate ? `Delegate Subtask (Parent: ${parentTaskId})` : 'Create New Task',
      bodyHtml: `
        <form id="task-modal-form" style="display:flex;flex-direction:column;gap:12px;">
          <div style="display:flex;flex-direction:column;gap:4px;">
            <label class="kpi-label" for="tm-goal">Goal</label>
            <textarea id="tm-goal" class="textarea" rows="3" required placeholder="Specify clear deliverable or subtask objective..."></textarea>
          </div>
          <div style="display:grid;grid-template-columns:1fr 1fr;gap:10px;">
            <div style="display:flex;flex-direction:column;gap:4px;">
              <label class="kpi-label" for="tm-assignee">Assignee Agent</label>
              <select id="tm-assignee" class="select mono">
                ${agents.map((id) => `<option value="${esc(id)}"${id === (ctx.state.agentId || 'root') ? ' selected' : ''}>${esc(id)}</option>`).join('')}
              </select>
            </div>
            <div style="display:flex;flex-direction:column;gap:4px;">
              <label class="kpi-label" for="tm-harness">External Harness (optional)</label>
              <select id="tm-harness" class="select mono">
                <option value="">Built-in AIOS Runtime</option>
                ${harnessOpts}
              </select>
            </div>
          </div>
          <div style="display:grid;grid-template-columns:1fr 1fr;gap:10px;">
            <div style="display:flex;flex-direction:column;gap:4px;">
              <label class="kpi-label" for="tm-model">Model / Tier</label>
              <select id="tm-model" class="select mono">
                <option value="">Auto (Agent Route)</option>
                <optgroup label="Tiers">
                  <option value="tier:planner">tier:planner</option>
                  <option value="tier:coder">tier:coder</option>
                  <option value="tier:fast">tier:fast</option>
                </optgroup>
                ${modelOpts ? `<optgroup label="Models">${modelOpts}</optgroup>` : ''}
              </select>
            </div>
            <div style="display:flex;flex-direction:column;gap:4px;">
              <label class="kpi-label" for="tm-budget">Budget USD (optional)</label>
              <input id="tm-budget" type="number" min="0" step="0.01" class="input mono" placeholder="e.g. 0.50" />
            </div>
          </div>
          <div style="display:grid;grid-template-columns:1fr 1fr;gap:10px;">
            <div style="display:flex;flex-direction:column;gap:4px;">
              <label class="kpi-label" for="tm-max-steps">Max Steps</label>
              <input id="tm-max-steps" type="number" min="1" max="100" value="15" class="input mono" />
            </div>
            <div style="display:flex;align-items:flex-end;padding-bottom:6px;">
              <label style="display:flex;align-items:center;gap:6px;font-size:12px;cursor:pointer;">
                <input type="checkbox" id="tm-auto-run" />
                <span>Auto-run immediately</span>
              </label>
            </div>
          </div>
          <div style="display:flex;justify-content:flex-end;gap:8px;margin-top:4px;">
            <button type="button" id="tm-cancel" class="btn btn-ghost btn-sm">Cancel</button>
            <button type="submit" id="tm-submit" class="btn btn-primary btn-sm">${isDelegate ? 'Delegate Subtask' : 'Create Task'}</button>
          </div>
        </form>
      `,
      onMount(bodyEl) {
        bodyEl.querySelector('#tm-cancel').addEventListener('click', () => closeModal());
        const form = bodyEl.querySelector('#task-modal-form');
        form.addEventListener('submit', async (e) => {
          e.preventDefault();
          const goal = bodyEl.querySelector('#tm-goal').value.trim();
          if (!goal) return;

          const assignee = bodyEl.querySelector('#tm-assignee').value || null;
          const harnessId = bodyEl.querySelector('#tm-harness').value || null;
          const rawModel = bodyEl.querySelector('#tm-model').value;
          const budgetStr = bodyEl.querySelector('#tm-budget').value.trim();
          const maxSteps = Number(bodyEl.querySelector('#tm-max-steps').value) || 15;
          const autoRun = bodyEl.querySelector('#tm-auto-run').checked;

          const args = {
            goal,
            max_steps: maxSteps,
            auto_run: autoRun,
          };
          if (isDelegate) args.parent_task_id = parentTaskId;
          if (assignee) args.assignee_agent = assignee;
          if (harnessId) args.harness_id = harnessId;
          if (rawModel.startsWith('tier:')) {
            args.tier = rawModel.slice(5);
          } else if (rawModel) {
            args.model_spec = rawModel;
          }
          if (budgetStr !== '' && Number.isFinite(Number(budgetStr))) {
            args.budget_usd = Number(budgetStr);
          }

          const submitBtn = bodyEl.querySelector('#tm-submit');
          submitBtn.disabled = true;
          try {
            const cmd = isDelegate ? 'task.delegate' : 'task.create';
            const res = await ctx.rpc(cmd, args);
            if (!res.ok) {
              showToast(res.error?.message || `Failed to ${isDelegate ? 'delegate' : 'create'} task`, 'err');
            } else {
              closeModal();
              showToast(isDelegate ? 'Subtask delegated' : 'Task created', 'ok');
              await loadTasks();
              if (localState.activeTreeTaskId) {
                await loadTree(localState.activeTreeTaskId);
              }
            }
          } catch (err) {
            showToast(`Task error: ${err?.message || err}`, 'err');
          } finally {
            submitBtn.disabled = false;
          }
        });
      },
    });
  }

  async function loadTasks() {
    try {
      const qs = new URLSearchParams({ limit: '100' });
      if (localState.statusFilter) qs.set('status', localState.statusFilter);
      const data = await ctx.apiGet(`/v1/tasks?${qs.toString()}`);
      localState.tasks = Array.isArray(data?.tasks) ? data.tasks : [];
      renderTasks();
    } catch (err) {
      mainWrap.innerHTML = emptyState('Failed to load tasks', err?.message || String(err));
    }
  }

  async function loadMeta() {
    const [mRes, hRes] = await Promise.allSettled([
      ctx.apiGet('/v1/models'),
      ctx.apiGet('/v1/harnesses'),
    ]);
    localState.models = mRes.status === 'fulfilled' && Array.isArray(mRes.value?.models) ? mRes.value.models : [];
    localState.harnesses = hRes.status === 'fulfilled' && Array.isArray(hRes.value?.harnesses) ? hRes.value.harnesses : [];
  }

  layoutToggle.addEventListener('click', (e) => {
    const btn = e.target.closest('button[data-layout]');
    if (!btn) return;
    localState.layout = btn.getAttribute('data-layout') || 'table';
    layoutToggle.querySelectorAll('button[data-layout]').forEach((b) => {
      b.className = b.getAttribute('data-layout') === localState.layout ? 'btn btn-sm btn-primary' : 'btn btn-sm btn-ghost';
    });
    renderTasks();
  });

  statusFilter.addEventListener('change', () => {
    localState.statusFilter = statusFilter.value;
    loadTasks();
  });

  container.querySelector('#tasks-new-btn').addEventListener('click', () => openTaskFormModal(null));
  container.querySelector('#tasks-refresh-btn').addEventListener('click', async () => {
    await Promise.all([loadMeta(), loadTasks()]);
    showToast('Tasks refreshed', 'ok', 2000);
  });
  container.querySelector('#task-tree-close-btn').addEventListener('click', () => {
    treePanel.style.display = 'none';
    localState.activeTreeTaskId = null;
  });

  await Promise.all([loadMeta(), loadTasks()]);
}
