/**
 * AIOS Control Plane — Integrated Shell DSL Terminal Drawer
 * Warp/iTerm-inspired collapsible bottom command drawer powered by POST /v1/shell/exec
 * and live command autocomplete from GET /v1/tools?format=raw.
 */

import { esc, shortHash, fmtDuration, exitCodeBadge } from '../lib/format.js';
import { badge, showToast, openModal } from '../lib/components.js';

/**
 * Fetch tool schemas once for real command-name autocomplete.
 */
async function fetchToolsRaw(ctx) {
  try {
    if (ctx && typeof ctx.getTools === 'function') {
      const res = await ctx.getTools('raw');
      return Array.isArray(res) ? res : (res?.tools || []);
    }
    if (ctx && ctx.api && typeof ctx.api.getTools === 'function') {
      const res = await ctx.api.getTools('raw');
      return Array.isArray(res) ? res : (res?.tools || []);
    }
    if (ctx && typeof ctx.apiGet === 'function') {
      const data = await ctx.apiGet('/v1/tools?format=raw');
      return Array.isArray(data) ? data : (data?.tools || []);
    }
    const resp = await fetch('/v1/tools?format=raw', {
      method: 'GET',
      credentials: 'same-origin',
    });
    if (resp.status === 401) {
      try {
        await ctx?.refreshBootstrap?.();
      } catch {
        // ignore
      }
      return [];
    }
    if (!resp.ok) return [];
    const data = await resp.json();
    return Array.isArray(data) ? data : (data?.tools || []);
  } catch {
    return [];
  }
}

/**
 * Execute a Shell DSL line via POST /v1/shell/exec.
 */
async function execShellLine(ctx, line, vars, asJson) {
  if (ctx && typeof ctx.shellExec === 'function') {
    return await ctx.shellExec(line, vars, asJson);
  }
  if (ctx && ctx.api && typeof ctx.api.shellExec === 'function') {
    return await ctx.api.shellExec(line, vars, asJson);
  }
  const payload = {
    line,
    vars: vars || {},
    as_json: Boolean(asJson),
  };
  if (ctx && typeof ctx.apiPost === 'function') {
    return await ctx.apiPost('/v1/shell/exec', payload);
  }
  const resp = await fetch('/v1/shell/exec', {
    method: 'POST',
    credentials: 'same-origin',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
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
  return await resp.json();
}

/**
 * Format shell output cleanly (pretty-printing valid JSON if present).
 */
function formatShellOutput(rawOutput, asJson) {
  const text = rawOutput === null || rawOutput === undefined ? '' : String(rawOutput);
  if (!text.trim()) return '';
  if (asJson) {
    try {
      return JSON.stringify(JSON.parse(text), null, 2);
    } catch {
      return text;
    }
  }
  return text;
}

/**
 * Initialize the collapsible Shell DSL Terminal Drawer.
 * @param {HTMLElement} drawerEl
 * @param {Object} [ctx]
 */
export function initTerminalDrawer(drawerEl, ctx = {}) {
  if (!drawerEl) return;

  let shellVars = {};
  let asJson = false;
  let running = false;
  let toolsLoaded = false;
  let commandCatalog = []; // [{ cliForm, dotted, description }]
  const history = [];
  let historyIdx = -1;
  let draftLine = '';

  drawerEl.innerHTML = `
    <div class="terminal-header">
      <div style="display:flex;align-items:center;gap:10px;">
        <div class="terminal-title mono" style="color:var(--ink);font-weight:600;">
          &gt;_ AIOS Shell DSL
        </div>
        <span id="terminal-cmd-count" class="badge badge-neutral mono">loading commands...</span>
        <button id="terminal-vars-btn" class="pill mono" style="cursor:pointer;" title="Inspect or reset persistent $vars">
          $vars: 0
        </button>
      </div>
      <div class="terminal-actions" style="align-items:center;">
        <button id="terminal-json-btn" class="btn btn-ghost btn-xs mono" title="Toggle JSON output mode">
          JSON: OFF
        </button>
        <button id="terminal-clear-btn" class="btn btn-ghost btn-xs">Clear</button>
        <button id="terminal-close-btn" class="btn btn-ghost btn-xs" title="Close drawer">✕</button>
      </div>
    </div>
    <div id="terminal-output" class="terminal-output mono">
      <div class="terminal-line" style="color:var(--ink-muted);font-size:11px;">
        AIOS Shell DSL ready. Try <code style="color:var(--info);">system status</code>, <code style="color:var(--info);">$x = memory list</code>, or <code style="color:var(--info);">trace list</code>. Use ↑/↓ for history and Tab to complete.
      </div>
    </div>
    <div class="terminal-input-bar">
      <span class="terminal-prompt mono" style="white-space:nowrap;">aios&gt;</span>
      <input
        type="text"
        id="terminal-input"
        class="terminal-input mono"
        list="aios-terminal-commands"
        autocomplete="off"
        spellcheck="false"
        placeholder="Enter AIOS Shell DSL command (supports pipes |, $vars = ..., &&)..."
      />
      <datalist id="aios-terminal-commands"></datalist>
      <button id="terminal-run-btn" class="btn btn-primary btn-xs mono">Run ↵</button>
    </div>
  `;

  const outputEl = drawerEl.querySelector('#terminal-output');
  const inputEl = drawerEl.querySelector('#terminal-input');
  const datalistEl = drawerEl.querySelector('#aios-terminal-commands');
  const cmdCountEl = drawerEl.querySelector('#terminal-cmd-count');
  const varsBtn = drawerEl.querySelector('#terminal-vars-btn');
  const jsonBtn = drawerEl.querySelector('#terminal-json-btn');
  const clearBtn = drawerEl.querySelector('#terminal-clear-btn');
  const closeBtn = drawerEl.querySelector('#terminal-close-btn');
  const runBtn = drawerEl.querySelector('#terminal-run-btn');

  function updateVarsPill() {
    const keys = Object.keys(shellVars || {});
    varsBtn.textContent = `$vars: ${keys.length}`;
    varsBtn.classList.toggle('active', keys.length > 0);
  }

  function updateJsonBtn() {
    jsonBtn.textContent = asJson ? 'JSON: ON' : 'JSON: OFF';
    jsonBtn.className = asJson ? 'btn btn-primary btn-xs mono' : 'btn btn-ghost btn-xs mono';
  }

  async function ensureToolsLoaded() {
    if (toolsLoaded) return;
    toolsLoaded = true;
    const tools = await fetchToolsRaw(ctx);
    if (!Array.isArray(tools) || tools.length === 0) {
      cmdCountEl.textContent = '0 commands';
      return;
    }

    commandCatalog = tools.map((t) => {
      const dotted = String(t.name || '');
      const cliForm = dotted.replace(/\./g, ' ');
      return {
        dotted,
        cliForm,
        description: String(t.description || ''),
      };
    });

    cmdCountEl.textContent = `${commandCatalog.length} commands`;

    const frag = document.createDocumentFragment();
    for (const item of commandCatalog) {
      const opt = document.createElement('option');
      opt.value = item.cliForm;
      opt.label = `${item.dotted} — ${item.description}`;
      frag.appendChild(opt);
    }
    datalistEl.innerHTML = '';
    datalistEl.appendChild(frag);
  }

  function navigateToTrace(traceId) {
    if (!traceId) return;
    window.__aiosSelectedTraceId = traceId;
    try {
      sessionStorage.setItem('aios_selected_trace_id', traceId);
    } catch {}
    window.dispatchEvent(new CustomEvent('aios:select-trace', { detail: { traceId } }));
    if (ctx && typeof ctx.navigate === 'function') {
      ctx.navigate('traces', { traceId });
    } else {
      window.location.hash = '#traces';
    }
  }

  function appendCommandBlock({ line, exitCode, durationMs, traceId, output, isError }) {
    const block = document.createElement('div');
    block.style.cssText = [
      'margin-bottom:10px',
      'padding:8px 10px',
      'background:var(--bg-surface)',
      'border:1px solid var(--border)',
      'border-radius:6px',
    ].join(';');

    const ec = exitCodeBadge(exitCode);
    const formatted = formatShellOutput(output, asJson);
    const outColor = isError || Number(exitCode) !== 0 ? 'var(--err)' : 'var(--ink)';

    block.innerHTML = `
      <div style="display:flex;align-items:center;justify-content:space-between;gap:8px;flex-wrap:wrap;padding-bottom:${formatted ? '6px' : '0'};border-bottom:${formatted ? '1px solid var(--border)' : 'none'};">
        <div style="display:flex;align-items:center;gap:6px;min-width:0;">
          <span style="color:var(--accent);font-weight:700;">aios&gt;</span>
          <span style="color:var(--ink);font-weight:600;word-break:break-all;">${esc(line)}</span>
        </div>
        <div style="display:flex;align-items:center;gap:6px;flex-shrink:0;">
          ${badge(ec.label, ec.tone)}
          <span class="pill" style="font-size:10px;padding:1px 6px;">${esc(fmtDuration(durationMs))}</span>
          ${traceId ? `<a href="#traces" class="badge badge-info terminal-trace-link" data-trace-id="${esc(traceId)}" style="text-decoration:none;cursor:pointer;" title="Inspect trace ${esc(traceId)} in Waterfall">trace:${esc(shortHash(traceId, 8, 4))}</a>` : ''}
        </div>
      </div>
      ${formatted ? `<pre style="margin-top:6px;font-size:11px;line-height:1.45;color:${outColor};white-space:pre-wrap;word-break:break-word;max-height:240px;overflow-y:auto;">${esc(formatted)}</pre>` : ''}
    `;

    const traceLink = block.querySelector('.terminal-trace-link');
    if (traceLink) {
      traceLink.addEventListener('click', (e) => {
        e.preventDefault();
        navigateToTrace(traceLink.dataset.traceId);
      });
    }

    outputEl.appendChild(block);
    outputEl.scrollTop = outputEl.scrollHeight;
  }

  async function executeCurrentInput() {
    const line = inputEl.value.trim();
    if (!line || running) return;

    // Push to command history (avoid consecutive duplicates)
    if (history.length === 0 || history[history.length - 1] !== line) {
      history.push(line);
      if (history.length > 200) history.shift();
    }
    historyIdx = -1;
    draftLine = '';
    inputEl.value = '';

    running = true;
    inputEl.disabled = true;
    runBtn.disabled = true;

    const t0 = performance.now();
    try {
      const res = await execShellLine(ctx, line, shellVars, asJson);
      if (res && res.vars && typeof res.vars === 'object') {
        shellVars = res.vars;
        updateVarsPill();
      }
      const traceId = res?.last_trace_id || res?.trace_id || null;
      const durationMs = res?.duration_ms !== undefined ? res.duration_ms : (performance.now() - t0);
      const exitCode = res?.exit_code !== undefined ? res.exit_code : (res?.ok ? 0 : 1);
      const outText = res?.output ?? res?.stdout ?? res?.stderr ?? '';

      appendCommandBlock({
        line,
        exitCode,
        durationMs,
        traceId,
        output: outText,
        isError: exitCode !== 0,
      });
    } catch (err) {
      appendCommandBlock({
        line,
        exitCode: 1,
        durationMs: performance.now() - t0,
        traceId: null,
        output: err.message || 'Shell execution failed',
        isError: true,
      });
    } finally {
      running = false;
      inputEl.disabled = false;
      runBtn.disabled = false;
      inputEl.focus();
    }
  }

  // Event bindings
  jsonBtn.addEventListener('click', () => {
    asJson = !asJson;
    updateJsonBtn();
  });

  clearBtn.addEventListener('click', () => {
    outputEl.innerHTML = '';
    inputEl.focus();
  });

  closeBtn.addEventListener('click', () => {
    drawerEl.classList.add('hidden');
  });

  varsBtn.addEventListener('click', () => {
    const entries = Object.entries(shellVars);
    openModal({
      title: `Shell DSL Variables (${entries.length})`,
      bodyHtml: `
        <pre class="mono" style="padding:10px;background:var(--bg-canvas);border:1px solid var(--border);border-radius:4px;font-size:11px;max-height:300px;overflow:auto;">${esc(JSON.stringify(shellVars, null, 2))}</pre>
        <div style="display:flex;justify-content:flex-end;margin-top:12px;">
          <button id="modal-reset-vars-btn" class="btn btn-danger btn-sm">Clear All $vars</button>
        </div>
      `,
      onMount: (bodyEl) => {
        bodyEl.querySelector('#modal-reset-vars-btn')?.addEventListener('click', () => {
          shellVars = {};
          updateVarsPill();
          showToast('Cleared persistent Shell DSL variables', 'info');
          bodyEl.querySelector('pre').textContent = '{}';
        });
      },
    });
  });

  runBtn.addEventListener('click', executeCurrentInput);

  inputEl.addEventListener('keydown', (e) => {
    if (e.key === 'Enter') {
      e.preventDefault();
      executeCurrentInput();
      return;
    }

    if (e.key === 'ArrowUp') {
      if (history.length === 0) return;
      e.preventDefault();
      if (historyIdx === -1) {
        draftLine = inputEl.value;
        historyIdx = history.length - 1;
      } else if (historyIdx > 0) {
        historyIdx -= 1;
      }
      inputEl.value = history[historyIdx];
      return;
    }

    if (e.key === 'ArrowDown') {
      if (historyIdx === -1) return;
      e.preventDefault();
      if (historyIdx < history.length - 1) {
        historyIdx += 1;
        inputEl.value = history[historyIdx];
      } else {
        historyIdx = -1;
        inputEl.value = draftLine;
      }
      return;
    }

    if (e.key === 'Tab') {
      const val = inputEl.value.trim().toLowerCase();
      if (!val || commandCatalog.length === 0) return;
      const match = commandCatalog.find(
        (c) => c.cliForm.toLowerCase().startsWith(val) || c.dotted.toLowerCase().startsWith(val)
      );
      if (match) {
        e.preventDefault();
        inputEl.value = `${match.cliForm} `;
      }
    }
  });

  // Auto-focus & lazy-load tools when drawer becomes visible
  const observer = new MutationObserver(() => {
    if (!drawerEl.classList.contains('hidden')) {
      ensureToolsLoaded();
      setTimeout(() => inputEl.focus(), 50);
    }
  });
  observer.observe(drawerEl, { attributes: true, attributeFilter: ['class'] });

  // Also kick off tools fetch immediately on init
  ensureToolsLoaded();
  updateVarsPill();
  updateJsonBtn();
}
