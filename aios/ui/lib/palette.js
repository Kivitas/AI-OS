/**
 * Copyright (c) 2026 kivitas
 * SPDX-License-Identifier: MIT
 *
 * AIOS v5.0 — Command Palette (Ctrl+K / Cmd+K), First-Run Onboarding Wizard & Theme Switcher
 */

import { esc } from './format.js';
import { openModal, closeModal, showToast } from './components.js';

const THEME_STORAGE_KEY = 'aios.ui.theme';

const PROVIDER_OPTIONS = [
  {
    id: 'anthropic',
    name: 'Anthropic',
    kind: 'anthropic',
    baseUrl: 'https://api.anthropic.com',
    placeholder: 'sk-ant-...',
    hint: 'Claude Sonnet / Opus / Haiku',
  },
  {
    id: 'openai',
    name: 'OpenAI',
    kind: 'openai_compat',
    baseUrl: 'https://api.openai.com/v1',
    placeholder: 'sk-...',
    hint: 'GPT-4o / o3 / o4-mini',
  },
  {
    id: 'google',
    name: 'Google Gemini',
    kind: 'openai_compat',
    baseUrl: 'https://generativelanguage.googleapis.com/v1beta/openai',
    placeholder: 'AIza...',
    hint: 'Gemini 2.5 Pro / Flash',
  },
  {
    id: 'qwen',
    name: 'Qwen (DashScope)',
    kind: 'openai_compat',
    baseUrl: 'https://dashscope-intl.aliyuncs.com/compatible-mode/v1',
    placeholder: 'sk-...',
    hint: 'Qwen3 / Qwen-Max / Qwen-Coder',
  },
  {
    id: 'openrouter',
    name: 'OpenRouter',
    kind: 'openai_compat',
    baseUrl: 'https://openrouter.ai/api/v1',
    placeholder: 'sk-or-...',
    hint: 'Multi-provider gateway',
  },
  {
    id: 'mistral',
    name: 'Mistral AI',
    kind: 'openai_compat',
    baseUrl: 'https://api.mistral.ai/v1',
    placeholder: 'Mistral API key',
    hint: 'Mistral Large / Codestral',
  },
  {
    id: 'nvidia',
    name: 'NVIDIA NIM',
    kind: 'openai_compat',
    baseUrl: 'https://integrate.api.nvidia.com/v1',
    placeholder: 'nvapi-...',
    hint: 'NIM hosted Llama / DeepSeek / Nemotron',
  },
  {
    id: 'custom',
    name: 'Custom OpenAI-Compatible',
    kind: 'openai_compat',
    baseUrl: '',
    placeholder: 'API key (optional for local)',
    hint: 'Ollama, vLLM, LM Studio, or custom endpoint',
  },
];

/**
 * Returns the active theme ('dark' | 'light').
 */
export function getTheme() {
  const attr = document.documentElement.getAttribute('data-theme');
  if (attr === 'light' || attr === 'dark') return attr;
  try {
    const saved = localStorage.getItem(THEME_STORAGE_KEY);
    if (saved === 'light' || saved === 'dark') return saved;
  } catch {
    // Ignore storage errors
  }
  return 'dark';
}

/**
 * Applies theme to <html data-theme="..."> and updates theme-color meta + toggle button.
 */
export function applyTheme(theme) {
  const normalized = theme === 'light' ? 'light' : 'dark';
  document.documentElement.setAttribute('data-theme', normalized);
  try {
    localStorage.setItem(THEME_STORAGE_KEY, normalized);
  } catch {
    // Ignore storage errors
  }
  const metaTheme = document.querySelector('meta[name="theme-color"]');
  if (metaTheme) {
    metaTheme.setAttribute('content', normalized === 'light' ? '#f6f8fa' : '#0b0d10');
  }
  const btn = document.getElementById('theme-toggle-btn');
  if (btn) {
    btn.textContent = normalized === 'light' ? '🌙' : '☀️';
    btn.title = normalized === 'light' ? 'Switch to dark theme' : 'Switch to light theme';
    btn.setAttribute('aria-label', btn.title);
  }
  return normalized;
}

/**
 * Initializes persisted theme on startup.
 */
export function initTheme() {
  return applyTheme(getTheme());
}

/**
 * Toggles between dark and light themes.
 */
export function toggleTheme() {
  const next = getTheme() === 'light' ? 'dark' : 'light';
  applyTheme(next);
  showToast(`Switched to ${next} theme`, 'info', 2000);
  return next;
}

/**
 * Parses a raw command palette input line into an RPC command + JSON args if applicable.
 * Examples:
 *   "rpc box.ls"
 *   "rpc brain.search {\"query\":\"aios\"}"
 *   "system.status"
 */
function parseRpcInput(raw) {
  const trimmed = (raw || '').trim();
  if (!trimmed) return null;
  let rest = trimmed;
  if (/^rpc\s+/i.test(rest)) {
    rest = rest.replace(/^rpc\s+/i, '').trim();
  }
  const match = rest.match(/^([a-z][a-z0-9_]*\.[a-z0-9_.]+)(?:\s+([\s\S]+))?$/i);
  if (!match) return null;
  const command = match[1];
  let args = {};
  if (match[2]) {
    try {
      args = JSON.parse(match[2]);
    } catch {
      return { command, args: null, parseError: 'Invalid JSON arguments' };
    }
  }
  return { command, args, parseError: null };
}

/**
 * Opens the keyboard-navigable Command Palette (Ctrl+K / Cmd+K).
 */
export function openCommandPalette(ctx) {
  const items = [
    // Views
    { id: 'nav-home', category: 'View', label: 'Home (Chat)', keywords: 'chat home composer', icon: '💬', run: () => ctx.navigate('home') },
    { id: 'nav-brain', category: 'View', label: 'Brain (Knowledge Graph & Notes)', keywords: 'brain notes graph obsidian markdown', icon: '🧠', run: () => ctx.navigate('brain') },
    { id: 'nav-box', category: 'View', label: 'Box Workbench (Terminal, Apps, Snapshots)', keywords: 'box sandbox container terminal apps egress desktop', icon: '📦', run: () => ctx.navigate('box') },
    { id: 'nav-tasks', category: 'View', label: 'Tasks', keywords: 'tasks kanban delegation board', icon: '📋', run: () => ctx.navigate('tasks') },
    { id: 'nav-agents', category: 'View', label: 'Agents & Policy', keywords: 'agents policy tokens identity', icon: '🤖', run: () => ctx.navigate('agents') },
    { id: 'nav-harnesses', category: 'View', label: 'Harnesses & Tools', keywords: 'harnesses tools mcp skills', icon: '🔌', run: () => ctx.navigate('harnesses') },
    { id: 'nav-providers', category: 'View', label: 'Providers & Models', keywords: 'providers models llm keys', icon: '⚡', run: () => ctx.navigate('providers') },
    { id: 'nav-approvals', category: 'View', label: 'Approvals & Access Profiles', keywords: 'approvals inbox profiles observer operator autonomous root', icon: '🛡️', run: () => ctx.navigate('approvals') },
    { id: 'nav-wallet', category: 'View', label: 'Wallet', keywords: 'wallet vault accounts escrow', icon: '💳', run: () => ctx.navigate('wallet') },
    { id: 'nav-missions', category: 'View', label: 'Missions & Runtime', keywords: 'missions runtime runs', icon: '🚀', run: () => ctx.navigate('missions') },
    { id: 'nav-browser', category: 'View', label: 'Browser Workbench', keywords: 'browser playwright viewport', icon: '🌐', run: () => ctx.navigate('browser') },
    { id: 'nav-traces', category: 'View', label: 'Activity & Traces', keywords: 'traces events audit activity logs', icon: '📈', run: () => ctx.navigate('traces') },
    { id: 'nav-overview', category: 'View', label: 'System Overview', keywords: 'overview status health doctor', icon: '📊', run: () => ctx.navigate('overview') },
    { id: 'nav-memory', category: 'View', label: 'Memory, Jobs & DAGs', keywords: 'memory jobs timers workflows', icon: '🗂️', run: () => ctx.navigate('memory') },

    // Quick Actions
    {
      id: 'act-new-box',
      category: 'Action',
      label: 'New Box',
      keywords: 'create box sandbox container',
      icon: '➕',
      run: () => ctx.navigate('box', { action: 'new' }),
    },
    {
      id: 'act-new-note',
      category: 'Action',
      label: 'New Brain Note',
      keywords: 'create note markdown brain',
      icon: '📝',
      run: () => ctx.navigate('brain', { action: 'new' }),
    },
    {
      id: 'act-sync-models',
      category: 'Action',
      label: 'Sync Models',
      keywords: 'model sync provider refresh catalog',
      icon: '🔄',
      async run() {
        showToast('Syncing provider models...', 'info', 2500);
        const res = await ctx.rpc('model.sync', {});
        if (res && res.ok) {
          const count = res.data?.synced ?? res.data?.count ?? '';
          showToast(`Models synced${count !== '' ? ` (${count})` : ''}`, 'ok');
        } else {
          showToast(res?.error?.message || 'Model sync failed', 'err');
        }
      },
    },
    {
      id: 'act-wizard',
      category: 'Action',
      label: 'Run First-Run Setup Wizard',
      keywords: 'setup onboarding wizard provider box obsidian',
      icon: '✨',
      keepModal: true,
      run: () => openOnboardingWizard(ctx),
    },
    {
      id: 'act-theme',
      category: 'Action',
      label: `Toggle Theme (currently ${getTheme()})`,
      keywords: 'theme dark light mode appearance',
      icon: getTheme() === 'light' ? '🌙' : '☀️',
      run: () => toggleTheme(),
    },
    {
      id: 'act-refresh',
      category: 'Action',
      label: 'Refresh Daemon State',
      keywords: 'refresh reload bootstrap',
      icon: '↻',
      async run() {
        await ctx.refreshBootstrap();
        showToast('Daemon state refreshed', 'ok', 2000);
      },
    },
  ];

  const bodyHtml = `
    <div class="palette-wrap">
      <div class="palette-input-row">
        <span class="palette-search-icon" aria-hidden="true">⌘</span>
        <input
          type="text"
          id="palette-search-input"
          class="palette-input mono"
          placeholder="Jump to view, run action, or type RPC (e.g. box.ls or rpc brain.recent {&quot;limit&quot;:5})"
          autocomplete="off"
          aria-label="Command palette search"
        />
      </div>
      <div id="palette-list" class="palette-list" role="listbox" aria-label="Commands"></div>
      <div id="palette-rpc-out" class="palette-rpc-out hidden"></div>
      <div class="palette-footer">
        <span class="mono">↑↓ Navigate</span>
        <span class="mono">↵ Run</span>
        <span class="mono">Esc Close</span>
      </div>
    </div>
  `;

  openModal({
    title: 'Command Palette',
    bodyHtml,
    onMount(bodyEl) {
      const input = bodyEl.querySelector('#palette-search-input');
      const listEl = bodyEl.querySelector('#palette-list');
      const rpcOutEl = bodyEl.querySelector('#palette-rpc-out');
      let selectedIdx = 0;
      let filtered = [...items];

      function computeFiltered(query) {
        const q = (query || '').trim().toLowerCase();
        const matches = !q
          ? [...items]
          : items.filter((it) => {
              const hay = `${it.category} ${it.label} ${it.keywords}`.toLowerCase();
              return q.split(/\s+/).every((part) => hay.includes(part));
            });

        const parsedRpc = parseRpcInput(query);
        if (parsedRpc) {
          matches.unshift({
            id: '__rpc_exec__',
            category: 'RPC',
            label: `Execute RPC: ${parsedRpc.command}`,
            keywords: '',
            icon: '⚡',
            rpcSpec: parsedRpc,
            keepModal: true,
          });
        }
        return matches;
      }

      function renderList() {
        if (filtered.length === 0) {
          listEl.innerHTML = `<div class="palette-empty">No matching views or actions. Type a dotted RPC command like <code class="mono">system.status</code> to execute it live.</div>`;
          return;
        }
        if (selectedIdx >= filtered.length) selectedIdx = 0;
        if (selectedIdx < 0) selectedIdx = filtered.length - 1;

        listEl.innerHTML = filtered
          .map(
            (it, idx) => `
            <button
              type="button"
              class="palette-item${idx === selectedIdx ? ' active' : ''}"
              data-idx="${idx}"
              role="option"
              aria-selected="${idx === selectedIdx ? 'true' : 'false'}"
            >
              <span class="palette-item-left">
                <span class="palette-item-icon">${esc(it.icon)}</span>
                <span class="palette-item-label">${esc(it.label)}</span>
              </span>
              <span class="badge badge-${it.category === 'RPC' ? 'info' : it.category === 'Action' ? 'ok' : 'neutral'}">${esc(it.category)}</span>
            </button>
          `
          )
          .join('');

        const activeBtn = listEl.querySelector('.palette-item.active');
        if (activeBtn && typeof activeBtn.scrollIntoView === 'function') {
          activeBtn.scrollIntoView({ block: 'nearest' });
        }
      }

      async function executeItem(item) {
        if (!item) return;
        if (item.id === '__rpc_exec__' && item.rpcSpec) {
          const { command, args, parseError } = item.rpcSpec;
          rpcOutEl.classList.remove('hidden');
          if (parseError) {
            rpcOutEl.innerHTML = `<div class="run-error-box mono">${esc(parseError)}</div>`;
            return;
          }
          rpcOutEl.innerHTML = `<div class="text-muted mono" style="padding:8px;">Running ${esc(command)}...</div>`;
          try {
            const res = await ctx.rpc(command, args || {});
            const tone = res && res.ok ? 'ok' : 'err';
            rpcOutEl.innerHTML = `
              <div class="palette-rpc-head">
                <span class="mono">${esc(command)}</span>
                <span class="badge badge-${tone}">${res && res.ok ? 'OK' : 'ERROR'}</span>
              </div>
              <pre class="palette-rpc-pre mono">${esc(JSON.stringify(res, null, 2))}</pre>
            `;
          } catch (err) {
            rpcOutEl.innerHTML = `<div class="run-error-box mono">${esc(err?.message || String(err))}</div>`;
          }
          return;
        }

        if (!item.keepModal) {
          closeModal();
        }
        try {
          await item.run();
        } catch (err) {
          showToast(err?.message || String(err), 'err');
        }
      }

      input.addEventListener('input', () => {
        filtered = computeFiltered(input.value);
        selectedIdx = 0;
        renderList();
      });

      input.addEventListener('keydown', (e) => {
        if (e.key === 'ArrowDown') {
          e.preventDefault();
          if (filtered.length > 0) {
            selectedIdx = (selectedIdx + 1) % filtered.length;
            renderList();
          }
        } else if (e.key === 'ArrowUp') {
          e.preventDefault();
          if (filtered.length > 0) {
            selectedIdx = (selectedIdx - 1 + filtered.length) % filtered.length;
            renderList();
          }
        } else if (e.key === 'Enter') {
          e.preventDefault();
          executeItem(filtered[selectedIdx]);
        }
      });

      listEl.addEventListener('click', (e) => {
        const btn = e.target.closest('.palette-item');
        if (!btn) return;
        const idx = Number(btn.getAttribute('data-idx'));
        executeItem(filtered[idx]);
      });

      renderList();
      setTimeout(() => input.focus(), 20);
    },
  });
}

function formatLocalRuntimeName(runtime) {
  const r = String(runtime || '').toLowerCase();
  if (r === 'ollama') return 'Ollama';
  if (r === 'lmstudio' || r === 'lm_studio') return 'LM Studio';
  if (!r) return 'Local LLM';
  return r.charAt(0).toUpperCase() + r.slice(1);
}

function formatEndpointHostPort(baseUrl) {
  try {
    const u = new URL(baseUrl);
    return u.host || String(baseUrl || '');
  } catch {
    return String(baseUrl || '');
  }
}

/**
 * Opens the First-Run Onboarding Wizard modal:
 *   Step 1: Provider & API Key / Local LLM Detection (provider.add + model.sync + route.set)
 *   Step 2: Default Box (box.create)
 *   Step 3: Optional Obsidian Vault / MCP (brain.obsidian.connect)
 */
export function openOnboardingWizard(ctx, onComplete = null) {
  let step = 1;
  let selectedProvider = PROVIDER_OPTIONS[0].id;
  let localScanning = false;
  let localScanAttempted = false;
  let localScanError = null;
  let localEndpoints = [];
  let selectedLocalBaseUrl = null;
  let detectedModels = [];
  const step1Draft = {
    customId: 'custom',
    customUrl: '',
    apiKey: '',
    modelName: '',
    localOnly: false,
  };
  const wizardSummary = {
    providerAdded: null,
    modelsSynced: null,
    boxCreated: null,
    obsidianConnected: null,
  };

  function renderStep(bodyEl) {
    const stepBadges = [
      { n: 1, label: '1. Provider' },
      { n: 2, label: '2. Default Box' },
      { n: 3, label: '3. Obsidian (Optional)' },
    ]
      .map(
        (s) =>
          `<div class="wizard-step-pill${step === s.n ? ' active' : step > s.n ? ' done' : ''}">${esc(s.label)}</div>`
      )
      .join('');

    if (step === 1) {
      const activePreset = PROVIDER_OPTIONS.find((p) => p.id === selectedProvider) || PROVIDER_OPTIONS[0];
      const isCustom = activePreset.id === 'custom';
      const reachableWithModels = localEndpoints.filter(
        (ep) => ep && ep.reachable && Array.isArray(ep.models) && ep.models.length > 0
      );

      let localResultsHtml = '';
      if (localScanError) {
        localResultsHtml = `<div class="text-dim" style="font-size:11px;color:var(--warn);">${esc(localScanError)}</div>`;
      } else if (localScanAttempted) {
        if (reachableWithModels.length > 0) {
          localResultsHtml = `
            <div class="wizard-provider-grid" id="wiz-local-cards">
              ${reachableWithModels
                .map((ep, idx) => {
                  const runtimeLabel = formatLocalRuntimeName(ep.runtime);
                  const hostPort = formatEndpointHostPort(ep.base_url);
                  const modelCount = ep.models.length;
                  const title = `${runtimeLabel} (${hostPort}) · ${modelCount} model${modelCount === 1 ? '' : 's'}`;
                  const preview =
                    ep.models.slice(0, 3).join(', ') +
                    (modelCount > 3 ? ` +${modelCount - 3} more` : '');
                  const isChosen = isCustom && selectedLocalBaseUrl === ep.base_url;
                  return `
                    <button
                      type="button"
                      class="wizard-provider-card wiz-local-card${isChosen ? ' selected' : ''}"
                      data-local-idx="${idx}"
                    >
                      <div class="wizard-provider-name">${esc(title)}</div>
                      <div class="wizard-provider-hint mono">${esc(preview)}</div>
                    </button>
                  `;
                })
                .join('')}
            </div>
          `;
        } else {
          localResultsHtml = `<div id="wiz-local-empty-hint" class="text-dim" style="font-size:11px;">No local Ollama (11434) or LM Studio (1234) detected.</div>`;
        }
      }

      const modelQuickChipsHtml =
        detectedModels.length > 1
          ? `
            <div class="chip-grid" style="margin-top:4px;">
              ${detectedModels
                .slice(0, 8)
                .map(
                  (m) =>
                    `<button type="button" class="skill-chip mono wiz-model-chip" data-model-name="${esc(m)}">${esc(m)}</button>`
                )
                .join('')}
            </div>
          `
          : '';

      bodyEl.innerHTML = `
        <div class="wizard-container">
          <div class="wizard-steps">${stepBadges}</div>
          <p class="wizard-intro">Choose an LLM provider and enter your API key, or scan for local Ollama / LM Studio models with zero cloud keys.</p>
          <div class="wiz-local-detect-box" style="display:flex;flex-direction:column;gap:8px;padding:10px 12px;border:1px solid var(--border);border-radius:6px;background:var(--bg-canvas);">
            <div style="display:flex;align-items:center;justify-content:space-between;gap:8px;flex-wrap:wrap;">
              <span style="font-size:11px;color:var(--ink-muted);">Local LLM Runtime (zero cloud keys)</span>
              <button
                type="button"
                id="wiz-scan-local-btn"
                class="btn btn-sm"
                ${localScanning ? 'disabled' : ''}
              >${localScanning ? 'Scanning...' : '🔍 Scan Local Ollama / LM Studio'}</button>
            </div>
            <div id="wiz-local-results">${localResultsHtml}</div>
          </div>
          <div class="wizard-provider-grid" role="radiogroup" aria-label="Choose provider">
            ${PROVIDER_OPTIONS.map(
              (p) => `
              <button
                type="button"
                class="wizard-provider-card wiz-preset-card${p.id === selectedProvider ? ' selected' : ''}"
                data-provider="${esc(p.id)}"
              >
                <div class="wizard-provider-name">${esc(p.name)}</div>
                <div class="wizard-provider-hint">${esc(p.hint)}</div>
              </button>
            `
            ).join('')}
          </div>
          <form id="wiz-step1-form" class="wizard-form">
            ${
              isCustom
                ? `
              <div class="form-field">
                <label for="wiz-custom-id">Provider ID</label>
                <input id="wiz-custom-id" class="input mono" value="${esc(step1Draft.customId || 'custom')}" required />
              </div>
              <div class="form-field">
                <label for="wiz-custom-url">Base URL (OpenAI-compatible)</label>
                <input id="wiz-custom-url" class="input mono" value="${esc(step1Draft.customUrl)}" placeholder="http://127.0.0.1:11434/v1" required />
              </div>
            `
                : ''
            }
            <div class="form-field">
              <label for="wiz-model">Default Model (optional)</label>
              <input
                id="wiz-model"
                class="input mono"
                list="wiz-local-models-datalist"
                value="${esc(step1Draft.modelName)}"
                placeholder="${isCustom ? 'e.g. llama3 or qwen2.5:7b' : 'Leave blank to use provider default'}"
              />
              <datalist id="wiz-local-models-datalist">
                ${detectedModels.map((m) => `<option value="${esc(m)}"></option>`).join('')}
              </datalist>
              ${modelQuickChipsHtml}
            </div>
            <div class="form-field">
              <label for="wiz-api-key">${esc(activePreset.name)} API Key${isCustom ? ' (optional for local)' : ''}</label>
              <input
                id="wiz-api-key"
                type="password"
                class="input mono"
                value="${esc(step1Draft.apiKey)}"
                placeholder="${esc(activePreset.placeholder)}"
                autocomplete="off"
                ${isCustom ? '' : 'required'}
              />
            </div>
            <label class="inline-check">
              <input type="checkbox" id="wiz-local-only" ${step1Draft.localOnly ? 'checked' : ''} />
              <span>Local-only mode (enforce local models; block cloud fallback)</span>
            </label>
            <div id="wiz-step1-err" class="run-error-box hidden"></div>
            <div class="wizard-actions">
              <button type="button" id="wiz-skip-1" class="btn btn-ghost">Skip for now</button>
              <button type="submit" id="wiz-submit-1" class="btn btn-primary">Save Provider &amp; Sync Models →</button>
            </div>
          </form>
        </div>
      `;

      bodyEl.querySelector('#wiz-custom-id')?.addEventListener('input', (e) => {
        step1Draft.customId = e.target.value;
      });
      bodyEl.querySelector('#wiz-custom-url')?.addEventListener('input', (e) => {
        step1Draft.customUrl = e.target.value;
      });
      bodyEl.querySelector('#wiz-model')?.addEventListener('input', (e) => {
        step1Draft.modelName = e.target.value;
      });
      bodyEl.querySelector('#wiz-api-key')?.addEventListener('input', (e) => {
        step1Draft.apiKey = e.target.value;
      });
      bodyEl.querySelector('#wiz-local-only')?.addEventListener('change', (e) => {
        step1Draft.localOnly = Boolean(e.target.checked);
      });

      bodyEl.querySelector('#wiz-scan-local-btn')?.addEventListener('click', async () => {
        if (localScanning) return;
        localScanning = true;
        localScanError = null;
        renderStep(bodyEl);
        try {
          if (!ctx || typeof ctx.apiGet !== 'function') {
            throw new Error('API client unavailable');
          }
          const res = await ctx.apiGet('/v1/providers/local-detect');
          localEndpoints = Array.isArray(res?.endpoints) ? res.endpoints : [];
          localScanAttempted = true;
        } catch (err) {
          localScanAttempted = true;
          localEndpoints = [];
          localScanError = err?.message || 'Local LLM scan failed';
        } finally {
          localScanning = false;
          renderStep(bodyEl);
        }
      });

      bodyEl.querySelectorAll('.wiz-local-card').forEach((btn) => {
        btn.addEventListener('click', () => {
          const idx = Number(btn.getAttribute('data-local-idx'));
          const ep = reachableWithModels[idx];
          if (!ep) return;
          selectedProvider = 'custom';
          selectedLocalBaseUrl = ep.base_url || '';
          detectedModels = Array.isArray(ep.models) ? [...ep.models] : [];
          step1Draft.customId = 'custom';
          step1Draft.customUrl = ep.base_url || '';
          step1Draft.modelName = detectedModels[0] || '';
          step1Draft.localOnly = true;
          step1Draft.apiKey = '';
          renderStep(bodyEl);
        });
      });

      bodyEl.querySelectorAll('.wiz-model-chip').forEach((chip) => {
        chip.addEventListener('click', () => {
          const modelName = chip.getAttribute('data-model-name') || '';
          step1Draft.modelName = modelName;
          const modelInput = bodyEl.querySelector('#wiz-model');
          if (modelInput) modelInput.value = modelName;
        });
      });

      bodyEl.querySelectorAll('.wiz-preset-card').forEach((btn) => {
        btn.addEventListener('click', () => {
          const nextId = btn.getAttribute('data-provider') || 'anthropic';
          selectedProvider = nextId;
          if (nextId !== 'custom') {
            selectedLocalBaseUrl = null;
            detectedModels = [];
            step1Draft.localOnly = false;
          }
          renderStep(bodyEl);
        });
      });

      bodyEl.querySelector('#wiz-skip-1')?.addEventListener('click', () => {
        step = 2;
        renderStep(bodyEl);
      });

      bodyEl.querySelector('#wiz-step1-form')?.addEventListener('submit', async (e) => {
        e.preventDefault();
        const errEl = bodyEl.querySelector('#wiz-step1-err');
        const submitBtn = bodyEl.querySelector('#wiz-submit-1');
        errEl.classList.add('hidden');
        submitBtn.disabled = true;
        submitBtn.textContent = 'Saving & syncing...';

        try {
          const apiKey = (bodyEl.querySelector('#wiz-api-key')?.value || '').trim();
          const modelName = (bodyEl.querySelector('#wiz-model')?.value || '').trim();
          const localOnly = Boolean(bodyEl.querySelector('#wiz-local-only')?.checked);
          const customId = (bodyEl.querySelector('#wiz-custom-id')?.value || 'custom').trim() || 'custom';
          const customUrl = (bodyEl.querySelector('#wiz-custom-url')?.value || '').trim();

          const args = isCustom
            ? {
                provider_id: customId,
                preset: 'custom',
                kind: 'openai_compat',
                base_url: customUrl,
                api_key: apiKey || undefined,
                name: localOnly ? 'Local OpenAI-Compatible' : 'Custom Provider',
                enabled: true,
                meta: localOnly ? { preset: 'custom', local: true } : { preset: 'custom' },
              }
            : {
                provider_id: activePreset.id,
                preset: activePreset.id,
                kind: activePreset.kind,
                base_url: activePreset.baseUrl,
                api_key: apiKey,
                name: activePreset.name,
                enabled: true,
              };

          const addRes = await ctx.rpc('provider.add', args);
          if (!addRes || !addRes.ok) {
            throw new Error(addRes?.error?.message || 'Failed to add provider');
          }
          wizardSummary.providerAdded = args.provider_id;

          try {
            const syncRes = await ctx.rpc('model.sync', { provider_id: args.provider_id });
            if (syncRes && syncRes.ok) {
              wizardSummary.modelsSynced = syncRes.data?.synced ?? syncRes.data?.count ?? 'ok';
            }
          } catch {
            // Sync failure is non-fatal during onboarding
          }

          if (modelName || localOnly) {
            try {
              const routeArgs = { agent_id: ctx.state?.agentId || 'root' };
              if (modelName) {
                routeArgs.default_model = modelName.includes(':')
                  ? modelName
                  : `${args.provider_id}:${modelName}`;
              }
              if (localOnly) {
                routeArgs.local_only = true;
              }
              await ctx.rpc('route.set', routeArgs);
            } catch {
              // Routing configuration failure is non-fatal during onboarding
            }
          }

          showToast(`Provider '${args.provider_id}' configured`, 'ok');
          step = 2;
          renderStep(bodyEl);
        } catch (err) {
          errEl.textContent = err?.message || String(err);
          errEl.classList.remove('hidden');
          submitBtn.disabled = false;
          submitBtn.textContent = 'Save Provider & Sync Models →';
        }
      });
      return;
    }

    if (step === 2) {
      bodyEl.innerHTML = `
        <div class="wizard-container">
          <div class="wizard-steps">${stepBadges}</div>
          <p class="wizard-intro">Create a default AIOS Box sandbox where agents can safely run shell commands, install apps, and work on files.</p>
          <form id="wiz-step2-form" class="wizard-form">
            <div class="form-field">
              <label for="wiz-box-name">Box Name</label>
              <input id="wiz-box-name" class="input mono" value="default" required />
            </div>
            <div class="form-field">
              <label for="wiz-box-net">Network Mode</label>
              <select id="wiz-box-net" class="select mono">
                <option value="logged" selected>logged (outbound allowed + logged)</option>
                <option value="open">open (unrestricted outbound)</option>
                <option value="allowlist">allowlist (explicit domains only)</option>
                <option value="offline">offline (no network egress)</option>
              </select>
            </div>
            <label class="inline-check">
              <input type="checkbox" id="wiz-box-lan" />
              <span>Allow LAN / private IP access (off by default for security)</span>
            </label>
            <div id="wiz-step2-err" class="run-error-box hidden"></div>
            <div class="wizard-actions">
              <button type="button" id="wiz-back-2" class="btn btn-ghost">← Back</button>
              <div style="display:flex;gap:8px;">
                <button type="button" id="wiz-skip-2" class="btn btn-ghost">Skip</button>
                <button type="submit" id="wiz-submit-2" class="btn btn-primary">Create Default Box →</button>
              </div>
            </div>
          </form>
        </div>
      `;

      bodyEl.querySelector('#wiz-back-2')?.addEventListener('click', () => {
        step = 1;
        renderStep(bodyEl);
      });
      bodyEl.querySelector('#wiz-skip-2')?.addEventListener('click', () => {
        step = 3;
        renderStep(bodyEl);
      });

      bodyEl.querySelector('#wiz-step2-form')?.addEventListener('submit', async (e) => {
        e.preventDefault();
        const errEl = bodyEl.querySelector('#wiz-step2-err');
        const submitBtn = bodyEl.querySelector('#wiz-submit-2');
        errEl.classList.add('hidden');
        submitBtn.disabled = true;
        submitBtn.textContent = 'Creating box...';

        try {
          const name = (bodyEl.querySelector('#wiz-box-name')?.value || 'default').trim();
          const networkMode = bodyEl.querySelector('#wiz-box-net')?.value || 'logged';
          const allowLan = Boolean(bodyEl.querySelector('#wiz-box-lan')?.checked);
          const res = await ctx.rpc('box.create', {
            name,
            network_mode: networkMode,
            allow_lan: allowLan,
            start: true,
          });
          if (!res || !res.ok) {
            throw new Error(res?.error?.message || 'Failed to create box');
          }
          wizardSummary.boxCreated = res.data?.box_id || name;
          showToast(`Box '${wizardSummary.boxCreated}' created`, 'ok');
          step = 3;
          renderStep(bodyEl);
        } catch (err) {
          errEl.textContent = err?.message || String(err);
          errEl.classList.remove('hidden');
          submitBtn.disabled = false;
          submitBtn.textContent = 'Create Default Box →';
        }
      });
      return;
    }

    // Step 3: Optional Obsidian Vault / MCP
    bodyEl.innerHTML = `
      <div class="wizard-container">
        <div class="wizard-steps">${stepBadges}</div>
        <p class="wizard-intro">Optionally connect an Obsidian Vault or Obsidian MCP server so your AIOS Brain stays synced with your notes.</p>
        <form id="wiz-step3-form" class="wizard-form">
          <div class="form-field">
            <label for="wiz-obs-mode">Connection Mode</label>
            <select id="wiz-obs-mode" class="select mono">
              <option value="mirror">mirror (Sync with AIOS Brain)</option>
              <option value="primary">primary (Obsidian Vault Primary)</option>
            </select>
          </div>
          <div class="form-field">
            <label for="wiz-obs-path">Vault Path</label>
            <input id="wiz-obs-path" class="input mono" placeholder="/path/to/your/ObsidianVault" />
          </div>
          <div class="form-field">
            <label for="wiz-obs-url">MCP Server URL (optional)</label>
            <input id="wiz-obs-url" class="input mono" placeholder="http://127.0.0.1:27123" />
          </div>
          <div id="wiz-step3-err" class="run-error-box hidden"></div>
          <div class="wizard-actions">
            <button type="button" id="wiz-back-3" class="btn btn-ghost">← Back</button>
            <div style="display:flex;gap:8px;">
              <button type="button" id="wiz-finish-skip" class="btn">Finish without Obsidian</button>
              <button type="submit" id="wiz-submit-3" class="btn btn-primary">Connect &amp; Finish</button>
            </div>
          </div>
        </form>
      </div>
    `;

    async function finishWizard() {
      closeModal();
      try {
        await ctx.refreshBootstrap();
      } catch {
        // Ignore refresh errors
      }
      if (typeof onComplete === 'function') {
        onComplete(wizardSummary);
      }
    }

    bodyEl.querySelector('#wiz-back-3')?.addEventListener('click', () => {
      step = 2;
      renderStep(bodyEl);
    });
    bodyEl.querySelector('#wiz-finish-skip')?.addEventListener('click', () => {
      showToast('Setup complete!', 'ok');
      finishWizard();
    });

    bodyEl.querySelector('#wiz-step3-form')?.addEventListener('submit', async (e) => {
      e.preventDefault();
      const errEl = bodyEl.querySelector('#wiz-step3-err');
      const submitBtn = bodyEl.querySelector('#wiz-submit-3');
      errEl.classList.add('hidden');
      submitBtn.disabled = true;
      submitBtn.textContent = 'Connecting...';

      try {
        const rawMode = bodyEl.querySelector('#wiz-obs-mode')?.value || 'mirror';
        const mode = rawMode === 'primary' ? 'primary' : 'mirror';
        const vaultPath = (bodyEl.querySelector('#wiz-obs-path')?.value || '').trim();
        const mcpUrl = (bodyEl.querySelector('#wiz-obs-url')?.value || '').trim();
        const args = { mode };
        if (vaultPath) args.vault_path = vaultPath;
        if (mcpUrl) args.mcp_url = mcpUrl;

        const res = await ctx.rpc('brain.obsidian.connect', args);
        if (!res || !res.ok) {
          throw new Error(res?.error?.message || 'Failed to connect Obsidian');
        }
        wizardSummary.obsidianConnected = true;
        showToast('Obsidian connected!', 'ok');
        await finishWizard();
      } catch (err) {
        errEl.textContent = err?.message || String(err);
        errEl.classList.remove('hidden');
        submitBtn.disabled = false;
        submitBtn.textContent = 'Connect & Finish';
      }
    });
  }

  openModal({
    title: 'AIOS First-Run Setup Wizard',
    bodyHtml: '<div id="wizard-mount"></div>',
    onMount(bodyEl) {
      renderStep(bodyEl);
    },
  });
}

/**
 * Registers global Ctrl+K / Cmd+K shortcut for Command Palette.
 */
export function initPaletteShortcuts(ctx) {
  document.addEventListener('keydown', (e) => {
    if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') {
      e.preventDefault();
      if (!ctx.state.principal) return;
      openCommandPalette(ctx);
    }
  });
}
