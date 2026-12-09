/**
 * AIOS v5.0 — System Settings & Runtime Configuration (#settings)
 * Backed by real daemon endpoints:
 *   - GET /v1/settings
 *   - POST /v1/settings/librarian
 *   - RPC profile.set, brain.obsidian.sync, system.doctor
 */

import { esc, fmtUptime } from '../lib/format.js';
import { badge, showToast } from '../lib/components.js';
import { getTheme, applyTheme } from '../lib/palette.js';

const DEFAULT_TIER_KEY = 'aios.ui.defaultTier';

function getSavedTier(fallback = 'auto') {
  try {
    return localStorage.getItem(DEFAULT_TIER_KEY) || fallback;
  } catch {
    return fallback;
  }
}

function saveDefaultTier(tier) {
  try {
    const val = String(tier || '').startsWith('tier:') ? tier : `tier:${tier}`;
    localStorage.setItem(DEFAULT_TIER_KEY, val);
  } catch {
    // ignore
  }
}

export async function renderView(container, ctx) {
  let destroyed = false;

  const viewState = {
    settings: null,
    loading: true,
    error: null,
    busyLibrarian: false,
    busyObsidian: false,
    busyProfile: false,
    defaultTier: getSavedTier('auto'),
  };

  async function loadSettings() {
    viewState.loading = true;
    viewState.error = null;
    try {
      viewState.settings = await ctx.apiGet('/v1/settings');
    } catch (err) {
      viewState.error = err?.message || String(err);
    } finally {
      viewState.loading = false;
    }
  }

  function render() {
    if (destroyed) return;
    const s = viewState.settings || {};
    const daemon = s.daemon || {};
    const brain = s.brain || {};
    const obs = brain.obsidian || {};
    const lib = s.librarian || {};
    const providers = s.providers || {};
    const security = s.security || {};
    const currentTheme = getTheme();

    const profilesList = Array.isArray(security.profiles) && security.profiles.length > 0
      ? security.profiles
      : [
          { name: 'observer', summary: 'Read-only observation; denies mutations, exec, and external sends' },
          { name: 'operator', summary: 'Standard safe operations; prompts/approvals on gated tools' },
          { name: 'autonomous', summary: 'Full routine execution with policy & budget guardrails' },
          { name: 'root', summary: 'Unrestricted host & administrative capabilities' },
        ];
    const activeProfile = security.active_profile || 'autonomous';

    const providerItems = Array.isArray(providers.items) ? providers.items : [];

    function profileBadgeTone(profile) {
      const p = String(profile || '').toLowerCase();
      if (p === 'observer') return 'info';
      if (p === 'operator') return 'ok';
      if (p === 'autonomous') return 'info';
      if (p === 'root') return 'warn';
      return 'neutral';
    }

    container.innerHTML = `
      <div id="settings-view" class="settings-shell">
        <div class="view-header">
          <div>
            <h1 class="view-title">Settings &amp; Runtime Configuration</h1>
            <p class="view-subtitle">Configure UI appearance, daemon runtime, Brain &amp; Obsidian sync, Librarian scheduler, provider defaults, and security profiles.</p>
          </div>
          <div style="display:flex;gap:8px;align-items:center;">
            <span class="badge badge-info mono">v${esc(s.version || '5.0.0')}</span>
            <button type="button" id="settings-refresh-btn" class="btn btn-sm">↻ Refresh</button>
          </div>
        </div>

        ${
          viewState.error
            ? `<div class="panel"><div class="panel-body" style="color:var(--err);">Failed to load settings: ${esc(viewState.error)}</div></div>`
            : ''
        }

        <div class="settings-grid">
          <!-- 1. Appearance & Theme -->
          <section class="panel" aria-labelledby="settings-theme-heading">
            <div class="panel-header">
              <h2 id="settings-theme-heading" class="panel-title">Appearance &amp; Theme</h2>
              ${badge(currentTheme.toUpperCase(), 'info')}
            </div>
            <div class="panel-body" style="display:flex;flex-direction:column;gap:12px;">
              <p class="text-muted" style="font-size:12px;">
                Switch between Dark and Light themes. Preference is persisted locally and applied immediately across all views.
              </p>
              <div class="segmented-control" role="group" aria-label="Theme selection">
                <button type="button" id="settings-theme-dark" class="btn btn-sm ${currentTheme === 'dark' ? 'btn-primary' : 'btn-ghost'}" aria-pressed="${currentTheme === 'dark'}">
                  🌙 Dark Theme
                </button>
                <button type="button" id="settings-theme-light" class="btn btn-sm ${currentTheme === 'light' ? 'btn-primary' : 'btn-ghost'}" aria-pressed="${currentTheme === 'light'}">
                  ☀️ Light Theme
                </button>
              </div>
            </div>
          </section>

          <!-- 2. Daemon Status & Version -->
          <section class="panel" aria-labelledby="settings-daemon-heading">
            <div class="panel-header">
              <h2 id="settings-daemon-heading" class="panel-title">Daemon Status &amp; Version</h2>
              ${badge(daemon.pid ? 'ONLINE' : 'UNKNOWN', daemon.pid ? 'ok' : 'warn')}
            </div>
            <div class="panel-body">
              <dl class="settings-kv-list mono">
                <div class="settings-kv-row">
                  <dt>Version</dt>
                  <dd>v${esc(s.version || '5.0.0')}</dd>
                </div>
                <div class="settings-kv-row">
                  <dt>Daemon PID</dt>
                  <dd>${esc(daemon.pid ?? '—')}</dd>
                </div>
                <div class="settings-kv-row">
                  <dt>Uptime</dt>
                  <dd>${esc(fmtUptime(daemon.uptime_s || 0))}</dd>
                </div>
                <div class="settings-kv-row">
                  <dt>AIOS Home</dt>
                  <dd class="truncate" title="${esc(daemon.home_dir || '')}">${esc(daemon.home_dir || '—')}</dd>
                </div>
                <div class="settings-kv-row">
                  <dt>Browser Engine</dt>
                  <dd>${badge(daemon.browser_enabled ? 'ENABLED' : 'DISABLED', daemon.browser_enabled ? 'ok' : 'neutral')}</dd>
                </div>
                <div class="settings-kv-row">
                  <dt>Wallet Vault</dt>
                  <dd>${badge(daemon.wallet_unlocked ? 'UNLOCKED' : 'LOCKED', daemon.wallet_unlocked ? 'ok' : 'warn')}</dd>
                </div>
              </dl>
            </div>
          </section>

          <!-- 3. Brain Config & Obsidian Status -->
          <section class="panel" aria-labelledby="settings-brain-heading">
            <div class="panel-header">
              <h2 id="settings-brain-heading" class="panel-title">Brain &amp; Obsidian Bridge</h2>
              ${badge(brain.available ? 'READY' : 'OFFLINE', brain.available ? 'ok' : 'warn')}
            </div>
            <div class="panel-body" style="display:flex;flex-direction:column;gap:12px;">
              <dl class="settings-kv-list mono">
                <div class="settings-kv-row">
                  <dt>Indexed Notes</dt>
                  <dd>${esc(brain.notes_count ?? 0)}</dd>
                </div>
                <div class="settings-kv-row">
                  <dt>Vault Directory</dt>
                  <dd class="truncate" title="${esc(brain.vault_dir || '')}">${esc(brain.vault_dir || 'default')}</dd>
                </div>
                <div class="settings-kv-row">
                  <dt>Obsidian Bridge</dt>
                  <dd>${badge(obs.connected ? 'CONNECTED' : obs.configured ? 'CONFIGURED' : 'NOT CONFIGURED', obs.connected ? 'ok' : obs.configured ? 'info' : 'neutral')}</dd>
                </div>
                ${
                  obs.vault_path || obs.base_url
                    ? `<div class="settings-kv-row"><dt>Obsidian Target</dt><dd class="truncate">${esc(obs.vault_path || obs.base_url)}</dd></div>`
                    : ''
                }
              </dl>
              <div style="display:flex;gap:8px;flex-wrap:wrap;">
                <button type="button" id="settings-obsidian-sync" class="btn btn-sm" ${viewState.busyObsidian ? 'disabled' : ''}>
                  ${viewState.busyObsidian ? 'Syncing...' : 'Sync Obsidian Now'}
                </button>
                <button type="button" id="settings-open-brain" class="btn btn-ghost btn-sm">Open Brain View →</button>
              </div>
            </div>
          </section>

          <!-- 4. Librarian Scheduler -->
          <section class="panel" aria-labelledby="settings-librarian-heading">
            <div class="panel-header">
              <h2 id="settings-librarian-heading" class="panel-title">Brain Librarian Scheduler</h2>
              ${badge(lib.enabled ? 'SCHEDULED' : lib.available ? 'PAUSED' : 'UNAVAILABLE', lib.enabled ? 'ok' : 'warn')}
            </div>
            <div class="panel-body" style="display:flex;flex-direction:column;gap:12px;">
              <dl class="settings-kv-list mono">
                <div class="settings-kv-row">
                  <dt>Interval</dt>
                  <dd>${esc(lib.interval_s ?? 0)}s</dd>
                </div>
                <div class="settings-kv-row">
                  <dt>Completed Passes</dt>
                  <dd>${esc(lib.runs ?? 0)}</dd>
                </div>
                <div class="settings-kv-row">
                  <dt>Last Processed</dt>
                  <dd>${esc(lib.last_summary?.processed_events ?? 0)} events / ${esc(lib.last_summary?.notes_created ?? 0)} notes</dd>
                </div>
              </dl>
              <form id="settings-librarian-form" style="display:flex;gap:8px;align-items:flex-end;flex-wrap:wrap;">
                <div style="display:flex;flex-direction:column;gap:4px;flex:1;min-width:140px;">
                  <label for="settings-librarian-interval" class="text-muted" style="font-size:11px;">Interval (seconds, 0 = pause)</label>
                  <input
                    id="settings-librarian-interval"
                    type="number"
                    min="0"
                    max="86400"
                    step="5"
                    class="input input-sm mono"
                    value="${esc(lib.interval_s ?? 60)}"
                  />
                </div>
                <button type="submit" class="btn btn-primary btn-sm" ${viewState.busyLibrarian ? 'disabled' : ''}>Save Interval</button>
                <button type="button" id="settings-librarian-run" class="btn btn-sm" ${viewState.busyLibrarian ? 'disabled' : ''}>
                  ${viewState.busyLibrarian ? 'Running...' : 'Run Pass Now'}
                </button>
              </form>
            </div>
          </section>

          <!-- 5. Provider Defaults -->
          <section class="panel" aria-labelledby="settings-providers-heading">
            <div class="panel-header">
              <h2 id="settings-providers-heading" class="panel-title">Provider Defaults</h2>
              ${badge(`${providers.count ?? providerItems.length} CONFIGURED`, providerItems.length > 0 ? 'ok' : 'neutral')}
            </div>
            <div class="panel-body" style="display:flex;flex-direction:column;gap:12px;">
              <div style="display:flex;flex-direction:column;gap:4px;">
                <label for="settings-default-tier" class="text-muted" style="font-size:11px;">Default Routing Tier</label>
                <select id="settings-default-tier" class="select select-sm mono">
                  <option value="auto"${viewState.defaultTier === 'auto' || viewState.defaultTier === 'tier:auto' ? ' selected' : ''}>auto (dynamic default routing)</option>
                  <option value="planner"${viewState.defaultTier === 'planner' || viewState.defaultTier === 'tier:planner' ? ' selected' : ''}>planner (complex reasoning)</option>
                  <option value="coder"${viewState.defaultTier === 'coder' || viewState.defaultTier === 'tier:coder' ? ' selected' : ''}>coder (code generation & debugging)</option>
                  <option value="fast"${viewState.defaultTier === 'fast' || viewState.defaultTier === 'tier:fast' ? ' selected' : ''}>fast (low-latency completion)</option>
                  <option value="vision"${viewState.defaultTier === 'vision' || viewState.defaultTier === 'tier:vision' ? ' selected' : ''}>vision (multimodal analysis)</option>
                </select>
              </div>
              <div class="text-muted" style="font-size:12px;">
                ${
                  providerItems.length > 0
                    ? `Active providers: ${providerItems.map((p) => `<code class="mono">${esc(p.provider_id || p.id || p.name)}</code>`).join(', ')}`
                    : 'No LLM providers configured yet.'
                }
              </div>
              <div>
                <button type="button" id="settings-open-providers" class="btn btn-sm">Manage Providers &amp; Keys →</button>
              </div>
            </div>
          </section>

          <!-- 6. Security Profile Selector -->
          <section class="panel" aria-labelledby="settings-security-heading">
            <div class="panel-header">
              <h2 id="settings-security-heading" class="panel-title">Security Profile</h2>
              ${badge(activeProfile.toUpperCase(), profileBadgeTone(activeProfile))}
            </div>
            <div class="panel-body" style="display:flex;flex-direction:column;gap:12px;">
              <p class="text-muted" style="font-size:12px;">
                Active access profile for agent <code class="mono">${esc(security.agent_id || ctx.state.agentId || 'root')}</code>.
              </p>
              <form id="settings-profile-form" style="display:flex;gap:8px;align-items:flex-end;flex-wrap:wrap;">
                <div style="display:flex;flex-direction:column;gap:4px;flex:1;min-width:180px;">
                  <label for="settings-profile-select" class="text-muted" style="font-size:11px;">Access Profile</label>
                  <select id="settings-profile-select" class="select select-sm mono">
                    ${profilesList
                      .map((p) => {
                        const name = typeof p === 'string' ? p : p.name || p.profile || 'balanced';
                        const summary = typeof p === 'object' && p.summary ? ` — ${p.summary}` : '';
                        return `<option value="${esc(name)}"${name === activeProfile ? ' selected' : ''}>${esc(name)}${esc(summary.slice(0, 64))}</option>`;
                      })
                      .join('')}
                  </select>
                </div>
                <button type="submit" class="btn btn-primary btn-sm" ${viewState.busyProfile ? 'disabled' : ''}>
                  ${viewState.busyProfile ? 'Applying...' : 'Apply Profile'}
                </button>
              </form>
            </div>
          </section>
        </div>
      </div>
    `;

    // Wire events
    container.querySelector('#settings-refresh-btn')?.addEventListener('click', async () => {
      await loadSettings();
      render();
      showToast('Settings refreshed', 'ok', 2000);
    });

    container.querySelector('#settings-theme-dark')?.addEventListener('click', () => {
      applyTheme('dark');
      render();
      showToast('Switched to dark theme', 'info', 2000);
    });

    container.querySelector('#settings-theme-light')?.addEventListener('click', () => {
      applyTheme('light');
      render();
      showToast('Switched to light theme', 'info', 2000);
    });

    container.querySelector('#settings-obsidian-sync')?.addEventListener('click', async () => {
      viewState.busyObsidian = true;
      render();
      try {
        const res = await ctx.rpc('brain.obsidian.sync', {});
        if (!res || !res.ok) throw new Error(res?.error?.message || 'Obsidian sync failed');
        showToast('Obsidian sync completed', 'ok');
        await loadSettings();
      } catch (err) {
        showToast(err?.message || String(err), 'warn');
      } finally {
        viewState.busyObsidian = false;
        render();
      }
    });

    container.querySelector('#settings-open-brain')?.addEventListener('click', () => ctx.navigate('brain'));
    container.querySelector('#settings-open-providers')?.addEventListener('click', () => ctx.navigate('providers'));

    container.querySelector('#settings-librarian-form')?.addEventListener('submit', async (e) => {
      e.preventDefault();
      const inp = container.querySelector('#settings-librarian-interval');
      const val = Number(inp?.value ?? 60);
      if (Number.isNaN(val) || val < 0) {
        showToast('Enter a valid non-negative interval', 'warn');
        return;
      }
      viewState.busyLibrarian = true;
      render();
      try {
        await ctx.apiPost('/v1/settings/librarian', { interval_s: val, run_now: false });
        showToast(`Librarian interval set to ${val}s`, 'ok');
        await loadSettings();
      } catch (err) {
        showToast(err?.message || String(err), 'err');
      } finally {
        viewState.busyLibrarian = false;
        render();
      }
    });

    container.querySelector('#settings-librarian-run')?.addEventListener('click', async () => {
      viewState.busyLibrarian = true;
      render();
      try {
        await ctx.apiPost('/v1/settings/librarian', { run_now: true });
        showToast('Librarian pass completed', 'ok');
        await loadSettings();
      } catch (err) {
        showToast(err?.message || String(err), 'err');
      } finally {
        viewState.busyLibrarian = false;
        render();
      }
    });

    container.querySelector('#settings-default-tier')?.addEventListener('change', (e) => {
      viewState.defaultTier = e.target.value;
      saveDefaultTier(viewState.defaultTier);
      showToast(`Default routing tier set to ${viewState.defaultTier}`, 'info', 2000);
    });

    container.querySelector('#settings-profile-form')?.addEventListener('submit', async (e) => {
      e.preventDefault();
      const sel = container.querySelector('#settings-profile-select');
      const profile = sel?.value;
      if (!profile) return;
      viewState.busyProfile = true;
      render();
      try {
        const res = await ctx.rpc('profile.set', {
          agent_id: ctx.state.agentId || 'root',
          profile,
        });
        if (!res || !res.ok) throw new Error(res?.error?.message || 'Failed to update security profile');
        showToast(`Security profile set to '${profile}'`, 'ok');
        await loadSettings();
      } catch (err) {
        showToast(err?.message || String(err), 'err');
      } finally {
        viewState.busyProfile = false;
        render();
      }
    });
  }

  await loadSettings();
  render();

  return () => {
    destroyed = true;
  };
}
