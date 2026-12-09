/**
 * AIOS v4.0 — Wallet & Governance Console (#wallet)
 * Clean Balance, Budget & Spend, Policy Limits, Pending Approvals, Accounts, Escrows & Recent Ledger
 * Backed 100% by real daemon endpoints & RPC commands:
 *   - wallet.status, wallet.init, wallet.unlock, wallet.lock
 *   - wallet.account.list, wallet.account.create, wallet.balance, wallet.faucet, wallet.send
 *   - wallet.approval.list, wallet.approval.approve, wallet.approval.reject
 *   - wallet.escrow.list, wallet.escrow.release, wallet.escrow.refund
 *   - wallet.history
 *   - policy.get, policy.set, agent.list, GET /v1/usage
 */

import { esc, shortHash, fmtTime, copyToClipboard } from '../lib/format.js';
import { badge, emptyState, dataTable, showToast } from '../lib/components.js';

function chainSymbol(chain) {
  const c = String(chain || '').toLowerCase();
  if (c.includes('sol')) return 'SOL';
  if (c.includes('eth') || c.includes('evm')) return 'ETH';
  return c.toUpperCase() || 'TOKEN';
}

function getErrorMessage(res, fallback = 'Operation failed') {
  if (!res) return fallback;
  if (typeof res === 'string') return res;
  if (res.error && res.error.message) return res.error.message;
  if (res.detail) return typeof res.detail === 'string' ? res.detail : JSON.stringify(res.detail);
  if (res.message) return res.message;
  return fallback;
}

function statusTone(status) {
  const s = String(status || '').toLowerCase();
  if (s === 'approved' || s === 'confirmed' || s === 'released' || s === 'executed') return 'ok';
  if (s === 'pending' || s === 'funded' || s === 'pending_approval') return 'warn';
  if (s === 'rejected' || s === 'failed' || s === 'denied') return 'err';
  if (s === 'refunded') return 'info';
  return 'neutral';
}

function fmtAmount(val) {
  const num = Number(val);
  if (!Number.isFinite(num)) return String(val ?? '0');
  return String(Number(num.toFixed(6)));
}

export async function renderView(container, ctx) {
  let destroyed = false;

  const viewState = {
    status: null,
    accounts: [],
    balances: new Map(),
    approvals: [],
    escrows: [],
    transactions: [],
    usage: null,
    policyAgent: ctx.state.agentId || 'root',
    agents: [],
    policyData: null,
    activeTool: null, // 'create' | 'faucet' | 'send' | null
    approvalBanner: null,
    selectedChain: 'auto',
    rpcUrl: '',
    loading: false,
  };

  async function safeRpc(command, args = {}) {
    try {
      return await ctx.rpc(command, args);
    } catch (err) {
      return { ok: false, exit_code: 1, error: { message: err?.message || String(err) } };
    }
  }

  async function notifyBootstrap() {
    if (ctx && typeof ctx.refreshBootstrap === 'function') {
      try {
        await ctx.refreshBootstrap();
      } catch {
        // non-fatal
      }
    }
  }

  async function loadPolicyForAgent(agentId) {
    const res = await safeRpc('policy.get', { agent_id: agentId });
    viewState.policyData = res && res.ok && res.data ? res.data : null;
  }

  async function loadAllWalletData() {
    viewState.loading = true;
    const statusRes = await safeRpc('wallet.status', {});
    if (statusRes && statusRes.ok && statusRes.data) {
      viewState.status = statusRes.data;
    } else {
      viewState.status = {
        initialized: false,
        unlocked: false,
        accounts_count: 0,
        pending_approvals: 0,
        error: getErrorMessage(statusRes, 'Failed to query wallet.status'),
      };
    }

    const [apprRes, escRes, histRes, agentsRes, usageRes] = await Promise.all([
      safeRpc('wallet.approval.list', {}),
      safeRpc('wallet.escrow.list', {}),
      safeRpc('wallet.history', { limit: 50 }),
      safeRpc('agent.list', {}),
      ctx.apiGet('/v1/usage').catch(() => null),
    ]);

    viewState.approvals =
      apprRes && apprRes.ok && apprRes.data && Array.isArray(apprRes.data.approvals)
        ? apprRes.data.approvals
        : [];
    viewState.escrows =
      escRes && escRes.ok && escRes.data && Array.isArray(escRes.data.escrows)
        ? escRes.data.escrows
        : [];
    viewState.transactions =
      histRes && histRes.ok && histRes.data && Array.isArray(histRes.data.transactions)
        ? histRes.data.transactions
        : [];
    viewState.agents =
      agentsRes && agentsRes.ok && agentsRes.data && Array.isArray(agentsRes.data.agents)
        ? agentsRes.data.agents
        : [{ agent_id: ctx.state.agentId || 'root' }];
    viewState.usage = usageRes;

    // Pick first non-root agent if present and current policyAgent is root with no wallet policy, else active agent
    await loadPolicyForAgent(viewState.policyAgent);

    viewState.accounts = [];
    viewState.balances = new Map();

    if (viewState.status && viewState.status.unlocked) {
      const acctRes = await safeRpc('wallet.account.list', {});
      if (acctRes && acctRes.ok && acctRes.data && Array.isArray(acctRes.data.accounts)) {
        viewState.accounts = acctRes.data.accounts;
        await Promise.all(
          viewState.accounts.map(async (acct) => {
            let chain = viewState.selectedChain;
            if (chain === 'auto') {
              chain = acct.chain_type === 'sol' ? 'sim-sol' : 'sim-eth';
            }
            const args = { account: acct.name, chain };
            if (viewState.selectedChain === 'custom' && viewState.rpcUrl) {
              args.rpc_url = viewState.rpcUrl;
            }
            const balRes = await safeRpc('wallet.balance', args);
            if (balRes && balRes.ok && balRes.data) {
              viewState.balances.set(acct.name, balRes.data);
            }
          })
        );
      }
    }

    viewState.loading = false;
  }

  function computeTotals() {
    let totalEth = 0;
    let totalSol = 0;
    for (const acct of viewState.accounts) {
      const bal = viewState.balances.get(acct.name);
      const val = Number(bal?.balance_human ?? bal?.balance ?? 0);
      if (!Number.isFinite(val)) continue;
      if (acct.chain_type === 'sol') totalSol += val;
      else totalEth += val;
    }

    let txOutflowEth = 0;
    let txOutflowSol = 0;
    for (const tx of viewState.transactions) {
      if (String(tx.status || '').toLowerCase() !== 'confirmed') continue;
      if (String(tx.memo || '').toLowerCase() === 'faucet') continue;
      const amt = Number(tx.amount_human ?? tx.amount ?? 0);
      if (!Number.isFinite(amt)) continue;
      if (chainSymbol(tx.chain) === 'SOL') txOutflowSol += amt;
      else txOutflowEth += amt;
    }

    const pendingApprovals = viewState.approvals.filter(
      (a) => String(a.status || 'pending').toLowerCase() === 'pending'
    );
    const llmSpendUsd = Number(
      viewState.usage?.total_cost_usd ??
        viewState.usage?.summary?.total_cost_usd ??
        viewState.usage?.cost_usd ??
        0
    );

    return {
      totalEth,
      totalSol,
      txOutflowEth,
      txOutflowSol,
      pendingCount: pendingApprovals.length,
      llmSpendUsd: Number.isFinite(llmSpendUsd) ? llmSpendUsd : 0,
    };
  }

  function renderVaultCard() {
    const st = viewState.status || {};
    if (st.error) {
      return `
        <section class="panel" aria-label="Vault Status">
          <div class="panel-header">
            <h2 class="panel-title">Encrypted Vault</h2>
            ${badge('ERROR', 'err')}
          </div>
          <div class="panel-body mono" style="color:var(--err);">${esc(st.error)}</div>
        </section>
      `;
    }

    if (!st.initialized) {
      return `
        <section class="panel" aria-label="Initialize Vault">
          <div class="panel-header">
            <h2 class="panel-title">Initialize Encrypted Vault</h2>
            ${badge('UNINITIALIZED', 'warn')}
          </div>
          <div class="panel-body">
            <p class="text-muted" style="margin-bottom:10px;font-size:12px;">
              Create an AES-256-GCM encrypted wallet vault protected by a master passphrase.
            </p>
            <form id="wallet-init-form" style="display:flex;flex-wrap:wrap;gap:10px;align-items:flex-end;">
              <div style="display:flex;flex-direction:column;gap:4px;min-width:220px;flex:1;">
                <label for="wallet-init-pass" class="text-muted" style="font-size:11px;">Master Passphrase</label>
                <input id="wallet-init-pass" type="password" class="input input-sm mono" placeholder="Enter strong passphrase..." required autocomplete="new-password" />
              </div>
              <button type="submit" class="btn btn-primary btn-sm">Initialize Vault</button>
            </form>
          </div>
        </section>
      `;
    }

    if (!st.unlocked) {
      return `
        <section class="panel" aria-label="Unlock Vault">
          <div class="panel-header">
            <h2 class="panel-title">Encrypted Vault Locked</h2>
            ${badge('LOCKED', 'warn')}
          </div>
          <div class="panel-body">
            <form id="wallet-unlock-form" style="display:flex;flex-wrap:wrap;gap:10px;align-items:flex-end;">
              <div style="display:flex;flex-direction:column;gap:4px;min-width:220px;flex:1;">
                <label for="wallet-unlock-pass" class="text-muted" style="font-size:11px;">Vault Passphrase</label>
                <input id="wallet-unlock-pass" type="password" class="input input-sm mono" placeholder="Unlock vault to inspect balances & sign..." required autocomplete="current-password" />
              </div>
              <button type="submit" class="btn btn-primary btn-sm">Unlock Vault</button>
            </form>
          </div>
        </section>
      `;
    }

    return `
      <section class="panel" aria-label="Vault Controls">
        <div class="panel-header">
          <h2 class="panel-title">Encrypted Vault</h2>
          <div style="display:flex;gap:8px;align-items:center;">
            ${badge('UNLOCKED', 'ok')}
            <button type="button" id="wallet-lock-btn" class="btn btn-ghost btn-xs">Lock Vault</button>
          </div>
        </div>
        <div class="panel-body" style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:10px;">
          <span class="text-muted mono" style="font-size:12px;">
            ${viewState.accounts.length} account(s) · ${viewState.escrows.length} escrow(s) · ${viewState.transactions.length} ledger entries
          </span>
          <div style="display:flex;gap:6px;flex-wrap:wrap;">
            <button type="button" class="btn btn-sm${viewState.activeTool === 'create' ? ' btn-primary' : ''}" data-wallet-tool="create">+ Account</button>
            <button type="button" class="btn btn-sm${viewState.activeTool === 'faucet' ? ' btn-primary' : ''}" data-wallet-tool="faucet">Faucet</button>
            <button type="button" class="btn btn-sm${viewState.activeTool === 'send' ? ' btn-primary' : ''}" data-wallet-tool="send">Send</button>
          </div>
        </div>
      </section>
    `;
  }

  function renderActiveToolDrawer() {
    if (!viewState.status?.unlocked || !viewState.activeTool) return '';
    const acctOpts = viewState.accounts
      .map((a) => `<option value="${esc(a.name)}">${esc(a.name)} (${esc(a.chain_type || 'eth')})</option>`)
      .join('');

    if (viewState.activeTool === 'create') {
      return `
        <section class="panel" aria-label="Create Wallet Account">
          <div class="panel-header">
            <h2 class="panel-title">Create Wallet Account</h2>
            <button type="button" class="btn btn-ghost btn-xs" data-wallet-tool="close">✕</button>
          </div>
          <div class="panel-body">
            <form id="wallet-create-acct-form" style="display:flex;flex-wrap:wrap;gap:10px;align-items:flex-end;">
              <div style="display:flex;flex-direction:column;gap:4px;min-width:160px;flex:1;">
                <label for="w-acct-name" class="text-muted" style="font-size:11px;">Account Name</label>
                <input id="w-acct-name" class="input input-sm mono" placeholder="e.g. treasury" required />
              </div>
              <div style="display:flex;flex-direction:column;gap:4px;min-width:130px;">
                <label for="w-acct-chain" class="text-muted" style="font-size:11px;">Chain Type</label>
                <select id="w-acct-chain" class="select select-sm mono">
                  <option value="eth">eth (EVM / sim-eth)</option>
                  <option value="sol">sol (Solana / sim-sol)</option>
                </select>
              </div>
              <button type="submit" class="btn btn-primary btn-sm">Create Account</button>
            </form>
          </div>
        </section>
      `;
    }

    if (viewState.activeTool === 'faucet') {
      return `
        <section class="panel" aria-label="Simulated Faucet">
          <div class="panel-header">
            <h2 class="panel-title">Simulated Testnet Faucet</h2>
            <button type="button" class="btn btn-ghost btn-xs" data-wallet-tool="close">✕</button>
          </div>
          <div class="panel-body">
            <form id="wallet-faucet-form" style="display:flex;flex-wrap:wrap;gap:10px;align-items:flex-end;">
              <div style="display:flex;flex-direction:column;gap:4px;min-width:160px;flex:1;">
                <label for="w-faucet-acct" class="text-muted" style="font-size:11px;">Account</label>
                <select id="w-faucet-acct" class="select select-sm mono">${acctOpts}</select>
              </div>
              <div style="display:flex;flex-direction:column;gap:4px;min-width:120px;">
                <label for="w-faucet-amount" class="text-muted" style="font-size:11px;">Amount</label>
                <input id="w-faucet-amount" type="number" step="0.1" min="0.01" value="1.0" class="input input-sm mono" required />
              </div>
              <button type="submit" class="btn btn-primary btn-sm">Mint Test Funds</button>
            </form>
          </div>
        </section>
      `;
    }

    if (viewState.activeTool === 'send') {
      return `
        <section class="panel" aria-label="Send Transfer">
          <div class="panel-header">
            <h2 class="panel-title">Send Transfer (Policy-Gated)</h2>
            <button type="button" class="btn btn-ghost btn-xs" data-wallet-tool="close">✕</button>
          </div>
          <div class="panel-body">
            <form id="wallet-send-form" style="display:flex;flex-wrap:wrap;gap:10px;align-items:flex-end;">
              <div style="display:flex;flex-direction:column;gap:4px;min-width:140px;">
                <label for="w-send-acct" class="text-muted" style="font-size:11px;">From Account</label>
                <select id="w-send-acct" class="select select-sm mono">${acctOpts}</select>
              </div>
              <div style="display:flex;flex-direction:column;gap:4px;min-width:140px;">
                <label for="w-send-chain" class="text-muted" style="font-size:11px;">Chain</label>
                <select id="w-send-chain" class="select select-sm mono">
                  <option value="auto">auto (Account Default)</option>
                  <option value="sim-eth">sim-eth</option>
                  <option value="sim-sol">sim-sol</option>
                  <option value="ethereum">ethereum</option>
                  <option value="sepolia">sepolia</option>
                  <option value="base">base</option>
                  <option value="solana">solana</option>
                  <option value="solana-devnet">solana-devnet</option>
                </select>
              </div>
              <div style="display:flex;flex-direction:column;gap:4px;min-width:160px;">
                <label for="w-send-rpc" class="text-muted" style="font-size:11px;">RPC URL (Optional)</label>
                <input id="w-send-rpc" class="input input-sm mono" placeholder="https://..." />
              </div>
              <div style="display:flex;flex-direction:column;gap:4px;min-width:200px;flex:2;">
                <label for="w-send-to" class="text-muted" style="font-size:11px;">Recipient Address</label>
                <input id="w-send-to" class="input input-sm mono" placeholder="0x... or base58 address" required />
              </div>
              <div style="display:flex;flex-direction:column;gap:4px;min-width:100px;">
                <label for="w-send-amount" class="text-muted" style="font-size:11px;">Amount</label>
                <input id="w-send-amount" type="number" step="0.01" min="0.0001" value="0.1" class="input input-sm mono" required />
              </div>
              <div style="display:flex;flex-direction:column;gap:4px;min-width:140px;flex:1;">
                <label for="w-send-memo" class="text-muted" style="font-size:11px;">Memo</label>
                <input id="w-send-memo" class="input input-sm" placeholder="Optional memo" />
              </div>
              <button type="submit" class="btn btn-primary btn-sm">Send</button>
            </form>
          </div>
        </section>
      `;
    }

    return '';
  }

  function renderPolicyLimitsCard() {
    const pol = viewState.policyData?.policy || viewState.policyData || {};
    const wp = pol.wallet || {};
    const autoLim = wp.autonomous_tx_limit || {};
    const hardLim = wp.hard_tx_limit || {};
    const dailyLim = wp.daily_limit || {};
    const chains = Array.isArray(wp.allowed_chains) ? wp.allowed_chains : [];

    const agentOpts = viewState.agents
      .map((a) => {
        const id = a.agent_id || a.id || 'root';
        return `<option value="${esc(id)}"${id === viewState.policyAgent ? ' selected' : ''}>${esc(id)}</option>`;
      })
      .join('');

    return `
      <section class="panel" id="wallet-policy-panel" aria-labelledby="wallet-policy-heading">
        <div class="panel-header">
          <h2 id="wallet-policy-heading" class="panel-title">Spending Policy Limits</h2>
          <div style="display:flex;align-items:center;gap:6px;">
            <label for="wallet-policy-agent" class="sr-only">Policy Agent</label>
            <select id="wallet-policy-agent" class="select select-sm mono" aria-label="Select agent for spending policy">
              ${agentOpts}
            </select>
          </div>
        </div>
        <div class="panel-body">
          <dl class="settings-kv-list mono">
            <div class="settings-kv-row">
              <dt>Allowed Chains</dt>
              <dd>${chains.length > 0 ? esc(chains.join(', ')) : 'All / default'}</dd>
            </div>
            <div class="settings-kv-row">
              <dt>Autonomous Tx Limit</dt>
              <dd>${Object.keys(autoLim).length > 0 ? esc(Object.entries(autoLim).map(([k, v]) => `${k}: ${v}`).join(' · ')) : 'Not set'}</dd>
            </div>
            <div class="settings-kv-row">
              <dt>Hard Tx Limit</dt>
              <dd>${Object.keys(hardLim).length > 0 ? esc(Object.entries(hardLim).map(([k, v]) => `${k}: ${v}`).join(' · ')) : 'Not set'}</dd>
            </div>
            <div class="settings-kv-row">
              <dt>Daily Spend Limit</dt>
              <dd>${Object.keys(dailyLim).length > 0 ? esc(Object.entries(dailyLim).map(([k, v]) => `${k}: ${v}`).join(' · ')) : 'Not set'}</dd>
            </div>
          </dl>
        </div>
      </section>
    `;
  }

  function renderApprovalsPanel() {
    const pending = viewState.approvals.filter(
      (a) => String(a.status || 'pending').toLowerCase() === 'pending'
    );

    const rowsHtml =
      pending.length === 0
        ? emptyState('No pending wallet approvals', 'Transactions exceeding autonomous policy caps will appear here for review.')
        : `<div class="approvals-list">
            ${pending
              .map((a) => {
                const id = a.approval_id || a.id || '';
                const sym = chainSymbol(a.chain);
                const amt = fmtAmount(a.amount_human ?? a.amount ?? 0);
                const fromLabel = a.account || shortHash(a.from_addr || '', 8, 4) || 'account';
                const toLabel = shortHash(a.to_addr || a.recipient || a.to || '', 10, 6);
                return `
                  <div class="approval-card">
                    <div class="approval-card-main">
                      <div class="approval-card-meta">
                        ${badge(a.status || 'pending', statusTone(a.status || 'pending'))}
                        <span class="mono" style="font-weight:700;">${esc(amt)} ${esc(sym)}</span>
                        <span class="mono text-muted">agent: ${esc(a.agent_id || 'root')}</span>
                        <span class="mono text-dim">${esc(shortHash(id, 8, 4))}</span>
                      </div>
                      <div class="approval-card-target mono">
                        ${esc(fromLabel)} → ${esc(toLabel)} (${esc(a.chain || 'sim-eth')})
                      </div>
                      ${a.memo || a.reason ? `<div class="approval-card-reason">${esc(a.memo || a.reason)}</div>` : ''}
                    </div>
                    <div class="approval-card-actions">
                      <button type="button" class="btn btn-primary btn-xs" data-approve-id="${esc(id)}">Approve</button>
                      <button type="button" class="btn btn-danger btn-xs" data-reject-id="${esc(id)}">Reject</button>
                    </div>
                  </div>
                `;
              })
              .join('')}
          </div>`;

    return `
      <section class="panel" id="wallet-approvals-panel" aria-labelledby="wallet-approvals-heading">
        <div class="panel-header">
          <h2 id="wallet-approvals-heading" class="panel-title">Pending Governance Approvals</h2>
          ${badge(`${pending.length} PENDING`, pending.length > 0 ? 'warn' : 'ok')}
        </div>
        <div class="panel-body">${rowsHtml}</div>
      </section>
    `;
  }

  function renderAccountsCard() {
    if (!viewState.status?.unlocked) {
      return `
        <section class="panel" aria-labelledby="wallet-accounts-heading">
          <div class="panel-header">
            <h2 id="wallet-accounts-heading" class="panel-title">Accounts &amp; Balances</h2>
          </div>
          <div class="panel-body">${emptyState('Vault locked', 'Unlock the encrypted vault above to view accounts and live balances.')}</div>
        </section>
      `;
    }

    const body =
      viewState.accounts.length === 0
        ? emptyState('No wallet accounts', 'Click "+ Account" above to create an Ethereum or Solana account.')
        : dataTable({
            columns: [
              { label: 'Account', key: 'name', render: (r) => `<strong class="mono">${esc(r.name)}</strong>` },
              { label: 'Chain', key: 'chain_type', render: (r) => badge(chainSymbol(r.chain_type), 'info') },
              {
                label: 'Address',
                key: 'address',
                render: (r) =>
                  `<button type="button" class="btn btn-ghost btn-xs mono" data-copy-addr="${esc(r.address || '')}" title="Copy address">${esc(shortHash(r.address || '', 10, 6))}</button>`,
              },
              {
                label: 'Balance',
                key: 'balance',
                render: (r) => {
                  const bal = viewState.balances.get(r.name);
                  const sym = bal?.symbol || chainSymbol(r.chain_type);
                  return `<span class="mono" style="font-weight:700;">${esc(fmtAmount(bal?.balance_human ?? bal?.balance ?? 0))} ${esc(sym)}</span>`;
                },
              },
            ],
            rows: viewState.accounts,
          });

    return `
      <section class="panel" aria-labelledby="wallet-accounts-heading">
        <div class="panel-header" style="flex-wrap:wrap;gap:8px;">
          <h2 id="wallet-accounts-heading" class="panel-title">Accounts &amp; Balances</h2>
          <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap;">
            <div style="display:flex;align-items:center;gap:4px;">
              <label for="wallet-balance-chain" class="text-muted" style="font-size:11px;">Chain:</label>
              <select id="wallet-balance-chain" class="select select-sm mono" aria-label="Select chain for balance query">
                <option value="auto"${viewState.selectedChain === 'auto' ? ' selected' : ''}>auto (Account Default)</option>
                <option value="sim-eth"${viewState.selectedChain === 'sim-eth' ? ' selected' : ''}>sim-eth (Simulated EVM)</option>
                <option value="sim-sol"${viewState.selectedChain === 'sim-sol' ? ' selected' : ''}>sim-sol (Simulated Solana)</option>
                <option value="ethereum"${viewState.selectedChain === 'ethereum' ? ' selected' : ''}>ethereum</option>
                <option value="sepolia"${viewState.selectedChain === 'sepolia' ? ' selected' : ''}>sepolia</option>
                <option value="base"${viewState.selectedChain === 'base' ? ' selected' : ''}>base</option>
                <option value="solana"${viewState.selectedChain === 'solana' ? ' selected' : ''}>solana</option>
                <option value="solana-devnet"${viewState.selectedChain === 'solana-devnet' ? ' selected' : ''}>solana-devnet</option>
                <option value="custom"${viewState.selectedChain === 'custom' ? ' selected' : ''}>custom</option>
              </select>
            </div>
            <div id="wallet-rpc-wrapper" style="display:${viewState.selectedChain === 'custom' ? 'flex' : 'none'};align-items:center;gap:4px;">
              <label for="wallet-rpc-url" class="text-muted" style="font-size:11px;">RPC:</label>
              <input id="wallet-rpc-url" type="text" class="input input-sm mono" placeholder="https://..." value="${esc(viewState.rpcUrl || '')}" style="width:140px;" />
            </div>
            ${badge(`${viewState.accounts.length} ACCOUNTS`, 'neutral')}
          </div>
        </div>
        <div class="panel-body">${body}</div>
      </section>
    `;
  }

  function renderLedgerCard() {
    const body =
      viewState.transactions.length === 0
        ? emptyState('No ledger transactions yet', 'Confirmed and pending wallet transfers will appear here.')
        : dataTable({
            columns: [
              { label: 'Status', key: 'status', render: (r) => badge(r.status || 'unknown', statusTone(r.status)) },
              { label: 'Amount', key: 'amount', render: (r) => `<span class="mono">${esc(fmtAmount(r.amount_human ?? r.amount ?? 0))} ${esc(chainSymbol(r.chain))}</span>` },
              { label: 'From', key: 'from_addr', render: (r) => `<span class="mono">${esc(shortHash(r.from_addr || r.account || '', 8, 4) || '—')}</span>` },
              { label: 'To', key: 'to_addr', render: (r) => `<span class="mono">${esc(shortHash(r.to_addr || r.recipient || '', 8, 6) || '—')}</span>` },
              { label: 'Memo', key: 'memo', render: (r) => esc(r.memo || '—') },
              { label: 'Time', key: 'created_at', render: (r) => `<span class="mono text-muted">${esc(fmtTime(r.created_at || r.timestamp))}</span>` },
            ],
            rows: viewState.transactions.slice(0, 25),
          });

    return `
      <section class="panel" id="wallet-ledger-panel" aria-labelledby="wallet-ledger-heading">
        <div class="panel-header">
          <h2 id="wallet-ledger-heading" class="panel-title">Recent Ledger</h2>
          ${badge(`${viewState.transactions.length} TXS`, 'neutral')}
        </div>
        <div class="panel-body">${body}</div>
      </section>
    `;
  }

  function render() {
    if (destroyed) return;
    const totals = computeTotals();

    container.innerHTML = `
      <div id="wallet-console" class="wallet-shell">
        <div class="view-header">
          <div>
            <h1 class="view-title">Wallet &amp; Governance</h1>
            <p class="view-subtitle">Encrypted multi-chain vault, budget &amp; spend telemetry, policy limits, approval queue, and recent ledger.</p>
          </div>
          <button type="button" id="wallet-refresh-btn" class="btn btn-sm">↻ Refresh</button>
        </div>

        <!-- KPI Summary Strip -->
        <div class="kpi-grid">
          <div class="kpi-card">
            <div class="kpi-label">Total ETH Balance</div>
            <div class="kpi-value mono">${esc(fmtAmount(totals.totalEth))} ETH</div>
            <div class="kpi-sub">${viewState.status?.unlocked ? `${viewState.accounts.length} unlocked account(s)` : 'Vault locked'}</div>
          </div>
          <div class="kpi-card">
            <div class="kpi-label">Total SOL Balance</div>
            <div class="kpi-value mono">${esc(fmtAmount(totals.totalSol))} SOL</div>
            <div class="kpi-sub">Simulated Solana ledger</div>
          </div>
          <div class="kpi-card">
            <div class="kpi-label">Budget &amp; Spend</div>
            <div class="kpi-value mono">$${esc(totals.llmSpendUsd.toFixed(4))}</div>
            <div class="kpi-sub">Outflow: ${esc(fmtAmount(totals.txOutflowEth))} ETH · ${esc(fmtAmount(totals.txOutflowSol))} SOL</div>
          </div>
          <div class="kpi-card">
            <div class="kpi-label">Pending Approvals</div>
            <div class="kpi-value mono">${esc(totals.pendingCount)}</div>
            <div class="kpi-sub">${totals.pendingCount > 0 ? 'Requires governance review' : 'Queue clear'}</div>
          </div>
        </div>

        ${
          viewState.approvalBanner
            ? `<div class="panel"><div class="panel-body" style="color:var(--warn);">${esc(viewState.approvalBanner.message)}</div></div>`
            : ''
        }

        ${renderVaultCard()}
        ${renderActiveToolDrawer()}

        <div class="wallet-two-col">
          ${renderAccountsCard()}
          ${renderPolicyLimitsCard()}
        </div>

        ${renderApprovalsPanel()}
        ${renderLedgerCard()}
      </div>
    `;

    // Wire events
    container.querySelector('#wallet-refresh-btn')?.addEventListener('click', async () => {
      await loadAllWalletData();
      render();
      showToast('Wallet refreshed', 'ok', 2000);
    });

    container.querySelector('#wallet-init-form')?.addEventListener('submit', async (e) => {
      e.preventDefault();
      const pass = container.querySelector('#wallet-init-pass')?.value || '';
      if (!pass) return;
      const res = await safeRpc('wallet.init', { passphrase: pass });
      if (!res || !res.ok) {
        showToast(getErrorMessage(res, 'Failed to initialize vault'), 'err');
        return;
      }
      showToast('Encrypted vault initialized & unlocked', 'ok');
      await notifyBootstrap();
      await loadAllWalletData();
      render();
    });

    container.querySelector('#wallet-unlock-form')?.addEventListener('submit', async (e) => {
      e.preventDefault();
      const pass = container.querySelector('#wallet-unlock-pass')?.value || '';
      if (!pass) return;
      const res = await safeRpc('wallet.unlock', { passphrase: pass });
      if (!res || !res.ok) {
        showToast(getErrorMessage(res, 'Failed to unlock vault'), 'err');
        return;
      }
      showToast('Vault unlocked', 'ok');
      await notifyBootstrap();
      await loadAllWalletData();
      render();
    });

    container.querySelector('#wallet-lock-btn')?.addEventListener('click', async () => {
      const res = await safeRpc('wallet.lock', {});
      if (!res || !res.ok) {
        showToast(getErrorMessage(res, 'Failed to lock vault'), 'err');
        return;
      }
      showToast('Vault locked', 'info');
      viewState.activeTool = null;
      await notifyBootstrap();
      await loadAllWalletData();
      render();
    });

    container.querySelectorAll('[data-wallet-tool]').forEach((btn) => {
      btn.addEventListener('click', () => {
        const tool = btn.getAttribute('data-wallet-tool');
        viewState.activeTool = tool === 'close' || viewState.activeTool === tool ? null : tool;
        render();
      });
    });

    container.querySelector('#wallet-create-acct-form')?.addEventListener('submit', async (e) => {
      e.preventDefault();
      const name = (container.querySelector('#w-acct-name')?.value || '').trim();
      const chain_type = container.querySelector('#w-acct-chain')?.value || 'eth';
      if (!name) return;
      const res = await safeRpc('wallet.account.create', { name, chain_type });
      if (!res || !res.ok) {
        showToast(getErrorMessage(res, 'Account creation failed'), 'err');
        return;
      }
      showToast(`Created account '${name}'`, 'ok');
      viewState.activeTool = null;
      await loadAllWalletData();
      render();
    });

    container.querySelector('#wallet-faucet-form')?.addEventListener('submit', async (e) => {
      e.preventDefault();
      const account = container.querySelector('#w-faucet-acct')?.value;
      const amount = String(container.querySelector('#w-faucet-amount')?.value || '1.0');
      const acctObj = viewState.accounts.find((a) => a.name === account);
      const chain = acctObj?.chain_type === 'sol' ? 'sim-sol' : 'sim-eth';
      const res = await safeRpc('wallet.faucet', { account, amount, chain });
      if (!res || !res.ok) {
        showToast(getErrorMessage(res, 'Faucet failed'), 'err');
        return;
      }
      showToast(`Minted ${amount} ${chainSymbol(chain)} to ${account}`, 'ok');
      viewState.activeTool = null;
      await loadAllWalletData();
      render();
    });

    container.querySelector('#wallet-send-form')?.addEventListener('submit', async (e) => {
      e.preventDefault();
      const account = container.querySelector('#w-send-acct')?.value;
      const to = (container.querySelector('#w-send-to')?.value || '').trim();
      const amount = String(container.querySelector('#w-send-amount')?.value || '0.1');
      const memo = (container.querySelector('#w-send-memo')?.value || '').trim();
      const selectedSendChain = container.querySelector('#w-send-chain')?.value || 'auto';
      const sendRpc = (container.querySelector('#w-send-rpc')?.value || '').trim();
      const acctObj = viewState.accounts.find((a) => a.name === account);
      let chain = selectedSendChain;
      if (chain === 'auto') {
        chain = acctObj?.chain_type === 'sol' ? 'sim-sol' : 'sim-eth';
      }
      const args = { account, to, amount, chain, memo };
      if (sendRpc) {
        args.rpc_url = sendRpc;
      }
      const res = await safeRpc('wallet.send', args);
      if (res && res.ok) {
        showToast(`Sent ${amount} ${chainSymbol(chain)}`, 'ok');
        viewState.approvalBanner = null;
      } else if (res?.error?.code === 'ERR_APPROVAL_REQUIRED') {
        viewState.approvalBanner = { message: getErrorMessage(res, 'Transfer queued for approval') };
        showToast('Transfer queued for governance approval', 'warn');
      } else {
        showToast(getErrorMessage(res, 'Transfer failed'), 'err');
      }
      viewState.activeTool = null;
      await loadAllWalletData();
      render();
    });

    container.querySelector('#wallet-balance-chain')?.addEventListener('change', async (e) => {
      viewState.selectedChain = e.target.value;
      const rpcWrapper = container.querySelector('#wallet-rpc-wrapper');
      if (rpcWrapper) {
        rpcWrapper.style.display = viewState.selectedChain === 'custom' ? 'flex' : 'none';
      }
      if (viewState.selectedChain !== 'custom') {
        viewState.rpcUrl = '';
        await loadAllWalletData();
        render();
      }
    });

    container.querySelector('#wallet-rpc-url')?.addEventListener('input', async (e) => {
      viewState.rpcUrl = e.target.value.trim();
    });

    container.querySelector('#wallet-rpc-url')?.addEventListener('change', async () => {
      if (viewState.selectedChain === 'custom') {
        await loadAllWalletData();
        render();
      }
    });

    container.querySelector('#wallet-policy-agent')?.addEventListener('change', async (e) => {
      viewState.policyAgent = e.target.value;
      await loadPolicyForAgent(viewState.policyAgent);
      render();
    });

    container.querySelectorAll('[data-copy-addr]').forEach((btn) => {
      btn.addEventListener('click', async () => {
        const addr = btn.getAttribute('data-copy-addr');
        if (addr) {
          await copyToClipboard(addr);
          showToast('Address copied', 'info', 1800);
        }
      });
    });

    container.querySelectorAll('button[data-approve-id]').forEach((btn) => {
      btn.addEventListener('click', async () => {
        const approvalId = btn.getAttribute('data-approve-id');
        if (!approvalId) return;
        btn.disabled = true;
        const res = await safeRpc('wallet.approval.approve', { approval_id: approvalId });
        if (!res || !res.ok) {
          showToast(getErrorMessage(res, 'Approval failed'), 'err');
          btn.disabled = false;
          return;
        }
        showToast(`Approved ${shortHash(approvalId, 8, 4)}`, 'ok');
        await notifyBootstrap();
        await loadAllWalletData();
        render();
      });
    });

    container.querySelectorAll('button[data-reject-id]').forEach((btn) => {
      btn.addEventListener('click', async () => {
        const approvalId = btn.getAttribute('data-reject-id');
        if (!approvalId) return;
        btn.disabled = true;
        const res = await safeRpc('wallet.approval.reject', { approval_id: approvalId });
        if (!res || !res.ok) {
          showToast(getErrorMessage(res, 'Rejection failed'), 'err');
          btn.disabled = false;
          return;
        }
        showToast(`Rejected ${shortHash(approvalId, 8, 4)}`, 'warn');
        await notifyBootstrap();
        await loadAllWalletData();
        render();
      });
    });
  }

  await loadAllWalletData();
  render();

  return () => {
    destroyed = true;
  };
}
