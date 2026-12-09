/**
 * AIOS Control Plane Reusable UI Components
 */

import { esc } from './format.js';

/**
 * Returns a styled badge HTML string.
 * @param {string} label
 * @param {string} tone - 'neutral' | 'ok' | 'warn' | 'err' | 'info'
 * @returns {string}
 */
export function badge(label, tone = 'neutral') {
  return `<span class="badge badge-${esc(tone)}">${esc(label)}</span>`;
}

/**
 * Returns an empty state box HTML string.
 * @param {string} title
 * @param {string} [subtitle=""]
 * @returns {string}
 */
export function emptyState(title, subtitle = '') {
  return `
    <div class="empty-state">
      <div class="empty-state-title">${esc(title)}</div>
      ${subtitle ? `<div class="empty-state-subtitle">${esc(subtitle)}</div>` : ''}
    </div>
  `;
}

/**
 * Renders a clean data table.
 * @param {Object} options
 * @param {Array<{key: string, label: string, align?: string, render?: (row: Object) => string}>} options.columns
 * @param {Array<Object>} options.rows
 * @param {string} [options.emptyText="No records"]
 * @param {Function} [options.rowAttrs] - (row, index) => string of HTML attributes
 * @returns {string}
 */
export function dataTable({ columns, rows, emptyText = 'No records', rowAttrs }) {
  if (!rows || rows.length === 0) {
    return `<div class="data-table-container">${emptyState(emptyText)}</div>`;
  }

  const ths = columns
    .map(col => `<th style="${col.align ? `text-align: ${col.align};` : ''}">${esc(col.label)}</th>`)
    .join('');

  const trs = rows.map((row, idx) => {
    const attrs = rowAttrs ? rowAttrs(row, idx) : '';
    const tds = columns
      .map(col => {
        let content = '';
        if (col.render) {
          content = col.render(row);
        } else if (col.key) {
          content = esc(row[col.key] !== undefined ? row[col.key] : '');
        }
        const alignStyle = col.align ? `text-align: ${col.align};` : '';
        return `<td style="${alignStyle}">${content}</td>`;
      })
      .join('');
    return `<tr ${attrs}>${tds}</tr>`;
  }).join('');

  return `
    <div class="data-table-container">
      <table class="data-table">
        <thead><tr>${ths}</tr></thead>
        <tbody>${trs}</tbody>
      </table>
    </div>
  `;
}

/**
 * Renders a 2-column key-value grid.
 * @param {Array<[string, string|number]>} entries
 * @returns {string}
 */
export function kvGrid(entries) {
  if (!entries || entries.length === 0) return '';
  const items = entries.map(([k, v]) => `
    <div class="kv-key">${esc(k)}</div>
    <div class="kv-val mono">${esc(v !== undefined && v !== null ? v : '-')}</div>
  `).join('');
  return `<div class="kv-grid">${items}</div>`;
}

/**
 * Shows an auto-dismissing toast notification in #toast-root.
 * @param {string} message
 * @param {string} [tone="info"] - 'info' | 'ok' | 'warn' | 'err'
 * @param {number} [duration=4000]
 */
export function showToast(message, tone = 'info', duration = 4000) {
  const root = document.getElementById('toast-root');
  if (!root) return;

  const toast = document.createElement('div');
  toast.className = `toast ${esc(tone)}`;
  toast.innerHTML = `
    <span class="toast-message">${esc(message)}</span>
  `;

  root.appendChild(toast);

  setTimeout(() => {
    toast.style.opacity = '0';
    toast.style.transform = 'translateX(20px)';
    toast.style.transition = 'opacity 0.2s ease, transform 0.2s ease';
    setTimeout(() => {
      if (toast.parentNode === root) {
        root.removeChild(toast);
      }
    }, 200);
  }, duration);
}

let activeModalBackdropHandler = null;
let activeModalKeydownHandler = null;
let activeModalOnClose = null;

/**
 * Opens a modal dialog in #modal-root.
 * @param {Object} options
 * @param {string} options.title
 * @param {string} options.bodyHtml
 * @param {Function} [options.onMount]
 * @param {Function} [options.onClose]
 * @param {boolean} [options.dismissible=true]
 */
export function openModal({ title, bodyHtml, onMount, onClose, dismissible = true }) {
  const root = document.getElementById('modal-root');
  if (!root) return;

  // Clean up any existing modal listeners before replacing modal content
  closeModal();

  activeModalOnClose = typeof onClose === 'function' ? onClose : null;

  root.className = 'modal-root';
  root.innerHTML = `
    <div class="modal-card">
      <div class="modal-header">
        <div class="modal-title">${esc(title)}</div>
        ${dismissible ? '<button id="modal-close-btn" class="btn btn-ghost btn-sm">✕</button>' : ''}
      </div>
      <div class="modal-body">
        ${bodyHtml}
      </div>
    </div>
  `;

  if (dismissible) {
    const closeBtn = root.querySelector('#modal-close-btn');
    if (closeBtn) {
      closeBtn.addEventListener('click', () => closeModal());
    }

    activeModalBackdropHandler = (e) => {
      if (e.target === root) closeModal();
    };
    root.addEventListener('click', activeModalBackdropHandler);

    activeModalKeydownHandler = (e) => {
      if (e.key === 'Escape') {
        closeModal();
      }
    };
    document.addEventListener('keydown', activeModalKeydownHandler);
  }

  if (onMount) {
    try {
      onMount(root.querySelector('.modal-body'));
    } catch (err) {
      console.error('Error in modal onMount:', err);
    }
  }
}

/**
 * Closes the active modal in #modal-root.
 */
export function closeModal() {
  const root = document.getElementById('modal-root');
  if (root && activeModalBackdropHandler) {
    root.removeEventListener('click', activeModalBackdropHandler);
  }
  if (activeModalKeydownHandler) {
    document.removeEventListener('keydown', activeModalKeydownHandler);
  }
  activeModalBackdropHandler = null;
  activeModalKeydownHandler = null;

  const onCloseCb = activeModalOnClose;
  activeModalOnClose = null;

  if (root) {
    root.className = 'modal-root hidden';
    root.innerHTML = '';
  }

  if (onCloseCb) {
    try {
      onCloseCb();
    } catch (err) {
      console.error('Error in modal onClose:', err);
    }
  }
}
