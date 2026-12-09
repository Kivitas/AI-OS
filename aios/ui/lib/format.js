/**
 * AIOS Control Plane Format Helpers
 */

/**
 * Escapes HTML entities to prevent XSS.
 * @param {string} str
 * @returns {string}
 */
export function esc(str) {
  if (str === null || str === undefined) return '';
  return String(str)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#039;');
}

/**
 * Middle-truncates addresses, hashes, or long IDs cleanly.
 * @param {string} val
 * @param {number} head
 * @param {number} tail
 * @returns {string}
 */
export function shortHash(val, head = 8, tail = 6) {
  if (!val) return '';
  const str = String(val);
  if (str.length <= head + tail + 3) return str;
  return `${str.slice(0, head)}...${str.slice(-tail)}`;
}

/**
 * Formats ISO timestamp or epoch into crisp UTC date/time.
 * @param {string|number|Date} iso
 * @returns {string}
 */
export function fmtTime(iso) {
  if (!iso) return '-';
  const d = new Date(iso);
  if (isNaN(d.getTime())) return String(iso);
  const pad = (n) => String(n).padStart(2, '0');
  const yyyy = d.getUTCFullYear();
  const mm = pad(d.getUTCMonth() + 1);
  const dd = pad(d.getUTCDate());
  const hh = pad(d.getUTCHours());
  const min = pad(d.getUTCMinutes());
  const ss = pad(d.getUTCSeconds());
  return `${yyyy}-${mm}-${dd} ${hh}:${min}:${ss} UTC`;
}

/**
 * Formats milliseconds into human-readable duration.
 * @param {number} ms
 * @returns {string}
 */
export function fmtDuration(ms) {
  if (ms === null || ms === undefined || isNaN(ms)) return '-';
  if (ms < 1) return `${(ms * 1000).toFixed(1)}µs`;
  if (ms < 1000) return `${ms.toFixed(1)}ms`;
  return `${(ms / 1000).toFixed(2)}s`;
}

/**
 * Formats uptime seconds into compact human string.
 * @param {number} seconds
 * @returns {string}
 */
export function fmtUptime(seconds) {
  if (!seconds || isNaN(seconds)) return '0s';
  const hrs = Math.floor(seconds / 3600);
  const mins = Math.floor((seconds % 3600) / 60);
  const secs = Math.floor(seconds % 60);
  if (hrs > 0) return `${hrs}h ${pad(mins)}m ${pad(secs)}s`;
  if (mins > 0) return `${mins}m ${pad(secs)}s`;
  return `${secs}s`;
}

function pad(n) {
  return String(n).padStart(2, '0');
}

/**
 * Maps exit code or status code to UI badge label and tone.
 * @param {number|string} code
 * @returns {{label: string, tone: string}}
 */
export function exitCodeBadge(code) {
  const num = Number(code);
  switch (num) {
    case 0:
      return { label: 'OK (0)', tone: 'ok' };
    case 4:
      return { label: 'DENIED', tone: 'err' };
    case 5:
      return { label: 'APPROVAL', tone: 'warn' };
    case 6:
      return { label: 'LOCKED', tone: 'warn' };
    case 8:
      return { label: 'BROWSER', tone: 'err' };
    default:
      if (num > 0) return { label: `ERR_${num}`, tone: 'err' };
      return { label: String(code || 'UNKNOWN'), tone: 'neutral' };
  }
}

/**
 * Safely copies text to clipboard with optional fallback.
 * @param {string} text
 * @returns {Promise<boolean>}
 */
export async function copyToClipboard(text) {
  try {
    if (navigator.clipboard && navigator.clipboard.writeText) {
      await navigator.clipboard.writeText(text);
      return true;
    }
    const textArea = document.createElement('textarea');
    textArea.value = text;
    textArea.style.position = 'fixed';
    textArea.style.opacity = '0';
    document.body.appendChild(textArea);
    textArea.focus();
    textArea.select();
    const ok = document.execCommand('copy');
    document.body.removeChild(textArea);
    return ok;
  } catch (err) {
    console.error('Failed to copy text:', err);
    return false;
  }
}
