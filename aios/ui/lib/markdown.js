/**
 * Copyright (c) 2026 kivitas
 * SPDX-License-Identifier: MIT
 *
 * AIOS Control Plane — Zero-Dependency XSS-Safe Markdown Renderer
 */

import { esc } from './format.js';

const RUNNABLE_LANGS = new Set(['bash', 'sh', 'shell', 'zsh', 'python', 'py', 'node', 'js']);

/**
 * Validates that a URL uses strictly http:// or https:// and contains no
 * whitespace, quotes, angle brackets, backticks, or control characters.
 * @param {string} rawUrl
 * @returns {string|null}
 */
function sanitizeHttpUrl(rawUrl) {
  const trimmed = String(rawUrl || '').trim();
  if (!trimmed) return null;
  if (/[\s<>"'`\u0000-\u001f\u007f]/.test(trimmed)) {
    return null;
  }
  const lower = trimmed.toLowerCase();
  if (!lower.startsWith('http://') && !lower.startsWith('https://')) {
    return null;
  }
  try {
    const parsed = new URL(trimmed);
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
      return null;
    }
    if (!parsed.hostname) {
      return null;
    }
  } catch {
    return null;
  }
  return trimmed;
}

/**
 * Finds the closing `**` index for bold syntax on a single line,
 * handling `***bold italic***` cleanly.
 * @param {string} str
 * @param {number} fromIdx
 * @returns {number}
 */
function findClosingDoubleStar(str, fromIdx) {
  let idx = fromIdx;
  while (idx < str.length) {
    const nl = str.indexOf('\n', idx);
    const close = str.indexOf('**', idx);
    if (close < 0 || (nl >= 0 && close > nl)) return -1;
    // Handle ***text*** so the trailing * stays inside for italic parsing
    let end = close;
    if (str[end + 2] === '*' && str[end + 3] !== '*') {
      end += 1;
    }
    if (end > fromIdx) {
      return end;
    }
    idx = close + 2;
  }
  return -1;
}

/**
 * Finds the closing `*` index for italic syntax on a single line,
 * skipping over nested `**...**` pairs.
 * @param {string} str
 * @param {number} fromIdx
 * @returns {number}
 */
function findClosingSingleStar(str, fromIdx) {
  let j = fromIdx;
  while (j < str.length) {
    const ch = str[j];
    if (ch === '\n') return -1;
    if (ch === '\\' && j + 1 < str.length) {
      j += 2;
      continue;
    }
    if (ch === '`') {
      let tickLen = 1;
      while (str[j + tickLen] === '`') tickLen += 1;
      const closeTick = findClosingBackticks(str, j + tickLen, tickLen);
      if (closeTick >= 0) {
        j = closeTick + tickLen;
        continue;
      }
      j += tickLen;
      continue;
    }
    if (ch === '*' && str[j + 1] === '*') {
      const innerBoldClose = findClosingDoubleStar(str, j + 2);
      if (innerBoldClose >= 0) {
        j = innerBoldClose + 2;
        continue;
      }
      j += 2;
      continue;
    }
    if (ch === '*') {
      if (j > fromIdx && str[j - 1] !== ' ') {
        return j;
      }
      return -1;
    }
    j += 1;
  }
  return -1;
}

/**
 * Finds matching closing backtick run of exact length on the same line.
 * @param {string} str
 * @param {number} fromIdx
 * @param {number} count
 * @returns {number}
 */
function findClosingBackticks(str, fromIdx, count) {
  let j = fromIdx;
  while (j < str.length) {
    if (str[j] === '\n') return -1;
    if (str[j] === '`') {
      let run = 0;
      while (str[j + run] === '`') run += 1;
      if (run === count) return j;
      j += run;
      continue;
    }
    j += 1;
  }
  return -1;
}

/**
 * Parses `[label](url)` starting at index `i` (where `str[i] === '['`).
 * Supports one level of balanced parentheses inside URLs.
 * @param {string} str
 * @param {number} i
 * @returns {{ label: string, url: string, endIdx: number } | null}
 */
function parseMarkdownLink(str, i) {
  if (str[i] !== '[' || str[i + 1] === '[') return null;
  let j = i + 1;
  let foundLabelEnd = -1;
  while (j < str.length) {
    const ch = str[j];
    if (ch === '\n') return null;
    if (ch === '\\' && j + 1 < str.length) {
      j += 2;
      continue;
    }
    if (ch === '[') {
      // Avoid matching nested unclosed brackets
      return null;
    }
    if (ch === ']') {
      foundLabelEnd = j;
      break;
    }
    j += 1;
  }
  if (foundLabelEnd < 0 || str[foundLabelEnd + 1] !== '(') return null;

  const label = str.slice(i + 1, foundLabelEnd);
  let k = foundLabelEnd + 2;
  let parenDepth = 1;
  while (k < str.length) {
    const ch = str[k];
    if (ch === '\n') return null;
    if (ch === '(') {
      parenDepth += 1;
    } else if (ch === ')') {
      parenDepth -= 1;
      if (parenDepth === 0) {
        return {
          label,
          url: str.slice(foundLabelEnd + 2, k),
          endIdx: k + 1,
        };
      }
    }
    k += 1;
  }
  return null;
}

/**
 * Single-pass XSS-safe inline markdown renderer.
 * Every text, code, link, and wikilink fragment is escaped via `esc()`.
 * @param {string} raw
 * @param {{ allowLinks?: boolean }} [opts]
 * @returns {string}
 */
function renderInline(raw, opts = {}) {
  const allowLinks = opts.allowLinks !== false;
  const str = String(raw ?? '').replace(/\u0000/g, '');
  let out = '';
  let plainBuf = '';
  let i = 0;

  const flushPlain = () => {
    if (plainBuf) {
      out += esc(plainBuf);
      plainBuf = '';
    }
  };

  while (i < str.length) {
    const ch = str[i];

    // Backslash escape for markdown punctuation
    if (ch === '\\' && i + 1 < str.length && /[\\`*_{}[\]()#+\-.!]/.test(str[i + 1])) {
      plainBuf += str[i + 1];
      i += 2;
      continue;
    }

    // Inline code (`...` or ``...``)
    if (ch === '`') {
      let tickCount = 1;
      while (str[i + tickCount] === '`') tickCount += 1;
      const closeIdx = findClosingBackticks(str, i + tickCount, tickCount);
      if (closeIdx >= 0) {
        flushPlain();
        let code = str.slice(i + tickCount, closeIdx);
        if (tickCount > 1 && code.length >= 2 && code.startsWith(' ') && code.endsWith(' ') && code.trim()) {
          code = code.slice(1, -1);
        }
        out += `<code class="mono">${esc(code)}</code>`;
        i = closeIdx + tickCount;
        continue;
      }
      plainBuf += str.slice(i, i + tickCount);
      i += tickCount;
      continue;
    }

    // Wikilink [[Target]]
    if (allowLinks && ch === '[' && str[i + 1] === '[') {
      const nl = str.indexOf('\n', i + 2);
      const closeWiki = str.indexOf(']]', i + 2);
      if (closeWiki >= 0 && (nl < 0 || closeWiki < nl)) {
        const target = str.slice(i + 2, closeWiki).trim();
        if (target) {
          flushPlain();
          out += `<a href="#" class="md-wikilink mono" data-wikilink="${esc(target)}">[[${esc(target)}]]</a>`;
          i = closeWiki + 2;
          continue;
        }
      }
    }

    // Markdown link [label](url) — strictly allow http:// and https:// only
    if (allowLinks && ch === '[') {
      const link = parseMarkdownLink(str, i);
      if (link) {
        flushPlain();
        const labelHtml = renderInline(link.label, { allowLinks: false });
        const safeUrl = sanitizeHttpUrl(link.url);
        if (safeUrl) {
          out += `<a href="${esc(safeUrl)}" class="md-link" rel="noopener noreferrer" target="_blank">${labelHtml}</a>`;
        } else {
          out += labelHtml;
        }
        i = link.endIdx;
        continue;
      }
    }

    // Bold **...**
    if (ch === '*' && str[i + 1] === '*') {
      const closeBold = findClosingDoubleStar(str, i + 2);
      if (closeBold >= 0) {
        const inner = str.slice(i + 2, closeBold);
        if (inner.trim()) {
          flushPlain();
          out += `<strong>${renderInline(inner, { allowLinks })}</strong>`;
          i = closeBold + 2;
          continue;
        }
      }
    }

    // Italic *...*
    if (ch === '*' && str[i + 1] !== '*' && str[i + 1] !== undefined && str[i + 1] !== ' ' && str[i + 1] !== '\n') {
      const closeItalic = findClosingSingleStar(str, i + 1);
      if (closeItalic >= 0) {
        const inner = str.slice(i + 1, closeItalic);
        if (inner.trim()) {
          flushPlain();
          out += `<em>${renderInline(inner, { allowLinks })}</em>`;
          i = closeItalic + 1;
          continue;
        }
      }
    }

    plainBuf += ch;
    i += 1;
  }

  flushPlain();
  return out;
}

/**
 * Safely renders inline markdown (inline code, bold, italic, [[wikilinks]],
 * and strictly http(s) links) with full HTML escaping via `esc()`.
 * @param {string} md
 * @returns {string}
 */
export function renderInlineSafeMarkdown(md) {
  if (md === null || md === undefined) return '';
  const normalized = String(md).replace(/\u0000/g, '').replace(/\r\n?/g, '\n');
  if (!normalized) return '';
  return renderInline(normalized, { allowLinks: true });
}

/**
 * Safely renders full chat/note markdown (fenced code blocks with Copy / Run in Box
 * actions, headings, blockquotes, ordered/unordered lists, paragraphs, and inline syntax).
 * @param {string} md
 * @param {{ codeActions?: boolean }} [options]
 * @returns {string}
 */
export function renderChatMarkdown(md, options = {}) {
  if (md === null || md === undefined) return '';
  const normalized = String(md).replace(/\u0000/g, '').replace(/\r\n?/g, '\n');
  if (!normalized) return '';

  const includeCodeActions = options.codeActions !== false;
  const lines = normalized.split('\n');
  const blocks = [];
  let i = 0;

  const isFenceStart = (line) => /^\s{0,3}(`{3,})(.*)$/.exec(line);
  const isHeading = (line) => /^\s{0,3}(#{1,4})\s+(.+)$/.exec(line);
  const isHr = (line) => /^\s{0,3}(?:-{3,}|\*{3,}|_{3,})\s*$/.test(line);
  const isBlockquote = (line) => /^\s{0,3}>\s?(.*)$/.exec(line);
  const isUnordered = (line) => /^\s*[-*]\s+(.+)$/.exec(line);
  const isOrdered = (line) => /^\s*\d+\.\s+(.+)$/.exec(line);

  while (i < lines.length) {
    const line = lines[i];

    // 1. Fenced code block (```lang ... ```)
    const fenceMatch = isFenceStart(line);
    if (fenceMatch) {
      const fenceLen = fenceMatch[1].length;
      const rawInfo = (fenceMatch[2] || '').trim();
      const lang = rawInfo ? rawInfo.split(/\s+/)[0] : '';
      const codeLines = [];
      i += 1;
      while (i < lines.length) {
        const closeMatch = /^\s{0,3}(`{3,})\s*$/.exec(lines[i]);
        if (closeMatch && closeMatch[1].length >= fenceLen) {
          i += 1;
          break;
        }
        codeLines.push(lines[i]);
        i += 1;
      }
      const code = codeLines.join('\n');
      const isRunnable = includeCodeActions && RUNNABLE_LANGS.has(lang.toLowerCase());
      if (includeCodeActions) {
        blocks.push(
          `<div class="code-block"><div class="code-block-head"><span class="code-block-lang mono">${esc(lang || 'text')}</span><div class="code-block-actions"><button type="button" class="btn btn-ghost btn-xs" data-copy-code>Copy</button>${isRunnable ? `<button type="button" class="btn btn-ghost btn-xs" data-run-in-box data-code-lang="${esc(lang)}">Run in Box</button>` : ''}</div></div><pre class="code-block-pre mono"><code>${esc(code)}</code></pre></div>`
        );
      } else {
        blocks.push(
          `<div class="code-block"><div class="code-block-head"><span class="code-block-lang mono">${esc(lang || 'text')}</span></div><pre class="code-block-pre mono"><code>${esc(code)}</code></pre></div>`
        );
      }
      continue;
    }

    // 2. Blank lines
    if (line.trim() === '') {
      i += 1;
      continue;
    }

    // 3. Headings (#, ##, ###, ####)
    const hMatch = isHeading(line);
    if (hMatch) {
      const level = hMatch[1].length;
      const headingText = hMatch[2].replace(/\s+#+\s*$/, '').trim();
      blocks.push(`<h${level} class="md-h${level}">${renderInlineSafeMarkdown(headingText)}</h${level}>`);
      i += 1;
      continue;
    }

    // 4. Horizontal rule
    if (isHr(line)) {
      blocks.push('<hr class="md-hr" />');
      i += 1;
      continue;
    }

    // 5. Blockquotes (> ...)
    if (isBlockquote(line)) {
      const quoteLines = [];
      while (i < lines.length) {
        const bq = isBlockquote(lines[i]);
        if (!bq) break;
        quoteLines.push(renderInlineSafeMarkdown(bq[1]));
        i += 1;
      }
      blocks.push(`<blockquote class="md-blockquote">${quoteLines.join('<br>')}</blockquote>`);
      continue;
    }

    // 6. Unordered lists (- , * )
    if (isUnordered(line)) {
      const items = [];
      while (i < lines.length) {
        const ul = isUnordered(lines[i]);
        if (!ul) break;
        items.push(`<li>${renderInlineSafeMarkdown(ul[1])}</li>`);
        i += 1;
      }
      blocks.push(`<ul class="md-ul">${items.join('')}</ul>`);
      continue;
    }

    // 7. Ordered lists (1. )
    if (isOrdered(line)) {
      const items = [];
      while (i < lines.length) {
        const ol = isOrdered(lines[i]);
        if (!ol) break;
        items.push(`<li>${renderInlineSafeMarkdown(ol[1])}</li>`);
        i += 1;
      }
      blocks.push(`<ol class="md-ol">${items.join('')}</ol>`);
      continue;
    }

    // 8. Paragraph
    const paraLines = [];
    while (i < lines.length) {
      const cur = lines[i];
      if (
        cur.trim() === '' ||
        isFenceStart(cur) ||
        isHeading(cur) ||
        isHr(cur) ||
        isBlockquote(cur) ||
        isUnordered(cur) ||
        isOrdered(cur)
      ) {
        break;
      }
      paraLines.push(renderInlineSafeMarkdown(cur));
      i += 1;
    }
    if (paraLines.length > 0) {
      blocks.push(`<p class="md-p">${paraLines.join('<br>')}</p>`);
    }
  }

  return blocks.join('\n');
}
