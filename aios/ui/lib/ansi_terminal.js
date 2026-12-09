/**
 * Copyright (c) 2026 kivitas
 * SPDX-License-Identifier: MIT
 *
 * AIOS Control Plane — Zero-Dependency XSS-Safe ANSI / VT Terminal Emulator
 */

import { esc } from './format.js';

const STANDARD_COLORS = [
  'black',
  'red',
  'green',
  'yellow',
  'blue',
  'magenta',
  'cyan',
  'white',
];

const VALID_NAMED_COLORS = new Set([
  ...STANDARD_COLORS,
  ...STANDARD_COLORS.map((c) => `bright-${c}`),
]);

const XTERM_16_RGB = [
  [0, 0, 0],
  [205, 49, 49],
  [13, 188, 121],
  [229, 229, 16],
  [36, 114, 200],
  [188, 63, 188],
  [17, 168, 205],
  [229, 229, 229],
  [102, 102, 102],
  [241, 76, 76],
  [35, 209, 139],
  [245, 245, 67],
  [59, 142, 234],
  [214, 112, 214],
  [41, 184, 219],
  [255, 255, 255],
];

const CUBE_LEVELS = [0, 95, 135, 175, 215, 255];

const RGB_PATTERN = /^rgb\((\d{1,3}),(\d{1,3}),(\d{1,3})\)$/;

const DEFAULT_STYLE = Object.freeze({
  fg: null,
  bg: null,
  bold: false,
  dim: false,
  italic: false,
  underline: false,
  inverse: false,
  key: '',
});

/**
 * Strips ANSI CSI, OSC, and simple ESC sequences as well as carriage returns.
 * @param {string} str
 * @returns {string}
 */
export function stripAnsi(str) {
  return String(str || '').replace(
    // eslint-disable-next-line no-control-regex
    /\x1b\[[0-9;:?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)|\x1b[P_^X][^\x07\x1b]*(?:\x07|\x1b\\)|\x1b[@-Z\\-_]|\x1b[()*+][ -~]|\r/g,
    ''
  );
}

/**
 * Clamps a numeric token into an integer byte [0..255].
 * @param {unknown} val
 * @returns {number}
 */
function clampByte(val) {
  const n = Number.parseInt(String(val), 10);
  if (!Number.isFinite(n) || Number.isNaN(n)) return 0;
  if (n < 0) return 0;
  if (n > 255) return 255;
  return n;
}

/**
 * Maps an xterm 256-color index [0..255] to [r, g, b].
 * @param {number} index
 * @returns {[number, number, number]}
 */
function xterm256ToRgb(index) {
  const n = clampByte(index);
  if (n < 16) {
    return XTERM_16_RGB[n];
  }
  if (n < 232) {
    const idx = n - 16;
    const r = Math.floor(idx / 36);
    const g = Math.floor((idx % 36) / 6);
    const b = idx % 6;
    return [CUBE_LEVELS[r], CUBE_LEVELS[g], CUBE_LEVELS[b]];
  }
  const gray = 8 + (n - 232) * 10;
  return [gray, gray, gray];
}

/**
 * Builds a canonical immutable style snapshot with precomputed comparison key.
 * @param {{ fg: string|null, bg: string|null, bold: boolean, dim: boolean, italic: boolean, underline: boolean, inverse: boolean }} s
 */
function freezeStyle(s) {
  const key = [
    s.fg || '',
    s.bg || '',
    s.bold ? '1' : '0',
    s.dim ? '1' : '0',
    s.italic ? '1' : '0',
    s.underline ? '1' : '0',
    s.inverse ? '1' : '0',
  ].join('|');

  if (key === '||0|0|0|0|0') {
    return DEFAULT_STYLE;
  }

  return Object.freeze({
    fg: s.fg,
    bg: s.bg,
    bold: Boolean(s.bold),
    dim: Boolean(s.dim),
    italic: Boolean(s.italic),
    underline: Boolean(s.underline),
    inverse: Boolean(s.inverse),
    key,
  });
}

/**
 * Validates and formats safe class + inline RGB style attributes for an ANSI run.
 * @param {typeof DEFAULT_STYLE} style
 * @returns {{ className: string, inlineStyle: string }}
 */
function buildRunAttributes(style) {
  const classes = ['ansi-run'];
  const cssParts = [];

  if (style.bold) classes.push('ansi-bold');
  if (style.dim) classes.push('ansi-dim');
  if (style.italic) classes.push('ansi-italic');
  if (style.underline) classes.push('ansi-underline');
  if (style.inverse) classes.push('ansi-inverse');

  if (style.fg) {
    if (VALID_NAMED_COLORS.has(style.fg)) {
      classes.push(`ansi-fg-${style.fg}`);
    } else {
      const m = RGB_PATTERN.exec(style.fg);
      if (m) {
        cssParts.push(`color:rgb(${clampByte(m[1])},${clampByte(m[2])},${clampByte(m[3])})`);
      }
    }
  }

  if (style.bg) {
    if (VALID_NAMED_COLORS.has(style.bg)) {
      classes.push(`ansi-bg-${style.bg}`);
    } else {
      const m = RGB_PATTERN.exec(style.bg);
      if (m) {
        cssParts.push(`background-color:rgb(${clampByte(m[1])},${clampByte(m[2])},${clampByte(m[3])})`);
      }
    }
  }

  return {
    className: classes.join(' '),
    inlineStyle: cssParts.join(';'),
  };
}

/**
 * Stateful ANSI/VT screen-buffer emulator supporting SGR colors (16, 256, 24-bit RGB),
 * cursor motion, line/screen erase, OSC consumption, scrollback, and XSS-safe HTML rendering.
 */
export class AnsiTerminal {
  /**
   * @param {{ cols?: number, rows?: number, maxScrollback?: number }} [options]
   */
  constructor({ cols = 100, rows = 30, maxScrollback = 2000 } = {}) {
    this.cols = Math.max(1, Math.floor(Number(cols) || 100));
    this.rows = Math.max(1, Math.floor(Number(rows) || 30));
    this.maxScrollback = Math.max(0, Math.floor(Number(maxScrollback) ?? 2000));
    this.scrollback = [];
    this.lines = [];
    this.curRow = 0;
    this.curCol = 0;
    this.style = DEFAULT_STYLE;
    this._wrapPending = false;
    this._savedCursor = { row: 0, col: 0 };
    this._pendingEscape = '';
    this.clear();
  }

  /**
   * Clears viewport, scrollback, cursor, and active SGR state.
   */
  clear() {
    this.scrollback = [];
    this.lines = Array.from({ length: this.rows }, () => []);
    this.curRow = 0;
    this.curCol = 0;
    this.style = DEFAULT_STYLE;
    this._wrapPending = false;
    this._savedCursor = { row: 0, col: 0 };
    this._pendingEscape = '';
  }

  /**
   * Resizes terminal dimensions, preserving scrollback and visible cursor content.
   * @param {number} cols
   * @param {number} rows
   */
  resize(cols, rows) {
    const newCols = Math.max(1, Math.floor(Number(cols) || this.cols));
    const newRows = Math.max(1, Math.floor(Number(rows) || this.rows));

    if (newRows < this.rows) {
      if (this.curRow >= newRows) {
        const overflow = this.curRow - newRows + 1;
        for (let i = 0; i < overflow; i++) {
          const top = this.lines.shift();
          if (top) this._pushScrollback(top);
        }
        this.curRow = newRows - 1;
      }
      this.lines.length = newRows;
    } else if (newRows > this.rows) {
      while (this.lines.length < newRows) {
        this.lines.push([]);
      }
    }

    if (newCols < this.cols) {
      for (let r = 0; r < this.lines.length; r++) {
        if (this.lines[r].length > newCols) {
          this.lines[r].length = newCols;
        }
      }
    }

    this.cols = newCols;
    this.rows = newRows;
    this.curRow = Math.max(0, Math.min(this.rows - 1, this.curRow));
    this.curCol = Math.max(0, Math.min(this.cols - 1, this.curCol));
    this._wrapPending = false;
  }

  /**
   * Pushes a scrolled-off line onto the bounded scrollback ring.
   * @param {Array} line
   */
  _pushScrollback(line) {
    if (this.maxScrollback <= 0) return;
    this.scrollback.push(line);
    if (this.scrollback.length > this.maxScrollback) {
      this.scrollback.splice(0, this.scrollback.length - this.maxScrollback);
    }
  }

  /**
   * Advances cursor down 1 row, scrolling the top viewport line into scrollback if at bottom.
   */
  _lineFeed() {
    if (this.curRow < this.rows - 1) {
      this.curRow += 1;
    } else {
      const top = this.lines.shift();
      if (top) this._pushScrollback(top);
      this.lines.push([]);
    }
  }

  /**
   * Writes a single Unicode character/grapheme at the current cursor with active SGR style.
   * @param {string} ch
   */
  _putChar(ch) {
    if (this._wrapPending) {
      this._wrapPending = false;
      this.curCol = 0;
      this._lineFeed();
    }

    const line = this.lines[this.curRow];
    line[this.curCol] = { ch, style: this.style };

    if (this.curCol + 1 >= this.cols) {
      this._wrapPending = true;
    } else {
      this.curCol += 1;
    }
  }

  /**
   * Trims trailing null/undefined sparse slots from a line after erasure.
   * @param {Array} line
   */
  _trimNullTail(line) {
    while (line.length > 0 && !line[line.length - 1]) {
      line.pop();
    }
  }

  /**
   * Parses and applies SGR (`\x1b[...m`) attributes.
   * @param {string} rawParams
   */
  _applySgr(rawParams) {
    const trimmed = rawParams.trim();
    if (!trimmed) {
      this.style = DEFAULT_STYLE;
      return;
    }

    // Flatten semicolon-separated params (and support colon subparams for 38:2 / 38:5)
    const tokens = trimmed.split(';');
    const codes = [];
    for (const tok of tokens) {
      if (tok.includes(':')) {
        const parts = tok.split(':').filter((p, idx) => !(idx === 2 && p === ''));
        for (const p of parts) {
          codes.push(p === '' ? 0 : Number.parseInt(p, 10));
        }
      } else {
        codes.push(tok === '' ? 0 : Number.parseInt(tok, 10));
      }
    }

    const next = {
      fg: this.style.fg,
      bg: this.style.bg,
      bold: this.style.bold,
      dim: this.style.dim,
      italic: this.style.italic,
      underline: this.style.underline,
      inverse: this.style.inverse,
    };

    for (let i = 0; i < codes.length; i++) {
      const code = codes[i];
      if (Number.isNaN(code)) continue;

      if (code === 0) {
        next.fg = null;
        next.bg = null;
        next.bold = false;
        next.dim = false;
        next.italic = false;
        next.underline = false;
        next.inverse = false;
      } else if (code === 1) {
        next.bold = true;
      } else if (code === 2) {
        next.dim = true;
      } else if (code === 3) {
        next.italic = true;
      } else if (code === 4) {
        next.underline = true;
      } else if (code === 7) {
        next.inverse = true;
      } else if (code === 22) {
        next.bold = false;
        next.dim = false;
      } else if (code === 23) {
        next.italic = false;
      } else if (code === 24) {
        next.underline = false;
      } else if (code === 27) {
        next.inverse = false;
      } else if (code >= 30 && code <= 37) {
        next.fg = STANDARD_COLORS[code - 30];
      } else if (code === 39) {
        next.fg = null;
      } else if (code >= 40 && code <= 47) {
        next.bg = STANDARD_COLORS[code - 40];
      } else if (code === 49) {
        next.bg = null;
      } else if (code >= 90 && code <= 97) {
        next.fg = `bright-${STANDARD_COLORS[code - 90]}`;
      } else if (code >= 100 && code <= 107) {
        next.bg = `bright-${STANDARD_COLORS[code - 100]}`;
      } else if (code === 38 || code === 48) {
        const isBg = code === 48;
        const mode = codes[i + 1];
        if (mode === 5 && i + 2 < codes.length) {
          const [r, g, b] = xterm256ToRgb(codes[i + 2]);
          const rgbStr = `rgb(${r},${g},${b})`;
          if (isBg) next.bg = rgbStr;
          else next.fg = rgbStr;
          i += 2;
        } else if (mode === 2 && i + 4 < codes.length) {
          const r = clampByte(codes[i + 2]);
          const g = clampByte(codes[i + 3]);
          const b = clampByte(codes[i + 4]);
          const rgbStr = `rgb(${r},${g},${b})`;
          if (isBg) next.bg = rgbStr;
          else next.fg = rgbStr;
          i += 4;
        }
      }
    }

    this.style = freezeStyle(next);
  }

  /**
   * Executes a parsed CSI sequence `\x1b[<params><finalChar>`.
   * @param {string} rawParams
   * @param {string} finalChar
   */
  _execCsi(rawParams, finalChar) {
    // Ignore DEC private mode sequences (e.g., ?25h, ?25l, ?1049h)
    if (rawParams.startsWith('?') || rawParams.startsWith('>') || rawParams.startsWith('=')) {
      return;
    }

    if (finalChar === 'm') {
      this._applySgr(rawParams);
      return;
    }

    const parts = rawParams.split(';').map((p) => {
      const n = Number.parseInt(p, 10);
      return Number.isNaN(n) ? 0 : n;
    });
    const p0 = parts[0] || 0;
    const p1 = parts[1] || 0;

    switch (finalChar) {
      case 'A': {
        const n = Math.max(1, p0);
        this.curRow = Math.max(0, this.curRow - n);
        this._wrapPending = false;
        break;
      }
      case 'B': {
        const n = Math.max(1, p0);
        this.curRow = Math.min(this.rows - 1, this.curRow + n);
        this._wrapPending = false;
        break;
      }
      case 'C': {
        const n = Math.max(1, p0);
        this.curCol = Math.min(this.cols - 1, this.curCol + n);
        this._wrapPending = false;
        break;
      }
      case 'D': {
        const n = Math.max(1, p0);
        this.curCol = Math.max(0, this.curCol - n);
        this._wrapPending = false;
        break;
      }
      case 'E': {
        const n = Math.max(1, p0);
        this.curRow = Math.min(this.rows - 1, this.curRow + n);
        this.curCol = 0;
        this._wrapPending = false;
        break;
      }
      case 'F': {
        const n = Math.max(1, p0);
        this.curRow = Math.max(0, this.curRow - n);
        this.curCol = 0;
        this._wrapPending = false;
        break;
      }
      case 'G': {
        const col = Math.max(1, p0);
        this.curCol = Math.min(this.cols - 1, col - 1);
        this._wrapPending = false;
        break;
      }
      case 'd': {
        const row = Math.max(1, p0);
        this.curRow = Math.min(this.rows - 1, row - 1);
        this._wrapPending = false;
        break;
      }
      case 'H':
      case 'f': {
        const row = Math.max(1, p0);
        const col = Math.max(1, p1);
        this.curRow = Math.min(this.rows - 1, row - 1);
        this.curCol = Math.min(this.cols - 1, col - 1);
        this._wrapPending = false;
        break;
      }
      case 's': {
        this._savedCursor = { row: this.curRow, col: this.curCol };
        break;
      }
      case 'u': {
        this.curRow = Math.max(0, Math.min(this.rows - 1, this._savedCursor.row));
        this.curCol = Math.max(0, Math.min(this.cols - 1, this._savedCursor.col));
        this._wrapPending = false;
        break;
      }
      case 'J': {
        const mode = p0;
        if (mode === 2 || mode === 3) {
          this.lines = Array.from({ length: this.rows }, () => []);
          if (mode === 3) {
            this.scrollback = [];
          }
          this._wrapPending = false;
        } else if (mode === 0) {
          const line = this.lines[this.curRow];
          if (line.length > this.curCol) {
            line.length = this.curCol;
          }
          this._trimNullTail(line);
          for (let r = this.curRow + 1; r < this.rows; r++) {
            this.lines[r] = [];
          }
          this._wrapPending = false;
        } else if (mode === 1) {
          for (let r = 0; r < this.curRow; r++) {
            this.lines[r] = [];
          }
          const line = this.lines[this.curRow];
          const limit = Math.min(this.curCol, line.length - 1);
          for (let c = 0; c <= limit; c++) {
            line[c] = null;
          }
          this._trimNullTail(line);
          this._wrapPending = false;
        }
        break;
      }
      case 'K': {
        const mode = p0;
        const line = this.lines[this.curRow];
        this._wrapPending = false;
        if (mode === 0) {
          if (line.length > this.curCol) {
            line.length = this.curCol;
          }
          this._trimNullTail(line);
        } else if (mode === 2) {
          this.lines[this.curRow] = [];
        } else if (mode === 1) {
          const limit = Math.min(this.curCol, line.length - 1);
          for (let c = 0; c <= limit; c++) {
            line[c] = null;
          }
          this._trimNullTail(line);
        }
        break;
      }
      default:
        break;
    }
  }

  /**
   * Streams raw PTY/command output chunk into the terminal screen buffer.
   * Handles split escape sequences cleanly across chunk boundaries.
   * @param {string} chunk
   */
  write(chunk) {
    if (chunk === null || chunk === undefined) return;
    const input = this._pendingEscape + String(chunk);
    this._pendingEscape = '';

    let i = 0;
    const len = input.length;

    while (i < len) {
      const code = input.charCodeAt(i);

      // ESC (0x1b)
      if (code === 0x1b) {
        if (i + 1 >= len) {
          this._pendingEscape = input.slice(i);
          break;
        }
        const nextCode = input.charCodeAt(i + 1);

        // CSI: ESC [ ... finalByte
        if (nextCode === 0x5b /* '[' */) {
          let j = i + 2;
          let complete = false;
          while (j < len) {
            const b = input.charCodeAt(j);
            if (b >= 0x40 && b <= 0x7e) {
              const rawParams = input.slice(i + 2, j);
              const finalChar = input[j];
              this._execCsi(rawParams, finalChar);
              i = j + 1;
              complete = true;
              break;
            }
            if (j - i > 256) {
              // Drop runaway malformed CSI
              i = j + 1;
              complete = true;
              break;
            }
            j += 1;
          }
          if (!complete) {
            this._pendingEscape = input.slice(i);
            break;
          }
          continue;
        }

        // OSC: ESC ] ... (BEL \x07 or ST \x1b\\)
        if (nextCode === 0x5d /* ']' */) {
          let j = i + 2;
          let complete = false;
          while (j < len) {
            const b = input.charCodeAt(j);
            if (b === 0x07) {
              i = j + 1;
              complete = true;
              break;
            }
            if (b === 0x1b) {
              if (j + 1 >= len) {
                break;
              }
              if (input.charCodeAt(j + 1) === 0x5c /* '\\' */) {
                i = j + 2;
                complete = true;
                break;
              }
            }
            if (j - i > 8192) {
              // Drop unbounded malformed OSC
              i = j + 1;
              complete = true;
              break;
            }
            j += 1;
          }
          if (!complete) {
            this._pendingEscape = input.slice(i);
            break;
          }
          continue;
        }

        // DCS / SOS / PM / APC: ESC P / X / ^ / _ ... ST
        if (nextCode === 0x50 || nextCode === 0x58 || nextCode === 0x5e || nextCode === 0x5f) {
          let j = i + 2;
          let complete = false;
          while (j < len) {
            const b = input.charCodeAt(j);
            if (b === 0x07) {
              i = j + 1;
              complete = true;
              break;
            }
            if (b === 0x1b) {
              if (j + 1 >= len) break;
              if (input.charCodeAt(j + 1) === 0x5c) {
                i = j + 2;
                complete = true;
                break;
              }
            }
            if (j - i > 8192) {
              i = j + 1;
              complete = true;
              break;
            }
            j += 1;
          }
          if (!complete) {
            this._pendingEscape = input.slice(i);
            break;
          }
          continue;
        }

        // G0-G3 character set designations: ESC ( X, ESC ) X, ESC * X, ESC + X
        if (nextCode === 0x28 || nextCode === 0x29 || nextCode === 0x2a || nextCode === 0x2b) {
          if (i + 2 >= len) {
            this._pendingEscape = input.slice(i);
            break;
          }
          i += 3;
          continue;
        }

        // Other 2-byte ESC sequences
        if (nextCode === 0x37 /* '7' */) {
          this._savedCursor = { row: this.curRow, col: this.curCol };
        } else if (nextCode === 0x38 /* '8' */) {
          this.curRow = Math.max(0, Math.min(this.rows - 1, this._savedCursor.row));
          this.curCol = Math.max(0, Math.min(this.cols - 1, this._savedCursor.col));
          this._wrapPending = false;
        } else if (nextCode === 0x45 /* 'E' NEL */) {
          this._wrapPending = false;
          this.curCol = 0;
          this._lineFeed();
        } else if (nextCode === 0x44 /* 'D' IND */) {
          this._wrapPending = false;
          this._lineFeed();
        } else if (nextCode === 0x4d /* 'M' RI */) {
          this._wrapPending = false;
          if (this.curRow > 0) this.curRow -= 1;
        } else if (nextCode === 0x63 /* 'c' RIS */) {
          this.clear();
        }
        i += 2;
        continue;
      }

      // Control characters
      if (code === 0x0a /* '\n' */ || code === 0x0b || code === 0x0c) {
        this._wrapPending = false;
        this.curCol = 0;
        this._lineFeed();
        i += 1;
        continue;
      }

      if (code === 0x0d /* '\r' */) {
        this._wrapPending = false;
        this.curCol = 0;
        i += 1;
        continue;
      }

      if (code === 0x08 /* '\b' */) {
        if (this._wrapPending) {
          this._wrapPending = false;
        } else if (this.curCol > 0) {
          this.curCol -= 1;
        }
        i += 1;
        continue;
      }

      if (code === 0x09 /* '\t' */) {
        if (this._wrapPending) {
          this._wrapPending = false;
          this.curCol = 0;
          this._lineFeed();
        }
        const nextStop = Math.floor(this.curCol / 8 + 1) * 8;
        this.curCol = Math.min(this.cols - 1, nextStop);
        i += 1;
        continue;
      }

      // Ignore remaining C0 controls (< 0x20) and DEL (0x7f)
      if (code < 0x20 || code === 0x7f) {
        i += 1;
        continue;
      }

      // Printable Unicode code point (preserves surrogate pairs such as emojis)
      const cp = input.codePointAt(i);
      const charLen = cp !== undefined && cp > 0xffff ? 2 : 1;
      const ch = input.slice(i, i + charLen);
      this._putChar(ch);
      i += charLen;
    }
  }

  /**
   * Collects scrollback + populated viewport lines up to the last non-empty viewport row.
   * @returns {Array<Array>}
   */
  _collectLines() {
    let lastNonEmpty = -1;
    for (let r = this.lines.length - 1; r >= 0; r--) {
      if (this.lines[r] && this.lines[r].length > 0) {
        lastNonEmpty = r;
        break;
      }
    }
    if (lastNonEmpty < 0) {
      return [...this.scrollback];
    }
    return [...this.scrollback, ...this.lines.slice(0, lastNonEmpty + 1)];
  }

  /**
   * Renders scrollback and active viewport lines as XSS-safe HTML with merged style runs.
   * @returns {string}
   */
  renderHtml() {
    const allLines = this._collectLines();
    if (allLines.length === 0) return '';

    const htmlLines = allLines.map((line) => {
      if (!line || line.length === 0) {
        return '<div class="ansi-line"><br></div>';
      }

      const runs = [];
      let curStyle = null;
      let curText = '';

      const flushRun = () => {
        if (!curText) return;
        const { className, inlineStyle } = buildRunAttributes(curStyle || DEFAULT_STYLE);
        const styleAttr = inlineStyle ? ` style="${inlineStyle}"` : '';
        runs.push(`<span class="${className}"${styleAttr}>${esc(curText)}</span>`);
        curText = '';
      };

      for (let c = 0; c < line.length; c++) {
        const cell = line[c];
        const ch = cell ? cell.ch : ' ';
        const cellStyle = cell ? cell.style : DEFAULT_STYLE;
        if (curStyle === null || cellStyle.key !== curStyle.key) {
          flushRun();
          curStyle = cellStyle;
        }
        curText += ch;
      }
      flushRun();

      return `<div class="ansi-line">${runs.join('') || '<br>'}</div>`;
    });

    return htmlLines.join('');
  }

  /**
   * Returns newline-joined plain text across scrollback and visible lines.
   * @returns {string}
   */
  getPlainText() {
    const allLines = this._collectLines();
    if (allLines.length === 0) return '';
    return allLines
      .map((line) => {
        if (!line || line.length === 0) return '';
        let out = '';
        for (let c = 0; c < line.length; c++) {
          const cell = line[c];
          out += cell ? cell.ch : ' ';
        }
        return out;
      })
      .join('\n');
  }
}
