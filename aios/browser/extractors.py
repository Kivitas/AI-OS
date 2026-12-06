from __future__ import annotations

import re
from typing import Any, Optional

from playwright.async_api import Page

from aios.core.errors import BrowserError, UsageError

EXTRACT_TEXT_JS: str = r"""
(selector) => {
    const root = selector ? document.querySelector(selector) : (document.body || document.documentElement);
    if (!root) return "";
    return root.innerText || root.textContent || "";
}
"""

EXTRACT_MARKDOWN_JS: str = r"""
(selector) => {
    const root = selector ? document.querySelector(selector) : (document.body || document.documentElement);
    if (!root) return "";

    const SKIP_TAGS = new Set(["SCRIPT", "STYLE", "NOSCRIPT", "TEMPLATE", "META", "LINK", "SVG"]);

    const isHidden = (el) => {
        if (!el || el.nodeType !== Node.ELEMENT_NODE) return false;
        if (SKIP_TAGS.has(el.tagName)) return true;
        if (el.hasAttribute("hidden") || el.getAttribute("aria-hidden") === "true") return true;
        try {
            const st = window.getComputedStyle(el);
            if (st && (st.display === "none" || st.visibility === "hidden")) return true;
        } catch (e) {}
        return false;
    };

    const inlineText = (node) => {
        if (!node) return "";
        if (node.nodeType === Node.TEXT_NODE) {
            return (node.nodeValue || "").replace(/\s+/g, " ");
        }
        if (node.nodeType !== Node.ELEMENT_NODE || isHidden(node)) return "";
        const tag = node.tagName.toLowerCase();
        if (tag === "br") return "\n";
        if (tag === "code" && !node.closest("pre")) {
            const txt = (node.textContent || "").trim();
            return txt ? "`" + txt + "`" : "";
        }
        if (tag === "a") {
            const href = node.getAttribute("href") || "";
            const txt = Array.from(node.childNodes).map(inlineText).join("").trim();
            if (!txt && !href) return "";
            if (!href) return txt;
            return `[${txt || href}](${href})`;
        }
        if (tag === "strong" || tag === "b") {
            const txt = Array.from(node.childNodes).map(inlineText).join("").trim();
            return txt ? `**${txt}**` : "";
        }
        if (tag === "em" || tag === "i") {
            const txt = Array.from(node.childNodes).map(inlineText).join("").trim();
            return txt ? `*${txt}*` : "";
        }
        if (tag === "img") {
            const alt = (node.getAttribute("alt") || "").trim();
            const src = (node.getAttribute("src") || "").trim();
            return alt ? `![${alt}](${src})` : "";
        }
        return Array.from(node.childNodes).map(inlineText).join("");
    };

    const renderTable = (tableEl) => {
        const rows = [];
        const trs = tableEl.querySelectorAll("tr");
        for (const tr of trs) {
            if (isHidden(tr)) continue;
            const cells = [];
            for (const cell of tr.querySelectorAll(":scope > th, :scope > td")) {
                const txt = (cell.innerText || cell.textContent || "").replace(/\s+/g, " ").trim().replace(/\|/g, "\\|");
                cells.push(txt);
            }
            if (cells.length > 0) rows.push(cells);
        }
        if (rows.length === 0) return "";
        const cols = Math.max(...rows.map(r => r.length));
        const padRow = (r) => {
            const copy = r.slice();
            while (copy.length < cols) copy.push("");
            return "| " + copy.join(" | ") + " |";
        };
        const out = [padRow(rows[0]), "| " + Array(cols).fill("---").join(" | ") + " |"];
        for (let i = 1; i < rows.length; i++) {
            out.push(padRow(rows[i]));
        }
        return "\n" + out.join("\n") + "\n";
    };

    const renderList = (listEl, depth = 0) => {
        const ordered = listEl.tagName.toLowerCase() === "ol";
        const indent = "  ".repeat(depth);
        const lines = [];
        let idx = 1;
        for (const child of listEl.children) {
            if (child.tagName.toLowerCase() !== "li" || isHidden(child)) continue;
            const prefix = ordered ? `${idx}. ` : "- ";
            idx += 1;
            const textParts = [];
            const nested = [];
            for (const c of child.childNodes) {
                if (c.nodeType === Node.ELEMENT_NODE && (c.tagName === "UL" || c.tagName === "OL")) {
                    nested.push(renderList(c, depth + 1));
                } else {
                    textParts.push(inlineText(c));
                }
            }
            const lineTxt = textParts.join("").replace(/\s+/g, " ").trim();
            if (lineTxt) lines.push(`${indent}${prefix}${lineTxt}`);
            for (const n of nested) {
                if (n) lines.push(n);
            }
        }
        return lines.join("\n");
    };

    const renderBlock = (node) => {
        if (!node) return "";
        if (node.nodeType === Node.TEXT_NODE) {
            const t = (node.nodeValue || "").replace(/\s+/g, " ").trim();
            return t;
        }
        if (node.nodeType !== Node.ELEMENT_NODE || isHidden(node)) return "";

        const tag = node.tagName.toLowerCase();
        if (/^h[1-6]$/.test(tag)) {
            const lvl = Number(tag.slice(1));
            const txt = Array.from(node.childNodes).map(inlineText).join("").replace(/\s+/g, " ").trim();
            return txt ? `\n${"#".repeat(lvl)} ${txt}\n` : "";
        }
        if (tag === "pre") {
            const codeEl = node.querySelector("code");
            const langClass = codeEl ? (codeEl.className || "") : (node.className || "");
            const match = langClass.match(/language-([a-zA-Z0-9_-]+)/);
            const lang = match ? match[1] : "";
            const code = (codeEl ? codeEl.textContent : node.textContent) || "";
            return `\n\`\`\`${lang}\n${code.replace(/\n+$/, "")}\n\`\`\`\n`;
        }
        if (tag === "blockquote") {
            const txt = Array.from(node.childNodes).map(renderBlock).join("\n").trim();
            if (!txt) return "";
            return "\n" + txt.split("\n").map(l => `> ${l}`).join("\n") + "\n";
        }
        if (tag === "ul" || tag === "ol") {
            const l = renderList(node, 0);
            return l ? `\n${l}\n` : "";
        }
        if (tag === "table") {
            return renderTable(node);
        }
        if (tag === "hr") {
            return "\n---\n";
        }
        if (tag === "p") {
            const txt = Array.from(node.childNodes).map(inlineText).join("").replace(/\s+/g, " ").trim();
            return txt ? `\n${txt}\n` : "";
        }
        if (tag === "br") {
            return "\n";
        }
        if (tag === "a" || tag === "strong" || tag === "b" || tag === "em" || tag === "i" || tag === "code" || tag === "span" || tag === "img") {
            return inlineText(node);
        }

        const parts = [];
        for (const c of node.childNodes) {
            const r = renderBlock(c);
            if (r) parts.push(r);
        }
        const joined = parts.join(" ").replace(/[ \t]+\n/g, "\n").replace(/\n[ \t]+/g, "\n");
        const isBlockTag = ["div", "section", "article", "main", "header", "footer", "aside", "nav", "form", "fieldset", "figure", "figcaption"].includes(tag);
        return isBlockTag && joined.trim() ? `\n${joined.trim()}\n` : joined;
    };

    const raw = renderBlock(root);
    return raw.replace(/\n{3,}/g, "\n\n").trim();
}
"""

EXTRACT_ARTICLE_JS: str = r"""
(selector) => {
    const docRoot = selector ? document.querySelector(selector) : (document.body || document.documentElement);
    if (!docRoot) {
        return { title: document.title || "", markdown: "", word_count: 0 };
    }

    const SKIP_TAGS = new Set(["SCRIPT", "STYLE", "NOSCRIPT", "TEMPLATE", "META", "LINK", "SVG"]);
    const BOILERPLATE_TAGS = new Set(["NAV", "HEADER", "FOOTER", "ASIDE"]);
    const BOILERPLATE_ROLES = new Set(["navigation", "banner", "contentinfo", "complementary", "dialog", "alertdialog"]);
    const BOILERPLATE_RE = /(^|[\s_-])(cookie|consent|gdpr|banner|popup|modal|advert|ad-slot|adsense|promo|newsletter|subscribe|sidebar|social-share|share-buttons|breadcrumb|related-posts|comments)([\s_-]|$)/i;

    const isHidden = (el) => {
        if (!el || el.nodeType !== Node.ELEMENT_NODE) return false;
        if (SKIP_TAGS.has(el.tagName)) return true;
        if (el.hasAttribute("hidden") || el.getAttribute("aria-hidden") === "true") return true;
        try {
            const st = window.getComputedStyle(el);
            if (st && (st.display === "none" || st.visibility === "hidden")) return true;
        } catch (e) {}
        return false;
    };

    const isBoilerplate = (el) => {
        if (!el || el.nodeType !== Node.ELEMENT_NODE) return false;
        if (BOILERPLATE_TAGS.has(el.tagName)) return true;
        const role = (el.getAttribute("role") || "").trim().toLowerCase();
        if (BOILERPLATE_ROLES.has(role)) return true;
        const sig = `${el.id || ""} ${typeof el.className === "string" ? el.className : ""}`;
        if (sig.trim() && BOILERPLATE_RE.test(sig)) return true;
        return false;
    };

    const measureTextAndLinks = (el) => {
        let totalText = 0;
        let linkText = 0;
        let paragraphCount = 0;
        const walk = (node, inLink) => {
            if (!node) return;
            if (node.nodeType === Node.TEXT_NODE) {
                const len = (node.nodeValue || "").replace(/\s+/g, " ").trim().length;
                totalText += len;
                if (inLink) linkText += len;
                return;
            }
            if (node.nodeType !== Node.ELEMENT_NODE) return;
            if (isHidden(node) || isBoilerplate(node)) return;
            const tag = node.tagName.toLowerCase();
            if (tag === "p") paragraphCount += 1;
            const nextInLink = inLink || tag === "a";
            for (const c of node.childNodes) walk(c, nextInLink);
        };
        walk(el, false);
        return { totalText, linkText, paragraphCount };
    };

    let bestEl = docRoot;
    if (!selector) {
        const candidates = Array.from(docRoot.querySelectorAll("article, main, [role='main'], section, div"));
        let bestScore = -1;
        for (const cand of candidates) {
            if (isHidden(cand) || isBoilerplate(cand)) continue;
            const { totalText, linkText, paragraphCount } = measureTextAndLinks(cand);
            if (totalText < 40) continue;
            const linkRatio = linkText / Math.max(totalText, 1);
            if (linkRatio > 0.6) continue;
            const nonLinkText = totalText - linkText;
            const tag = cand.tagName.toLowerCase();
            let tagBonus = 1.0;
            if (tag === "article") tagBonus = 1.5;
            else if (tag === "main" || cand.getAttribute("role") === "main") tagBonus = 1.35;
            else if (tag === "section") tagBonus = 1.1;
            const score = nonLinkText * (1.0 - linkRatio) * tagBonus + (paragraphCount * 25);
            if (score > bestScore) {
                bestScore = score;
                bestEl = cand;
            }
        }
    }

    const inlineText = (node) => {
        if (!node) return "";
        if (node.nodeType === Node.TEXT_NODE) {
            return (node.nodeValue || "").replace(/\s+/g, " ");
        }
        if (node.nodeType !== Node.ELEMENT_NODE || isHidden(node) || isBoilerplate(node)) return "";
        const tag = node.tagName.toLowerCase();
        if (tag === "br") return "\n";
        if (tag === "code" && !node.closest("pre")) {
            const txt = (node.textContent || "").trim();
            return txt ? "`" + txt + "`" : "";
        }
        if (tag === "a") {
            const href = node.getAttribute("href") || "";
            const txt = Array.from(node.childNodes).map(inlineText).join("").trim();
            if (!txt && !href) return "";
            if (!href) return txt;
            return `[${txt || href}](${href})`;
        }
        if (tag === "strong" || tag === "b") {
            const txt = Array.from(node.childNodes).map(inlineText).join("").trim();
            return txt ? `**${txt}**` : "";
        }
        if (tag === "em" || tag === "i") {
            const txt = Array.from(node.childNodes).map(inlineText).join("").trim();
            return txt ? `*${txt}*` : "";
        }
        return Array.from(node.childNodes).map(inlineText).join("");
    };

    const renderList = (listEl, depth = 0) => {
        const ordered = listEl.tagName.toLowerCase() === "ol";
        const indent = "  ".repeat(depth);
        const lines = [];
        let idx = 1;
        for (const child of listEl.children) {
            if (child.tagName.toLowerCase() !== "li" || isHidden(child) || isBoilerplate(child)) continue;
            const prefix = ordered ? `${idx}. ` : "- ";
            idx += 1;
            const textParts = [];
            const nested = [];
            for (const c of child.childNodes) {
                if (c.nodeType === Node.ELEMENT_NODE && (c.tagName === "UL" || c.tagName === "OL")) {
                    nested.push(renderList(c, depth + 1));
                } else {
                    textParts.push(inlineText(c));
                }
            }
            const lineTxt = textParts.join("").replace(/\s+/g, " ").trim();
            if (lineTxt) lines.push(`${indent}${prefix}${lineTxt}`);
            for (const n of nested) {
                if (n) lines.push(n);
            }
        }
        return lines.join("\n");
    };

    const renderBlock = (node) => {
        if (!node) return "";
        if (node.nodeType === Node.TEXT_NODE) {
            return (node.nodeValue || "").replace(/\s+/g, " ").trim();
        }
        if (node.nodeType !== Node.ELEMENT_NODE || isHidden(node) || isBoilerplate(node)) return "";

        const tag = node.tagName.toLowerCase();
        if (/^h[1-6]$/.test(tag)) {
            const lvl = Number(tag.slice(1));
            const txt = Array.from(node.childNodes).map(inlineText).join("").replace(/\s+/g, " ").trim();
            return txt ? `\n${"#".repeat(lvl)} ${txt}\n` : "";
        }
        if (tag === "pre") {
            const codeEl = node.querySelector("code");
            const langClass = codeEl ? (codeEl.className || "") : (node.className || "");
            const match = langClass.match(/language-([a-zA-Z0-9_-]+)/);
            const lang = match ? match[1] : "";
            const code = (codeEl ? codeEl.textContent : node.textContent) || "";
            return `\n\`\`\`${lang}\n${code.replace(/\n+$/, "")}\n\`\`\`\n`;
        }
        if (tag === "blockquote") {
            const txt = Array.from(node.childNodes).map(renderBlock).join("\n").trim();
            if (!txt) return "";
            return "\n" + txt.split("\n").map(l => `> ${l}`).join("\n") + "\n";
        }
        if (tag === "ul" || tag === "ol") {
            const l = renderList(node, 0);
            return l ? `\n${l}\n` : "";
        }
        if (tag === "hr") {
            return "\n---\n";
        }
        if (tag === "p") {
            const txt = Array.from(node.childNodes).map(inlineText).join("").replace(/\s+/g, " ").trim();
            return txt ? `\n${txt}\n` : "";
        }
        if (tag === "br") return "\n";
        if (tag === "a" || tag === "strong" || tag === "b" || tag === "em" || tag === "i" || tag === "code" || tag === "span") {
            return inlineText(node);
        }

        const parts = [];
        for (const c of node.childNodes) {
            const r = renderBlock(c);
            if (r) parts.push(r);
        }
        const joined = parts.join(" ").replace(/[ \t]+\n/g, "\n").replace(/\n[ \t]+/g, "\n");
        const isBlockTag = ["div", "section", "article", "main", "form", "fieldset", "figure", "figcaption"].includes(tag);
        return isBlockTag && joined.trim() ? `\n${joined.trim()}\n` : joined;
    };

    const markdown = renderBlock(bestEl).replace(/\n{3,}/g, "\n\n").trim();
    const h1 = bestEl.querySelector("h1") || document.querySelector("h1");
    const title = (h1 && (h1.innerText || h1.textContent || "").trim()) || (document.title || "").trim();
    const plainWords = markdown.replace(/[#*`>\[\]()]/g, " ").trim().split(/\s+/).filter(Boolean);

    return {
        title,
        markdown,
        word_count: plainWords.length
    };
}
"""

EXTRACT_LINKS_JS: str = r"""
(selector) => {
    const root = selector ? document.querySelector(selector) : (document.body || document.documentElement);
    if (!root) return [];
    const seen = new Set();
    const out = [];
    const anchors = root.querySelectorAll("a[href]");
    for (const a of anchors) {
        const href = a.href || a.getAttribute("href") || "";
        if (!href) continue;
        const text = (a.innerText || a.textContent || a.getAttribute("aria-label") || "").replace(/\s+/g, " ").trim();
        const key = text + "\0" + href;
        if (seen.has(key)) continue;
        seen.add(key);
        out.push({ text, href });
    }
    return out;
}
"""

EXTRACT_TABLES_JS: str = r"""
(selector) => {
    const root = selector ? document.querySelector(selector) : (document.body || document.documentElement);
    if (!root) return [];
    const tables = root.tagName && root.tagName.toLowerCase() === "table"
        ? [root]
        : Array.from(root.querySelectorAll("table"));
    const out = [];
    for (const tbl of tables) {
        const captionEl = tbl.querySelector(":scope > caption");
        const caption = captionEl ? (captionEl.innerText || captionEl.textContent || "").replace(/\s+/g, " ").trim() : "";
        let headers = [];
        const rows = [];

        const theadRow = tbl.querySelector("thead tr");
        if (theadRow) {
            headers = Array.from(theadRow.querySelectorAll("th, td")).map(c => (c.innerText || c.textContent || "").replace(/\s+/g, " ").trim());
        }

        const bodyRows = tbl.querySelectorAll("tbody > tr, :scope > tr");
        for (const tr of bodyRows) {
            if (theadRow && tr === theadRow) continue;
            const ths = Array.from(tr.querySelectorAll(":scope > th"));
            const tds = Array.from(tr.querySelectorAll(":scope > td"));
            if (headers.length === 0 && ths.length > 0 && tds.length === 0) {
                headers = ths.map(c => (c.innerText || c.textContent || "").replace(/\s+/g, " ").trim());
                continue;
            }
            const cells = Array.from(tr.querySelectorAll(":scope > th, :scope > td")).map(
                c => (c.innerText || c.textContent || "").replace(/\s+/g, " ").trim()
            );
            if (cells.length > 0) rows.push(cells);
        }
        out.push({ caption, headers, rows });
    }
    return out;
}
"""


def normalize_extracted_text(raw: str) -> str:
    """Collapse excessive whitespace while preserving paragraph breaks."""
    if not raw:
        return ""
    lines = [re.sub(r"[ \t]+", " ", line).strip() for line in raw.splitlines()]
    collapsed = "\n".join(lines)
    collapsed = re.sub(r"\n{3,}", "\n\n", collapsed)
    return collapsed.strip()


async def extract_from_page(
    page: Page,
    mode: str = "markdown",
    selector: Optional[str] = None,
) -> Any:
    """Extract structured content from a Playwright Page."""
    norm_mode = (mode or "markdown").strip().lower()
    if norm_mode not in {"text", "markdown", "links", "tables", "article"}:
        raise UsageError(
            f"Unsupported extract mode '{mode}'. Expected one of: text, markdown, links, tables, article",
            details={"mode": mode},
        )

    try:
        if norm_mode == "text":
            raw = await page.evaluate(EXTRACT_TEXT_JS, selector)
            return normalize_extracted_text(raw or "")
        if norm_mode == "markdown":
            raw = await page.evaluate(EXTRACT_MARKDOWN_JS, selector)
            return (raw or "").strip()
        if norm_mode == "article":
            return await page.evaluate(EXTRACT_ARTICLE_JS, selector)
        if norm_mode == "links":
            return await page.evaluate(EXTRACT_LINKS_JS, selector)
        if norm_mode == "tables":
            return await page.evaluate(EXTRACT_TABLES_JS, selector)
    except Exception as exc:
        raise BrowserError(
            f"Extraction failed in mode '{norm_mode}': {exc}",
            details={"mode": norm_mode, "selector": selector},
        ) from exc
