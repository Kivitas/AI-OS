from __future__ import annotations

from typing import Sequence

from aios.browser.models import A11yNode

A11Y_WALKER_JS: str = r"""
(options) => {
    const opts = options || {};
    const interactiveOnly = Boolean(opts.interactiveOnly);
    const maxDepth = typeof opts.maxDepth === "number" ? opts.maxDepth : 12;
    const scopeSelector = opts.scopeSelector || null;
    const scopeKey = opts.scopeKey || null;

    if (!window.__aiosRefs || !(window.__aiosRefs instanceof Map)) {
        window.__aiosRefs = new Map();
    } else if (!scopeKey) {
        window.__aiosRefs.clear();
    }

    let keyCounter = window.__aiosRefs.size;
    const nextKey = () => {
        keyCounter += 1;
        return "k_" + keyCounter;
    };

    const SKIP_TAGS = new Set(["SCRIPT", "STYLE", "NOSCRIPT", "TEMPLATE", "META", "LINK", "BASE", "TITLE"]);
    const INTERACTIVE_ROLES = new Set([
        "button", "link", "textbox", "searchbox", "combobox", "listbox",
        "option", "checkbox", "radio", "switch", "tab", "menuitem",
        "menuitemcheckbox", "menuitemradio", "slider", "spinbutton", "treeitem"
    ]);
    const KEY_SEMANTIC_ROLES = new Set([
        "heading", "dialog", "alertdialog", "table", "grid", "navigation",
        "main", "banner", "contentinfo", "complementary", "form", "region",
        "alert", "status", "img", "iframe"
    ]);
    const CONTAINER_ROLES = new Set([
        "generic", "group", "region", "section", "list", "table", "row",
        "rowgroup", "grid", "toolbar", "tablist", "menu", "menubar",
        "navigation", "main", "banner", "contentinfo", "complementary",
        "form", "dialog", "alertdialog", "article", "document", "application"
    ]);

    const normalizeText = (s, cap = 200) => {
        if (!s) return "";
        const cleaned = String(s).replace(/\s+/g, " ").trim();
        if (cleaned.length > cap) {
            return cleaned.slice(0, cap).trimEnd() + "...";
        }
        return cleaned;
    };

    const hiddenCache = new WeakMap();
    const isHidden = (el) => {
        if (!el || el.nodeType !== Node.ELEMENT_NODE) return true;
        if (hiddenCache.has(el)) return hiddenCache.get(el);
        let hidden = false;
        if (SKIP_TAGS.has(el.tagName)) {
            hidden = true;
        } else if (el.hasAttribute("inert") || el.hasAttribute("hidden")) {
            hidden = true;
        } else {
            const ariaHidden = el.getAttribute("aria-hidden");
            if (ariaHidden && ariaHidden.toLowerCase() === "true") {
                hidden = true;
            } else {
                try {
                    const style = window.getComputedStyle(el);
                    if (style && (style.display === "none" || style.visibility === "hidden" || style.visibility === "collapse")) {
                        hidden = true;
                    }
                } catch (e) {
                    hidden = false;
                }
            }
        }
        hiddenCache.set(el, hidden);
        return hidden;
    };

    const getImplicitRole = (el) => {
        const tag = el.tagName.toLowerCase();
        switch (tag) {
            case "a":
                return el.hasAttribute("href") ? "link" : "";
            case "area":
                return el.hasAttribute("href") ? "link" : "";
            case "button":
                return "button";
            case "summary":
                return "button";
            case "iframe":
                return "iframe";
            case "input": {
                const t = (el.getAttribute("type") || "text").toLowerCase();
                if (t === "hidden") return "";
                if (t === "checkbox") return "checkbox";
                if (t === "radio") return "radio";
                if (t === "range") return "slider";
                if (t === "number") return "spinbutton";
                if (t === "search") return "searchbox";
                if (t === "button" || t === "submit" || t === "reset" || t === "image") return "button";
                if (el.hasAttribute("list")) return "combobox";
                return "textbox";
            }
            case "textarea":
                return "textbox";
            case "select":
                return el.hasAttribute("multiple") || Number(el.getAttribute("size") || 1) > 1
                    ? "listbox"
                    : "combobox";
            case "option":
                return "option";
            case "optgroup":
                return "group";
            case "h1":
            case "h2":
            case "h3":
            case "h4":
            case "h5":
            case "h6":
                return "heading";
            case "nav":
                return "navigation";
            case "main":
                return "main";
            case "header":
                return el.closest("article, aside, main, nav, section") ? "" : "banner";
            case "footer":
                return el.closest("article, aside, main, nav, section") ? "" : "contentinfo";
            case "aside":
                return "complementary";
            case "form":
                return "form";
            case "section":
                return (el.hasAttribute("aria-label") || el.hasAttribute("aria-labelledby"))
                    ? "region"
                    : "";
            case "article":
                return "article";
            case "table":
                return "table";
            case "thead":
            case "tbody":
            case "tfoot":
                return "rowgroup";
            case "tr":
                return "row";
            case "th":
                return el.getAttribute("scope") === "row" ? "rowheader" : "columnheader";
            case "td":
                return "cell";
            case "ul":
            case "ol":
            case "menu":
                return "list";
            case "li":
                return "listitem";
            case "dialog":
                return "dialog";
            case "img":
                return el.getAttribute("alt") === "" ? "presentation" : "img";
            case "svg":
                return (el.hasAttribute("aria-label") || el.hasAttribute("aria-labelledby")) ? "img" : "";
            case "progress":
                return "progressbar";
            case "hr":
                return "separator";
            case "fieldset":
                return "group";
            case "details":
                return "group";
            case "output":
                return "status";
            default:
                return "";
        }
    };

    const getRole = (el) => {
        const tag = el.tagName.toLowerCase();
        if (tag === "iframe") return "iframe";
        const explicit = el.getAttribute("role");
        if (explicit) {
            const first = explicit.trim().split(/\s+/)[0].toLowerCase();
            if (first) return first;
        }
        return getImplicitRole(el);
    };

    const getVisibleText = (el) => {
        if (!el) return "";
        const parts = [];
        const collect = (node) => {
            if (!node) return;
            if (node.nodeType === Node.TEXT_NODE) {
                const txt = node.nodeValue;
                if (txt && txt.trim()) parts.push(txt.trim());
                return;
            }
            if (node.nodeType !== Node.ELEMENT_NODE) return;
            if (isHidden(node)) return;
            if (node.tagName === "SLOT" && typeof node.assignedNodes === "function") {
                const assigned = node.assignedNodes({ flatten: true });
                for (const a of assigned) collect(a);
                return;
            }
            if (node.shadowRoot) {
                for (const sc of node.shadowRoot.childNodes) collect(sc);
                return;
            }
            for (const c of node.childNodes) collect(c);
        };
        collect(el);
        return normalizeText(parts.join(" "), 200);
    };

    const getDirectText = (el) => {
        const parts = [];
        for (const child of el.childNodes) {
            if (child.nodeType === Node.TEXT_NODE && child.nodeValue) {
                const t = child.nodeValue.trim();
                if (t) parts.push(t);
            }
        }
        return normalizeText(parts.join(" "), 200);
    };

    const getAssociatedLabelText = (el) => {
        const rootNode = el.getRootNode();
        const id = el.getAttribute("id");
        if (id && rootNode && typeof rootNode.querySelectorAll === "function") {
            try {
                const escaped = (window.CSS && CSS.escape) ? CSS.escape(id) : id.replace(/"/g, '\\"');
                const labels = rootNode.querySelectorAll('label[for="' + escaped + '"]');
                if (labels && labels.length > 0) {
                    const texts = [];
                    for (const lbl of labels) {
                        if (!isHidden(lbl)) {
                            const t = getVisibleText(lbl);
                            if (t) texts.push(t);
                        }
                    }
                    if (texts.length > 0) return normalizeText(texts.join(" "), 200);
                }
            } catch (e) {}
        }
        if (el.labels && el.labels.length > 0) {
            const texts = [];
            for (const lbl of el.labels) {
                if (!isHidden(lbl)) {
                    const t = getVisibleText(lbl);
                    if (t) texts.push(t);
                }
            }
            if (texts.length > 0) return normalizeText(texts.join(" "), 200);
        }
        const wrapping = el.closest("label");
        if (wrapping && !isHidden(wrapping)) {
            const cloneText = [];
            const walkLabel = (node) => {
                if (node === el) return;
                if (node.nodeType === Node.TEXT_NODE) {
                    const t = node.nodeValue ? node.nodeValue.trim() : "";
                    if (t) cloneText.push(t);
                    return;
                }
                if (node.nodeType === Node.ELEMENT_NODE && !isHidden(node)) {
                    for (const c of node.childNodes) walkLabel(c);
                }
            };
            walkLabel(wrapping);
            if (cloneText.length > 0) return normalizeText(cloneText.join(" "), 200);
        }
        return "";
    };

    const getAccName = (el, role) => {
        const labelledBy = el.getAttribute("aria-labelledby");
        if (labelledBy) {
            const rootNode = el.getRootNode();
            const doc = rootNode && rootNode.getElementById ? rootNode : document;
            const ids = labelledBy.trim().split(/\s+/);
            const parts = [];
            for (const id of ids) {
                let target = null;
                if (doc.getElementById) target = doc.getElementById(id);
                if (!target && rootNode !== document) target = document.getElementById(id);
                if (target) {
                    const t = normalizeText(target.textContent || "", 200);
                    if (t) parts.push(t);
                }
            }
            if (parts.length > 0) return normalizeText(parts.join(" "), 200);
        }

        const ariaLabel = el.getAttribute("aria-label");
        if (ariaLabel && ariaLabel.trim()) {
            return normalizeText(ariaLabel, 200);
        }

        const tag = el.tagName.toLowerCase();
        if (tag === "iframe") {
            const titleAttr = el.getAttribute("title");
            if (titleAttr && titleAttr.trim()) return normalizeText(titleAttr, 200);
            const nameAttr = el.getAttribute("name");
            if (nameAttr && nameAttr.trim()) return normalizeText(nameAttr, 200);
            const srcAttr = el.getAttribute("src");
            if (srcAttr && srcAttr.trim()) return normalizeText(srcAttr, 200);
            return "frame";
        }

        if (tag === "input" || tag === "textarea" || tag === "select") {
            const lbl = getAssociatedLabelText(el);
            if (lbl) return lbl;
            if (tag === "input") {
                const t = (el.getAttribute("type") || "text").toLowerCase();
                if (t === "button" || t === "submit" || t === "reset") {
                    const val = el.getAttribute("value") || el.value;
                    if (val && String(val).trim()) return normalizeText(val, 200);
                    if (t === "submit") return "Submit";
                    if (t === "reset") return "Reset";
                }
                if (t === "image") {
                    const alt = el.getAttribute("alt");
                    if (alt && alt.trim()) return normalizeText(alt, 200);
                }
            }
            const ph = el.getAttribute("placeholder");
            if (ph && ph.trim()) return normalizeText(ph, 200);
        }

        if (tag === "img" || tag === "area") {
            const alt = el.getAttribute("alt");
            if (alt && alt.trim()) return normalizeText(alt, 200);
        }

        if (tag === "fieldset") {
            const legend = el.querySelector(":scope > legend");
            if (legend && !isHidden(legend)) {
                const lt = getVisibleText(legend);
                if (lt) return lt;
            }
        }

        if (tag === "table") {
            const caption = el.querySelector(":scope > caption");
            if (caption && !isHidden(caption)) {
                const ct = getVisibleText(caption);
                if (ct) return ct;
            }
        }

        if (
            role === "button" || role === "link" || role === "heading" ||
            role === "tab" || role === "menuitem" || role === "menuitemcheckbox" ||
            role === "menuitemradio" || role === "option" || role === "checkbox" ||
            role === "radio" || role === "switch" || role === "columnheader" ||
            role === "rowheader" || role === "cell" || role === "listitem" ||
            role === "treeitem" || role === "alert" || role === "status"
        ) {
            const txt = getVisibleText(el);
            if (txt) return txt;
        }

        const title = el.getAttribute("title");
        if (title && title.trim()) return normalizeText(title, 200);

        if (role === "generic" || role === "text" || !role) {
            return getDirectText(el);
        }
        return "";
    };

    const isInteractive = (el, role) => {
        if (INTERACTIVE_ROLES.has(role)) return true;
        if (el.isContentEditable) return true;
        const tabIdx = el.getAttribute("tabindex");
        if (tabIdx !== null && tabIdx !== "") {
            const parsed = Number(tabIdx);
            if (!Number.isNaN(parsed) && parsed >= 0) return true;
        }
        if (el.hasAttribute("onclick") && role !== "generic" && role !== "") return true;
        return false;
    };

    const getChildrenElements = (el) => {
        if (el.tagName === "SLOT" && typeof el.assignedElements === "function") {
            const assigned = el.assignedElements({ flatten: true });
            if (assigned && assigned.length > 0) {
                return assigned;
            }
            return Array.from(el.children);
        }
        // When a host has a shadowRoot, traverse shadowRoot only so light-DOM slotted
        // elements are visited at their projected <slot> position (avoiding duplicates).
        if (el.shadowRoot) {
            return Array.from(el.shadowRoot.children);
        }
        return Array.from(el.children);
    };

    const getBBox = (el) => {
        try {
            const r = el.getBoundingClientRect();
            return {
                x: Math.round(r.x * 100) / 100,
                y: Math.round(r.y * 100) / 100,
                width: Math.round(r.width * 100) / 100,
                height: Math.round(r.height * 100) / 100
            };
        } catch (e) {
            return null;
        }
    };

    const visitedElements = new WeakSet();

    const buildNode = (el, depth) => {
        if (!el || el.nodeType !== Node.ELEMENT_NODE) return [];
        if (visitedElements.has(el)) return [];
        if (depth > maxDepth) return [];
        if (isHidden(el)) return [];
        visitedElements.add(el);

        const tag = el.tagName.toLowerCase();
        if (tag === "slot") {
            const passThrough = [];
            for (const child of getChildrenElements(el)) {
                passThrough.push(...buildNode(child, depth));
            }
            return passThrough;
        }

        const role = getRole(el);
        if (role === "presentation" || role === "none") {
            const passThrough = [];
            for (const child of getChildrenElements(el)) {
                passThrough.push(...buildNode(child, depth));
            }
            return passThrough;
        }

        const isIframe = tag === "iframe";
        const interactive = !isIframe && isInteractive(el, role);
        const name = getAccName(el, role);

        const childrenNodes = [];
        if (!isIframe) {
            for (const child of getChildrenElements(el)) {
                childrenNodes.push(...buildNode(child, depth + 1));
            }
        }

        const isMeaningfulSemantic = Boolean(
            role && (
                isIframe ||
                interactive ||
                KEY_SEMANTIC_ROLES.has(role) ||
                role === "listitem" ||
                role === "cell" ||
                role === "columnheader" ||
                role === "rowheader" ||
                role === "row" ||
                (name && role !== "generic")
            )
        );

        if (interactiveOnly && !isIframe) {
            if (!interactive) {
                return childrenNodes;
            }
        } else if (!interactiveOnly && !isIframe) {
            if (!isMeaningfulSemantic) {
                const directText = getDirectText(el);
                if (!role && !directText) {
                    return childrenNodes;
                }
                if (!role && directText) {
                    const textNode = {
                        ref: null,
                        local_key: null,
                        role: "text",
                        name: directText,
                        interactive: false,
                        value: null,
                        disabled: false,
                        checked: null,
                        selected: null,
                        expanded: null,
                        required: false,
                        readonly: false,
                        level: null,
                        href: null,
                        frame_name: null,
                        frame_src: null,
                        bbox: null,
                        children: childrenNodes
                    };
                    return [textNode];
                }
                if (role && !name && CONTAINER_ROLES.has(role) && !interactive && !KEY_SEMANTIC_ROLES.has(role)) {
                    return childrenNodes;
                }
                if (!name && childrenNodes.length === 0) {
                    return [];
                }
            }
        }

        const shouldRegisterRef = isIframe || interactive || KEY_SEMANTIC_ROLES.has(role);
        let localKey = null;
        if (shouldRegisterRef) {
            localKey = nextKey();
            window.__aiosRefs.set(localKey, el);
        }

        let value = null;
        if (tag === "input") {
            const t = (el.getAttribute("type") || "text").toLowerCase();
            if (t !== "checkbox" && t !== "radio" && t !== "button" && t !== "submit" && t !== "reset" && t !== "password") {
                if (el.value !== undefined && el.value !== "") {
                    value = normalizeText(String(el.value), 200);
                }
            } else if (t === "password" && el.value) {
                value = "***";
            }
        } else if (tag === "textarea") {
            if (el.value !== undefined && el.value !== "") {
                value = normalizeText(String(el.value), 200);
            }
        } else if (tag === "select") {
            if (el.selectedOptions && el.selectedOptions.length > 0) {
                const selTexts = Array.from(el.selectedOptions).map(o => normalizeText(o.textContent || o.value, 100));
                value = normalizeText(selTexts.join(", "), 200);
            } else if (el.value !== undefined && el.value !== "") {
                value = normalizeText(String(el.value), 200);
            }
        } else if (el.isContentEditable) {
            const cv = normalizeText(el.innerText || el.textContent || "", 200);
            if (cv) value = cv;
        }

        let checked = null;
        if (tag === "input") {
            const t = (el.getAttribute("type") || "").toLowerCase();
            if (t === "checkbox" || t === "radio") {
                checked = Boolean(el.checked);
            }
        } else if (el.hasAttribute("aria-checked")) {
            const ac = el.getAttribute("aria-checked");
            if (ac === "true") checked = true;
            else if (ac === "false") checked = false;
        }

        let selected = null;
        if (tag === "option") {
            selected = Boolean(el.selected);
        } else if (el.hasAttribute("aria-selected")) {
            const as = el.getAttribute("aria-selected");
            if (as === "true") selected = true;
            else if (as === "false") selected = false;
        }

        let expanded = null;
        if (el.hasAttribute("aria-expanded")) {
            const ae = el.getAttribute("aria-expanded");
            if (ae === "true") expanded = true;
            else if (ae === "false") expanded = false;
        } else if (tag === "details") {
            expanded = Boolean(el.open);
        }

        const disabled = Boolean(
            el.disabled ||
            el.getAttribute("aria-disabled") === "true"
        );
        const required = Boolean(
            el.required ||
            el.getAttribute("aria-required") === "true"
        );
        const readonly = Boolean(
            el.readOnly ||
            el.getAttribute("aria-readonly") === "true"
        );

        let level = null;
        if (role === "heading") {
            const ariaLevel = el.getAttribute("aria-level");
            if (ariaLevel && !Number.isNaN(Number(ariaLevel))) {
                level = Number(ariaLevel);
            } else if (/^h[1-6]$/.test(tag)) {
                level = Number(tag.slice(1));
            }
        }

        let href = null;
        if (role === "link" && el.hasAttribute("href")) {
            href = el.getAttribute("href");
        }

        const frameName = isIframe ? (el.getAttribute("name") || el.getAttribute("id") || "") : null;
        const frameSrc = isIframe ? (el.getAttribute("src") || "") : null;

        const node = {
            ref: null,
            local_key: localKey,
            role: role || "generic",
            name: name || "",
            interactive,
            value,
            disabled,
            checked,
            selected,
            expanded,
            required,
            readonly,
            level,
            href,
            frame_name: frameName,
            frame_src: frameSrc,
            bbox: shouldRegisterRef ? getBBox(el) : null,
            children: childrenNodes
        };

        return [node];
    };

    let rootEl = document.body || document.documentElement;
    if (scopeKey && window.__aiosRefs.has(scopeKey)) {
        const scoped = window.__aiosRefs.get(scopeKey);
        if (scoped && scoped.isConnected) rootEl = scoped;
    } else if (scopeSelector) {
        try {
            const found = document.querySelector(scopeSelector);
            if (found) rootEl = found;
        } catch (e) {
            return { error: "Invalid scope selector: " + scopeSelector, nodes: [] };
        }
    }

    if (!rootEl) {
        return { title: document.title || "", url: location.href || "", nodes: [] };
    }

    let nodes = [];
    if (rootEl === document.body || rootEl === document.documentElement) {
        for (const child of getChildrenElements(rootEl)) {
            nodes.push(...buildNode(child, 0));
        }
    } else {
        nodes = buildNode(rootEl, 0);
    }

    return {
        title: document.title || "",
        url: location.href || "",
        nodes
    };
}
"""


def _format_node_line(node: A11yNode) -> str:
    parts: list[str] = []
    if node.ref:
        parts.append(f"[{node.ref}]")
    parts.append(node.role)
    if node.name:
        escaped_name = node.name.replace('"', '\\"')
        parts.append(f'"{escaped_name}"')

    attrs: list[str] = []
    if node.level is not None:
        attrs.append(f"[level={node.level}]")
    if node.value is not None:
        escaped_val = node.value.replace('"', '\\"')
        attrs.append(f'[value="{escaped_val}"]')
    if node.checked is not None:
        attrs.append(f"[checked={'true' if node.checked else 'false'}]")
    if node.selected is not None:
        attrs.append(f"[selected={'true' if node.selected else 'false'}]")
    if node.expanded is not None:
        attrs.append(f"[expanded={'true' if node.expanded else 'false'}]")
    if node.required:
        attrs.append("[required]")
    if node.readonly:
        attrs.append("[readonly]")
    if node.disabled:
        attrs.append("[disabled]")
    if node.href:
        href_display = node.href if len(node.href) <= 120 else node.href[:117] + "..."
        attrs.append(f'[href="{href_display}"]')

    line = " ".join(parts)
    if attrs:
        line += " " + " ".join(attrs)
    return line


def render_a11y_text(
    snapshot_title: str,
    url: str,
    snapshot_id: str,
    tree: Sequence[A11yNode],
    compact: bool = False,
) -> str:
    """Render an accessibility tree into a clean, indented, LLM-friendly text representation."""
    lines: list[str] = [
        f"Page: {snapshot_title or '(untitled)'} ({url})",
        f"Snapshot: {snapshot_id}",
    ]

    def _walk(nodes: Sequence[A11yNode], depth: int) -> None:
        indent = "  " * depth
        for node in nodes:
            if compact:
                has_content = bool(node.ref or node.name or node.value is not None)
                if not has_content:
                    _walk(node.children, depth)
                    continue
                if node.role == "generic" and not node.ref and not node.name:
                    _walk(node.children, depth)
                    continue
            lines.append(f"{indent}- {_format_node_line(node)}")
            if node.children:
                _walk(node.children, depth + 1)

    _walk(tree, 0)
    return "\n".join(lines)
