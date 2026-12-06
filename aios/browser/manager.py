from __future__ import annotations

import asyncio
from collections import deque
from dataclasses import dataclass, field
import hashlib
from pathlib import Path
import re
from typing import Any, Optional, Union
from urllib.parse import urljoin

from playwright.async_api import (
    Browser,
    BrowserContext,
    ConsoleMessage,
    Dialog,
    Download,
    ElementHandle,
    Frame,
    Locator,
    Page,
    Playwright,
    Request,
    Response,
    Route,
    TimeoutError as PlaywrightTimeoutError,
    async_playwright,
)

from aios.browser.a11y_script import A11Y_WALKER_JS, render_a11y_text
from aios.browser.diff import diff_a11y_trees
from aios.browser.extractors import extract_from_page
from aios.browser.handlers import register_browser_commands
from aios.browser.models import (
    A11yDiffSummary,
    A11yNode,
    A11yRefInfo,
    A11ySnapshot,
    BBox,
    ConsoleEntry,
    DialogEntry,
    DownloadEntry,
    NetworkEntry,
    SessionInfo,
    TabInfo,
)
from aios.core.config import AIOSConfig
from aios.core.errors import (
    AIOSTimeoutError,
    BrowserError,
    ConflictError,
    NotFoundError,
    PolicyDeniedError,
    UsageError,
)
from aios.core.models import new_id, utc_now_iso
from aios.kernel.network_guard import validate_url_and_resolve

_ROLE_TARGET_RE = re.compile(
    r'^role=([a-zA-Z0-9_-]+)(?:\[(?:name=)?(["\'])(.*?)\2\])?$'
)
_REDIRECT_STATUSES: frozenset[int] = frozenset({301, 302, 303, 307, 308})
_MAX_ROUTE_REDIRECT_HOPS = 10

_SOM_INJECT_JS: str = r"""
(payload) => {
    const items = Array.isArray(payload) ? payload : ((payload && payload.items) || []);
    const fullPage = Boolean(!Array.isArray(payload) && payload && payload.fullPage);

    const existing = document.getElementById("__aios_som_overlay__");
    if (existing) existing.remove();

    const vw = window.innerWidth || document.documentElement.clientWidth || 1280;
    const vh = window.innerHeight || document.documentElement.clientHeight || 720;
    const scrollX = window.scrollX || window.pageXOffset || 0;
    const scrollY = window.scrollY || window.pageYOffset || 0;
    const scrollW = Math.max(
        vw,
        document.documentElement ? (document.documentElement.scrollWidth || 0) : 0,
        document.body ? (document.body.scrollWidth || 0) : 0
    );
    const scrollH = Math.max(
        vh,
        document.documentElement ? (document.documentElement.scrollHeight || 0) : 0,
        document.body ? (document.body.scrollHeight || 0) : 0
    );
    const boundsW = fullPage ? scrollW : vw;
    const boundsH = fullPage ? scrollH : vh;

    const ROLE_COLORS = {
        button: "#2563eb",
        tab: "#2563eb",
        menuitem: "#2563eb",
        link: "#0d9488",
        textbox: "#d97706",
        searchbox: "#d97706",
        combobox: "#d97706",
        listbox: "#d97706",
        checkbox: "#7c3aed",
        radio: "#7c3aed",
        switch: "#7c3aed",
        slider: "#7c3aed",
    };
    const DEFAULT_COLOR = "#475569";

    function colorForRole(role) {
        const key = String(role || "").toLowerCase();
        return ROLE_COLORS[key] || DEFAULT_COLOR;
    }

    function hexToRgba(hex, alpha) {
        const clean = hex.replace("#", "");
        const r = parseInt(clean.slice(0, 2), 16) || 71;
        const g = parseInt(clean.slice(2, 4), 16) || 85;
        const b = parseInt(clean.slice(4, 6), 16) || 105;
        return `rgba(${r}, ${g}, ${b}, ${alpha})`;
    }

    function overlapArea(a, b) {
        const ox = Math.max(0, Math.min(a.x + a.width, b.x + b.width) - Math.max(a.x, b.x));
        const oy = Math.max(0, Math.min(a.y + a.height, b.y + b.height) - Math.max(a.y, b.y));
        return ox * oy;
    }

    function rectDist(a, b) {
        const dx = Math.max(0, Math.max(b.x - (a.x + a.width), a.x - (b.x + b.width)));
        const dy = Math.max(0, Math.max(b.y - (a.y + a.height), a.y - (b.y + b.height)));
        return Math.hypot(dx, dy);
    }

    function clampCandidate(x, y, bw, bh) {
        const maxX = Math.max(2, boundsW - bw - 2);
        const maxY = Math.max(2, boundsH - bh - 2);
        return {
            x: Math.min(Math.max(2, x), maxX),
            y: Math.min(Math.max(2, y), maxY),
            width: bw,
            height: bh,
        };
    }

    const targets = [];
    const refsMap = (window.__aiosRefs && typeof window.__aiosRefs.get === "function") ? window.__aiosRefs : null;

    for (let i = 0; i < items.length; i++) {
        const it = items[i];
        if (!it || !it.ref) continue;
        let x, y, width, height;
        const el = (it.local_key && refsMap) ? refsMap.get(it.local_key) : null;
        if (el && el.isConnected && typeof el.getBoundingClientRect === "function") {
            const r = el.getBoundingClientRect();
            x = fullPage ? (r.left + scrollX) : r.left;
            y = fullPage ? (r.top + scrollY) : r.top;
            width = r.width;
            height = r.height;
        } else {
            x = fullPage ? (Number(it.x || 0) + scrollX) : Number(it.x || 0);
            y = fullPage ? (Number(it.y || 0) + scrollY) : Number(it.y || 0);
            width = Number(it.width || 0);
            height = Number(it.height || 0);
        }

        if (!Number.isFinite(x) || !Number.isFinite(y) || !Number.isFinite(width) || !Number.isFinite(height)) {
            continue;
        }
        if (width < 2 || height < 2) continue;
        if (!fullPage) {
            if (x + width <= 0 || y + height <= 0 || x >= vw || y >= vh) continue;
        }

        targets.push({
            idx: i,
            ref: String(it.ref),
            role: String(it.role || ""),
            x,
            y,
            width,
            height,
            area: width * height,
        });
    }

    targets.sort((a, b) => (a.area - b.area) || (a.idx - b.idx));

    const overlay = document.createElement("div");
    overlay.id = "__aios_som_overlay__";
    overlay.setAttribute("aria-hidden", "true");
    if (fullPage) {
        overlay.style.cssText = [
            "position: absolute",
            "left: 0",
            "top: 0",
            `width: ${scrollW}px`,
            `height: ${scrollH}px`,
            "pointer-events: none",
            "z-index: 2147483647",
            "margin: 0",
            "padding: 0",
            "overflow: visible"
        ].join(";");
    } else {
        overlay.style.cssText = [
            "position: fixed",
            "inset: 0",
            "pointer-events: none",
            "z-index: 2147483647",
            "margin: 0",
            "padding: 0",
            "overflow: hidden"
        ].join(";");
    }

    const svgNS = "http://www.w3.org/2000/svg";
    const svg = document.createElementNS(svgNS, "svg");
    svg.setAttribute("width", String(boundsW));
    svg.setAttribute("height", String(boundsH));
    svg.style.cssText = [
        "position: absolute",
        "left: 0",
        "top: 0",
        `width: ${boundsW}px`,
        `height: ${boundsH}px`,
        "pointer-events: none",
        "overflow: visible"
    ].join(";");
    overlay.appendChild(svg);

    const placedBadges = [];
    const nudges = [-34, -18, 18, 34];

    function scoreCandidate(cand, selfIdx, selfBox) {
        let badgeOverlap = 0;
        for (let j = 0; j < placedBadges.length; j++) {
            badgeOverlap += overlapArea(cand, placedBadges[j]);
        }
        let otherBoxOverlap = 0;
        for (let j = 0; j < targets.length; j++) {
            if (j === selfIdx) continue;
            otherBoxOverlap += overlapArea(cand, targets[j]);
        }
        const dist = rectDist(cand, selfBox);
        return {
            badgeOverlap,
            score: badgeOverlap * 10000 + otherBoxOverlap * 25 + dist * 0.1,
        };
    }

    for (let i = 0; i < targets.length; i++) {
        const t = targets[i];
        const color = colorForRole(t.role);
        const bw = Math.ceil(t.ref.length * 6.8 + 10);
        const bh = 16;

        const baseAnchors = [
            [t.x, t.y - bh - 2],                         // top-left outside
            [t.x + t.width - bw, t.y - bh - 2],          // top-right outside
            [t.x, t.y + t.height + 2],                   // bottom-left outside
            [t.x + t.width - bw, t.y + t.height + 2],    // bottom-right outside
            [t.x - bw - 2, t.y],                         // left outside
            [t.x + t.width + 2, t.y],                    // right outside
            [t.x + 2, t.y + 2],                          // top-left inside
            [t.x + t.width - bw - 2, t.y + t.height - bh - 2], // bottom-right inside
        ];

        const seen = new Set();
        const candidates = [];
        const addCand = (cx, cy) => {
            const c = clampCandidate(cx, cy, bw, bh);
            const key = `${Math.round(c.x)},${Math.round(c.y)}`;
            if (!seen.has(key)) {
                seen.add(key);
                candidates.push(c);
            }
        };

        for (let a = 0; a < baseAnchors.length; a++) {
            const [ax, ay] = baseAnchors[a];
            addCand(ax, ay);
            for (let n = 0; n < nudges.length; n++) {
                const d = nudges[n];
                addCand(ax + d, ay);
                addCand(ax, ay + d);
            }
        }

        let bestCand = candidates[0];
        let bestEval = scoreCandidate(bestCand, i, t);
        for (let c = 1; c < candidates.length; c++) {
            const ev = scoreCandidate(candidates[c], i, t);
            if (ev.score < bestEval.score) {
                bestEval = ev;
                bestCand = candidates[c];
            }
        }

        // Fallback radial search if dense cluster still overlaps a placed badge
        if (bestEval.badgeOverlap > 0) {
            const diagSteps = [-52, -34, -18, 0, 18, 34, 52];
            for (let dyIdx = 0; dyIdx < diagSteps.length; dyIdx++) {
                for (let dxIdx = 0; dxIdx < diagSteps.length; dxIdx++) {
                    const c = clampCandidate(t.x + diagSteps[dxIdx], t.y - bh - 2 + diagSteps[dyIdx], bw, bh);
                    const ev = scoreCandidate(c, i, t);
                    if (ev.score < bestEval.score) {
                        bestEval = ev;
                        bestCand = c;
                    }
                }
            }
        }

        const placed = {
            ref: t.ref,
            role: t.role,
            x: Math.round(bestCand.x * 100) / 100,
            y: Math.round(bestCand.y * 100) / 100,
            width: bw,
            height: bh,
        };
        placedBadges.push(placed);

        const box = document.createElement("div");
        box.setAttribute("data-som-box", "1");
        box.setAttribute("data-som-ref", t.ref);
        box.style.cssText = [
            "position: absolute",
            `left: ${t.x}px`,
            `top: ${t.y}px`,
            `width: ${t.width}px`,
            `height: ${t.height}px`,
            `border: 1.5px solid ${color}`,
            `background: ${hexToRgba(color, 0.06)}`,
            "box-sizing: border-box",
            "border-radius: 3px",
            "pointer-events: none"
        ].join(";");
        overlay.appendChild(box);

        const edgeDist = rectDist(placed, t);
        if (edgeDist > 4) {
            const bcx = placed.x + placed.width / 2;
            const bcy = placed.y + placed.height / 2;
            const corners = [
                { x: t.x, y: t.y },
                { x: t.x + t.width, y: t.y },
                { x: t.x, y: t.y + t.height },
                { x: t.x + t.width, y: t.y + t.height },
            ];
            let nearest = corners[0];
            let minCornerDist = Math.hypot(bcx - nearest.x, bcy - nearest.y);
            for (let k = 1; k < corners.length; k++) {
                const d = Math.hypot(bcx - corners[k].x, bcy - corners[k].y);
                if (d < minCornerDist) {
                    minCornerDist = d;
                    nearest = corners[k];
                }
            }
            const line = document.createElementNS(svgNS, "line");
            line.setAttribute("x1", String(bcx));
            line.setAttribute("y1", String(bcy));
            line.setAttribute("x2", String(nearest.x));
            line.setAttribute("y2", String(nearest.y));
            line.setAttribute("stroke", color);
            line.setAttribute("stroke-width", "1");
            line.setAttribute("stroke-opacity", "0.85");
            svg.appendChild(line);
        }

        const badge = document.createElement("div");
        badge.textContent = t.ref;
        badge.setAttribute("data-som-badge", "1");
        badge.setAttribute("data-som-ref", t.ref);
        badge.setAttribute("data-som-role", t.role);
        badge.style.cssText = [
            "position: absolute",
            `left: ${placed.x}px`,
            `top: ${placed.y}px`,
            `width: ${bw}px`,
            `height: ${bh}px`,
            "box-sizing: border-box",
            `background: ${color}`,
            "color: #ffffff",
            "font-family: ui-monospace, SFMono-Regular, Menlo, monospace",
            "font-size: 10px",
            "font-weight: 700",
            "line-height: 16px",
            "text-align: center",
            "border-radius: 3px",
            "white-space: nowrap",
            "overflow: hidden",
            "box-shadow: 0 1px 2px rgba(0,0,0,0.35)",
            "pointer-events: none"
        ].join(";");
        overlay.appendChild(badge);
    }

    (document.body || document.documentElement).appendChild(overlay);
    return { count: placedBadges.length, badges: placedBadges };
}
"""

_SOM_REMOVE_JS: str = r"""
() => {
    const existing = document.getElementById("__aios_som_overlay__");
    if (existing) existing.remove();
}
"""


@dataclass
class RefEntry:
    ref: str
    local_key: str
    frame: Frame
    role: str
    name: str
    snapshot_id: str
    interactive: bool = False
    nth: int = 0
    bbox: Optional[BBox] = None


class RefRegistry:
    def __init__(self) -> None:
        self._entries: dict[str, RefEntry] = {}

    def clear(self) -> None:
        self._entries.clear()

    def set_entries(self, entries: dict[str, RefEntry]) -> None:
        self._entries = dict(entries)

    def entries(self) -> dict[str, RefEntry]:
        return dict(self._entries)

    def get(self, ref: str) -> Optional[RefEntry]:
        return self._entries.get(ref)

    def to_info_dict(self) -> dict[str, A11yRefInfo]:
        out: dict[str, A11yRefInfo] = {}
        for ref, entry in self._entries.items():
            frame_url = ""
            try:
                frame_url = entry.frame.url or ""
            except Exception:
                pass
            out[ref] = A11yRefInfo(
                ref=entry.ref,
                local_key=entry.local_key,
                frame_url=frame_url,
                role=entry.role,
                name=entry.name,
                interactive=entry.interactive,
                nth=entry.nth,
                bbox=entry.bbox,
                snapshot_id=entry.snapshot_id,
            )
        return out


@dataclass
class DialogPolicy:
    mode: str = "dismiss"  # "dismiss" | "accept"
    prompt_text: str = ""


@dataclass
class ManagedTab:
    tab_id: str
    session_id: str
    page: Page
    refs: RefRegistry = field(default_factory=RefRegistry)
    console_logs: deque[ConsoleEntry] = field(default_factory=lambda: deque(maxlen=200))
    network_logs: deque[NetworkEntry] = field(default_factory=lambda: deque(maxlen=200))
    dialog_logs: deque[DialogEntry] = field(default_factory=lambda: deque(maxlen=100))
    download_logs: deque[DownloadEntry] = field(default_factory=lambda: deque(maxlen=100))
    dialog_policy: DialogPolicy = field(default_factory=DialogPolicy)
    last_snapshot_id: Optional[str] = None
    last_snapshot_tree: Optional[list[A11yNode]] = None
    last_title: str = ""
    nav_generation: int = 0
    _inflight_responses: dict[int, dict[str, Any]] = field(default_factory=dict, repr=False)


@dataclass
class ManagedSession:
    session_id: str
    context: BrowserContext
    tabs: dict[str, ManagedTab] = field(default_factory=dict)
    active_tab_id: Optional[str] = None
    lock: asyncio.Lock = field(default_factory=asyncio.Lock)
    tab_counter: int = 0
    active_agent_id: str = "root"
    dialog_policy: DialogPolicy = field(default_factory=DialogPolicy)
    download_dir: Optional[Path] = None


class BrowserManager:
    """Async Playwright accessibility-first browser engine manager (v2)."""

    def __init__(self, config: AIOSConfig, policy: Any = None) -> None:
        self.config = config
        self.policy = policy
        self._playwright: Optional[Playwright] = None
        self._browser: Optional[Browser] = None
        self._startup_lock = asyncio.Lock()
        self._sessions: dict[str, ManagedSession] = {}
        self._current_agent_id: str = config.default_agent or "root"

    def set_active_agent(self, agent_id: str, session_id: Optional[str] = None) -> None:
        """Bind the active agent_id for context-level network/filesystem policy enforcement."""
        eff = (agent_id or "root").strip() or "root"
        self._current_agent_id = eff
        if session_id and session_id in self._sessions:
            self._sessions[session_id].active_agent_id = eff

    def status_snapshot(self) -> dict[str, Any]:
        """Non-blocking snapshot of active browser sessions and tabs without launching Chromium."""
        running = self._browser is not None and self._browser.is_connected()
        sessions_out: list[dict[str, Any]] = []
        for sid, s in self._sessions.items():
            tabs_out: list[dict[str, Any]] = []
            for tid, t in s.tabs.items():
                url = ""
                try:
                    if not t.page.is_closed():
                        url = t.page.url or ""
                except Exception:
                    url = ""
                tabs_out.append(
                    {
                        "tab_id": tid,
                        "url": url,
                        "title": t.last_title,
                    }
                )
            sessions_out.append(
                {
                    "session_id": sid,
                    "active_tab_id": s.active_tab_id,
                    "tabs": tabs_out,
                }
            )
        return {
            "running": running,
            "sessions_count": len(self._sessions),
            "sessions": sessions_out,
        }

    async def _ensure_browser(self) -> Browser:
        if self._browser is not None and self._browser.is_connected():
            return self._browser

        async with self._startup_lock:
            if self._browser is not None and self._browser.is_connected():
                return self._browser

            if self._playwright is None:
                self._playwright = await async_playwright().start()

            launch_kwargs: dict[str, Any] = {
                "headless": True,
                "args": ["--no-sandbox", "--disable-dev-shm-usage"],
            }
            if self.config.browser_executable:
                exe = Path(self.config.browser_executable)
                if exe.exists():
                    launch_kwargs["executable_path"] = str(exe)

            try:
                self._browser = await self._playwright.chromium.launch(**launch_kwargs)
            except Exception as exc:
                raise BrowserError(
                    f"Failed to launch Chromium browser: {exc}",
                    details={"executable": self.config.browser_executable},
                ) from exc
            return self._browser

    def _find_tab_by_page(
        self, session: ManagedSession, page: Optional[Page]
    ) -> Optional[ManagedTab]:
        if page is None:
            return None
        for tab in session.tabs.values():
            if tab.page == page:
                return tab
        return None

    def _record_blocked_network(
        self,
        session: ManagedSession,
        req: Request,
        reason: str,
    ) -> None:
        page: Optional[Page] = None
        try:
            page = req.frame.page
        except Exception:
            page = None
        tab = self._find_tab_by_page(session, page)
        if tab is None and session.active_tab_id:
            tab = session.tabs.get(session.active_tab_id)
        if tab is None:
            return
        tab.network_logs.append(
            NetworkEntry(
                url=req.url,
                method=req.method,
                status=0,
                resource_type=req.resource_type,
                ok=False,
                error="policy_denied",
                failure_text=reason,
                blocked=True,
                timestamp=utc_now_iso(),
            )
        )

    async def _attach_context_route_guard(self, session: ManagedSession) -> None:
        if self.policy is None:
            return

        async def _route_handler(route: Route) -> None:
            req = route.request
            url = req.url or ""
            if not url.startswith(("http://", "https://")):
                await route.continue_()
                return

            agent_id = session.active_agent_id or self._current_agent_id or "root"

            # 1. Validate request target URL before hitting the network.
            try:
                validate_url_and_resolve(self.policy, agent_id, url)
            except PolicyDeniedError as exc:
                self._record_blocked_network(session, req, exc.message)
                await route.abort("blockedbyclient")
                return
            except Exception as exc:
                self._record_blocked_network(session, req, str(exc))
                await route.abort("blockedbyclient")
                return

            # 2. Fetch without auto-following redirects so every 30x Location hop
            #    is validated by validate_url_and_resolve before Chromium follows it.
            try:
                resp = await route.fetch(max_redirects=0)
            except Exception:
                # Fall back to normal continuation if route.fetch cannot execute
                # (e.g., cancelled navigation or streaming edge case); initial URL
                # has already passed validate_url_and_resolve.
                try:
                    await route.continue_()
                except Exception:
                    pass
                return

            if resp.status in _REDIRECT_STATUSES:
                headers_lower = {k.lower(): v for k, v in resp.headers.items()}
                location = headers_lower.get("location")
                if location:
                    next_url = urljoin(url, location.strip())
                    if next_url.startswith(("http://", "https://")):
                        try:
                            validate_url_and_resolve(self.policy, agent_id, next_url)
                        except PolicyDeniedError as exc:
                            self._record_blocked_network(session, req, exc.message)
                            await route.abort("blockedbyclient")
                            return
                        except Exception as exc:
                            self._record_blocked_network(session, req, str(exc))
                            await route.abort("blockedbyclient")
                            return

            try:
                await route.fulfill(response=resp)
            except Exception:
                try:
                    await route.abort("failed")
                except Exception:
                    pass

        await session.context.route("**/*", _route_handler)

    def _attach_page_listeners(self, session: ManagedSession, tab: ManagedTab) -> None:
        page = tab.page

        def _on_console(msg: ConsoleMessage) -> None:
            loc = None
            try:
                if msg.location:
                    loc = dict(msg.location)
            except Exception:
                loc = None
            tab.console_logs.append(
                ConsoleEntry(
                    type=msg.type,
                    text=msg.text,
                    timestamp=utc_now_iso(),
                    location=loc,
                )
            )

        def _on_response(resp: Response) -> None:
            req = resp.request
            mime_type = None
            try:
                ct = resp.headers.get("content-type")
                if ct:
                    mime_type = ct.split(";", 1)[0].strip()
            except Exception:
                mime_type = None
            tab._inflight_responses[id(req)] = {
                "url": resp.url,
                "method": req.method,
                "status": resp.status,
                "resource_type": req.resource_type,
                "mime_type": mime_type,
                "ok": resp.ok,
            }

        def _on_request_finished(req: Request) -> None:
            meta = tab._inflight_responses.pop(id(req), None)
            if meta is not None:
                tab.network_logs.append(
                    NetworkEntry(
                        url=meta["url"],
                        method=meta["method"],
                        status=meta["status"],
                        resource_type=meta["resource_type"],
                        mime_type=meta["mime_type"],
                        ok=meta["ok"],
                        failure_text=None,
                        blocked=False,
                        timestamp=utc_now_iso(),
                    )
                )
            else:
                tab.network_logs.append(
                    NetworkEntry(
                        url=req.url,
                        method=req.method,
                        status=None,
                        resource_type=req.resource_type,
                        mime_type=None,
                        ok=True,
                        failure_text=None,
                        blocked=False,
                        timestamp=utc_now_iso(),
                    )
                )

        def _on_request_failed(req: Request) -> None:
            meta = tab._inflight_responses.pop(id(req), None)
            failure_text = None
            try:
                failure_text = req.failure
            except Exception:
                failure_text = None
            fail_str = str(failure_text) if failure_text else "failed"
            # Avoid duplicating an entry if route guard already logged policy_denied for this request.
            if "ERR_BLOCKED_BY_CLIENT" in fail_str and tab.network_logs:
                last = tab.network_logs[-1]
                if last.blocked and last.url == req.url:
                    return
            tab.network_logs.append(
                NetworkEntry(
                    url=req.url,
                    method=req.method,
                    status=meta["status"] if meta else None,
                    resource_type=req.resource_type,
                    mime_type=meta["mime_type"] if meta else None,
                    ok=False,
                    error="request_failed",
                    failure_text=fail_str,
                    blocked=False,
                    timestamp=utc_now_iso(),
                )
            )

        def _on_frame_navigated(frame: Frame) -> None:
            if frame == page.main_frame:
                tab.nav_generation += 1
                tab.refs.clear()

        async def _handle_dialog_async(dialog: Dialog) -> None:
            pol = tab.dialog_policy
            action = pol.mode if pol.mode in ("accept", "dismiss") else "dismiss"
            prompt_text = pol.prompt_text or ""
            entry = DialogEntry(
                dialog_type=dialog.type,
                message=dialog.message,
                default_value=dialog.default_value or "",
                action=action,
                prompt_text=prompt_text,
                url=page.url or "",
                timestamp=utc_now_iso(),
            )
            tab.dialog_logs.append(entry)
            try:
                if action == "accept":
                    if dialog.type == "prompt":
                        await dialog.accept(prompt_text)
                    else:
                        await dialog.accept()
                else:
                    await dialog.dismiss()
            except Exception:
                pass

        def _on_dialog(dialog: Dialog) -> None:
            asyncio.create_task(_handle_dialog_async(dialog))

        async def _handle_download_async(download: Download) -> None:
            base_dir = session.download_dir or (self.config.browser_dir / "downloads")
            base_dir.mkdir(parents=True, exist_ok=True)
            suggested = Path(download.suggested_filename or f"{new_id('dl')}.bin").name
            if not suggested:
                suggested = f"{new_id('dl')}.bin"
            dest = (base_dir / suggested).resolve()
            if dest.exists():
                stem = dest.stem
                suffix = dest.suffix
                dest = (base_dir / f"{stem}_{new_id('dl')}{suffix}").resolve()
            try:
                await download.save_as(str(dest))
                data = dest.read_bytes()
                sha = hashlib.sha256(data).hexdigest()
                size = len(data)
                tab.download_logs.append(
                    DownloadEntry(
                        download_id=new_id("dl"),
                        url=download.url,
                        suggested_filename=suggested,
                        saved_path=str(dest),
                        sha256=sha,
                        size_bytes=size,
                        timestamp=utc_now_iso(),
                    )
                )
            except Exception:
                pass

        def _on_download(download: Download) -> None:
            asyncio.create_task(_handle_download_async(download))

        page.on("console", _on_console)
        page.on("response", _on_response)
        page.on("requestfinished", _on_request_finished)
        page.on("requestfailed", _on_request_failed)
        page.on("framenavigated", _on_frame_navigated)
        page.on("dialog", _on_dialog)
        page.on("download", _on_download)

    async def _create_tab_in_session(
        self, session: ManagedSession, url: Optional[str] = None
    ) -> ManagedTab:
        session.tab_counter += 1
        tab_id = f"tab_{session.tab_counter}"
        page = await session.context.new_page()
        tab = ManagedTab(
            tab_id=tab_id,
            session_id=session.session_id,
            page=page,
            dialog_policy=DialogPolicy(
                mode=session.dialog_policy.mode,
                prompt_text=session.dialog_policy.prompt_text,
            ),
        )
        self._attach_page_listeners(session, tab)
        session.tabs[tab_id] = tab
        session.active_tab_id = tab_id
        if url:
            try:
                await page.goto(url, wait_until="domcontentloaded", timeout=15000)
            except PlaywrightTimeoutError as exc:
                raise AIOSTimeoutError(
                    f"Timed out navigating new tab to '{url}'",
                    details={"url": url, "tab_id": tab_id},
                ) from exc
            except Exception as exc:
                raise BrowserError(
                    f"Failed navigating new tab to '{url}': {exc}",
                    details={"url": url, "tab_id": tab_id},
                ) from exc
        return tab

    async def _get_or_create_session(self, session_id: str = "default") -> ManagedSession:
        if session_id in self._sessions:
            return self._sessions[session_id]
        if session_id == "default":
            await self.session_create("default")
            return self._sessions["default"]
        raise NotFoundError(
            f"Browser session '{session_id}' not found",
            details={"session_id": session_id},
        )

    async def _resolve_session_and_tab(
        self, session_id: str = "default", tab_id: Optional[str] = None
    ) -> tuple[ManagedSession, ManagedTab]:
        session = await self._get_or_create_session(session_id)
        eff_tab_id = tab_id or session.active_tab_id
        if eff_tab_id is None or eff_tab_id not in session.tabs:
            if tab_id is None and not session.tabs:
                tab = await self._create_tab_in_session(session)
                return session, tab
            raise NotFoundError(
                f"Tab '{eff_tab_id}' not found in session '{session_id}'",
                details={"session_id": session_id, "tab_id": eff_tab_id},
            )
        tab = session.tabs[eff_tab_id]
        if tab.page.is_closed():
            del session.tabs[eff_tab_id]
            raise BrowserError(
                f"Tab '{eff_tab_id}' in session '{session_id}' was closed",
                details={"session_id": session_id, "tab_id": eff_tab_id},
            )
        return session, tab

    async def _safe_page_title(
        self, page: Page, tab: Optional[ManagedTab] = None
    ) -> str:
        try:
            title = await page.title()
            if tab is not None:
                tab.last_title = title
            return title
        except Exception:
            return ""

    async def _tab_to_info(self, session: ManagedSession, tab: ManagedTab) -> TabInfo:
        return TabInfo(
            tab_id=tab.tab_id,
            session_id=session.session_id,
            url=tab.page.url or "about:blank",
            title=await self._safe_page_title(tab.page, tab=tab),
            active=(session.active_tab_id == tab.tab_id),
        )

    async def _new_session_context(
        self,
        session_id: str,
        storage_state: Optional[str] = None,
    ) -> ManagedSession:
        browser = await self._ensure_browser()
        ctx_kwargs: dict[str, Any] = {"accept_downloads": True}
        if storage_state is not None:
            ctx_kwargs["storage_state"] = storage_state
        context = await browser.new_context(**ctx_kwargs)
        session = ManagedSession(
            session_id=session_id,
            context=context,
            active_agent_id=self._current_agent_id,
            download_dir=self.config.browser_dir / "downloads",
        )
        await self._attach_context_route_guard(session)
        return session

    async def session_create(self, session_id: str) -> SessionInfo:
        if session_id in self._sessions:
            raise ConflictError(
                f"Browser session '{session_id}' already exists",
                details={"session_id": session_id},
            )
        session = await self._new_session_context(session_id)
        self._sessions[session_id] = session
        tab = await self._create_tab_in_session(session)
        return SessionInfo(
            session_id=session_id,
            tabs=[await self._tab_to_info(session, tab)],
            active_tab_id=tab.tab_id,
        )

    async def session_list(self) -> list[SessionInfo]:
        out: list[SessionInfo] = []
        for session in self._sessions.values():
            tabs_info: list[TabInfo] = []
            for tab in session.tabs.values():
                if not tab.page.is_closed():
                    tabs_info.append(await self._tab_to_info(session, tab))
            out.append(
                SessionInfo(
                    session_id=session.session_id,
                    tabs=tabs_info,
                    active_tab_id=session.active_tab_id,
                )
            )
        return out

    async def session_close(self, session_id: str) -> dict[str, Any]:
        session = self._sessions.pop(session_id, None)
        if session is None:
            raise NotFoundError(
                f"Browser session '{session_id}' not found",
                details={"session_id": session_id},
            )
        async with session.lock:
            try:
                await session.context.close()
            except Exception:
                pass
            session.tabs.clear()
            session.active_tab_id = None
        return {"closed": True, "session_id": session_id}

    async def session_save(
        self,
        session_id: str = "default",
        path: Optional[Union[str, Path]] = None,
    ) -> dict[str, Any]:
        session = await self._get_or_create_session(session_id)
        target_path = (
            Path(path).expanduser().resolve()
            if path is not None
            else (self.config.browser_dir / f"{session_id}_state.json").resolve()
        )
        target_path.parent.mkdir(parents=True, exist_ok=True)
        async with session.lock:
            state = await session.context.storage_state(path=str(target_path))
        return {
            "saved": True,
            "session_id": session_id,
            "path": str(target_path),
            "cookies_count": len(state.get("cookies", [])),
            "origins_count": len(state.get("origins", [])),
        }

    async def session_load(
        self,
        session_id: str = "default",
        path: Optional[Union[str, Path]] = None,
    ) -> SessionInfo:
        state_path = (
            Path(path).expanduser().resolve()
            if path is not None
            else (self.config.browser_dir / f"{session_id}_state.json").resolve()
        )
        if not state_path.is_file():
            raise NotFoundError(
                f"Saved session state file not found: '{state_path}'",
                details={"session_id": session_id, "path": str(state_path)},
            )

        existing = self._sessions.pop(session_id, None)
        if existing is not None:
            async with existing.lock:
                try:
                    await existing.context.close()
                except Exception:
                    pass
                existing.tabs.clear()
                existing.active_tab_id = None

        session = await self._new_session_context(
            session_id, storage_state=str(state_path)
        )
        self._sessions[session_id] = session
        tab = await self._create_tab_in_session(session)
        return SessionInfo(
            session_id=session_id,
            tabs=[await self._tab_to_info(session, tab)],
            active_tab_id=tab.tab_id,
        )

    async def tab_new(
        self, session_id: str = "default", url: Optional[str] = None
    ) -> TabInfo:
        session = await self._get_or_create_session(session_id)
        async with session.lock:
            tab = await self._create_tab_in_session(session, url=url)
            return await self._tab_to_info(session, tab)

    async def tab_list(self, session_id: str = "default") -> list[TabInfo]:
        session = await self._get_or_create_session(session_id)
        async with session.lock:
            out: list[TabInfo] = []
            for tab in list(session.tabs.values()):
                if not tab.page.is_closed():
                    out.append(await self._tab_to_info(session, tab))
            return out

    async def tab_switch(self, tab_id: str, session_id: str = "default") -> TabInfo:
        session, tab = await self._resolve_session_and_tab(session_id, tab_id)
        async with session.lock:
            session.active_tab_id = tab.tab_id
            try:
                await tab.page.bring_to_front()
            except Exception:
                pass
            return await self._tab_to_info(session, tab)

    async def tab_close(self, tab_id: str, session_id: str = "default") -> dict[str, Any]:
        session, tab = await self._resolve_session_and_tab(session_id, tab_id)
        async with session.lock:
            del session.tabs[tab_id]
            try:
                await tab.page.close()
            except Exception:
                pass
            if session.active_tab_id == tab_id:
                session.active_tab_id = next(iter(session.tabs.keys()), None)
                if session.active_tab_id is None:
                    new_tab = await self._create_tab_in_session(session)
                    session.active_tab_id = new_tab.tab_id
            return {
                "closed": True,
                "session_id": session_id,
                "tab_id": tab_id,
                "active_tab_id": session.active_tab_id,
            }

    async def open(
        self,
        url: str,
        session_id: str = "default",
        tab_id: Optional[str] = None,
        wait_until: str = "domcontentloaded",
        timeout_ms: int = 15000,
    ) -> dict[str, Any]:
        session, tab = await self._resolve_session_and_tab(session_id, tab_id)
        async with session.lock:
            try:
                await tab.page.goto(
                    url,
                    wait_until=wait_until,  # type: ignore[arg-type]
                    timeout=timeout_ms,
                )
            except PlaywrightTimeoutError as exc:
                raise AIOSTimeoutError(
                    f"Timed out navigating to '{url}' after {timeout_ms}ms",
                    details={"url": url, "timeout_ms": timeout_ms},
                ) from exc
            except Exception as exc:
                raise BrowserError(
                    f"Navigation to '{url}' failed: {exc}",
                    details={"url": url},
                ) from exc
            tab.refs.clear()
            tab.last_snapshot_tree = None
            return {
                "session_id": session.session_id,
                "tab_id": tab.tab_id,
                "url": tab.page.url,
                "title": await self._safe_page_title(tab.page, tab=tab),
            }

    async def back(
        self, session_id: str = "default", tab_id: Optional[str] = None
    ) -> dict[str, Any]:
        session, tab = await self._resolve_session_and_tab(session_id, tab_id)
        async with session.lock:
            try:
                await tab.page.go_back(wait_until="domcontentloaded", timeout=15000)
            except PlaywrightTimeoutError as exc:
                raise AIOSTimeoutError("Timed out going back") from exc
            except Exception as exc:
                raise BrowserError(f"Failed to go back: {exc}") from exc
            tab.refs.clear()
            tab.last_snapshot_tree = None
            return {
                "session_id": session.session_id,
                "tab_id": tab.tab_id,
                "url": tab.page.url,
                "title": await self._safe_page_title(tab.page, tab=tab),
            }

    async def forward(
        self, session_id: str = "default", tab_id: Optional[str] = None
    ) -> dict[str, Any]:
        session, tab = await self._resolve_session_and_tab(session_id, tab_id)
        async with session.lock:
            try:
                await tab.page.go_forward(wait_until="domcontentloaded", timeout=15000)
            except PlaywrightTimeoutError as exc:
                raise AIOSTimeoutError("Timed out going forward") from exc
            except Exception as exc:
                raise BrowserError(f"Failed to go forward: {exc}") from exc
            tab.refs.clear()
            tab.last_snapshot_tree = None
            return {
                "session_id": session.session_id,
                "tab_id": tab.tab_id,
                "url": tab.page.url,
                "title": await self._safe_page_title(tab.page, tab=tab),
            }

    async def reload(
        self, session_id: str = "default", tab_id: Optional[str] = None
    ) -> dict[str, Any]:
        session, tab = await self._resolve_session_and_tab(session_id, tab_id)
        async with session.lock:
            try:
                await tab.page.reload(wait_until="domcontentloaded", timeout=15000)
            except PlaywrightTimeoutError as exc:
                raise AIOSTimeoutError("Timed out reloading page") from exc
            except Exception as exc:
                raise BrowserError(f"Failed to reload page: {exc}") from exc
            tab.refs.clear()
            tab.last_snapshot_tree = None
            return {
                "session_id": session.session_id,
                "tab_id": tab.tab_id,
                "url": tab.page.url,
                "title": await self._safe_page_title(tab.page, tab=tab),
            }

    async def _run_a11y_snapshot(
        self,
        session: ManagedSession,
        tab: ManagedTab,
        interactive_only: bool = False,
        compact: bool = False,
        max_depth: int = 12,
        scope: Optional[str] = None,
        diff: bool = False,
    ) -> A11ySnapshot:
        snapshot_id = new_id("snap")
        ref_counter = 0
        ref_entries: dict[str, RefEntry] = {}
        role_name_counts: dict[tuple[int, str, str], int] = {}

        scope_selector: Optional[str] = None
        scope_key: Optional[str] = None
        scoped_frame: Optional[Frame] = None
        if scope:
            if scope.startswith("@e"):
                existing_ref = tab.refs.get(scope)
                if existing_ref is None:
                    raise BrowserError(
                        f"Stale or unknown ref {scope}; run 'aios browser a11y' to refresh",
                        details={"ref": scope},
                    )
                scope_key = existing_ref.local_key
                scoped_frame = existing_ref.frame
            else:
                scope_selector = scope[4:] if scope.startswith("css=") else scope

        def _convert_nodes(
            raw_nodes: list[dict[str, Any]],
            frame: Frame,
            offset_x: float = 0.0,
            offset_y: float = 0.0,
            iframe_nodes_by_key: Optional[dict[str, A11yNode]] = None,
        ) -> list[A11yNode]:
            nonlocal ref_counter
            out: list[A11yNode] = []
            for raw in raw_nodes:
                local_key = raw.get("local_key")
                role = raw.get("role") or "generic"
                name = raw.get("name") or ""
                bbox_raw = raw.get("bbox")
                bbox: Optional[BBox] = None
                if isinstance(bbox_raw, dict):
                    bbox = BBox(
                        x=round(float(bbox_raw["x"]) + offset_x, 2),
                        y=round(float(bbox_raw["y"]) + offset_y, 2),
                        width=float(bbox_raw["width"]),
                        height=float(bbox_raw["height"]),
                    )

                assigned_ref: Optional[str] = None
                if local_key:
                    ref_counter += 1
                    assigned_ref = f"@e{ref_counter}"
                    rn_key = (id(frame), role, name)
                    nth = role_name_counts.get(rn_key, 0)
                    role_name_counts[rn_key] = nth + 1
                    ref_entries[assigned_ref] = RefEntry(
                        ref=assigned_ref,
                        local_key=local_key,
                        frame=frame,
                        role=role,
                        name=name,
                        snapshot_id=snapshot_id,
                        interactive=bool(raw.get("interactive", False)),
                        nth=nth,
                        bbox=bbox,
                    )

                children = _convert_nodes(
                    raw.get("children") or [],
                    frame,
                    offset_x=offset_x,
                    offset_y=offset_y,
                    iframe_nodes_by_key=iframe_nodes_by_key,
                )
                node = A11yNode(
                    ref=assigned_ref,
                    local_key=local_key,
                    role=role,
                    name=name,
                    interactive=bool(raw.get("interactive", False)),
                    value=raw.get("value"),
                    disabled=bool(raw.get("disabled", False)),
                    checked=raw.get("checked"),
                    selected=raw.get("selected"),
                    expanded=raw.get("expanded"),
                    required=bool(raw.get("required", False)),
                    readonly=bool(raw.get("readonly", False)),
                    level=raw.get("level"),
                    href=raw.get("href"),
                    frame_name=raw.get("frame_name"),
                    frame_src=raw.get("frame_src"),
                    bbox=bbox,
                    children=children,
                )
                if iframe_nodes_by_key is not None and role == "iframe" and local_key:
                    iframe_nodes_by_key[local_key] = node
                out.append(node)
            return out

        page_title = await self._safe_page_title(tab.page, tab=tab)
        page_url = tab.page.url or "about:blank"

        if scoped_frame is not None:
            frames_to_walk = [scoped_frame]
        else:
            frames_to_walk = list(tab.page.frames)

        # Map each non-main frame to its owning iframe ElementHandle/local_key and viewport offset.
        iframe_nodes_by_frame: dict[int, dict[str, A11yNode]] = {}
        frame_nodes_by_id: dict[int, list[A11yNode]] = {}
        frame_offsets: dict[int, tuple[float, float]] = {id(tab.page.main_frame): (0.0, 0.0)}
        frame_owner_local_keys: dict[int, tuple[int, str]] = {}

        # Walk parent frames before children (tab.page.frames is already document-order,
        # which puts parent frames ahead of their child frames).
        for idx, frame in enumerate(frames_to_walk):
            if frame.is_detached():
                continue

            parent_frame = frame.parent_frame
            off_x, off_y = 0.0, 0.0
            if frame != tab.page.main_frame and parent_frame is not None:
                p_off_x, p_off_y = frame_offsets.get(id(parent_frame), (0.0, 0.0))
                try:
                    fe = await frame.frame_element()
                    # Check if parent frame registered this iframe element in window.__aiosRefs
                    matched_key = await parent_frame.evaluate(
                        """(el) => {
                            if (!window.__aiosRefs) return null;
                            for (const [k, v] of window.__aiosRefs.entries()) {
                                if (v === el) return k;
                            }
                            return null;
                        }""",
                        fe,
                    )
                    if matched_key:
                        frame_owner_local_keys[id(frame)] = (id(parent_frame), str(matched_key))
                    fe_box = await fe.bounding_box()
                    if fe_box:
                        # frame_element().bounding_box() returns root-viewport coordinates
                        off_x = float(fe_box["x"])
                        off_y = float(fe_box["y"])
                    else:
                        off_x, off_y = p_off_x, p_off_y
                except Exception:
                    off_x, off_y = p_off_x, p_off_y
            frame_offsets[id(frame)] = (off_x, off_y)

            opts = {
                "interactiveOnly": interactive_only,
                "maxDepth": max_depth,
                "scopeSelector": scope_selector if idx == 0 else None,
                "scopeKey": scope_key if frame == scoped_frame else None,
            }
            try:
                raw_result = await frame.evaluate(A11Y_WALKER_JS, opts)
            except Exception:
                if frame == tab.page.main_frame:
                    raise
                continue

            if isinstance(raw_result, dict) and raw_result.get("error"):
                raise BrowserError(
                    str(raw_result["error"]),
                    details={"scope": scope},
                )

            raw_nodes = (raw_result or {}).get("nodes") or []
            iframe_map: dict[str, A11yNode] = {}
            converted = _convert_nodes(
                raw_nodes,
                frame,
                offset_x=off_x,
                offset_y=off_y,
                iframe_nodes_by_key=iframe_map,
            )
            iframe_nodes_by_frame[id(frame)] = iframe_map
            frame_nodes_by_id[id(frame)] = converted

        # Stitch child frame subtrees inside their owning <iframe> A11yNode.
        root_frame = scoped_frame if scoped_frame is not None else tab.page.main_frame
        all_nodes: list[A11yNode] = list(frame_nodes_by_id.get(id(root_frame), []))

        for frame in frames_to_walk:
            if frame == root_frame:
                continue
            converted = frame_nodes_by_id.get(id(frame))
            if not converted:
                continue
            owner_info = frame_owner_local_keys.get(id(frame))
            grafted = False
            if owner_info is not None:
                p_id, lkey = owner_info
                iframe_node = iframe_nodes_by_frame.get(p_id, {}).get(lkey)
                if iframe_node is not None:
                    iframe_node.children.extend(converted)
                    grafted = True
            if not grafted:
                all_nodes.append(
                    A11yNode(
                        ref=None,
                        local_key=None,
                        role="iframe",
                        name=frame.name or frame.url or "frame",
                        frame_name=frame.name or None,
                        frame_src=frame.url or None,
                        interactive=False,
                        children=converted,
                    )
                )

        prev_tree = tab.last_snapshot_tree
        tab.refs.set_entries(ref_entries)
        tab.last_snapshot_id = snapshot_id
        tab.last_snapshot_tree = all_nodes

        diff_summary: Optional[A11yDiffSummary] = None
        diff_text: Optional[str] = None
        if diff and prev_tree is not None:
            diff_summary, diff_text = diff_a11y_trees(
                prev_tree=prev_tree,
                curr_tree=all_nodes,
                snapshot_title=page_title,
                url=page_url,
                snapshot_id=snapshot_id,
            )
            tree_text = diff_text
        else:
            tree_text = render_a11y_text(
                snapshot_title=page_title,
                url=page_url,
                snapshot_id=snapshot_id,
                tree=all_nodes,
                compact=compact,
            )

        return A11ySnapshot(
            snapshot_id=snapshot_id,
            session_id=session.session_id,
            tab_id=tab.tab_id,
            url=page_url,
            title=page_title,
            refs=tab.refs.to_info_dict(),
            tree=all_nodes,
            tree_text=tree_text,
            diff_text=diff_text,
            diff_summary=diff_summary,
        )

    async def a11y(
        self,
        session_id: str = "default",
        tab_id: Optional[str] = None,
        interactive_only: bool = False,
        compact: bool = False,
        max_depth: int = 12,
        scope: Optional[str] = None,
        diff: bool = False,
    ) -> A11ySnapshot:
        session, tab = await self._resolve_session_and_tab(session_id, tab_id)
        async with session.lock:
            return await self._run_a11y_snapshot(
                session=session,
                tab=tab,
                interactive_only=interactive_only,
                compact=compact,
                max_depth=max_depth,
                scope=scope,
                diff=diff,
            )

    async def _resolve_ref_fallback(
        self, tab: ManagedTab, entry: RefEntry
    ) -> Optional[Locator]:
        """Attempt structural fallback within the same page/navigation generation."""
        if entry.frame.is_detached():
            return None
        try:
            if entry.name:
                loc = entry.frame.get_by_role(entry.role, name=entry.name).nth(entry.nth)  # type: ignore[arg-type]
            else:
                loc = entry.frame.get_by_role(entry.role).nth(entry.nth)  # type: ignore[arg-type]
            if await loc.count() > 0:
                return loc
        except Exception:
            pass
        return None

    async def _resolve_target(
        self, tab: ManagedTab, target: str
    ) -> Union[ElementHandle, Locator]:
        if not target or not target.strip():
            raise UsageError("Target selector or ref cannot be empty")
        t = target.strip()

        if t.startswith("@e"):
            entry = tab.refs.get(t)
            if entry is None:
                raise BrowserError(
                    f"Stale or unknown ref {t}; run 'aios browser a11y' to refresh",
                    details={"ref": t},
                )
            if entry.frame.is_detached():
                raise BrowserError(
                    f"Stale or unknown ref {t}; run 'aios browser a11y' to refresh",
                    details={"ref": t, "reason": "frame_detached"},
                )
            try:
                handle = await entry.frame.evaluate_handle(
                    "(k) => window.__aiosRefs ? window.__aiosRefs.get(k) : null",
                    entry.local_key,
                )
                el = handle.as_element()
                if el is not None:
                    connected = await el.evaluate("e => Boolean(e && e.isConnected)")
                    if connected:
                        return el
                    await el.dispose()
                else:
                    await handle.dispose()
            except Exception:
                pass

            # Same-navigation structural fallback (only when entry is still in tab.refs,
            # which is cleared on reload/open/back/forward/main-frame navigation).
            fallback_loc = await self._resolve_ref_fallback(tab, entry)
            if fallback_loc is not None:
                return fallback_loc

            raise BrowserError(
                f"Stale or unknown ref {t}; run 'aios browser a11y' to refresh",
                details={"ref": t},
            )

        if t.startswith("role="):
            match = _ROLE_TARGET_RE.match(t)
            if match:
                role_name = match.group(1)
                acc_name = match.group(3)
                if acc_name is not None:
                    return tab.page.get_by_role(role_name, name=acc_name)  # type: ignore[arg-type]
                return tab.page.get_by_role(role_name)  # type: ignore[arg-type]
            return tab.page.locator(t)

        if t.startswith("text="):
            return tab.page.get_by_text(t[5:])

        if t.startswith("label="):
            return tab.page.get_by_label(t[6:])

        if t.startswith("css="):
            return tab.page.locator(t[4:])

        return tab.page.locator(t)

    async def _dispose_if_handle(self, resolved: Union[ElementHandle, Locator]) -> None:
        if isinstance(resolved, ElementHandle):
            try:
                await resolved.dispose()
            except Exception:
                pass

    async def click(
        self,
        target: str,
        button: str = "left",
        click_count: int = 1,
        timeout_ms: int = 10000,
        session_id: str = "default",
        tab_id: Optional[str] = None,
    ) -> dict[str, Any]:
        session, tab = await self._resolve_session_and_tab(session_id, tab_id)
        async with session.lock:
            resolved = await self._resolve_target(tab, target)
            try:
                await resolved.click(
                    button=button,  # type: ignore[arg-type]
                    click_count=click_count,
                    timeout=timeout_ms,
                )
                return {
                    "ok": True,
                    "action": "click",
                    "target": target,
                    "url": tab.page.url,
                    "title": await self._safe_page_title(tab.page),
                }
            except PlaywrightTimeoutError as exc:
                raise AIOSTimeoutError(
                    f"Timed out clicking '{target}'",
                    details={"target": target, "timeout_ms": timeout_ms},
                ) from exc
            except BrowserError:
                raise
            except Exception as exc:
                raise BrowserError(f"Failed clicking '{target}': {exc}") from exc
            finally:
                await self._dispose_if_handle(resolved)

    async def fill(
        self,
        target: str,
        value: str,
        timeout_ms: int = 10000,
        session_id: str = "default",
        tab_id: Optional[str] = None,
    ) -> dict[str, Any]:
        session, tab = await self._resolve_session_and_tab(session_id, tab_id)
        async with session.lock:
            resolved = await self._resolve_target(tab, target)
            try:
                await resolved.fill(value, timeout=timeout_ms)
                return {
                    "ok": True,
                    "action": "fill",
                    "target": target,
                    "value": value,
                }
            except PlaywrightTimeoutError as exc:
                raise AIOSTimeoutError(
                    f"Timed out filling '{target}'",
                    details={"target": target, "timeout_ms": timeout_ms},
                ) from exc
            except BrowserError:
                raise
            except Exception as exc:
                raise BrowserError(f"Failed filling '{target}': {exc}") from exc
            finally:
                await self._dispose_if_handle(resolved)

    async def type_text(
        self,
        target: str,
        text: str,
        delay_ms: int = 20,
        timeout_ms: int = 10000,
        session_id: str = "default",
        tab_id: Optional[str] = None,
    ) -> dict[str, Any]:
        session, tab = await self._resolve_session_and_tab(session_id, tab_id)
        async with session.lock:
            resolved = await self._resolve_target(tab, target)
            try:
                if isinstance(resolved, ElementHandle):
                    await resolved.type(text, delay=delay_ms, timeout=timeout_ms)
                else:
                    await resolved.press_sequentially(
                        text, delay=delay_ms, timeout=timeout_ms
                    )
                return {
                    "ok": True,
                    "action": "type",
                    "target": target,
                    "length": len(text),
                }
            except PlaywrightTimeoutError as exc:
                raise AIOSTimeoutError(
                    f"Timed out typing into '{target}'",
                    details={"target": target, "timeout_ms": timeout_ms},
                ) from exc
            except BrowserError:
                raise
            except Exception as exc:
                raise BrowserError(f"Failed typing into '{target}': {exc}") from exc
            finally:
                await self._dispose_if_handle(resolved)

    async def press(
        self,
        target: Optional[str],
        key: str,
        timeout_ms: int = 10000,
        session_id: str = "default",
        tab_id: Optional[str] = None,
    ) -> dict[str, Any]:
        session, tab = await self._resolve_session_and_tab(session_id, tab_id)
        async with session.lock:
            if not target:
                try:
                    await tab.page.keyboard.press(key)
                    return {"ok": True, "action": "press", "target": None, "key": key}
                except Exception as exc:
                    raise BrowserError(f"Failed pressing key '{key}': {exc}") from exc

            resolved = await self._resolve_target(tab, target)
            try:
                await resolved.press(key, timeout=timeout_ms)
                return {"ok": True, "action": "press", "target": target, "key": key}
            except PlaywrightTimeoutError as exc:
                raise AIOSTimeoutError(
                    f"Timed out pressing '{key}' on '{target}'",
                    details={"target": target, "key": key, "timeout_ms": timeout_ms},
                ) from exc
            except BrowserError:
                raise
            except Exception as exc:
                raise BrowserError(f"Failed pressing '{key}' on '{target}': {exc}") from exc
            finally:
                await self._dispose_if_handle(resolved)

    async def select_option(
        self,
        target: str,
        value: str,
        timeout_ms: int = 10000,
        session_id: str = "default",
        tab_id: Optional[str] = None,
    ) -> dict[str, Any]:
        session, tab = await self._resolve_session_and_tab(session_id, tab_id)
        async with session.lock:
            resolved = await self._resolve_target(tab, target)
            try:
                selected = await resolved.select_option(value, timeout=timeout_ms)
                return {
                    "ok": True,
                    "action": "select",
                    "target": target,
                    "selected": selected,
                }
            except PlaywrightTimeoutError as exc:
                raise AIOSTimeoutError(
                    f"Timed out selecting '{value}' on '{target}'",
                    details={"target": target, "value": value, "timeout_ms": timeout_ms},
                ) from exc
            except BrowserError:
                raise
            except Exception as exc:
                raise BrowserError(
                    f"Failed selecting '{value}' on '{target}': {exc}"
                ) from exc
            finally:
                await self._dispose_if_handle(resolved)

    async def check(
        self,
        target: str,
        timeout_ms: int = 10000,
        session_id: str = "default",
        tab_id: Optional[str] = None,
    ) -> dict[str, Any]:
        session, tab = await self._resolve_session_and_tab(session_id, tab_id)
        async with session.lock:
            resolved = await self._resolve_target(tab, target)
            try:
                await resolved.check(timeout=timeout_ms)
                return {"ok": True, "action": "check", "target": target}
            except PlaywrightTimeoutError as exc:
                raise AIOSTimeoutError(f"Timed out checking '{target}'") from exc
            except BrowserError:
                raise
            except Exception as exc:
                raise BrowserError(f"Failed checking '{target}': {exc}") from exc
            finally:
                await self._dispose_if_handle(resolved)

    async def uncheck(
        self,
        target: str,
        timeout_ms: int = 10000,
        session_id: str = "default",
        tab_id: Optional[str] = None,
    ) -> dict[str, Any]:
        session, tab = await self._resolve_session_and_tab(session_id, tab_id)
        async with session.lock:
            resolved = await self._resolve_target(tab, target)
            try:
                await resolved.uncheck(timeout=timeout_ms)
                return {"ok": True, "action": "uncheck", "target": target}
            except PlaywrightTimeoutError as exc:
                raise AIOSTimeoutError(f"Timed out unchecking '{target}'") from exc
            except BrowserError:
                raise
            except Exception as exc:
                raise BrowserError(f"Failed unchecking '{target}': {exc}") from exc
            finally:
                await self._dispose_if_handle(resolved)

    async def hover(
        self,
        target: str,
        timeout_ms: int = 10000,
        session_id: str = "default",
        tab_id: Optional[str] = None,
    ) -> dict[str, Any]:
        session, tab = await self._resolve_session_and_tab(session_id, tab_id)
        async with session.lock:
            resolved = await self._resolve_target(tab, target)
            try:
                await resolved.hover(timeout=timeout_ms)
                return {"ok": True, "action": "hover", "target": target}
            except PlaywrightTimeoutError as exc:
                raise AIOSTimeoutError(f"Timed out hovering '{target}'") from exc
            except BrowserError:
                raise
            except Exception as exc:
                raise BrowserError(f"Failed hovering '{target}': {exc}") from exc
            finally:
                await self._dispose_if_handle(resolved)

    async def focus(
        self,
        target: str,
        timeout_ms: int = 10000,
        session_id: str = "default",
        tab_id: Optional[str] = None,
    ) -> dict[str, Any]:
        session, tab = await self._resolve_session_and_tab(session_id, tab_id)
        async with session.lock:
            resolved = await self._resolve_target(tab, target)
            try:
                if isinstance(resolved, ElementHandle):
                    await resolved.focus()
                else:
                    await resolved.focus(timeout=timeout_ms)
                return {"ok": True, "action": "focus", "target": target}
            except PlaywrightTimeoutError as exc:
                raise AIOSTimeoutError(f"Timed out focusing '{target}'") from exc
            except BrowserError:
                raise
            except Exception as exc:
                raise BrowserError(f"Failed focusing '{target}': {exc}") from exc
            finally:
                await self._dispose_if_handle(resolved)

    async def upload(
        self,
        target: str,
        paths: list[str | Path],
        timeout_ms: int = 10000,
        session_id: str = "default",
        tab_id: Optional[str] = None,
    ) -> dict[str, Any]:
        if not paths:
            raise UsageError("At least one file path must be provided for upload")
        resolved_files = [str(Path(p).expanduser().resolve()) for p in paths]
        for fp in resolved_files:
            if not Path(fp).is_file():
                raise NotFoundError(f"Upload file not found: '{fp}'", details={"path": fp})

        session, tab = await self._resolve_session_and_tab(session_id, tab_id)
        async with session.lock:
            resolved = await self._resolve_target(tab, target)
            try:
                if isinstance(resolved, ElementHandle):
                    await resolved.set_input_files(resolved_files)
                else:
                    await resolved.set_input_files(resolved_files, timeout=timeout_ms)
                return {
                    "ok": True,
                    "action": "upload",
                    "target": target,
                    "files": resolved_files,
                }
            except PlaywrightTimeoutError as exc:
                raise AIOSTimeoutError(f"Timed out uploading to '{target}'") from exc
            except BrowserError:
                raise
            except Exception as exc:
                raise BrowserError(f"Failed uploading files to '{target}': {exc}") from exc
            finally:
                await self._dispose_if_handle(resolved)

    async def scroll(
        self,
        direction: str = "down",
        amount: int = 500,
        target: Optional[str] = None,
        session_id: str = "default",
        tab_id: Optional[str] = None,
    ) -> dict[str, Any]:
        session, tab = await self._resolve_session_and_tab(session_id, tab_id)
        async with session.lock:
            dir_norm = (direction or "down").strip().lower()
            dx, dy = 0, 0
            if dir_norm == "down":
                dy = amount
            elif dir_norm == "up":
                dy = -amount
            elif dir_norm == "right":
                dx = amount
            elif dir_norm == "left":
                dx = -amount
            else:
                raise UsageError(
                    f"Unsupported scroll direction '{direction}'. Expected: up, down, left, right"
                )

            if target:
                resolved = await self._resolve_target(tab, target)
                try:
                    await resolved.evaluate(
                        "(el, d) => el.scrollBy(d.dx, d.dy)",
                        {"dx": dx, "dy": dy},
                    )
                except BrowserError:
                    raise
                except Exception as exc:
                    raise BrowserError(f"Failed scrolling '{target}': {exc}") from exc
                finally:
                    await self._dispose_if_handle(resolved)
            else:
                try:
                    await tab.page.evaluate(
                        "(d) => window.scrollBy(d.dx, d.dy)",
                        {"dx": dx, "dy": dy},
                    )
                except Exception as exc:
                    raise BrowserError(f"Failed scrolling page: {exc}") from exc

            return {
                "ok": True,
                "action": "scroll",
                "direction": dir_norm,
                "amount": amount,
                "target": target,
            }

    async def wait_for(
        self,
        target: Optional[str] = None,
        state: str = "visible",
        timeout_ms: int = 10000,
        wait_ms: Optional[int] = None,
        session_id: str = "default",
        tab_id: Optional[str] = None,
    ) -> dict[str, Any]:
        session, tab = await self._resolve_session_and_tab(session_id, tab_id)
        async with session.lock:
            if wait_ms is not None and not target:
                await asyncio.sleep(max(0, wait_ms) / 1000.0)
                return {"ok": True, "action": "wait", "wait_ms": wait_ms}

            if not target:
                raise UsageError("Either 'target' or 'wait_ms' must be provided")

            resolved = await self._resolve_target(tab, target)
            try:
                if isinstance(resolved, ElementHandle):
                    await resolved.wait_for_element_state(
                        state,  # type: ignore[arg-type]
                        timeout=timeout_ms,
                    )
                else:
                    await resolved.wait_for(
                        state=state,  # type: ignore[arg-type]
                        timeout=timeout_ms,
                    )
                return {
                    "ok": True,
                    "action": "wait",
                    "target": target,
                    "state": state,
                }
            except PlaywrightTimeoutError as exc:
                raise AIOSTimeoutError(
                    f"Timed out waiting for '{target}' to be {state}",
                    details={"target": target, "state": state, "timeout_ms": timeout_ms},
                ) from exc
            except BrowserError:
                raise
            except Exception as exc:
                raise BrowserError(f"Failed waiting for '{target}': {exc}") from exc
            finally:
                await self._dispose_if_handle(resolved)

    async def eval_js(
        self,
        expression: str,
        session_id: str = "default",
        tab_id: Optional[str] = None,
    ) -> Any:
        session, tab = await self._resolve_session_and_tab(session_id, tab_id)
        async with session.lock:
            try:
                result = await tab.page.evaluate(expression)
                return {"result": result}
            except Exception as exc:
                raise BrowserError(
                    f"JavaScript evaluation failed: {exc}",
                    details={"expression": expression[:200]},
                ) from exc

    async def extract(
        self,
        mode: str = "markdown",
        selector: Optional[str] = None,
        session_id: str = "default",
        tab_id: Optional[str] = None,
    ) -> dict[str, Any]:
        session, tab = await self._resolve_session_and_tab(session_id, tab_id)
        async with session.lock:
            content = await extract_from_page(tab.page, mode=mode, selector=selector)
            return {
                "mode": mode,
                "url": tab.page.url,
                "title": await self._safe_page_title(tab.page),
                "content": content,
            }

    async def _capture_png_bytes(
        self,
        session: ManagedSession,
        tab: ManagedTab,
        *,
        full_page: bool = False,
        annotate: bool = False,
        annotate_all: bool = False,
    ) -> tuple[bytes, int]:
        annotated_refs = 0
        overlay_injected = False
        try:
            if annotate:
                if not tab.refs.entries():
                    await self._run_a11y_snapshot(
                        session=session,
                        tab=tab,
                        interactive_only=True,
                    )
                all_entries = list(tab.refs.entries().values())
                selected = (
                    all_entries
                    if annotate_all
                    else [e for e in all_entries if e.interactive]
                )
                som_items: list[dict[str, Any]] = []
                for entry in selected:
                    bx = entry.bbox.x if entry.bbox is not None else 0.0
                    by = entry.bbox.y if entry.bbox is not None else 0.0
                    bw = entry.bbox.width if entry.bbox is not None else 0.0
                    bh = entry.bbox.height if entry.bbox is not None else 0.0
                    som_items.append(
                        {
                            "ref": entry.ref,
                            "local_key": (
                                entry.local_key
                                if entry.frame == tab.page.main_frame
                                else None
                            ),
                            "role": entry.role,
                            "x": bx,
                            "y": by,
                            "width": bw,
                            "height": bh,
                        }
                    )
                som_result = await tab.page.evaluate(
                    _SOM_INJECT_JS,
                    {"items": som_items, "fullPage": full_page},
                )
                overlay_injected = True
                if isinstance(som_result, dict):
                    annotated_refs = int(som_result.get("count", 0))
                else:
                    annotated_refs = int(som_result or 0)

            png_bytes = await tab.page.screenshot(full_page=full_page)
            return png_bytes, annotated_refs
        finally:
            if overlay_injected:
                try:
                    await tab.page.evaluate(_SOM_REMOVE_JS)
                except Exception:
                    pass

    async def capture_frame(
        self,
        *,
        session_id: str = "default",
        tab_id: Optional[str] = None,
        annotate: bool = False,
        annotate_all: bool = False,
        full_page: bool = False,
    ) -> tuple[bytes, dict[str, Any]]:
        session, tab = await self._resolve_session_and_tab(session_id, tab_id)
        async with session.lock:
            try:
                png_bytes, annotated_refs = await self._capture_png_bytes(
                    session,
                    tab,
                    full_page=full_page,
                    annotate=annotate,
                    annotate_all=annotate_all,
                )
            except BrowserError:
                raise
            except Exception as exc:
                raise BrowserError(
                    f"Frame capture failed: {exc}",
                    details={"session_id": session.session_id, "tab_id": tab.tab_id},
                ) from exc

            return png_bytes, {
                "session_id": session.session_id,
                "tab_id": tab.tab_id,
                "url": tab.page.url,
                "annotated_refs": int(annotated_refs),
            }

    async def screenshot(
        self,
        path: str | Path,
        full_page: bool = False,
        annotate: bool = False,
        annotate_all: bool = False,
        session_id: str = "default",
        tab_id: Optional[str] = None,
    ) -> dict[str, Any]:
        session, tab = await self._resolve_session_and_tab(session_id, tab_id)
        out_path = Path(path).expanduser().resolve()
        out_path.parent.mkdir(parents=True, exist_ok=True)
        async with session.lock:
            try:
                png_bytes, annotated_refs = await self._capture_png_bytes(
                    session,
                    tab,
                    full_page=full_page,
                    annotate=annotate,
                    annotate_all=annotate_all,
                )
                out_path.write_bytes(png_bytes)
            except BrowserError:
                raise
            except Exception as exc:
                raise BrowserError(
                    f"Screenshot failed: {exc}",
                    details={"path": str(out_path)},
                ) from exc

            res: dict[str, Any] = {
                "ok": True,
                "path": str(out_path),
                "full_page": full_page,
                "annotate": annotate,
                "annotate_all": annotate_all,
                "url": tab.page.url,
            }
            if annotate:
                res["annotated_refs"] = int(annotated_refs)
            return res

    async def pdf(
        self,
        path: str | Path,
        session_id: str = "default",
        tab_id: Optional[str] = None,
    ) -> dict[str, Any]:
        session, tab = await self._resolve_session_and_tab(session_id, tab_id)
        out_path = Path(path).expanduser().resolve()
        out_path.parent.mkdir(parents=True, exist_ok=True)
        async with session.lock:
            try:
                await tab.page.pdf(path=str(out_path))
            except Exception as exc:
                raise BrowserError(
                    f"PDF generation failed: {exc}",
                    details={"path": str(out_path)},
                ) from exc
            return {
                "ok": True,
                "path": str(out_path),
                "url": tab.page.url,
            }

    async def cookies(
        self,
        action: str = "get",
        cookie: Optional[dict[str, Any]] = None,
        session_id: str = "default",
    ) -> dict[str, Any]:
        session = await self._get_or_create_session(session_id)
        norm_action = (action or "get").strip().lower()
        async with session.lock:
            if norm_action == "get":
                items = await session.context.cookies()
                return {"session_id": session_id, "cookies": items}
            if norm_action == "set":
                if not cookie:
                    raise UsageError("'cookie' dictionary is required when action='set'")
                await session.context.add_cookies([cookie])  # type: ignore[list-item]
                return {"session_id": session_id, "ok": True, "action": "set"}
            if norm_action == "clear":
                await session.context.clear_cookies()
                return {"session_id": session_id, "ok": True, "action": "clear"}
            raise UsageError(
                f"Unsupported cookie action '{action}'. Expected: get, set, clear"
            )

    async def dialog_control(
        self,
        action: str = "list",
        mode: str = "dismiss",
        prompt_text: str = "",
        limit: int = 50,
        clear: bool = False,
        session_id: str = "default",
        tab_id: Optional[str] = None,
    ) -> dict[str, Any]:
        session, tab = await self._resolve_session_and_tab(session_id, tab_id)
        norm_action = (action or "list").strip().lower()
        async with session.lock:
            if norm_action == "configure":
                norm_mode = (mode or "dismiss").strip().lower()
                if norm_mode not in ("accept", "dismiss"):
                    raise UsageError(
                        f"Unsupported dialog mode '{mode}'. Expected: accept, dismiss"
                    )
                session.dialog_policy = DialogPolicy(mode=norm_mode, prompt_text=prompt_text)
                tab.dialog_policy = DialogPolicy(mode=norm_mode, prompt_text=prompt_text)
                return {
                    "ok": True,
                    "session_id": session.session_id,
                    "tab_id": tab.tab_id,
                    "mode": norm_mode,
                    "prompt_text": prompt_text,
                }
            if norm_action == "list":
                items = list(tab.dialog_logs)
                if limit > 0:
                    items = items[-limit:]
                if clear:
                    tab.dialog_logs.clear()
                return {
                    "session_id": session.session_id,
                    "tab_id": tab.tab_id,
                    "mode": tab.dialog_policy.mode,
                    "prompt_text": tab.dialog_policy.prompt_text,
                    "entries": [e.model_dump(mode="json") for e in items],
                }
            raise UsageError(
                f"Unsupported dialog action '{action}'. Expected: configure, list"
            )

    async def downloads(
        self,
        limit: int = 50,
        clear: bool = False,
        download_dir: Optional[str | Path] = None,
        session_id: str = "default",
        tab_id: Optional[str] = None,
    ) -> dict[str, Any]:
        session, tab = await self._resolve_session_and_tab(session_id, tab_id)
        async with session.lock:
            if download_dir is not None:
                resolved = Path(download_dir).expanduser().resolve()
                resolved.mkdir(parents=True, exist_ok=True)
                session.download_dir = resolved
            items = list(tab.download_logs)
            if limit > 0:
                items = items[-limit:]
            if clear:
                tab.download_logs.clear()
            return {
                "session_id": session.session_id,
                "tab_id": tab.tab_id,
                "download_dir": str(session.download_dir or (self.config.browser_dir / "downloads")),
                "entries": [e.model_dump(mode="json") for e in items],
            }

    async def console_logs(
        self,
        limit: int = 50,
        clear: bool = False,
        session_id: str = "default",
        tab_id: Optional[str] = None,
    ) -> dict[str, Any]:
        session, tab = await self._resolve_session_and_tab(session_id, tab_id)
        async with session.lock:
            items = list(tab.console_logs)
            if limit > 0:
                items = items[-limit:]
            if clear:
                tab.console_logs.clear()
            return {
                "session_id": session.session_id,
                "tab_id": tab.tab_id,
                "entries": [e.model_dump(mode="json") for e in items],
            }

    async def network_logs(
        self,
        limit: int = 50,
        clear: bool = False,
        session_id: str = "default",
        tab_id: Optional[str] = None,
    ) -> dict[str, Any]:
        session, tab = await self._resolve_session_and_tab(session_id, tab_id)
        async with session.lock:
            items = list(tab.network_logs)
            if limit > 0:
                items = items[-limit:]
            if clear:
                tab.network_logs.clear()
            return {
                "session_id": session.session_id,
                "tab_id": tab.tab_id,
                "entries": [e.model_dump(mode="json") for e in items],
            }

    async def close(self) -> None:
        for sid in list(self._sessions.keys()):
            session = self._sessions.pop(sid, None)
            if session is not None:
                try:
                    await session.context.close()
                except Exception:
                    pass
                session.tabs.clear()
                session.active_tab_id = None

        if self._browser is not None:
            try:
                await self._browser.close()
            except Exception:
                pass
            self._browser = None

        if self._playwright is not None:
            try:
                await self._playwright.stop()
            except Exception:
                pass
            self._playwright = None
