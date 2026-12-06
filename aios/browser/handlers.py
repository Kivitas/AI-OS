from __future__ import annotations

from typing import TYPE_CHECKING, Any, Literal, Optional

from urllib.parse import urlparse

from pydantic import BaseModel

from aios.core.errors import BrowserError, PolicyDeniedError
from aios.kernel.registry import CommandRegistry, CommandSpec

if TYPE_CHECKING:
    from aios.browser.manager import BrowserManager
    from aios.kernel.context import KernelContext


def _require_browser(ctx: "KernelContext", session_id: Optional[str] = None) -> "BrowserManager":
    if ctx.browser is None:
        raise BrowserError(
            "Browser subsystem is not enabled or daemon is not running",
            details={"subsystem": "browser"},
        )
    bm = ctx.browser
    set_agent = getattr(bm, "set_active_agent", None)
    if callable(set_agent):
        set_agent(ctx.agent_id, session_id=session_id)
    if getattr(bm, "policy", None) is None and getattr(ctx, "policy", None) is not None:
        bm.policy = ctx.policy
    return bm


def _check_navigation_domain(ctx: "KernelContext", url: str) -> None:
    stripped = url.strip()
    lowered = stripped.lower()
    if lowered == "about:blank" or lowered.startswith("data:"):
        return
    scheme = (urlparse(stripped).scheme or "").strip().lower()
    if ctx.agent_id != "root" and scheme not in ("http", "https"):
        raise PolicyDeniedError(
            f"URL scheme '{scheme or '<none>'}' is not permitted for agent '{ctx.agent_id}'.",
            details={"agent_id": ctx.agent_id, "url": url, "scheme": scheme},
        )
    if scheme not in ("http", "https"):
        return
    ctx.policy.check_domain(ctx.agent_id, url)


class _SessionTabArgs(BaseModel):
    session_id: str = "default"
    tab_id: Optional[str] = None


class BrowserOpenArgs(_SessionTabArgs):
    url: str
    wait_until: Literal["load", "domcontentloaded", "networkidle", "commit"] = "domcontentloaded"
    timeout_ms: int = 15000


class BrowserA11yArgs(_SessionTabArgs):
    interactive_only: bool = False
    compact: bool = False
    max_depth: int = 12
    scope: Optional[str] = None
    diff: bool = False


class BrowserClickArgs(_SessionTabArgs):
    target: str
    button: Literal["left", "right", "middle"] = "left"
    click_count: int = 1
    timeout_ms: int = 10000


class BrowserFillArgs(_SessionTabArgs):
    target: str
    value: str
    timeout_ms: int = 10000


class BrowserTypeArgs(_SessionTabArgs):
    target: str
    text: str
    delay_ms: int = 20
    timeout_ms: int = 10000


class BrowserPressArgs(_SessionTabArgs):
    target: Optional[str] = None
    key: str
    timeout_ms: int = 10000


class BrowserSelectArgs(_SessionTabArgs):
    target: str
    value: str
    timeout_ms: int = 10000


class BrowserTargetArgs(_SessionTabArgs):
    target: str
    timeout_ms: int = 10000


class BrowserUploadArgs(_SessionTabArgs):
    target: str
    paths: list[str]
    timeout_ms: int = 10000


class BrowserScrollArgs(_SessionTabArgs):
    direction: Literal["up", "down", "left", "right"] = "down"
    amount: int = 500
    target: Optional[str] = None


class BrowserWaitArgs(_SessionTabArgs):
    target: Optional[str] = None
    state: Literal["attached", "detached", "visible", "hidden"] = "visible"
    timeout_ms: int = 10000
    wait_ms: Optional[int] = None


class BrowserEvalArgs(_SessionTabArgs):
    expression: str


class BrowserExtractArgs(_SessionTabArgs):
    mode: Literal["text", "markdown", "links", "tables", "article"] = "markdown"
    selector: Optional[str] = None


class BrowserScreenshotArgs(_SessionTabArgs):
    path: str
    full_page: bool = False
    annotate: bool = False
    annotate_all: bool = False


class BrowserPdfArgs(_SessionTabArgs):
    path: str


class BrowserTabsArgs(BaseModel):
    session_id: str = "default"


class BrowserTabNewArgs(BaseModel):
    session_id: str = "default"
    url: Optional[str] = None


class BrowserTabSwitchArgs(BaseModel):
    tab_id: str
    session_id: str = "default"


class BrowserTabCloseArgs(BaseModel):
    tab_id: str
    session_id: str = "default"


class BrowserSessionsArgs(BaseModel):
    pass


class BrowserSessionNewArgs(BaseModel):
    session_id: str


class BrowserSessionCloseArgs(BaseModel):
    session_id: str


class BrowserSessionSaveArgs(BaseModel):
    session_id: str = "default"
    path: Optional[str] = None


class BrowserSessionLoadArgs(BaseModel):
    session_id: str = "default"
    path: Optional[str] = None


class BrowserCookiesArgs(BaseModel):
    action: Literal["get", "set", "clear"] = "get"
    cookie: Optional[dict[str, Any]] = None
    session_id: str = "default"


class BrowserDialogArgs(_SessionTabArgs):
    action: Literal["configure", "list"] = "list"
    mode: Literal["accept", "dismiss"] = "dismiss"
    prompt_text: str = ""
    limit: int = 50
    clear: bool = False


class BrowserDownloadsArgs(_SessionTabArgs):
    limit: int = 50
    clear: bool = False
    download_dir: Optional[str] = None


class BrowserLogsArgs(_SessionTabArgs):
    limit: int = 50
    clear: bool = False


async def _handle_open(ctx: "KernelContext", args: BrowserOpenArgs) -> dict[str, Any]:
    _check_navigation_domain(ctx, args.url)
    bm = _require_browser(ctx, args.session_id)
    return await bm.open(
        url=args.url,
        session_id=args.session_id,
        tab_id=args.tab_id,
        wait_until=args.wait_until,
        timeout_ms=args.timeout_ms,
    )


async def _handle_back(ctx: "KernelContext", args: _SessionTabArgs) -> dict[str, Any]:
    bm = _require_browser(ctx, args.session_id)
    return await bm.back(session_id=args.session_id, tab_id=args.tab_id)


async def _handle_forward(ctx: "KernelContext", args: _SessionTabArgs) -> dict[str, Any]:
    bm = _require_browser(ctx, args.session_id)
    return await bm.forward(session_id=args.session_id, tab_id=args.tab_id)


async def _handle_reload(ctx: "KernelContext", args: _SessionTabArgs) -> dict[str, Any]:
    bm = _require_browser(ctx, args.session_id)
    return await bm.reload(session_id=args.session_id, tab_id=args.tab_id)


async def _handle_a11y(ctx: "KernelContext", args: BrowserA11yArgs) -> dict[str, Any]:
    bm = _require_browser(ctx, args.session_id)
    snap = await bm.a11y(
        session_id=args.session_id,
        tab_id=args.tab_id,
        interactive_only=args.interactive_only,
        compact=args.compact,
        max_depth=args.max_depth,
        scope=args.scope,
        diff=args.diff,
    )
    return snap.model_dump(mode="json")


async def _handle_click(ctx: "KernelContext", args: BrowserClickArgs) -> dict[str, Any]:
    bm = _require_browser(ctx, args.session_id)
    return await bm.click(
        target=args.target,
        button=args.button,
        click_count=args.click_count,
        timeout_ms=args.timeout_ms,
        session_id=args.session_id,
        tab_id=args.tab_id,
    )


async def _handle_fill(ctx: "KernelContext", args: BrowserFillArgs) -> dict[str, Any]:
    bm = _require_browser(ctx, args.session_id)
    return await bm.fill(
        target=args.target,
        value=args.value,
        timeout_ms=args.timeout_ms,
        session_id=args.session_id,
        tab_id=args.tab_id,
    )


async def _handle_type(ctx: "KernelContext", args: BrowserTypeArgs) -> dict[str, Any]:
    bm = _require_browser(ctx, args.session_id)
    return await bm.type_text(
        target=args.target,
        text=args.text,
        delay_ms=args.delay_ms,
        timeout_ms=args.timeout_ms,
        session_id=args.session_id,
        tab_id=args.tab_id,
    )


async def _handle_press(ctx: "KernelContext", args: BrowserPressArgs) -> dict[str, Any]:
    bm = _require_browser(ctx, args.session_id)
    return await bm.press(
        target=args.target,
        key=args.key,
        timeout_ms=args.timeout_ms,
        session_id=args.session_id,
        tab_id=args.tab_id,
    )


async def _handle_select(ctx: "KernelContext", args: BrowserSelectArgs) -> dict[str, Any]:
    bm = _require_browser(ctx, args.session_id)
    return await bm.select_option(
        target=args.target,
        value=args.value,
        timeout_ms=args.timeout_ms,
        session_id=args.session_id,
        tab_id=args.tab_id,
    )


async def _handle_check(ctx: "KernelContext", args: BrowserTargetArgs) -> dict[str, Any]:
    bm = _require_browser(ctx, args.session_id)
    return await bm.check(
        target=args.target,
        timeout_ms=args.timeout_ms,
        session_id=args.session_id,
        tab_id=args.tab_id,
    )


async def _handle_uncheck(ctx: "KernelContext", args: BrowserTargetArgs) -> dict[str, Any]:
    bm = _require_browser(ctx, args.session_id)
    return await bm.uncheck(
        target=args.target,
        timeout_ms=args.timeout_ms,
        session_id=args.session_id,
        tab_id=args.tab_id,
    )


async def _handle_hover(ctx: "KernelContext", args: BrowserTargetArgs) -> dict[str, Any]:
    bm = _require_browser(ctx, args.session_id)
    return await bm.hover(
        target=args.target,
        timeout_ms=args.timeout_ms,
        session_id=args.session_id,
        tab_id=args.tab_id,
    )


async def _handle_focus(ctx: "KernelContext", args: BrowserTargetArgs) -> dict[str, Any]:
    bm = _require_browser(ctx, args.session_id)
    return await bm.focus(
        target=args.target,
        timeout_ms=args.timeout_ms,
        session_id=args.session_id,
        tab_id=args.tab_id,
    )


async def _handle_upload(ctx: "KernelContext", args: BrowserUploadArgs) -> dict[str, Any]:
    resolved_paths = [str(ctx.policy.check_path(ctx.agent_id, p)) for p in args.paths]
    bm = _require_browser(ctx, args.session_id)
    return await bm.upload(
        target=args.target,
        paths=resolved_paths,
        timeout_ms=args.timeout_ms,
        session_id=args.session_id,
        tab_id=args.tab_id,
    )


async def _handle_scroll(ctx: "KernelContext", args: BrowserScrollArgs) -> dict[str, Any]:
    bm = _require_browser(ctx, args.session_id)
    return await bm.scroll(
        direction=args.direction,
        amount=args.amount,
        target=args.target,
        session_id=args.session_id,
        tab_id=args.tab_id,
    )


async def _handle_wait(ctx: "KernelContext", args: BrowserWaitArgs) -> dict[str, Any]:
    bm = _require_browser(ctx, args.session_id)
    return await bm.wait_for(
        target=args.target,
        state=args.state,
        timeout_ms=args.timeout_ms,
        wait_ms=args.wait_ms,
        session_id=args.session_id,
        tab_id=args.tab_id,
    )


async def _handle_eval(ctx: "KernelContext", args: BrowserEvalArgs) -> dict[str, Any]:
    bm = _require_browser(ctx, args.session_id)
    return await bm.eval_js(
        expression=args.expression,
        session_id=args.session_id,
        tab_id=args.tab_id,
    )


async def _handle_extract(ctx: "KernelContext", args: BrowserExtractArgs) -> dict[str, Any]:
    bm = _require_browser(ctx, args.session_id)
    return await bm.extract(
        mode=args.mode,
        selector=args.selector,
        session_id=args.session_id,
        tab_id=args.tab_id,
    )


async def _handle_screenshot(ctx: "KernelContext", args: BrowserScreenshotArgs) -> dict[str, Any]:
    resolved_path = ctx.policy.check_path(ctx.agent_id, args.path)
    bm = _require_browser(ctx, args.session_id)
    return await bm.screenshot(
        path=resolved_path,
        full_page=args.full_page,
        annotate=args.annotate,
        annotate_all=args.annotate_all,
        session_id=args.session_id,
        tab_id=args.tab_id,
    )


async def _handle_pdf(ctx: "KernelContext", args: BrowserPdfArgs) -> dict[str, Any]:
    resolved_path = ctx.policy.check_path(ctx.agent_id, args.path)
    bm = _require_browser(ctx, args.session_id)
    return await bm.pdf(
        path=resolved_path,
        session_id=args.session_id,
        tab_id=args.tab_id,
    )


async def _handle_tabs(ctx: "KernelContext", args: BrowserTabsArgs) -> dict[str, Any]:
    bm = _require_browser(ctx, args.session_id)
    tabs = await bm.tab_list(session_id=args.session_id)
    return {"session_id": args.session_id, "tabs": [t.model_dump(mode="json") for t in tabs]}


async def _handle_tab_new(ctx: "KernelContext", args: BrowserTabNewArgs) -> dict[str, Any]:
    if args.url:
        _check_navigation_domain(ctx, args.url)
    bm = _require_browser(ctx, args.session_id)
    tab = await bm.tab_new(session_id=args.session_id, url=args.url)
    return tab.model_dump(mode="json")


async def _handle_tab_switch(ctx: "KernelContext", args: BrowserTabSwitchArgs) -> dict[str, Any]:
    bm = _require_browser(ctx, args.session_id)
    tab = await bm.tab_switch(tab_id=args.tab_id, session_id=args.session_id)
    return tab.model_dump(mode="json")


async def _handle_tab_close(ctx: "KernelContext", args: BrowserTabCloseArgs) -> dict[str, Any]:
    bm = _require_browser(ctx, args.session_id)
    return await bm.tab_close(tab_id=args.tab_id, session_id=args.session_id)


async def _handle_sessions(ctx: "KernelContext", args: BrowserSessionsArgs) -> dict[str, Any]:
    bm = _require_browser(ctx)
    sessions = await bm.session_list()
    return {"sessions": [s.model_dump(mode="json") for s in sessions]}


async def _handle_session_new(ctx: "KernelContext", args: BrowserSessionNewArgs) -> dict[str, Any]:
    bm = _require_browser(ctx, args.session_id)
    sess = await bm.session_create(session_id=args.session_id)
    return sess.model_dump(mode="json")


async def _handle_session_close(ctx: "KernelContext", args: BrowserSessionCloseArgs) -> dict[str, Any]:
    bm = _require_browser(ctx, args.session_id)
    return await bm.session_close(session_id=args.session_id)


async def _handle_session_save(ctx: "KernelContext", args: BrowserSessionSaveArgs) -> dict[str, Any]:
    resolved = ctx.policy.check_path(ctx.agent_id, args.path) if args.path else None
    bm = _require_browser(ctx, args.session_id)
    return await bm.session_save(session_id=args.session_id, path=resolved)


async def _handle_session_load(ctx: "KernelContext", args: BrowserSessionLoadArgs) -> dict[str, Any]:
    resolved = ctx.policy.check_path(ctx.agent_id, args.path) if args.path else None
    bm = _require_browser(ctx, args.session_id)
    sess = await bm.session_load(session_id=args.session_id, path=resolved)
    return sess.model_dump(mode="json")


async def _handle_cookies(ctx: "KernelContext", args: BrowserCookiesArgs) -> dict[str, Any]:
    bm = _require_browser(ctx, args.session_id)
    return await bm.cookies(
        action=args.action,
        cookie=args.cookie,
        session_id=args.session_id,
    )


async def _handle_dialog(ctx: "KernelContext", args: BrowserDialogArgs) -> dict[str, Any]:
    bm = _require_browser(ctx, args.session_id)
    return await bm.dialog_control(
        action=args.action,
        mode=args.mode,
        prompt_text=args.prompt_text,
        limit=args.limit,
        clear=args.clear,
        session_id=args.session_id,
        tab_id=args.tab_id,
    )


async def _handle_downloads(ctx: "KernelContext", args: BrowserDownloadsArgs) -> dict[str, Any]:
    resolved_dir = ctx.policy.check_path(ctx.agent_id, args.download_dir) if args.download_dir else None
    bm = _require_browser(ctx, args.session_id)
    return await bm.downloads(
        limit=args.limit,
        clear=args.clear,
        download_dir=resolved_dir,
        session_id=args.session_id,
        tab_id=args.tab_id,
    )


async def _handle_console(ctx: "KernelContext", args: BrowserLogsArgs) -> dict[str, Any]:
    bm = _require_browser(ctx, args.session_id)
    return await bm.console_logs(
        limit=args.limit,
        clear=args.clear,
        session_id=args.session_id,
        tab_id=args.tab_id,
    )


async def _handle_network(ctx: "KernelContext", args: BrowserLogsArgs) -> dict[str, Any]:
    bm = _require_browser(ctx, args.session_id)
    return await bm.network_logs(
        limit=args.limit,
        clear=args.clear,
        session_id=args.session_id,
        tab_id=args.tab_id,
    )


def register_browser_commands(registry: CommandRegistry) -> None:
    specs = [
        CommandSpec(
            name="browser.open",
            description="Navigate the browser tab to a URL.",
            args_model=BrowserOpenArgs,
            required_capability="browser.read",
            requires_daemon=True,
            handler=_handle_open,
        ),
        CommandSpec(
            name="browser.back",
            description="Navigate back in browser tab history.",
            args_model=_SessionTabArgs,
            required_capability="browser.read",
            requires_daemon=True,
            handler=_handle_back,
        ),
        CommandSpec(
            name="browser.forward",
            description="Navigate forward in browser tab history.",
            args_model=_SessionTabArgs,
            required_capability="browser.read",
            requires_daemon=True,
            handler=_handle_forward,
        ),
        CommandSpec(
            name="browser.reload",
            description="Reload the current browser tab.",
            args_model=_SessionTabArgs,
            required_capability="browser.read",
            requires_daemon=True,
            handler=_handle_reload,
        ),
        CommandSpec(
            name="browser.a11y",
            description="Capture an accessibility-first snapshot with @eN element references.",
            args_model=BrowserA11yArgs,
            required_capability="browser.read",
            requires_daemon=True,
            handler=_handle_a11y,
        ),
        CommandSpec(
            name="browser.click",
            description="Click an element specified by @eN ref or selector.",
            args_model=BrowserClickArgs,
            required_capability="browser.interact",
            requires_daemon=True,
            handler=_handle_click,
        ),
        CommandSpec(
            name="browser.fill",
            description="Fill a form input or textarea specified by @eN ref or selector.",
            args_model=BrowserFillArgs,
            required_capability="browser.interact",
            requires_daemon=True,
            handler=_handle_fill,
        ),
        CommandSpec(
            name="browser.type",
            description="Type text sequentially into an element specified by @eN ref or selector.",
            args_model=BrowserTypeArgs,
            required_capability="browser.interact",
            requires_daemon=True,
            handler=_handle_type,
        ),
        CommandSpec(
            name="browser.press",
            description="Press a keyboard key, optionally targeting a specific element.",
            args_model=BrowserPressArgs,
            required_capability="browser.interact",
            requires_daemon=True,
            handler=_handle_press,
        ),
        CommandSpec(
            name="browser.select",
            description="Select an option value in a <select> element.",
            args_model=BrowserSelectArgs,
            required_capability="browser.interact",
            requires_daemon=True,
            handler=_handle_select,
        ),
        CommandSpec(
            name="browser.check",
            description="Check a checkbox or radio button.",
            args_model=BrowserTargetArgs,
            required_capability="browser.interact",
            requires_daemon=True,
            handler=_handle_check,
        ),
        CommandSpec(
            name="browser.uncheck",
            description="Uncheck a checkbox.",
            args_model=BrowserTargetArgs,
            required_capability="browser.interact",
            requires_daemon=True,
            handler=_handle_uncheck,
        ),
        CommandSpec(
            name="browser.hover",
            description="Hover over an element specified by @eN ref or selector.",
            args_model=BrowserTargetArgs,
            required_capability="browser.interact",
            requires_daemon=True,
            handler=_handle_hover,
        ),
        CommandSpec(
            name="browser.focus",
            description="Focus an element specified by @eN ref or selector.",
            args_model=BrowserTargetArgs,
            required_capability="browser.interact",
            requires_daemon=True,
            handler=_handle_focus,
        ),
        CommandSpec(
            name="browser.upload",
            description="Upload workspace-validated file(s) to a file input element.",
            args_model=BrowserUploadArgs,
            required_capability="browser.interact",
            requires_daemon=True,
            handler=_handle_upload,
        ),
        CommandSpec(
            name="browser.scroll",
            description="Scroll the page or a target element in a given direction.",
            args_model=BrowserScrollArgs,
            required_capability="browser.interact",
            requires_daemon=True,
            handler=_handle_scroll,
        ),
        CommandSpec(
            name="browser.wait",
            description="Wait for an element state or a fixed delay.",
            args_model=BrowserWaitArgs,
            required_capability="browser.read",
            requires_daemon=True,
            handler=_handle_wait,
        ),
        CommandSpec(
            name="browser.eval",
            description="Evaluate a JavaScript expression in the active page.",
            args_model=BrowserEvalArgs,
            required_capability="browser.eval",
            requires_daemon=True,
            handler=_handle_eval,
        ),
        CommandSpec(
            name="browser.extract",
            description="Extract structured content (text, markdown, links, tables, or article) from the page.",
            args_model=BrowserExtractArgs,
            required_capability="browser.read",
            requires_daemon=True,
            handler=_handle_extract,
        ),
        CommandSpec(
            name="browser.screenshot",
            description="Save a screenshot (optionally with Set-of-Mark annotations) of the current page to disk.",
            args_model=BrowserScreenshotArgs,
            required_capability="browser.read",
            requires_daemon=True,
            handler=_handle_screenshot,
        ),
        CommandSpec(
            name="browser.pdf",
            description="Render the current page to a PDF file on disk.",
            args_model=BrowserPdfArgs,
            required_capability="browser.read",
            requires_daemon=True,
            handler=_handle_pdf,
        ),
        CommandSpec(
            name="browser.tabs",
            description="List open tabs in a browser session.",
            args_model=BrowserTabsArgs,
            required_capability="browser.read",
            requires_daemon=True,
            handler=_handle_tabs,
        ),
        CommandSpec(
            name="browser.tab.new",
            description="Open a new tab in a browser session.",
            args_model=BrowserTabNewArgs,
            required_capability="browser.interact",
            requires_daemon=True,
            handler=_handle_tab_new,
        ),
        CommandSpec(
            name="browser.tab.switch",
            description="Switch the active tab in a browser session.",
            args_model=BrowserTabSwitchArgs,
            required_capability="browser.interact",
            requires_daemon=True,
            handler=_handle_tab_switch,
        ),
        CommandSpec(
            name="browser.tab.close",
            description="Close a tab in a browser session.",
            args_model=BrowserTabCloseArgs,
            required_capability="browser.interact",
            requires_daemon=True,
            handler=_handle_tab_close,
        ),
        CommandSpec(
            name="browser.sessions",
            description="List active browser sessions.",
            args_model=BrowserSessionsArgs,
            required_capability="browser.read",
            requires_daemon=True,
            handler=_handle_sessions,
        ),
        CommandSpec(
            name="browser.session.new",
            description="Create a new isolated browser session.",
            args_model=BrowserSessionNewArgs,
            required_capability="browser.interact",
            requires_daemon=True,
            handler=_handle_session_new,
        ),
        CommandSpec(
            name="browser.session.close",
            description="Close a browser session and its tabs.",
            args_model=BrowserSessionCloseArgs,
            required_capability="browser.interact",
            requires_daemon=True,
            handler=_handle_session_close,
        ),
        CommandSpec(
            name="browser.session.save",
            description="Persist cookies and storage state of a browser session to disk.",
            args_model=BrowserSessionSaveArgs,
            required_capability="browser.interact",
            requires_daemon=True,
            handler=_handle_session_save,
        ),
        CommandSpec(
            name="browser.session.load",
            description="Restore a browser session from a saved storage_state JSON file.",
            args_model=BrowserSessionLoadArgs,
            required_capability="browser.interact",
            requires_daemon=True,
            handler=_handle_session_load,
        ),
        CommandSpec(
            name="browser.cookies",
            description="Get, set, or clear cookies for a browser session.",
            args_model=BrowserCookiesArgs,
            required_capability="browser.interact",
            requires_daemon=True,
            handler=_handle_cookies,
        ),
        CommandSpec(
            name="browser.dialog",
            description="Configure automatic dialog handling policy or list captured dialogs.",
            args_model=BrowserDialogArgs,
            required_capability="browser.interact",
            requires_daemon=True,
            handler=_handle_dialog,
        ),
        CommandSpec(
            name="browser.downloads",
            description="List captured browser downloads with SHA-256 and saved paths.",
            args_model=BrowserDownloadsArgs,
            required_capability="browser.read",
            requires_daemon=True,
            handler=_handle_downloads,
        ),
        CommandSpec(
            name="browser.console",
            description="Read captured console log messages from a browser tab.",
            args_model=BrowserLogsArgs,
            required_capability="browser.read",
            requires_daemon=True,
            handler=_handle_console,
        ),
        CommandSpec(
            name="browser.network",
            description="Read captured network activity logs from a browser tab.",
            args_model=BrowserLogsArgs,
            required_capability="browser.read",
            requires_daemon=True,
            handler=_handle_network,
        ),
    ]
    for spec in specs:
        if registry.get(spec.name) is None:
            registry.register(spec)
