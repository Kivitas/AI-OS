from __future__ import annotations

from typing import Any, Optional

import click

from aios.cli.common import (
    global_options,
    invoke_command,
    parse_json_arg,
    read_text_arg,
)


@click.group(name="browser")
@global_options
def browser() -> None:
    """Browser automation and management commands."""
    pass


@browser.command("open")
@click.argument("url")
@click.option("--session", default="default", help="Browser session ID.")
@click.option("--tab", help="Tab ID.")
@click.option(
    "--wait-until",
    default="domcontentloaded",
    type=click.Choice(["load", "domcontentloaded", "networkidle", "commit"]),
    help="Wait condition.",
)
@click.option("--timeout", default=15000, type=int, help="Timeout in ms.")
@global_options
def browser_open(
    url: str,
    session: str,
    tab: Optional[str],
    wait_until: str,
    timeout: int,
) -> None:
    """Navigate the browser tab to a URL."""
    args: dict[str, Any] = {
        "url": url,
        "session_id": session,
        "wait_until": wait_until,
        "timeout_ms": timeout,
    }
    if tab:
        args["tab_id"] = tab
    invoke_command(click.get_current_context(), "browser.open", args, requires_daemon=True)


@browser.command("back")
@click.option("--session", default="default", help="Browser session ID.")
@click.option("--tab", help="Tab ID.")
@global_options
def browser_back(session: str, tab: Optional[str]) -> None:
    """Navigate back in browser tab history."""
    args: dict[str, Any] = {"session_id": session}
    if tab:
        args["tab_id"] = tab
    invoke_command(click.get_current_context(), "browser.back", args, requires_daemon=True)


@browser.command("forward")
@click.option("--session", default="default", help="Browser session ID.")
@click.option("--tab", help="Tab ID.")
@global_options
def browser_forward(session: str, tab: Optional[str]) -> None:
    """Navigate forward in browser tab history."""
    args: dict[str, Any] = {"session_id": session}
    if tab:
        args["tab_id"] = tab
    invoke_command(click.get_current_context(), "browser.forward", args, requires_daemon=True)


@browser.command("reload")
@click.option("--session", default="default", help="Browser session ID.")
@click.option("--tab", help="Tab ID.")
@global_options
def browser_reload(session: str, tab: Optional[str]) -> None:
    """Reload the current browser tab."""
    args: dict[str, Any] = {"session_id": session}
    if tab:
        args["tab_id"] = tab
    invoke_command(click.get_current_context(), "browser.reload", args, requires_daemon=True)


@browser.command("a11y")
@click.option("--session", default="default", help="Browser session ID.")
@click.option("--tab", help="Tab ID.")
@click.option("-i", "--interactive", is_flag=True, help="Interactive elements only.")
@click.option("-c", "--compact", is_flag=True, help="Compact output.")
@click.option("--depth", default=12, type=int, help="Max depth.")
@click.option("--scope", help="Scope selector.")
@click.option("--diff", is_flag=True, help="Compute incremental diff against previous snapshot.")
@global_options
def browser_a11y(
    session: str,
    tab: Optional[str],
    interactive: bool,
    compact: bool,
    depth: int,
    scope: Optional[str],
    diff: bool,
) -> None:
    """Capture an accessibility-first snapshot with @eN element references."""
    args: dict[str, Any] = {
        "session_id": session,
        "interactive_only": interactive,
        "compact": compact,
        "max_depth": depth,
        "diff": diff,
    }
    if tab:
        args["tab_id"] = tab
    if scope:
        args["scope"] = scope
    invoke_command(click.get_current_context(), "browser.a11y", args, requires_daemon=True)


@browser.command("snapshot")
@click.option("--session", default="default", help="Browser session ID.")
@click.option("--tab", help="Tab ID.")
@click.option("-i", "--interactive", is_flag=True, help="Interactive elements only.")
@click.option("-c", "--compact", is_flag=True, help="Compact output.")
@click.option("--depth", default=12, type=int, help="Max depth.")
@click.option("--scope", help="Scope selector.")
@click.option("--diff", is_flag=True, help="Compute incremental diff against previous snapshot.")
@global_options
def browser_snapshot(
    session: str,
    tab: Optional[str],
    interactive: bool,
    compact: bool,
    depth: int,
    scope: Optional[str],
    diff: bool,
) -> None:
    """Capture an accessibility-first snapshot (alias for a11y)."""
    args: dict[str, Any] = {
        "session_id": session,
        "interactive_only": interactive,
        "compact": compact,
        "max_depth": depth,
        "diff": diff,
    }
    if tab:
        args["tab_id"] = tab
    if scope:
        args["scope"] = scope
    invoke_command(click.get_current_context(), "browser.a11y", args, requires_daemon=True)


@browser.command("click")
@click.argument("target")
@click.option("--button", default="left", type=click.Choice(["left", "right", "middle"]), help="Mouse button.")
@click.option("--click-count", default=1, type=int, help="Number of clicks.")
@click.option("--timeout", default=10000, type=int, help="Timeout in ms.")
@click.option("--session", default="default", help="Browser session ID.")
@click.option("--tab", help="Tab ID.")
@global_options
def browser_click(
    target: str,
    button: str,
    click_count: int,
    timeout: int,
    session: str,
    tab: Optional[str],
) -> None:
    """Click an element specified by @eN ref or selector."""
    args: dict[str, Any] = {
        "target": target,
        "button": button,
        "click_count": click_count,
        "timeout_ms": timeout,
        "session_id": session,
    }
    if tab:
        args["tab_id"] = tab
    invoke_command(click.get_current_context(), "browser.click", args, requires_daemon=True)


@browser.command("fill")
@click.argument("target")
@click.argument("value")
@click.option("--timeout", default=10000, type=int, help="Timeout in ms.")
@click.option("--session", default="default", help="Browser session ID.")
@click.option("--tab", help="Tab ID.")
@global_options
def browser_fill(
    target: str,
    value: str,
    timeout: int,
    session: str,
    tab: Optional[str],
) -> None:
    """Fill a form input or textarea specified by @eN ref or selector."""
    args: dict[str, Any] = {
        "target": target,
        "value": value,
        "timeout_ms": timeout,
        "session_id": session,
    }
    if tab:
        args["tab_id"] = tab
    invoke_command(click.get_current_context(), "browser.fill", args, requires_daemon=True)


@browser.command("type")
@click.argument("target")
@click.argument("text")
@click.option("--delay-ms", default=20, type=int, help="Delay between keystrokes in ms.")
@click.option("--timeout", default=10000, type=int, help="Timeout in ms.")
@click.option("--session", default="default", help="Browser session ID.")
@click.option("--tab", help="Tab ID.")
@global_options
def browser_type(
    target: str,
    text: str,
    delay_ms: int,
    timeout: int,
    session: str,
    tab: Optional[str],
) -> None:
    """Type text sequentially into an element specified by @eN ref or selector."""
    args: dict[str, Any] = {
        "target": target,
        "text": text,
        "delay_ms": delay_ms,
        "timeout_ms": timeout,
        "session_id": session,
    }
    if tab:
        args["tab_id"] = tab
    invoke_command(click.get_current_context(), "browser.type", args, requires_daemon=True)


@browser.command("press")
@click.argument("key")
@click.option("--target", help="Target element ref or selector.")
@click.option("--timeout", default=10000, type=int, help="Timeout in ms.")
@click.option("--session", default="default", help="Browser session ID.")
@click.option("--tab", help="Tab ID.")
@global_options
def browser_press(
    key: str,
    target: Optional[str],
    timeout: int,
    session: str,
    tab: Optional[str],
) -> None:
    """Press a keyboard key, optionally targeting a specific element."""
    args: dict[str, Any] = {
        "key": key,
        "timeout_ms": timeout,
        "session_id": session,
    }
    if target:
        args["target"] = target
    if tab:
        args["tab_id"] = tab
    invoke_command(click.get_current_context(), "browser.press", args, requires_daemon=True)


@browser.command("select")
@click.argument("target")
@click.argument("value")
@click.option("--timeout", default=10000, type=int, help="Timeout in ms.")
@click.option("--session", default="default", help="Browser session ID.")
@click.option("--tab", help="Tab ID.")
@global_options
def browser_select(
    target: str,
    value: str,
    timeout: int,
    session: str,
    tab: Optional[str],
) -> None:
    """Select an option value in a <select> element."""
    args: dict[str, Any] = {
        "target": target,
        "value": value,
        "timeout_ms": timeout,
        "session_id": session,
    }
    if tab:
        args["tab_id"] = tab
    invoke_command(click.get_current_context(), "browser.select", args, requires_daemon=True)


@browser.command("check")
@click.argument("target")
@click.option("--timeout", default=10000, type=int, help="Timeout in ms.")
@click.option("--session", default="default", help="Browser session ID.")
@click.option("--tab", help="Tab ID.")
@global_options
def browser_check(target: str, timeout: int, session: str, tab: Optional[str]) -> None:
    """Check a checkbox or radio button."""
    args: dict[str, Any] = {
        "target": target,
        "timeout_ms": timeout,
        "session_id": session,
    }
    if tab:
        args["tab_id"] = tab
    invoke_command(click.get_current_context(), "browser.check", args, requires_daemon=True)


@browser.command("uncheck")
@click.argument("target")
@click.option("--timeout", default=10000, type=int, help="Timeout in ms.")
@click.option("--session", default="default", help="Browser session ID.")
@click.option("--tab", help="Tab ID.")
@global_options
def browser_uncheck(target: str, timeout: int, session: str, tab: Optional[str]) -> None:
    """Uncheck a checkbox."""
    args: dict[str, Any] = {
        "target": target,
        "timeout_ms": timeout,
        "session_id": session,
    }
    if tab:
        args["tab_id"] = tab
    invoke_command(click.get_current_context(), "browser.uncheck", args, requires_daemon=True)


@browser.command("hover")
@click.argument("target")
@click.option("--timeout", default=10000, type=int, help="Timeout in ms.")
@click.option("--session", default="default", help="Browser session ID.")
@click.option("--tab", help="Tab ID.")
@global_options
def browser_hover(target: str, timeout: int, session: str, tab: Optional[str]) -> None:
    """Hover over an element specified by @eN ref or selector."""
    args: dict[str, Any] = {
        "target": target,
        "timeout_ms": timeout,
        "session_id": session,
    }
    if tab:
        args["tab_id"] = tab
    invoke_command(click.get_current_context(), "browser.hover", args, requires_daemon=True)


@browser.command("focus")
@click.argument("target")
@click.option("--timeout", default=10000, type=int, help="Timeout in ms.")
@click.option("--session", default="default", help="Browser session ID.")
@click.option("--tab", help="Tab ID.")
@global_options
def browser_focus(target: str, timeout: int, session: str, tab: Optional[str]) -> None:
    """Focus an element specified by @eN ref or selector."""
    args: dict[str, Any] = {
        "target": target,
        "timeout_ms": timeout,
        "session_id": session,
    }
    if tab:
        args["tab_id"] = tab
    invoke_command(click.get_current_context(), "browser.focus", args, requires_daemon=True)


@browser.command("upload")
@click.argument("target")
@click.argument("paths", nargs=-1, required=True)
@click.option("--timeout", default=10000, type=int, help="Timeout in ms.")
@click.option("--session", default="default", help="Browser session ID.")
@click.option("--tab", help="Tab ID.")
@global_options
def browser_upload(
    target: str,
    paths: tuple[str, ...],
    timeout: int,
    session: str,
    tab: Optional[str],
) -> None:
    """Upload workspace-validated file(s) to a file input element."""
    args: dict[str, Any] = {
        "target": target,
        "paths": list(paths),
        "timeout_ms": timeout,
        "session_id": session,
    }
    if tab:
        args["tab_id"] = tab
    invoke_command(click.get_current_context(), "browser.upload", args, requires_daemon=True)


@browser.command("scroll")
@click.option(
    "--direction",
    default=None,
    type=click.Choice(["up", "down", "left", "right"]),
    help="Scroll direction.",
)
@click.option("--amount", default=None, type=int, help="Scroll amount in pixels.")
@click.option("--target", help="Target element.")
@click.option("--delta-x", default=0, type=int, help="Delta X.")
@click.option("--delta-y", default=500, type=int, help="Delta Y.")
@click.option("--session", default="default", help="Browser session ID.")
@click.option("--tab", help="Tab ID.")
@global_options
def browser_scroll(
    direction: Optional[str],
    amount: Optional[int],
    target: Optional[str],
    delta_x: int,
    delta_y: int,
    session: str,
    tab: Optional[str],
) -> None:
    """Scroll the page or a target element in a given direction."""
    if direction is not None:
        eff_direction = direction
        eff_amount = amount if amount is not None else 500
    else:
        eff_direction = "down"
        eff_amount = abs(delta_y)
        if delta_y < 0:
            eff_direction = "up"
        elif delta_x > 0:
            eff_direction = "right"
            eff_amount = delta_x
        elif delta_x < 0:
            eff_direction = "left"
            eff_amount = abs(delta_x)
        if amount is not None:
            eff_amount = amount

    args: dict[str, Any] = {
        "direction": eff_direction,
        "amount": eff_amount,
        "session_id": session,
    }
    if target:
        args["target"] = target
    if tab:
        args["tab_id"] = tab
    invoke_command(click.get_current_context(), "browser.scroll", args, requires_daemon=True)


@browser.command("wait")
@click.option("--target", help="Target element.")
@click.option(
    "--state",
    default="visible",
    type=click.Choice(["attached", "detached", "visible", "hidden"]),
    help="Element state.",
)
@click.option("--timeout", default=10000, type=int, help="Timeout ms.")
@click.option("--ms", type=int, help="Wait ms.")
@click.option("--session", default="default", help="Browser session ID.")
@click.option("--tab", help="Tab ID.")
@global_options
def browser_wait(
    target: Optional[str],
    state: str,
    timeout: int,
    ms: Optional[int],
    session: str,
    tab: Optional[str],
) -> None:
    """Wait for an element state or a fixed delay."""
    args: dict[str, Any] = {
        "state": state,
        "timeout_ms": timeout,
        "session_id": session,
    }
    if target:
        args["target"] = target
    if ms is not None:
        args["wait_ms"] = ms
    if tab:
        args["tab_id"] = tab
    invoke_command(click.get_current_context(), "browser.wait", args, requires_daemon=True)


@browser.command("eval")
@click.argument("expression", required=False)
@click.option("--stdin", is_flag=True, help="Read expression from stdin.")
@click.option("--session", default="default", help="Browser session ID.")
@click.option("--tab", help="Tab ID.")
@global_options
def browser_eval(
    expression: Optional[str],
    stdin: bool,
    session: str,
    tab: Optional[str],
) -> None:
    """Evaluate a JavaScript expression in the active page."""
    expr = read_text_arg(expression, use_stdin=stdin, required=True)
    args: dict[str, Any] = {
        "expression": expr,
        "session_id": session,
    }
    if tab:
        args["tab_id"] = tab
    invoke_command(click.get_current_context(), "browser.eval", args, requires_daemon=True)


@browser.command("extract")
@click.option(
    "--mode",
    default="markdown",
    type=click.Choice(["markdown", "text", "links", "tables", "article"]),
    help="Extraction mode.",
)
@click.option("--selector", help="CSS selector.")
@click.option("--session", default="default", help="Browser session ID.")
@click.option("--tab", help="Tab ID.")
@global_options
def browser_extract(
    mode: str,
    selector: Optional[str],
    session: str,
    tab: Optional[str],
) -> None:
    """Extract structured content from the page."""
    args: dict[str, Any] = {
        "mode": mode,
        "session_id": session,
    }
    if selector:
        args["selector"] = selector
    if tab:
        args["tab_id"] = tab
    invoke_command(click.get_current_context(), "browser.extract", args, requires_daemon=True)


@browser.command("screenshot")
@click.argument("path")
@click.option("--full-page", is_flag=True, help="Full page screenshot.")
@click.option("--annotate", is_flag=True, help="Render Set-of-Mark annotations for interactive elements.")
@click.option("--annotate-all", is_flag=True, help="Include non-interactive semantic elements in Set-of-Mark annotations.")
@click.option("--session", default="default", help="Browser session ID.")
@click.option("--tab", help="Tab ID.")
@global_options
def browser_screenshot(
    path: str,
    full_page: bool,
    annotate: bool,
    annotate_all: bool,
    session: str,
    tab: Optional[str],
) -> None:
    """Save a screenshot of the current page to disk."""
    args: dict[str, Any] = {
        "path": path,
        "full_page": full_page,
        "annotate": annotate,
        "annotate_all": annotate_all,
        "session_id": session,
    }
    if tab:
        args["tab_id"] = tab
    invoke_command(click.get_current_context(), "browser.screenshot", args, requires_daemon=True)


@browser.command("pdf")
@click.argument("path")
@click.option("--session", default="default", help="Browser session ID.")
@click.option("--tab", help="Tab ID.")
@global_options
def browser_pdf(path: str, session: str, tab: Optional[str]) -> None:
    """Render the current page to a PDF file on disk."""
    args: dict[str, Any] = {
        "path": path,
        "session_id": session,
    }
    if tab:
        args["tab_id"] = tab
    invoke_command(click.get_current_context(), "browser.pdf", args, requires_daemon=True)


@browser.command("tabs")
@click.option("--session", default="default", help="Browser session ID.")
@global_options
def browser_tabs(session: str) -> None:
    """List open tabs in a browser session."""
    args: dict[str, Any] = {"session_id": session}
    invoke_command(click.get_current_context(), "browser.tabs", args, requires_daemon=True)


@browser.command("tab-new")
@click.argument("url", required=False)
@click.option("--session", default="default", help="Browser session ID.")
@global_options
def browser_tab_new(url: Optional[str], session: str) -> None:
    """Open a new tab in a browser session."""
    args: dict[str, Any] = {"session_id": session}
    if url:
        args["url"] = url
    invoke_command(click.get_current_context(), "browser.tab.new", args, requires_daemon=True)


@browser.command("tab-switch")
@click.argument("tab_id")
@click.option("--session", default="default", help="Browser session ID.")
@global_options
def browser_tab_switch(tab_id: str, session: str) -> None:
    """Switch the active tab in a browser session."""
    args: dict[str, Any] = {
        "tab_id": tab_id,
        "session_id": session,
    }
    invoke_command(click.get_current_context(), "browser.tab.switch", args, requires_daemon=True)


@browser.command("tab-close")
@click.argument("tab_id")
@click.option("--session", default="default", help="Browser session ID.")
@global_options
def browser_tab_close(tab_id: str, session: str) -> None:
    """Close a tab in a browser session."""
    args: dict[str, Any] = {
        "tab_id": tab_id,
        "session_id": session,
    }
    invoke_command(click.get_current_context(), "browser.tab.close", args, requires_daemon=True)


@browser.command("sessions")
@global_options
def browser_sessions() -> None:
    """List active browser sessions."""
    invoke_command(click.get_current_context(), "browser.sessions", {}, requires_daemon=True)


@browser.command("session-new")
@click.argument("session_id")
@global_options
def browser_session_new(session_id: str) -> None:
    """Create a new isolated browser session."""
    args: dict[str, Any] = {"session_id": session_id}
    invoke_command(click.get_current_context(), "browser.session.new", args, requires_daemon=True)


@browser.command("session-close")
@click.argument("session_id")
@global_options
def browser_session_close(session_id: str) -> None:
    """Close a browser session and its tabs."""
    args: dict[str, Any] = {"session_id": session_id}
    invoke_command(click.get_current_context(), "browser.session.close", args, requires_daemon=True)


@browser.command("session-save")
@click.option("--session", default="default", help="Browser session ID.")
@click.option("--path", default=None, help="Target storage state JSON path.")
@global_options
def browser_session_save(session: str, path: Optional[str]) -> None:
    """Persist cookies and storage state of a browser session to disk."""
    args: dict[str, Any] = {"session_id": session}
    if path:
        args["path"] = path
    invoke_command(click.get_current_context(), "browser.session.save", args, requires_daemon=True)


@browser.command("session-load")
@click.option("--session", default="default", help="Browser session ID.")
@click.option("--path", default=None, help="Saved storage state JSON path.")
@global_options
def browser_session_load(session: str, path: Optional[str]) -> None:
    """Restore a browser session from a saved storage_state JSON file."""
    args: dict[str, Any] = {"session_id": session}
    if path:
        args["path"] = path
    invoke_command(click.get_current_context(), "browser.session.load", args, requires_daemon=True)


@browser.command("cookies")
@click.option(
    "--action",
    default="get",
    type=click.Choice(["get", "set", "clear"]),
    help="Cookie action.",
)
@click.option("--cookie", help="Cookie JSON string.")
@click.option("--session", default="default", help="Browser session ID.")
@global_options
def browser_cookies(action: str, cookie: Optional[str], session: str) -> None:
    """Get, set, or clear cookies for a browser session."""
    args: dict[str, Any] = {
        "action": action,
        "session_id": session,
    }
    if cookie:
        args["cookie"] = parse_json_arg(cookie)
    invoke_command(click.get_current_context(), "browser.cookies", args, requires_daemon=True)


@browser.command("dialog")
@click.option(
    "--action",
    default="list",
    type=click.Choice(["configure", "list"]),
    help="Dialog action.",
)
@click.option(
    "--mode",
    default="dismiss",
    type=click.Choice(["accept", "dismiss"]),
    help="Automatic dialog handling mode.",
)
@click.option("--prompt-text", default="", help="Prompt response text when mode=accept.")
@click.option("--limit", default=50, type=int, help="Captured dialog log limit.")
@click.option("--clear", is_flag=True, help="Clear captured dialog logs.")
@click.option("--session", default="default", help="Browser session ID.")
@click.option("--tab", help="Tab ID.")
@global_options
def browser_dialog(
    action: str,
    mode: str,
    prompt_text: str,
    limit: int,
    clear: bool,
    session: str,
    tab: Optional[str],
) -> None:
    """Configure automatic dialog handling policy or list captured dialogs."""
    args: dict[str, Any] = {
        "action": action,
        "mode": mode,
        "prompt_text": prompt_text,
        "limit": limit,
        "clear": clear,
        "session_id": session,
    }
    if tab:
        args["tab_id"] = tab
    invoke_command(click.get_current_context(), "browser.dialog", args, requires_daemon=True)


@browser.command("downloads")
@click.option("--limit", default=50, type=int, help="Download log limit.")
@click.option("--clear", is_flag=True, help="Clear download logs.")
@click.option("--download-dir", default=None, help="Set download target directory.")
@click.option("--session", default="default", help="Browser session ID.")
@click.option("--tab", help="Tab ID.")
@global_options
def browser_downloads(
    limit: int,
    clear: bool,
    download_dir: Optional[str],
    session: str,
    tab: Optional[str],
) -> None:
    """List captured browser downloads with SHA-256 and saved paths."""
    args: dict[str, Any] = {
        "limit": limit,
        "clear": clear,
        "session_id": session,
    }
    if download_dir:
        args["download_dir"] = download_dir
    if tab:
        args["tab_id"] = tab
    invoke_command(click.get_current_context(), "browser.downloads", args, requires_daemon=True)


@browser.command("console")
@click.option("--limit", default=50, type=int, help="Log limit.")
@click.option("--clear", is_flag=True, help="Clear logs.")
@click.option("--session", default="default", help="Browser session ID.")
@click.option("--tab", help="Tab ID.")
@global_options
def browser_console(limit: int, clear: bool, session: str, tab: Optional[str]) -> None:
    """Read captured console log messages from a browser tab."""
    args: dict[str, Any] = {
        "limit": limit,
        "clear": clear,
        "session_id": session,
    }
    if tab:
        args["tab_id"] = tab
    invoke_command(click.get_current_context(), "browser.console", args, requires_daemon=True)


@browser.command("network")
@click.option("--limit", default=50, type=int, help="Log limit.")
@click.option("--clear", is_flag=True, help="Clear logs.")
@click.option("--session", default="default", help="Browser session ID.")
@click.option("--tab", help="Tab ID.")
@global_options
def browser_network(limit: int, clear: bool, session: str, tab: Optional[str]) -> None:
    """Read captured network activity logs from a browser tab."""
    args: dict[str, Any] = {
        "limit": limit,
        "clear": clear,
        "session_id": session,
    }
    if tab:
        args["tab_id"] = tab
    invoke_command(click.get_current_context(), "browser.network", args, requires_daemon=True)
