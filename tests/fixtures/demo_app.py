from __future__ import annotations

import json
import threading
from http.server import HTTPServer, ThreadingHTTPServer, SimpleHTTPRequestHandler
from typing import Any
from urllib.parse import urlparse, parse_qs

SHARED_STYLE = """
<style>
    :root {
        --bg: #f8fafc;
        --card-bg: #ffffff;
        --text: #0f172a;
        --text-muted: #64748b;
        --primary: #2563eb;
        --primary-hover: #1d4ed8;
        --border: #e2e8f0;
        --radius: 8px;
        --shadow: 0 4px 6px -1px rgb(0 0 0 / 0.1), 0 2px 4px -2px rgb(0 0 0 / 0.1);
    }
    body {
        font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif;
        background-color: var(--bg);
        color: var(--text);
        margin: 0;
        padding: 0;
        line-height: 1.5;
    }
    header[role="banner"] {
        background-color: var(--card-bg);
        border-bottom: 1px solid var(--border);
        padding: 1rem 2rem;
        box-shadow: 0 1px 3px 0 rgb(0 0 0 / 0.05);
    }
    nav a {
        color: var(--primary);
        text-decoration: none;
        font-weight: 500;
        margin-right: 1rem;
        transition: color 0.2s;
    }
    nav a:hover {
        color: var(--primary-hover);
        text-decoration: underline;
    }
    main {
        max-width: 800px;
        margin: 2rem auto;
        background: var(--card-bg);
        padding: 2.5rem;
        border-radius: var(--radius);
        box-shadow: var(--shadow);
        border: 1px solid var(--border);
    }
    h1 {
        margin-top: 0;
        font-size: 1.875rem;
        font-weight: 700;
        letter-spacing: -0.025em;
        color: var(--text);
    }
    h2 {
        font-size: 1.25rem;
        font-weight: 600;
        margin-top: 1.5rem;
        margin-bottom: 0.75rem;
        color: var(--text);
    }
    p {
        color: var(--text-muted);
        margin-bottom: 1.25rem;
    }
    button, input[type="submit"] {
        background-color: var(--primary);
        color: white;
        border: none;
        padding: 0.625rem 1.25rem;
        font-size: 0.875rem;
        font-weight: 500;
        border-radius: var(--radius);
        cursor: pointer;
        transition: background-color 0.2s, box-shadow 0.2s;
        box-shadow: 0 1px 2px 0 rgb(0 0 0 / 0.05);
    }
    button:hover, input[type="submit"]:hover {
        background-color: var(--primary-hover);
    }
    section {
        background: #f8fafc;
        border: 1px solid var(--border);
        border-radius: var(--radius);
        padding: 1.5rem;
        margin-top: 1.5rem;
    }
    form div {
        margin-bottom: 1.25rem;
    }
    label {
        display: block;
        font-size: 0.875rem;
        font-weight: 500;
        margin-bottom: 0.375rem;
        color: var(--text);
    }
    input[type="email"], input[type="password"], select {
        width: 100%;
        padding: 0.625rem 0.875rem;
        border: 1px solid var(--border);
        border-radius: var(--radius);
        font-size: 0.875rem;
        background-color: #fff;
        color: var(--text);
        box-sizing: border-box;
        transition: border-color 0.2s, box-shadow 0.2s;
    }
    input[type="email"]:focus, input[type="password"]:focus, select:focus {
        outline: none;
        border-color: var(--primary);
        box-shadow: 0 0 0 3px rgba(37, 99, 235, 0.1);
    }
    input[type="checkbox"] {
        margin-right: 0.5s;
        accent-color: var(--primary);
    }
    table {
        width: 100%;
        border-collapse: collapse;
        margin-top: 1rem;
        background: white;
        border-radius: var(--radius);
        overflow: hidden;
        border: 1px solid var(--border);
    }
    th, td {
        padding: 0.75rem 1rem;
        text-align: left;
        border-bottom: 1px solid var(--border);
        font-size: 0.875rem;
    }
    th {
        background-color: #f1f5f9;
        font-weight: 600;
        color: var(--text);
    }
    tr:last-child td {
        border-bottom: none;
    }
    [role="tablist"] {
        display: flex;
        gap: 0.5rem;
        border-bottom: 1px solid var(--border);
        margin-bottom: 1.5rem;
        padding-bottom: 0.5rem;
    }
    [role="tab"] {
        background: transparent;
        color: var(--text-muted);
        border: 1px solid transparent;
        padding: 0.5rem 1rem;
        border-radius: var(--radius);
        font-weight: 500;
        box-shadow: none;
        cursor: pointer;
    }
    [role="tab"][aria-selected="true"] {
        background-color: var(--primary);
        color: white;
        border-color: var(--primary);
    }
    [role="tab"]:hover:not([aria-selected="true"]) {
        background-color: #f1f5f9;
        color: var(--text);
    }
    #welcome-banner {
        background-color: #eff6ff;
        border: 1px solid #bfdbfe;
        color: #1e40af;
        padding: 0.75rem 1rem;
        border-radius: var(--radius);
        margin-bottom: 1.5rem;
        font-weight: 500;
    }
</style>
"""

HTML_HOME = """<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <title>AIOS Demo Home</title>
    __SHARED_STYLE__
    <script>
        console.log("AIOS_DEMO_LOADED");
        fetch("/api/data")
            .then(res => res.json())
            .then(data => console.log("API DATA:", data))
            .catch(err => console.error("API ERROR:", err));

        function incrementCounter() {
            const span = document.getElementById("counter-val");
            span.textContent = parseInt(span.textContent || "0") + 1;
        }

        function openModal() {
            document.getElementById("my-modal").style.display = "block";
        }

        function closeModal() {
            document.getElementById("my-modal").style.display = "none";
        }
    </script>
</head>
<body>
    <header role="banner">
        <nav>
            <a href="/">Home</a>
            <a href="/login">Login</a>
            <a href="/dashboard">Dashboard</a>
        </nav>
    </header>
    <main>
        <h1>Welcome to AIOS Demo App</h1>
        <p>This is a rich interactive page for accessibility and UI testing.</p>
        
        <section>
            <h2>Interactive Counter</h2>
            <button id="counter-btn" onclick="incrementCounter()">Increment Counter</button>
            <p style="margin-top: 1rem; margin-bottom: 0;">Count: <span id="counter-val" style="font-weight: 600; color: var(--text);">0</span></p>
        </section>

        <section>
            <h2>Modal Dialog</h2>
            <button id="modal-btn" onclick="openModal()">Open Modal</button>
            <div id="my-modal" role="dialog" aria-label="Confirm Action" style="display:none; background: #ffffff; border: 1px solid var(--border); border-radius: var(--radius); padding: 1.5rem; margin-top: 1rem; box-shadow: var(--shadow);">
                <h3 style="margin-top: 0; font-size: 1.125rem;">Confirmation Modal</h3>
                <p>Are you sure you want to proceed?</p>
                <button id="modal-close" onclick="closeModal()">Close Modal</button>
            </div>
        </section>
    </main>
</body>
</html>
""".replace("__SHARED_STYLE__", SHARED_STYLE)

HTML_LOGIN = """<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <title>AIOS Demo Login</title>
    __SHARED_STYLE__
</head>
<body>
    <header role="banner">
        <nav>
            <a href="/">Home</a>
            <a href="/login">Login</a>
            <a href="/dashboard">Dashboard</a>
        </nav>
    </header>
    <main>
        <h1>Sign In</h1>
        <form method="GET" action="/dashboard">
            <div>
                <label for="email">Email</label>
                <input id="email" name="user" type="email" required>
            </div>
            <div>
                <label for="password">Password</label>
                <input id="password" name="password" type="password" required>
            </div>
            <div style="display: flex; align-items: center; gap: 0.5rem;">
                <input id="remember" name="remember" type="checkbox">
                <label for="remember" style="margin-bottom: 0; font-weight: normal;">Remember me</label>
            </div>
            <div>
                <label for="role">Role</label>
                <select id="role" name="role" aria-label="Role">
                    <option value="agent">Agent</option>
                    <option value="admin">Admin</option>
                </select>
            </div>
            <div>
                <button type="submit">Sign In</button>
            </div>
        </form>
    </main>
</body>
</html>
""".replace("__SHARED_STYLE__", SHARED_STYLE)

HTML_DASHBOARD = """<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <title>AIOS Demo Dashboard</title>
    __SHARED_STYLE__
    <script>
        document.addEventListener("DOMContentLoaded", () => {
            const tabs = document.querySelectorAll('[role="tab"]');
            tabs.forEach(tab => {
                tab.addEventListener("click", () => {
                    tabs.forEach(t => t.setAttribute("aria-selected", "false"));
                    tab.setAttribute("aria-selected", "true");
                });
            });
        });
    </script>
</head>
<body>
    <header role="banner">
        <nav>
            <a href="/">Home</a>
            <a href="/login">Login</a>
            <a href="/dashboard">Dashboard</a>
        </nav>
    </header>
    <main>
        <h1>Dashboard</h1>
        <div id="welcome-banner">Welcome, user!</div>
        
        <div role="tablist">
            <button role="tab" aria-selected="true" id="tab-overview">Overview</button>
            <button role="tab" aria-selected="false" id="tab-settings">Settings</button>
        </div>

        <section style="margin-top: 0; background: transparent; border: none; padding: 0;">
            <h2>Inventory Table</h2>
            <table>
                <thead>
                    <tr>
                        <th>Item</th>
                        <th>Price</th>
                        <th>Stock</th>
                    </tr>
                </thead>
                <tbody>
                    <tr>
                        <td>gpu</td>
                        <td>$999.00</td>
                        <td>10</td>
                    </tr>
                    <tr>
                        <td>wallet</td>
                        <td>$49.00</td>
                        <td>25</td>
                    </tr>
                    <tr>
                        <td>browser</td>
                        <td>$0.00</td>
                        <td>100</td>
                    </tr>
                </tbody>
            </table>
        </section>
    </main>
</body>
</html>
""".replace("__SHARED_STYLE__", SHARED_STYLE)

class _DemoHandler(SimpleHTTPRequestHandler):
    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        path = parsed.path
        if path == "/" or path == "":
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.end_headers()
            self.wfile.write(HTML_HOME.encode("utf-8"))
        elif path == "/login":
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.end_headers()
            self.wfile.write(HTML_LOGIN.encode("utf-8"))
        elif path == "/dashboard":
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.end_headers()
            html = HTML_DASHBOARD
            query = parse_qs(parsed.query)
            if "user" in query:
                user = query["user"][0]
                role = query.get("role", ["agent"])[0]
                msg = f"Welcome, {user} ({role})"
                html = html.replace("Welcome, user!", msg)
            self.wfile.write(html.encode("utf-8"))
        elif path == "/api/data":
            self.send_response(200)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.end_headers()
            data = {"status": "ok", "items": ["gpu", "wallet", "browser"]}
            self.wfile.write(json.dumps(data).encode("utf-8"))
        else:
            self.send_response(404)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.end_headers()
            self.wfile.write(b"Not Found")

    def log_message(self, format: str, *args: Any) -> None:
        pass


class DemoAppServer:
    def __init__(self, host: str = "127.0.0.1", port: int = 0) -> None:
        self.host = host
        self.port = port
        self.server: Optional[ThreadingHTTPServer] = None
        self.thread: Optional[threading.Thread] = None

    def start(self) -> str:
        self.server = ThreadingHTTPServer((self.host, self.port), _DemoHandler)
        self.port = self.server.server_port
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        return f"http://{self.host}:{self.port}"

    def stop(self) -> None:
        if self.server is not None:
            self.server.shutdown()
            self.server.server_close()
            self.server = None
        if self.thread is not None:
            self.thread.join(timeout=2.0)
            self.thread = None
