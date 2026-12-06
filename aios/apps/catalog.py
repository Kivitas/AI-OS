# Copyright (c) 2026 kivitas
# SPDX-License-Identifier: MIT

from __future__ import annotations

from typing import Optional

from aios.apps.manifest import AppCommandSpec, AppManifest, validate_app_name

CURATED_APPS: dict[str, AppManifest] = {
    "ffmpeg": AppManifest(
        name="ffmpeg",
        version="6.1",
        description="Complete cross-platform solution to record, convert, and stream audio and video.",
        installer="apt",
        packages=["ffmpeg"],
        install_cmd=["apt-get", "install", "-y", "ffmpeg"],
        uninstall_cmd=["apt-get", "remove", "-y", "ffmpeg"],
        verify_cmd=["ffmpeg", "-version"],
        commands=[
            AppCommandSpec(
                name="convert",
                argv_template=["ffmpeg", "-y"],
                description="Convert or transcode media files with ffmpeg.",
                allow_extra_args=True,
                timeout_s=300.0,
            ),
            AppCommandSpec(
                name="probe",
                argv_template=["ffprobe", "-v", "quiet", "-print_format", "json", "-show_format", "-show_streams"],
                description="Inspect media container and stream metadata as JSON.",
                allow_extra_args=True,
                timeout_s=60.0,
            ),
            AppCommandSpec(
                name="extract-audio",
                argv_template=["ffmpeg", "-y", "-vn"],
                description="Extract audio track from a media file.",
                allow_extra_args=True,
                timeout_s=180.0,
            ),
        ],
    ),
    "pandoc": AppManifest(
        name="pandoc",
        version="3.1",
        description="Universal markup and document format converter (Markdown, HTML, DOCX, PDF, LaTeX).",
        installer="apt",
        packages=["pandoc"],
        install_cmd=["apt-get", "install", "-y", "pandoc"],
        uninstall_cmd=["apt-get", "remove", "-y", "pandoc"],
        verify_cmd=["pandoc", "--version"],
        commands=[
            AppCommandSpec(
                name="convert",
                argv_template=["pandoc"],
                description="Convert documents between markup formats.",
                allow_extra_args=True,
                timeout_s=120.0,
            ),
        ],
    ),
    "imagemagick": AppManifest(
        name="imagemagick",
        version="7.1",
        description="Image manipulation and format conversion suite.",
        installer="apt",
        packages=["imagemagick"],
        install_cmd=["apt-get", "install", "-y", "imagemagick"],
        uninstall_cmd=["apt-get", "remove", "-y", "imagemagick"],
        verify_cmd=["convert", "-version"],
        commands=[
            AppCommandSpec(
                name="convert",
                argv_template=["convert"],
                description="Convert, resize, or transform images.",
                allow_extra_args=True,
                timeout_s=120.0,
            ),
            AppCommandSpec(
                name="identify",
                argv_template=["identify"],
                description="Inspect image format, geometry, and metadata.",
                allow_extra_args=True,
                timeout_s=60.0,
            ),
            AppCommandSpec(
                name="mogrify",
                argv_template=["mogrify"],
                description="Batch-process images in place.",
                allow_extra_args=True,
                timeout_s=180.0,
            ),
        ],
    ),
    "yt-dlp": AppManifest(
        name="yt-dlp",
        version="2025.01",
        description="Feature-rich command-line audio/video downloader.",
        installer="pip",
        packages=["yt-dlp"],
        install_cmd=["python3", "-m", "pip", "install", "--user", "yt-dlp"],
        uninstall_cmd=["python3", "-m", "pip", "uninstall", "-y", "yt-dlp"],
        verify_cmd=["yt-dlp", "--version"],
        commands=[
            AppCommandSpec(
                name="download",
                argv_template=["yt-dlp"],
                description="Download media from a supported URL.",
                allow_extra_args=True,
                timeout_s=300.0,
            ),
            AppCommandSpec(
                name="info",
                argv_template=["yt-dlp", "--dump-single-json", "--no-download"],
                description="Fetch media metadata as JSON without downloading.",
                allow_extra_args=True,
                timeout_s=60.0,
            ),
        ],
    ),
    "sqlite": AppManifest(
        name="sqlite",
        version="3.45",
        description="Command-line interface for SQLite 3 databases.",
        installer="apt",
        packages=["sqlite3"],
        install_cmd=["apt-get", "install", "-y", "sqlite3"],
        uninstall_cmd=["apt-get", "remove", "-y", "sqlite3"],
        verify_cmd=["sqlite3", "--version"],
        commands=[
            AppCommandSpec(
                name="query",
                argv_template=["sqlite3", "-json"],
                description="Run a SQL query against a SQLite database with JSON output.",
                allow_extra_args=True,
                timeout_s=60.0,
            ),
            AppCommandSpec(
                name="dump",
                argv_template=["sqlite3"],
                description="Dump a SQLite database as SQL statements (pass '<db_path>' '.dump').",
                allow_extra_args=True,
                timeout_s=120.0,
            ),
        ],
    ),
    "ripgrep": AppManifest(
        name="ripgrep",
        version="14.1",
        description="Line-oriented recursive regex search tool respecting ignore rules.",
        installer="apt",
        packages=["ripgrep"],
        install_cmd=["apt-get", "install", "-y", "ripgrep"],
        uninstall_cmd=["apt-get", "remove", "-y", "ripgrep"],
        verify_cmd=["rg", "--version"],
        commands=[
            AppCommandSpec(
                name="search",
                argv_template=["rg", "--no-heading", "--line-number"],
                description="Search files recursively for a regex pattern.",
                allow_extra_args=True,
                timeout_s=60.0,
            ),
            AppCommandSpec(
                name="files",
                argv_template=["rg", "--files"],
                description="List searchable files in the workspace.",
                allow_extra_args=True,
                timeout_s=30.0,
            ),
        ],
    ),
    "jq": AppManifest(
        name="jq",
        version="1.7",
        description="Lightweight and flexible command-line JSON processor.",
        installer="apt",
        packages=["jq"],
        install_cmd=["apt-get", "install", "-y", "jq"],
        uninstall_cmd=["apt-get", "remove", "-y", "jq"],
        verify_cmd=["jq", "--version"],
        commands=[
            AppCommandSpec(
                name="filter",
                argv_template=["jq"],
                description="Transform or query JSON input with a jq filter expression.",
                allow_extra_args=True,
                timeout_s=30.0,
            ),
            AppCommandSpec(
                name="raw",
                argv_template=["jq", "-r"],
                description="Query JSON and output raw unquoted strings.",
                allow_extra_args=True,
                timeout_s=30.0,
            ),
        ],
    ),
    "httpie": AppManifest(
        name="httpie",
        version="3.2",
        description="User-friendly command-line HTTP client for API interaction.",
        installer="pip",
        packages=["httpie"],
        install_cmd=["python3", "-m", "pip", "install", "--user", "httpie"],
        uninstall_cmd=["python3", "-m", "pip", "uninstall", "-y", "httpie"],
        verify_cmd=["http", "--version"],
        commands=[
            AppCommandSpec(
                name="get",
                argv_template=["http", "GET"],
                description="Send an HTTP GET request.",
                allow_extra_args=True,
                timeout_s=60.0,
            ),
            AppCommandSpec(
                name="post",
                argv_template=["http", "POST"],
                description="Send an HTTP POST request.",
                allow_extra_args=True,
                timeout_s=60.0,
            ),
            AppCommandSpec(
                name="request",
                argv_template=["http"],
                description="Send an arbitrary HTTP request with HTTPie.",
                allow_extra_args=True,
                timeout_s=60.0,
            ),
        ],
    ),
    "postgres-client": AppManifest(
        name="postgres-client",
        version="16.0",
        description="PostgreSQL interactive terminal and dump client utilities (psql, pg_dump).",
        installer="apt",
        packages=["postgresql-client"],
        install_cmd=["apt-get", "install", "-y", "postgresql-client"],
        uninstall_cmd=["apt-get", "remove", "-y", "postgresql-client"],
        verify_cmd=["psql", "--version"],
        commands=[
            AppCommandSpec(
                name="query",
                argv_template=["psql", "-X", "-v", "ON_ERROR_STOP=1"],
                description="Execute SQL statements against a PostgreSQL database.",
                allow_extra_args=True,
                timeout_s=120.0,
            ),
            AppCommandSpec(
                name="dump",
                argv_template=["pg_dump"],
                description="Export a PostgreSQL database schema or data.",
                allow_extra_args=True,
                timeout_s=300.0,
            ),
        ],
    ),
    "playwright-browser": AppManifest(
        name="playwright-browser",
        version="1.48",
        description="Headless Chromium browser automation CLI powered by Playwright.",
        installer="pip",
        packages=["playwright"],
        install_cmd=["python3", "-m", "pip", "install", "--user", "playwright"],
        uninstall_cmd=["python3", "-m", "pip", "uninstall", "-y", "playwright"],
        verify_cmd=["python3", "-m", "playwright", "--version"],
        commands=[
            AppCommandSpec(
                name="screenshot",
                argv_template=["python3", "-m", "playwright", "screenshot"],
                description="Capture a full-page or viewport screenshot of a URL.",
                allow_extra_args=True,
                timeout_s=120.0,
            ),
            AppCommandSpec(
                name="pdf",
                argv_template=["python3", "-m", "playwright", "pdf"],
                description="Render a web page to PDF using headless Chromium.",
                allow_extra_args=True,
                timeout_s=120.0,
            ),
            AppCommandSpec(
                name="open",
                argv_template=["python3", "-m", "playwright", "open"],
                description="Open a URL in Playwright Chromium.",
                allow_extra_args=True,
                timeout_s=120.0,
            ),
        ],
        gui={"type": "browser", "headless": True},
    ),
}


def get_catalog_app(name: str) -> Optional[AppManifest]:
    """Return a fresh copy of a curated catalog AppManifest by name, or None."""
    clean = validate_app_name(name)
    entry = CURATED_APPS.get(clean)
    if entry is None:
        return None
    return AppManifest.from_dict(entry.to_dict())


def list_catalog_apps() -> list[AppManifest]:
    """Return all curated built-in AppManifest entries sorted by name."""
    return [AppManifest.from_dict(CURATED_APPS[k].to_dict()) for k in sorted(CURATED_APPS.keys())]
