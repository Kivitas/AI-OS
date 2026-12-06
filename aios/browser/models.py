from __future__ import annotations

from typing import Any, Optional

from pydantic import BaseModel, Field


class BBox(BaseModel):
    x: float
    y: float
    width: float
    height: float


class A11yNode(BaseModel):
    ref: Optional[str] = None
    local_key: Optional[str] = None
    role: str
    name: str = ""
    interactive: bool = False
    value: Optional[str] = None
    disabled: bool = False
    checked: Optional[bool] = None
    selected: Optional[bool] = None
    expanded: Optional[bool] = None
    required: bool = False
    readonly: bool = False
    level: Optional[int] = None
    href: Optional[str] = None
    frame_name: Optional[str] = None
    frame_src: Optional[str] = None
    bbox: Optional[BBox] = None
    children: list["A11yNode"] = Field(default_factory=list)


A11yNode.model_rebuild()


class A11yRefInfo(BaseModel):
    ref: str
    local_key: str
    frame_url: str = ""
    role: str
    name: str = ""
    interactive: bool = False
    nth: int = 0
    bbox: Optional[BBox] = None
    snapshot_id: str


class A11yDiffSummary(BaseModel):
    added: int = 0
    modified: int = 0
    removed: int = 0
    unchanged: int = 0


class A11ySnapshot(BaseModel):
    snapshot_id: str
    session_id: str
    tab_id: str
    url: str
    title: str
    refs: dict[str, A11yRefInfo] = Field(default_factory=dict)
    tree: list[A11yNode] = Field(default_factory=list)
    tree_text: str = ""
    diff_text: Optional[str] = None
    diff_summary: Optional[A11yDiffSummary] = None


class TabInfo(BaseModel):
    tab_id: str
    session_id: str
    url: str
    title: str
    active: bool = False


class SessionInfo(BaseModel):
    session_id: str
    tabs: list[TabInfo] = Field(default_factory=list)
    active_tab_id: Optional[str] = None


class ConsoleEntry(BaseModel):
    type: str
    text: str
    timestamp: str
    location: Optional[dict[str, Any]] = None


class NetworkEntry(BaseModel):
    url: str
    method: str
    status: Optional[int] = None
    resource_type: Optional[str] = None
    mime_type: Optional[str] = None
    ok: Optional[bool] = None
    error: Optional[str] = None
    failure_text: Optional[str] = None
    blocked: bool = False
    timestamp: str


class DialogEntry(BaseModel):
    dialog_type: str
    message: str
    default_value: str = ""
    action: str = "dismiss"
    prompt_text: str = ""
    url: str = ""
    timestamp: str


class DownloadEntry(BaseModel):
    download_id: str
    url: str
    suggested_filename: str
    saved_path: str
    sha256: str
    size_bytes: int
    timestamp: str
