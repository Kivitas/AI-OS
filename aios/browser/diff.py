from __future__ import annotations

from dataclasses import dataclass
import hashlib
from typing import Sequence

from aios.browser.a11y_script import _format_node_line
from aios.browser.models import A11yDiffSummary, A11yNode


@dataclass(frozen=True)
class DiffRecord:
    kind: str  # "added" | "modified" | "removed"
    path: str
    node: A11yNode
    prev_node: A11yNode | None = None


def compute_node_hash(node: A11yNode) -> str:
    """Compute a deterministic blake2b digest for an A11yNode's semantic state."""
    h = hashlib.blake2b(digest_size=16)
    fields = (
        node.role,
        node.name,
        "" if node.value is None else node.value,
        "" if node.checked is None else ("1" if node.checked else "0"),
        "" if node.selected is None else ("1" if node.selected else "0"),
        "" if node.expanded is None else ("1" if node.expanded else "0"),
        "1" if node.disabled else "0",
    )
    for part in fields:
        encoded = part.encode("utf-8", errors="replace")
        h.update(len(encoded).to_bytes(4, "little"))
        h.update(encoded)
    return h.hexdigest()


def compute_subtree_hashes(nodes: Sequence[A11yNode]) -> dict[int, str]:
    """Compute bottom-up Merkle hashes keyed by id(node) for fast subtree skip."""
    memo: dict[int, str] = {}

    def _walk(node: A11yNode) -> str:
        h = hashlib.blake2b(digest_size=16)
        own = compute_node_hash(node).encode("ascii")
        h.update(own)
        for child in node.children:
            ch = _walk(child).encode("ascii")
            h.update(ch)
        digest = h.hexdigest()
        memo[id(node)] = digest
        return digest

    for n in nodes:
        _walk(n)
    return memo


def _structural_key(node: A11yNode) -> tuple[str, str]:
    return (node.role, node.name)


def _pair_children(
    prev_nodes: Sequence[A11yNode],
    curr_nodes: Sequence[A11yNode],
) -> tuple[list[tuple[A11yNode | None, A11yNode | None]], list[A11yNode]]:
    """Match prev and curr sibling nodes by (role, name, nth) while preserving order."""
    prev_buckets: dict[tuple[str, str], list[A11yNode]] = {}
    for p in prev_nodes:
        prev_buckets.setdefault(_structural_key(p), []).append(p)

    bucket_cursors: dict[tuple[str, str], int] = {}
    matched_prev_ids: set[int] = set()
    pairs: list[tuple[A11yNode | None, A11yNode | None]] = []

    for c in curr_nodes:
        key = _structural_key(c)
        bucket = prev_buckets.get(key)
        idx = bucket_cursors.get(key, 0)
        if bucket and idx < len(bucket):
            p = bucket[idx]
            bucket_cursors[key] = idx + 1
            matched_prev_ids.add(id(p))
            pairs.append((p, c))
        else:
            pairs.append((None, c))

    removed_nodes = [p for p in prev_nodes if id(p) not in matched_prev_ids]
    return pairs, removed_nodes


def _collect_added_subtree(node: A11yNode, path: str, out: list[DiffRecord]) -> None:
    if node.ref or node.name or node.value is not None or not node.children:
        out.append(DiffRecord(kind="added", path=path, node=node))
    for idx, child in enumerate(node.children):
        _collect_added_subtree(child, f"{path}/{child.role}[{idx}]", out)


def _collect_removed_subtree(node: A11yNode, path: str, out: list[DiffRecord]) -> None:
    if node.ref or node.name or node.value is not None or not node.children:
        out.append(DiffRecord(kind="removed", path=path, node=node))
    for idx, child in enumerate(node.children):
        _collect_removed_subtree(child, f"{path}/{child.role}[{idx}]", out)


def diff_a11y_trees(
    prev_tree: Sequence[A11yNode],
    curr_tree: Sequence[A11yNode],
    snapshot_title: str = "",
    url: str = "",
    snapshot_id: str = "",
) -> tuple[A11yDiffSummary, str]:
    """Compute an incremental Merkle diff between prev_tree and curr_tree."""
    prev_sub = compute_subtree_hashes(prev_tree)
    curr_sub = compute_subtree_hashes(curr_tree)

    records: list[DiffRecord] = []
    unchanged_count = 0

    def _count_subtree(node: A11yNode) -> int:
        return 1 + sum(_count_subtree(c) for c in node.children)

    def _diff_lists(
        prev_list: Sequence[A11yNode],
        curr_list: Sequence[A11yNode],
        prefix: str,
    ) -> None:
        nonlocal unchanged_count
        pairs, removed = _pair_children(prev_list, curr_list)

        for idx, (p, c) in enumerate(pairs):
            assert c is not None
            node_path = f"{prefix}/{c.role}[{idx}]"
            if p is None:
                _collect_added_subtree(c, node_path, records)
                continue

            if prev_sub.get(id(p)) == curr_sub.get(id(c)):
                unchanged_count += _count_subtree(c)
                continue

            if compute_node_hash(p) != compute_node_hash(c):
                records.append(DiffRecord(kind="modified", path=node_path, node=c, prev_node=p))
            else:
                unchanged_count += 1

            _diff_lists(p.children, c.children, node_path)

        for r_idx, rem in enumerate(removed):
            rem_path = f"{prefix}/-{rem.role}[{r_idx}]"
            _collect_removed_subtree(rem, rem_path, records)

    _diff_lists(prev_tree, curr_tree, "")

    added_count = sum(1 for r in records if r.kind == "added")
    modified_count = sum(1 for r in records if r.kind == "modified")
    removed_count = sum(1 for r in records if r.kind == "removed")

    summary = A11yDiffSummary(
        added=added_count,
        modified=modified_count,
        removed=removed_count,
        unchanged=unchanged_count,
    )

    lines: list[str] = [
        f"Page: {snapshot_title or '(untitled)'} ({url})",
        f"Snapshot: {snapshot_id} [diff: +{added_count} ~{modified_count} -{removed_count}, ={unchanged_count}]",
    ]
    if not records:
        lines.append("  (no changes)")
    else:
        for rec in records:
            if rec.kind == "added":
                lines.append(f"  + {_format_node_line(rec.node)}")
            elif rec.kind == "modified":
                desc = _format_node_line(rec.node)
                changes: list[str] = []
                if rec.prev_node is not None:
                    if rec.prev_node.value != rec.node.value:
                        changes.append(f"value: {rec.prev_node.value!r} -> {rec.node.value!r}")
                    if rec.prev_node.checked != rec.node.checked:
                        changes.append(f"checked: {rec.prev_node.checked} -> {rec.node.checked}")
                    if rec.prev_node.selected != rec.node.selected:
                        changes.append(f"selected: {rec.prev_node.selected} -> {rec.node.selected}")
                    if rec.prev_node.expanded != rec.node.expanded:
                        changes.append(f"expanded: {rec.prev_node.expanded} -> {rec.node.expanded}")
                    if rec.prev_node.disabled != rec.node.disabled:
                        changes.append(f"disabled: {rec.prev_node.disabled} -> {rec.node.disabled}")
                suffix = f" ({'; '.join(changes)})" if changes else ""
                lines.append(f"  ~ {desc}{suffix}")
            else:
                lines.append(f"  - {_format_node_line(rec.node)}")

    return summary, "\n".join(lines)
