# Copyright (c) 2026 kivitas
# SPDX-License-Identifier: MIT

"""Pluggable, dependency-free token estimation for prompt budgeting."""

from __future__ import annotations

import re
from typing import Callable

TokenEstimator = Callable[[str], int]

CHARS_PER_TOKEN = 4
_PIECE_RE = re.compile(r"[^\W_]+|_+|[^\w\s]", re.UNICODE)


def estimate_tokens(text: str) -> int:
    """Conservative BPE-style token estimate using only the standard library.

    Takes the larger of a lexical estimate (alphanumeric runs cost ``ceil(len/4)``, each punctuation
    mark 1, each non-ASCII character such as CJK 1) and the classic ``ceil(chars/4)`` rule. Because
    it never drops below ``chars/4`` a budget of ``N`` tokens guarantees at most ``4*N`` characters,
    which keeps legacy character budgets satisfied.
    """
    if not text:
        return 0
    lexical = 0
    for piece in _PIECE_RE.findall(text):
        if piece.isascii():
            lexical += 1 if len(piece) <= CHARS_PER_TOKEN else -(-len(piece) // CHARS_PER_TOKEN)
        else:
            lexical += len(piece)
    return max(lexical, -(-len(text) // CHARS_PER_TOKEN))


def truncate_to_tokens(text: str, budget: int, estimator: TokenEstimator = estimate_tokens) -> str:
    """Longest prefix of ``text`` whose estimated token count is ``<= budget`` (binary search)."""
    if budget <= 0:
        return ""
    if estimator(text) <= budget:
        return text
    lo, hi = 0, len(text)
    while lo < hi:
        mid = (lo + hi + 1) // 2
        if estimator(text[:mid]) <= budget:
            lo = mid
        else:
            hi = mid - 1
    return text[:lo]
