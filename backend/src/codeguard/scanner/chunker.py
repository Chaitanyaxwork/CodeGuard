"""Line-preserving chunker. Every chunk remembers its original 1-based line range."""
from __future__ import annotations

import re
from dataclasses import dataclass

_BOUNDARY = re.compile(r"^\s*$|^(def |class |async def |function |export |public |private |protected |static |@)")
LONG_LINE_MARK = " …[line truncated]"


@dataclass(frozen=True)
class Chunk:
    start_line: int  # 1-based, inclusive
    end_line: int    # 1-based, inclusive
    lines: tuple[str, ...]
    index: int = 0
    total: int = 1

    def line_at(self, original_line: int) -> str:
        return self.lines[original_line - self.start_line]

    def contains(self, line: int) -> bool:
        return self.start_line <= line <= self.end_line


def chunk_lines(lines: list[str], max_lines: int = 120, overlap: int = 10, max_chars: int = 9000) -> list[Chunk]:
    """Split ``lines`` into overlapping chunks that respect both line and character budgets.

    * Chunks end at a blank line / top-level definition when one is near the limit.
    * Consecutive chunks overlap by ~``overlap`` lines so context is not lost at boundaries.
    * A single enormous line (minified code) is truncated *for the prompt only*; numbering is kept.
    """
    if max_lines < 1 or not (0 <= overlap < max_lines):
        raise ValueError("invalid chunk parameters")
    n = len(lines)
    if n == 0:
        return []
    per_line_cap = max(200, max_chars // 4)
    safe = [ln if len(ln) <= per_line_cap else ln[:per_line_cap] + LONG_LINE_MARK for ln in lines]
    spans: list[tuple[int, int]] = []
    start = 1
    while start <= n:
        end = min(start + max_lines - 1, n)
        chars = 0
        for i in range(start, end + 1):
            chars += len(safe[i - 1]) + 1
            if chars > max_chars and i > start:
                end = i - 1
                break
        if end < n:  # prefer a natural boundary within the last quarter of the window
            window_floor = max(start, end - max(3, (end - start) // 4))
            for cand in range(end, window_floor - 1, -1):
                if _BOUNDARY.match(safe[cand - 1]) and cand > start:
                    end = cand if safe[cand - 1].strip() == "" else cand - 1
                    break
            end = max(end, start)
        spans.append((start, end))
        if end >= n:
            break
        nxt = end - overlap + 1
        start = nxt if nxt > start else end + 1
    total = len(spans)
    return [Chunk(s, e, tuple(safe[s - 1:e]), index=i, total=total) for i, (s, e) in enumerate(spans)]
