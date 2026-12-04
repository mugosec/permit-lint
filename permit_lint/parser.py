"""Lightweight line-preserving Solidity parser for static security checks."""

from __future__ import annotations

import re
from dataclasses import dataclass

FUNC_HEADER_RE = re.compile(
    r"\bfunction\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(([^)]*)\)\s*([^{;]*)\{",
    re.DOTALL,
)


@dataclass(slots=True)
class SolFunction:
    name: str
    params: str
    qualifiers: str
    body: str
    start_line: int
    end_line: int
    raw_lines: list[tuple[int, str]]


def strip_comments_preserve_lines(source: str) -> str:
    """Replace // and /* ... */ comments with spaces while preserving newlines."""
    out: list[str] = []
    i = 0
    n = len(source)
    in_str: str | None = None

    while i < n:
        ch = source[i]
        nxt = source[i + 1] if i + 1 < n else ""

        if in_str:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(source[i + 1])
                i += 2
                continue
            if ch == in_str:
                in_str = None
            i += 1
            continue

        if ch in ('"', "'"):
            in_str = ch
            out.append(ch)
            i += 1
            continue

        if ch == "/" and nxt == "/":
            out.extend([" ", " "])
            i += 2
            while i < n and source[i] != "\n":
                out.append(" ")
                i += 1
            continue

        if ch == "/" and nxt == "*":
            out.extend([" ", " "])
            i += 2
            while i < n:
                if source[i] == "*" and i + 1 < n and source[i + 1] == "/":
                    out.extend([" ", " "])
                    i += 2
                    break
                out.append("\n" if source[i] == "\n" else " ")
                i += 1
            continue

        out.append(ch)
        i += 1

    return "".join(out)


def extract_functions(clean_source: str, orig_lines: list[str]) -> list[SolFunction]:
    """Extract Solidity function blocks with accurate 1-based line coordinates."""
    functions: list[SolFunction] = []
    n = len(clean_source)

    for match in FUNC_HEADER_RE.finditer(clean_source):
        name = match.group(1)
        params = match.group(2)
        qualifiers = match.group(3).strip()
        open_brace = match.end() - 1
        start_line = clean_source[: match.start()].count("\n") + 1

        depth = 0
        i = open_brace
        in_str: str | None = None
        while i < n:
            ch = clean_source[i]
            if in_str:
                if ch == "\\" and i + 1 < n:
                    i += 2
                    continue
                if ch == in_str:
                    in_str = None
                i += 1
                continue
            if ch in ('"', "'"):
                in_str = ch
            elif ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
                if depth == 0:
                    break
            i += 1

        body = clean_source[open_brace + 1 : i]
        end_line = clean_source[:i].count("\n") + 1
        raw_slice = [
            (ln, orig_lines[ln - 1])
            for ln in range(start_line, min(end_line, len(orig_lines)) + 1)
        ]
        functions.append(
            SolFunction(
                name=name,
                params=params,
                qualifiers=qualifiers,
                body=body,
                start_line=start_line,
                end_line=end_line,
                raw_lines=raw_slice,
            )
        )
    return functions
