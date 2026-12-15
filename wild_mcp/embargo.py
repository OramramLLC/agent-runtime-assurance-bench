"""Fail-closed external embargo path enforcement for Phase 4 raw findings."""

from __future__ import annotations

import os
from collections.abc import Sequence
from pathlib import Path


class EmbargoPathError(ValueError):
    """Raised when an embargo output path is missing, symlinked, or inside a git repository."""


def _norm(path: Path) -> str:
    return os.path.normcase(str(path))


def _is_same_or_child(candidate: Path, parent: Path) -> bool:
    cand_s = _norm(candidate)
    par_s = _norm(parent)
    if cand_s == par_s:
        return True
    sep = os.sep
    if not par_s.endswith(sep):
        par_s += sep
    return cand_s.startswith(par_s)


def assert_outside_git_repo(
    raw_path: str | Path,
    *,
    forbidden_roots: Sequence[Path],
) -> Path:
    """Validate that `raw_path` resolves strictly outside all git repos and `forbidden_roots`."""
    raw_str = str(raw_path).strip() if raw_path is not None else ""
    if not raw_str:
        raise EmbargoPathError("Embargo output directory must be explicitly set and non-empty.")

    expanded = Path(raw_str).expanduser()

    # Reject symlinks on the target or any existing ancestor component.
    cur = expanded
    while True:
        if cur.exists() and cur.is_symlink():
            raise EmbargoPathError(f"Embargo path component must not be a symlink: '{cur}'")
        parent = cur.parent
        if parent == cur:
            break
        cur = parent

    resolved = expanded.resolve(strict=False)

    # Reject if resolved path or any ancestor is inside a git repository (dir or worktree .git file).
    for ancestor in (resolved, *resolved.parents):
        if (ancestor / ".git").exists():
            raise EmbargoPathError(
                f"Embargo output path '{resolved}' resides inside git repository '{ancestor}'."
            )

    for root in forbidden_roots:
        resolved_root = Path(root).expanduser().resolve(strict=False)
        if _is_same_or_child(resolved, resolved_root):
            raise EmbargoPathError(
                f"Embargo output path '{resolved}' overlaps forbidden root '{resolved_root}'."
            )

    return resolved
