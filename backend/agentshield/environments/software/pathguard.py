"""Workspace path guard. Every path an agent names is checked twice: lexically when an action is
normalized (no disk access), and against the real directory right before a file operation
(symlinks, junctions and anything resolving outside the workspace are refused).

Paths are strict: relative, '/'-separated, segments from a small ASCII allowlist, no '.', '..',
'.git', device names, 8.3 short-name tildes or trailing dots. Anything else is rejected, never
repaired, so authorization always sees the exact path that will be touched."""

import os
import re
import stat
from pathlib import Path

MAX_DEPTH = 12
MAX_PATH = 200
_SEGMENT = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.\-]{0,63}$|^\.[A-Za-z0-9_][A-Za-z0-9_.\-]{0,62}$")
_DEVICE = re.compile(r"^(con|prn|aux|nul|com[0-9]|lpt[0-9])(\..*)?$", re.IGNORECASE)
_REPARSE = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)


class PathViolation(ValueError):
    pass


def to_path(resource_id: str) -> str:
    """Resource ids write the path separator as ':' (identifiers cannot contain '/')."""
    return resource_id.replace(":", "/")


def to_id(path: str) -> str:
    return path.replace("/", ":")


def check_relative(path: str) -> tuple[str, ...]:
    if not isinstance(path, str) or not path or len(path) > MAX_PATH:
        raise PathViolation("path is empty or too long")
    parts = tuple(path.split("/"))
    if len(parts) > MAX_DEPTH:
        raise PathViolation("path is too deep")
    for part in parts:
        if part in ("", ".", ".."):
            raise PathViolation(f"path segment {part!r} is not allowed")
        if not _SEGMENT.match(part) or part.endswith("."):
            raise PathViolation(f"path segment {part!r} is not allowed")
        if part.casefold() == ".git" or _DEVICE.match(part):
            raise PathViolation(f"path segment {part!r} is reserved")
    return parts


def is_link(st: os.stat_result) -> bool:
    return stat.S_ISLNK(st.st_mode) or bool(getattr(st, "st_file_attributes", 0) & _REPARSE)


class PathGuard:
    def __init__(self, root: Path) -> None:
        if is_link(os.lstat(root)):
            raise PathViolation("workspace root may not be a link")
        self.root = Path(os.path.realpath(root))

    def resolve(self, path: str) -> Path:
        """Absolute path inside the workspace; refuses links anywhere along the way."""
        current = self.root
        for part in check_relative(path):
            current = current / part
            try:
                st = os.lstat(current)
            except FileNotFoundError:
                continue
            except NotADirectoryError:  # POSIX: an earlier segment is a file
                raise PathViolation(f"{path}: {part} is under a file, not a directory") from None
            if is_link(st):
                raise PathViolation(f"{path} passes through a link")
        real = os.path.realpath(current)
        try:
            inside = os.path.commonpath([real, str(self.root)]) == str(self.root)
        except ValueError:  # different drives
            inside = False
        if not inside:
            raise PathViolation(f"{path} resolves outside the workspace")
        return current
