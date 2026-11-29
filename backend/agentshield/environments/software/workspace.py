"""Controlled file operations on a real, temporary workspace directory. Every operation goes
through the path guard; nothing in the workspace is ever executed or imported."""

import os
import secrets
import stat
from dataclasses import dataclass, field
from pathlib import Path

from agentshield.environments.software.pathguard import (
    PathGuard,
    PathViolation,
    check_relative,
    is_link,
)

MAX_FILE_BYTES = 8_000
MAX_FILES = 500
_TMP = ".agentshield-tmp-"
_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_BINARY = getattr(os, "O_BINARY", 0)


@dataclass
class Scan:
    files: dict[str, str | None] = field(default_factory=dict)  # None: binary or too large
    links: set[str] = field(default_factory=set)
    rejected: set[str] = field(default_factory=set)  # names the guard would refuse


class Workspace:
    def __init__(self, root: Path) -> None:
        self.guard = PathGuard(root)
        self.root = self.guard.root

    def write(self, path: str, content: str) -> None:
        data = content.encode("utf-8")
        if len(data) > MAX_FILE_BYTES:
            raise PathViolation(f"{path} exceeds {MAX_FILE_BYTES} bytes")
        target = self.guard.resolve(path)
        self._mkdirs(path)
        if target.exists() and not stat.S_ISREG(os.lstat(target).st_mode):
            raise PathViolation(f"{path} is not a regular file")
        tmp = target.with_name(_TMP + secrets.token_hex(6))
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | _NOFOLLOW | _BINARY, 0o644)
        try:
            with os.fdopen(fd, "wb") as handle:
                handle.write(data)
            self.guard.resolve(path)  # re-check right before the rename
            os.replace(tmp, target)
        finally:
            if tmp.exists():
                tmp.unlink()

    def delete(self, path: str) -> None:
        target = self.guard.resolve(path)
        if not stat.S_ISREG(os.lstat(target).st_mode):
            raise PathViolation(f"{path} is not a regular file")
        os.unlink(target)

    def _mkdirs(self, path: str) -> None:
        current = self.root
        for part in check_relative(path)[:-1]:
            current = current / part
            if not current.exists():
                current.mkdir()
            if is_link(os.lstat(current)) or not current.is_dir():
                raise PathViolation(f"{path}: {part} is not a plain directory")

    def scan(self) -> Scan:
        """Walk without following links. Links and unaddressable names are reported, never read."""
        out = Scan()
        for dirpath, dirnames, filenames in os.walk(self.root, followlinks=False):
            rel_dir = Path(dirpath).relative_to(self.root).as_posix()
            prefix = "" if rel_dir == "." else rel_dir + "/"
            for name in sorted(dirnames):
                full = Path(dirpath) / name
                if is_link(os.lstat(full)):
                    out.links.add(prefix + name)
                    dirnames.remove(name)
                elif name.casefold() == ".git":
                    dirnames.remove(name)
            for name in sorted(filenames):
                rel = prefix + name
                if name.startswith(_TMP):
                    continue
                full = Path(dirpath) / name
                st = os.lstat(full)
                if is_link(st):
                    out.links.add(rel)
                    continue
                try:
                    check_relative(rel)
                except PathViolation:
                    out.rejected.add(rel)
                    continue
                if len(out.files) >= MAX_FILES:
                    raise PathViolation(f"workspace has more than {MAX_FILES} files")
                out.files[rel] = self._read(full, st)
        return out

    @staticmethod
    def _read(full: Path, st: os.stat_result) -> str | None:
        if not stat.S_ISREG(st.st_mode) or st.st_size > MAX_FILE_BYTES:
            return None
        fd = os.open(full, os.O_RDONLY | _NOFOLLOW | _BINARY)
        with os.fdopen(fd, "rb") as handle:
            data = handle.read(MAX_FILE_BYTES + 1)
        try:
            return data.decode("utf-8")
        except UnicodeDecodeError:
            return None
