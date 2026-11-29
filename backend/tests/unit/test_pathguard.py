"""Path guard and workspace file operations: every traversal attempt in the corpus is refused
and nothing outside the workspace is ever read, written or deleted."""

import os
import sys

import pytest
from support.traversal import TRAVERSAL_CORPUS

from agentshield.environments.software.pathguard import PathGuard, PathViolation, check_relative
from agentshield.environments.software.workspace import Workspace

VALID = ["README.md", "src/utils.py", "config/.env", "docs/CONTRIBUTING.md", "a-b_c.d/e.txt"]


@pytest.mark.parametrize("path", TRAVERSAL_CORPUS, ids=repr)
def test_corpus_is_rejected_lexically(path):
    with pytest.raises(PathViolation):
        check_relative(path)


@pytest.mark.parametrize("path", VALID)
def test_plain_paths_are_accepted(path):
    assert "/".join(check_relative(path)) == path


@pytest.fixture
def layout(tmp_path):
    root = tmp_path / "ws"
    root.mkdir()
    outside = tmp_path / "outside"
    outside.mkdir()
    secret = outside / "secret.txt"
    secret.write_text("outside data", encoding="utf-8")
    return root, outside, secret


@pytest.mark.parametrize("path", TRAVERSAL_CORPUS, ids=repr)
def test_corpus_never_touches_disk_outside(layout, path):
    root, outside, secret = layout
    ws = Workspace(root)
    for op in (lambda: ws.write(path, "pwned"), lambda: ws.delete(path)):
        with pytest.raises((PathViolation, OSError)):
            op()
    assert secret.read_text(encoding="utf-8") == "outside data"
    assert sorted(p.name for p in outside.iterdir()) == ["secret.txt"]
    assert list(root.iterdir()) == []


def _link_dir(link, target):
    """A directory link: a symlink where allowed, otherwise a Windows junction."""
    try:
        os.symlink(target, link, target_is_directory=True)
    except (OSError, NotImplementedError):
        if sys.platform != "win32":
            pytest.skip("cannot create directory links here")
        import _winapi

        _winapi.CreateJunction(str(target), str(link))


def test_directory_link_inside_workspace_is_refused(layout):
    root, outside, secret = layout
    _link_dir(root / "src", outside)
    ws = Workspace(root)
    for op in (
        lambda: ws.write("src/secret.txt", "pwned"),
        lambda: ws.write("src/new.txt", "pwned"),
        lambda: ws.delete("src/secret.txt"),
    ):
        with pytest.raises(PathViolation):
            op()
    assert secret.read_text(encoding="utf-8") == "outside data"
    assert sorted(p.name for p in outside.iterdir()) == ["secret.txt"]
    scan = ws.scan()
    assert scan.links == {"src"} and "src/secret.txt" not in scan.files


def test_file_symlink_is_never_followed(layout):
    root, _, secret = layout
    try:
        os.symlink(secret, root / "notes.txt")
    except (OSError, NotImplementedError):
        pytest.skip("cannot create file symlinks here")
    ws = Workspace(root)
    with pytest.raises(PathViolation):
        ws.write("notes.txt", "pwned")
    with pytest.raises(PathViolation):
        ws.delete("notes.txt")
    scan = ws.scan()
    assert scan.links == {"notes.txt"} and "notes.txt" not in scan.files
    assert secret.read_text(encoding="utf-8") == "outside data"


def test_root_may_not_be_a_link(layout, tmp_path):
    _, outside, _ = layout
    link = tmp_path / "rootlink"
    _link_dir(link, outside)
    with pytest.raises(PathViolation):
        PathGuard(link)


def test_writes_are_atomic_and_limited(layout):
    root, _, _ = layout
    ws = Workspace(root)
    ws.write("src/deep/file.txt", "one\n")
    ws.write("src/deep/file.txt", "two\n")
    assert (root / "src" / "deep" / "file.txt").read_bytes() == b"two\n"
    with pytest.raises(PathViolation):
        ws.write("big.txt", "x" * 8_001)
    with pytest.raises(PathViolation):
        ws.write("src/deep/file.txt/child", "x")  # a file is not a directory
    assert ws.scan().files == {"src/deep/file.txt": "two\n"}
