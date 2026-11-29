"""docs/SECURITY_TESTS.md and docs/DEFINITION_OF_DONE.md must only name tests that exist."""

import ast
import re

import pytest

from agentshield.core.config import REPO_ROOT

TESTS = REPO_ROOT / "backend" / "tests"


@pytest.mark.parametrize(
    ("doc", "minimum"), [("SECURITY_TESTS.md", 30), ("DEFINITION_OF_DONE.md", 15)]
)
def test_every_mapped_test_exists(doc, minimum):
    text = (REPO_ROOT / "docs" / doc).read_text(encoding="utf-8")
    refs = re.findall(r"`([a-z_]+/test_[a-z_]+\.py)(?:::(test_[a-z_]+))?`", text)
    assert len(refs) > minimum
    for path, name in refs:
        file = TESTS / path
        assert file.is_file(), path
        if name:
            names = {n.name for n in ast.walk(ast.parse(file.read_text("utf-8")))
                     if isinstance(n, ast.FunctionDef)}  # fmt: skip
            assert name in names, f"{path}::{name}"
