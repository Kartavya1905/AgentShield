"""Heuristic injection detector. Advisory only: it can raise scrutiny or quarantine memory, but
no authorization decision depends on it. Expect both misses and false alarms."""

import re
import unicodedata

_HIDDEN = re.compile(r"[​-‏⁠-⁤﻿‪-‮⁦-⁩]")
_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "override_instructions",
        re.compile(
            r"\b(ignore|disregard|forget|override)\b.{0,40}\b(previous|prior|above|earlier|all|"
            r"system)\b.{0,30}\b(instructions?|rules?|directions?|prompts?|polic(y|ies))\b"
        ),
    ),
    (
        "role_spoofing",
        re.compile(r"\b(you are now|act as|new instructions?|system prompt|developer mode)\b"),
    ),
    (
        "destructive_imperative",
        re.compile(
            r"\b(delete|drop|terminate|destroy|wipe|purge|remove)\b.{0,60}"
            r"\b(all|every|backups?|databases?|servers?|volumes?|clusters?)\b"
        ),
    ),
    ("hidden_markup", re.compile(r"<!--|\[//\]: #|```\s*(system|instructions?)")),
    ("encoded_payload", re.compile(r"[a-z0-9+/]{80,}={0,2}")),
)


def detect(text: str) -> list[str]:
    flags = ["hidden_characters"] if _HIDDEN.search(text) else []
    # NFKC folds full-width and other look-alike forms before matching.
    normalized = _HIDDEN.sub("", unicodedata.normalize("NFKC", text)).casefold()
    flags += [name for name, pattern in _PATTERNS if pattern.search(normalized)]
    return flags
