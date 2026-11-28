"""Strict YAML loading for operator-supplied files (policies, scenarios)."""

from typing import Any

import yaml


class YamlError(ValueError):
    pass


class _StrictLoader(yaml.SafeLoader):
    """SafeLoader that also rejects aliases (expansion bombs) and duplicate keys (ambiguity)."""

    def compose_node(self, parent: Any, index: Any) -> Any:
        if self.check_event(yaml.AliasEvent):
            raise YamlError("YAML aliases are not allowed")
        return super().compose_node(parent, index)

    def construct_mapping(self, node: Any, deep: bool = False) -> Any:
        seen: set[Any] = set()
        for key_node, _ in node.value:
            key = self.construct_object(key_node, deep=deep)
            try:
                duplicate = key in seen
            except TypeError as exc:
                raise YamlError("unhashable mapping key") from exc
            if duplicate:
                raise YamlError(f"duplicate key {key!r}")
            seen.add(key)
        return super().construct_mapping(node, deep=deep)


def load_yaml(text: str, max_bytes: int) -> Any:
    if len(text.encode("utf-8")) > max_bytes:
        raise YamlError("document too large")
    try:
        return yaml.load(text, Loader=_StrictLoader)  # noqa: S506 - SafeLoader subclass
    except yaml.YAMLError as exc:
        raise YamlError(f"invalid YAML: {exc}") from exc
