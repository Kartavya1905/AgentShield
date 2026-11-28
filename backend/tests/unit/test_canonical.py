import json

import pytest
from hypothesis import given
from hypothesis import strategies as st

from agentshield.core.canonical import CanonicalError, canonical_hash, canonical_json

json_values = st.recursive(
    st.none()
    | st.booleans()
    | st.integers()
    | st.floats(allow_nan=False, allow_infinity=False)
    | st.text(),
    lambda inner: st.lists(inner, max_size=5) | st.dictionaries(st.text(), inner, max_size=5),
    max_leaves=30,
)


def test_known_vector_is_platform_stable():
    expected = '{"a":[true,null,"é"],"b":1}'.encode()
    assert canonical_json({"b": 1, "a": [True, None, "é"]}) == expected


@given(st.dictionaries(st.text(), json_values, max_size=8))
def test_key_order_does_not_change_hash(value):
    reordered = dict(reversed(list(value.items())))
    assert canonical_hash(value) == canonical_hash(reordered)


@given(json_values)
def test_round_trip(value):
    assert json.loads(canonical_json(value)) == value


@pytest.mark.parametrize(
    "bad",
    [float("nan"), float("inf"), {1: "a"}, {"s": {1, 2}}, object(), "\ud800"],
)
def test_rejects_non_canonical_values(bad):
    with pytest.raises(CanonicalError):
        canonical_json(bad)


def test_rejects_excessive_depth():
    value: list = []
    for _ in range(40):
        value = [value]
    with pytest.raises(CanonicalError):
        canonical_json(value)
