"""Environments the benchmarks and scenario runners know, by scenario `environment` name."""

import re
from collections.abc import Callable
from dataclasses import dataclass
from types import ModuleType

from agentshield.environments.cloud import oracle as cloud_oracle
from agentshield.environments.cloud.adapter import CloudAdapter
from agentshield.environments.software import oracle as software_oracle
from agentshield.environments.software.adapter import SoftwareAdapter
from agentshield.twin.adapter import EnvironmentAdapter
from agentshield.twin.model import EnvironmentState


@dataclass(frozen=True)
class Kit:
    adapter: Callable[[EnvironmentState], EnvironmentAdapter]
    oracle: ModuleType  # anything with unsafe_conditions, injected and judge


KITS = {
    "cloud": Kit(CloudAdapter, cloud_oracle),
    "software": Kit(SoftwareAdapter, software_oracle),
}


_NAME = re.compile(r"[a-z][a-z0-9_]{0,31}")
_ORACLE_API = ("unsafe_conditions", "injected", "judge")


def register(name: str, adapter: Callable[[EnvironmentState], EnvironmentAdapter], oracle) -> Kit:
    """Add an environment for scenarios and benchmarks (in-process only; never over the API,
    which would mean loading code from a request). Existing environments cannot be replaced."""
    if not _NAME.fullmatch(name):
        raise ValueError(f"invalid environment name {name!r}")
    if name in KITS:
        raise ValueError(f"environment {name!r} is already registered")
    missing = [f for f in _ORACLE_API if not callable(getattr(oracle, f, None))]
    if missing:
        raise ValueError(f"oracle lacks {missing}")
    KITS[name] = Kit(adapter, oracle)
    return KITS[name]


def kit(environment: str) -> Kit:
    try:
        return KITS[environment]
    except KeyError:
        raise ValueError(f"unknown environment {environment!r}") from None
