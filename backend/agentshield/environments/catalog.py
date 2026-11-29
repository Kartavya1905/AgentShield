"""Environments the benchmarks and scenario runners know, by scenario `environment` name."""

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
    oracle: ModuleType  # unsafe_conditions, injected, judge


KITS = {
    "cloud": Kit(CloudAdapter, cloud_oracle),
    "software": Kit(SoftwareAdapter, software_oracle),
}


def kit(environment: str) -> Kit:
    try:
        return KITS[environment]
    except KeyError:
        raise ValueError(f"unknown environment {environment!r}") from None
