import os
from typing import Mapping, Optional

from ._version import VERSION as _BUILT_VERSION


def resolve_version(env: Optional[Mapping[str, str]] = None) -> str:
    """DPS_VERSION (set by the Nomad job from the image tag) wins; otherwise the version stamped at build time."""
    env = os.environ if env is None else env
    return env.get("DPS_VERSION") or _BUILT_VERSION


__version__ = resolve_version()
