"""Central configuration. All modifiable values are here."""
from __future__ import annotations

from dataclasses import dataclass, field


@dataclass(frozen=True)
class KdfParams:
    """Argon2id parameters used for NEW slots (identical on all platforms). 
    Each slot saves its own parameters: changing the defaults does not break existing vaults."""
    time_cost: int = 3
    memory_kib: int = 256 * 1024
    parallelism: int = 1


@dataclass(frozen=True)
class KdfLimits:
    """Accepted limits when reading a header (malicious header defense / DoS)."""
    min_time: int = 1
    max_time: int = 10
    min_memory_kib: int = 19 * 1024
    max_memory_kib: int = 1024 * 1024
    min_parallelism: int = 1
    max_parallelism: int = 8


@dataclass(frozen=True)
class Settings:
    kdf: KdfParams = field(default_factory=KdfParams)
    kdf_limits: KdfLimits = field(default_factory=KdfLimits)
    clipboard_timeout: int = 20
    min_master_password_length: int = 12
    generated_password_length: int = 20
