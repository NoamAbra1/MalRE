"""Capability weights, split out so both rank.py and the Ghidra wrapper can use
them without importing each other (rank.py already imports nothing from tools/)."""

from __future__ import annotations

WEIGHTS: dict[str, int] = {
    "persistence": 5,
    "kernel_driver": 5,
    "process_injection": 4,
    "network": 4,
    "keylogging": 4,
    "credential_access": 4,
    "collection": 4,
    "discovery": 3,
    "ipc": 3,
    "anti_analysis": 3,
    "crypto": 3,
    # Dynamic resolution says the import table is incomplete, which changes how
    # every other finding here should be read - hence 5, alongside persistence.
    "dynamic_resolution": 5,
    "memory_manipulation": 4,
    "managed_loader": 4,
    "execution": 4,
    # Real, but every installer does it too.
    "file_manipulation": 3,
}

# The classes the Ghidra index treats as worth +20 priority.
HIGH_SEVERITY_CAPABILITIES = frozenset(c for c, w in WEIGHTS.items() if w >= 4)
