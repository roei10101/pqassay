"""The two errors that end a pqassay run early, with exit code 2 and an
"error" result: ConfigError (the user's pqassay.yml is wrong) and InfraError
(pqassay itself could not run). Every module raises them, so they live in a
module of their own.

Moved out of pqassay.py unchanged; pqassay.py re-exports both.
"""

from __future__ import annotations

__all__ = [
    "ConfigError",
    "InfraError",
]


class ConfigError(Exception):
    """The user's pqassay.yml is missing or invalid."""


class InfraError(Exception):
    """pqassay itself could not run (docker, build, app start-up...)."""
