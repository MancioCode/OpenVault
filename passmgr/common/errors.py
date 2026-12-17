"""Error hierarchy and exit codes. Messages must never contain secrets."""
from __future__ import annotations


class ExitCode:
    OK = 0
    ERROR = 1
    USAGE = 2
    AUTH = 3
    NOT_FOUND = 4
    CONFLICT = 5
    INTEGRITY = 6
    STORAGE = 7
    CANCELLED = 8
    UNSUPPORTED = 9
    VALIDATION = 10


class PassmgrError(Exception):
    exit_code = ExitCode.ERROR


class UsageError(PassmgrError):
    exit_code = ExitCode.USAGE


class AuthenticationError(PassmgrError):
    exit_code = ExitCode.AUTH


class KeyfileError(AuthenticationError):
    pass


class NotFoundError(PassmgrError):
    exit_code = ExitCode.NOT_FOUND


class ConflictError(PassmgrError):
    exit_code = ExitCode.CONFLICT


class AmbiguousError(ConflictError):
    """The name does not identify a single element. 'candidates' = pairs (person, account)."""

    def __init__(self, message: str, candidates=()):
        super().__init__(message)
        self.candidates = tuple(candidates)


class IntegrityError(PassmgrError):
    exit_code = ExitCode.INTEGRITY


class StorageError(PassmgrError):
    exit_code = ExitCode.STORAGE


class CancelledError(PassmgrError):
    exit_code = ExitCode.CANCELLED


class UnsupportedError(PassmgrError):
    exit_code = ExitCode.UNSUPPORTED


class ValidationError(PassmgrError):
    exit_code = ExitCode.VALIDATION
