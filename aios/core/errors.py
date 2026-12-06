from enum import IntEnum
from typing import Any, Optional

class ExitCode(IntEnum):
    OK = 0
    ERR_INTERNAL = 1
    ERR_USAGE = 2
    ERR_NOT_FOUND = 3
    ERR_POLICY_DENIED = 4
    ERR_APPROVAL_REQUIRED = 5
    ERR_LOCKED = 6
    ERR_TIMEOUT = 7
    ERR_BROWSER = 8
    ERR_CONFLICT = 9
    ERR_CHAIN_RPC = 10
    ERR_BUDGET_EXCEEDED = 11
    ERR_PROVIDER = 12


class AIOSError(Exception):
    def __init__(
        self,
        code: str,
        exit_code: ExitCode,
        message: str,
        details: Optional[dict[str, Any]] = None,
        retryable: bool = False,
        data: Any = None,
    ):
        super().__init__(message)
        self.code = code
        self.exit_code = exit_code
        self.message = message
        self.details = details or {}
        self.retryable = retryable
        self.data = data


class UsageError(AIOSError):
    def __init__(self, message: str, details: Optional[dict[str, Any]] = None, retryable: bool = False, data: Any = None):
        super().__init__("ERR_USAGE", ExitCode.ERR_USAGE, message, details, retryable, data)


class NotFoundError(AIOSError):
    def __init__(self, message: str, details: Optional[dict[str, Any]] = None, retryable: bool = False, data: Any = None):
        super().__init__("ERR_NOT_FOUND", ExitCode.ERR_NOT_FOUND, message, details, retryable, data)


class PolicyDeniedError(AIOSError):
    def __init__(self, message: str, details: Optional[dict[str, Any]] = None, retryable: bool = False, data: Any = None):
        super().__init__("ERR_POLICY_DENIED", ExitCode.ERR_POLICY_DENIED, message, details, retryable, data)


class ApprovalRequiredError(AIOSError):
    def __init__(self, message: str, details: Optional[dict[str, Any]] = None, retryable: bool = False, data: Any = None):
        super().__init__("ERR_APPROVAL_REQUIRED", ExitCode.ERR_APPROVAL_REQUIRED, message, details, retryable, data)


class LockedError(AIOSError):
    def __init__(self, message: str, details: Optional[dict[str, Any]] = None, retryable: bool = True, data: Any = None):
        super().__init__("ERR_LOCKED", ExitCode.ERR_LOCKED, message, details, retryable, data)


class AIOSTimeoutError(AIOSError):
    def __init__(self, message: str, details: Optional[dict[str, Any]] = None, retryable: bool = True, data: Any = None):
        super().__init__("ERR_TIMEOUT", ExitCode.ERR_TIMEOUT, message, details, retryable, data)


class BrowserError(AIOSError):
    def __init__(self, message: str, details: Optional[dict[str, Any]] = None, retryable: bool = False, data: Any = None):
        super().__init__("ERR_BROWSER", ExitCode.ERR_BROWSER, message, details, retryable, data)


class ConflictError(AIOSError):
    def __init__(self, message: str, details: Optional[dict[str, Any]] = None, retryable: bool = False, data: Any = None):
        super().__init__("ERR_CONFLICT", ExitCode.ERR_CONFLICT, message, details, retryable, data)


class ChainRPCError(AIOSError):
    def __init__(self, message: str, details: Optional[dict[str, Any]] = None, retryable: bool = True, data: Any = None):
        super().__init__("ERR_CHAIN_RPC", ExitCode.ERR_CHAIN_RPC, message, details, retryable, data)


class BudgetExceededError(AIOSError):
    def __init__(self, message: str, details: Optional[dict[str, Any]] = None, retryable: bool = False, data: Any = None):
        super().__init__("ERR_BUDGET_EXCEEDED", ExitCode.ERR_BUDGET_EXCEEDED, message, details, retryable, data)


class ProviderError(AIOSError):
    def __init__(self, message: str, details: Optional[dict[str, Any]] = None, retryable: bool = True, data: Any = None):
        super().__init__("ERR_PROVIDER", ExitCode.ERR_PROVIDER, message, details, retryable, data)


class InternalError(AIOSError):
    def __init__(self, message: str, details: Optional[dict[str, Any]] = None, retryable: bool = False, data: Any = None):
        super().__init__("ERR_INTERNAL", ExitCode.ERR_INTERNAL, message, details, retryable, data)
