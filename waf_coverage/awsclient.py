"""boto3 session handling and error classification."""

from __future__ import annotations

import threading
from dataclasses import dataclass
from typing import Any, Callable

import boto3
from botocore.config import Config
from botocore.exceptions import (
    BotoCoreError,
    ClientError,
    ConnectTimeoutError,
    EndpointConnectionError,
    NoCredentialsError,
    ReadTimeoutError,
)

from waf_coverage import __version__

BOTO_CONFIG = Config(
    retries={"mode": "adaptive", "max_attempts": 10},
    connect_timeout=10,
    read_timeout=60,
    user_agent_extra=f"waf-coverage/{__version__}",
)
# Short retries for endpoints that may not exist in a region (not listed in botocore endpoints).
PROBE_CONFIG = Config(
    retries={"mode": "standard", "max_attempts": 2},
    connect_timeout=5,
    read_timeout=20,
    user_agent_extra=f"waf-coverage/{__version__}",
)

GLOBAL_REGION = "us-east-1"

_AUTH_ERRORS = {
    "ExpiredToken",
    "ExpiredTokenException",
    "InvalidClientTokenId",
    "UnrecognizedClientException",
    "InvalidSignatureException",
}
_DENIED_ERRORS = {
    "AccessDenied",
    "AccessDeniedException",
    "UnauthorizedOperation",
    "AuthorizationError",
    "AuthorizationErrorException",
    "Forbidden",
    "WAFAccessDeniedException",
}
_UNSUPPORTED_ERRORS = {
    "InvalidAction",
    "UnsupportedOperation",
    "UnsupportedOperationException",
    "OptInRequired",
    "SubscriptionRequiredException",
    "UnknownOperationException",
    "WAFUnsupportedAggregateKeyTypeException",
}
_THROTTLE_ERRORS = {"Throttling", "ThrottlingException", "TooManyRequestsException", "RequestLimitExceeded"}


@dataclass(frozen=True)
class ErrorInfo:
    kind: str
    code: str
    message: str


def classify_error(exc: BaseException) -> ErrorInfo:
    """Map an exception to one of: auth, denied-scp, denied, unsupported, not-found, throttled, invalid, exception."""
    if isinstance(exc, ClientError):
        error = exc.response.get("Error", {})
        code = str(error.get("Code", "ClientError"))
        message = str(error.get("Message", ""))[:500]
        if code in _AUTH_ERRORS:
            return ErrorInfo("auth", code, message)
        if code in _DENIED_ERRORS or code.startswith("AccessDenied"):
            if "service control policy" in message.lower():
                return ErrorInfo("denied-scp", code, message)
            return ErrorInfo("denied", code, message)
        if code in _UNSUPPORTED_ERRORS:
            return ErrorInfo("unsupported", code, message)
        if "NotFound" in code or code in {"WAFNonexistentItemException", "NoSuchEntity", "NotFoundException"}:
            return ErrorInfo("not-found", code, message)
        if code in _THROTTLE_ERRORS:
            return ErrorInfo("throttled", code, message)
        if code in {"WAFInvalidParameterException", "ValidationException", "InvalidParameterValue", "BadRequestException"}:
            return ErrorInfo("invalid", code, message)
        return ErrorInfo("exception", code, message)
    if isinstance(exc, NoCredentialsError):
        return ErrorInfo("auth", type(exc).__name__, str(exc)[:500])
    name = type(exc).__name__
    if name in {"TokenRetrievalError", "UnauthorizedSSOTokenError", "SSOTokenLoadError", "SSOError"}:
        return ErrorInfo("auth", name, str(exc)[:500])
    if isinstance(exc, (EndpointConnectionError, ConnectTimeoutError)):
        return ErrorInfo("unsupported", name, str(exc)[:500])
    if isinstance(exc, ReadTimeoutError):
        return ErrorInfo("exception", name, str(exc)[:500])
    if isinstance(exc, BotoCoreError):
        return ErrorInfo("exception", name, str(exc)[:500])
    return ErrorInfo("exception", name, str(exc)[:500])


class AccountContext:
    """One boto3 session per account, shared by worker threads; clients are created under a lock and cached."""

    def __init__(self, profile: str, session_factory: Callable[..., Any] = boto3.Session) -> None:
        self.profile = profile
        self._session = session_factory(profile_name=profile)
        self._lock = threading.Lock()
        self._clients: dict[tuple[str, str, bool], Any] = {}

    def client(self, service: str, region: str, probe: bool = False) -> Any:
        key = (service, region, probe)
        with self._lock:
            if key not in self._clients:
                self._clients[key] = self._session.client(
                    service, region_name=region, config=PROBE_CONFIG if probe else BOTO_CONFIG
                )
            return self._clients[key]

    def available_regions(self, service: str) -> set[str] | None:
        """Regions botocore knows for the service, or None when the service has no endpoint data."""
        with self._lock:
            try:
                regions = self._session.get_available_regions(service)
            except Exception:
                return None
        return set(regions) or None
