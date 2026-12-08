"""
Silversurf - Centralized HTTP Client

Responsibilities:
- Perform HTTP and HTTPS requests.
- Enforce authorized target scope.
- Control redirects and validate every redirect destination.
- Apply configurable timeouts and request intervals.
- Limit response body size.
- Support TLS verification configuration and proxies.
- Preserve response metadata for evidence analysis.

Automatic redirects are disabled by default.
Every destination must independently pass scope validation.
"""

from __future__ import annotations

import http.client
import json
import re
import ssl
import threading
import time

from dataclasses import dataclass, field
from email.message import Message
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.parse import urljoin, urlsplit
from urllib.request import (
    HTTPRedirectHandler,
    HTTPSHandler,
    ProxyHandler,
    Request,
    build_opener,
)

from core.config import SilversurfConfig
from core.scope import ScopeManager


class HTTPClientError(RuntimeError):
    """Raised when an HTTP request cannot be completed safely."""


class HTTPResponseTooLarge(HTTPClientError):
    """Raised when a response exceeds the configured size limit."""


class RedirectError(HTTPClientError):
    """Raised when redirect processing is unsafe or invalid."""


@dataclass(frozen=True)
class HttpResponse:
    """Normalized HTTP response."""

    status_code: int
    reason: str
    url: str
    headers: dict[str, str]
    body: bytes

    elapsed_seconds: float

    redirect_history: tuple[str, ...] = ()

    truncated: bool = False

    @property
    def text(self) -> str:
        """Decode response body using the declared charset."""

        charset = "utf-8"

        content_type = self.headers.get("Content-Type", "")

        match = re.search(
            r"charset\s*=\s*[\"']?([^;\s\"']+)",
            content_type,
            re.IGNORECASE,
        )

        if match:
            charset = match.group(1)

        try:
            return self.body.decode(charset, errors="replace")

        except LookupError:
            return self.body.decode("utf-8", errors="replace")

    def json(self) -> Any:
        """Decode a JSON response."""

        try:
            return json.loads(self.text)

        except json.JSONDecodeError as exc:
            raise HTTPClientError(
                f"Response is not valid JSON: {exc}"
            ) from exc

    @property
    def content_length(self) -> int:
        return len(self.body)

    def header(self, name: str) -> str | None:
        """Case-insensitive header lookup."""

        for key, value in self.headers.items():
            if key.lower() == name.lower():
                return value

        return None


class _NoAutomaticRedirectHandler(HTTPRedirectHandler):
    """
    Prevent urllib from following redirects automatically.

    Redirect processing is handled by Silversurf so that
    every destination can be checked against authorized scope.
    """

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class HTTPClient:
    """
    Scope-aware HTTP client.

    Example:

        client = HTTPClient(config, scope_manager)

        response = client.request(
            "GET",
            "http://10.10.10.5/",
        )

        print(response.status_code)
        print(response.text)

    Redirects require explicit opt-in:

        response = client.request(
            "GET",
            "http://10.10.10.5/",
            follow_redirects=True,
        )

    The configured scope manager is mandatory.
    """

    ALLOWED_SCHEMES = {"http", "https"}

    REDIRECT_STATUSES = {301, 302, 303, 307, 308}

    ALLOWED_METHOD_PATTERN = re.compile(
        r"^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$"
    )

    def __init__(
        self,
        config: SilversurfConfig,
        scope_manager: ScopeManager,
    ) -> None:

        if not isinstance(config, SilversurfConfig):
            raise TypeError("A valid SilversurfConfig is required.")

        if not isinstance(scope_manager, ScopeManager):
            raise TypeError("A valid ScopeManager is required.")

        self.config = config
        self.scope = scope_manager

        self._request_lock = threading.Lock()
        self._last_request_time = 0.0

        self._ssl_context = ssl.create_default_context()

        if not config.verify_tls:
            self._ssl_context.check_hostname = False
            self._ssl_context.verify_mode = ssl.CERT_NONE

        proxies = {}

        if config.http_proxy:
            proxies = {
                "http": config.http_proxy,
                "https": config.http_proxy,
            }

        self._opener = build_opener(
            ProxyHandler(proxies),
            _NoAutomaticRedirectHandler(),
            HTTPSHandler(context=self._ssl_context),
        )

    # ---------------------------------------------------------
    # URL validation
    # ---------------------------------------------------------

    @staticmethod
    def _validate_url(url: str) -> str:
        """Validate and normalize an HTTP(S) URL."""

        if not isinstance(url, str) or not url.strip():
            raise HTTPClientError("URL cannot be empty.")

        url = url.strip()

        try:
            parsed = urlsplit(url)

            if parsed.scheme.lower() not in HTTPClient.ALLOWED_SCHEMES:
                raise HTTPClientError(
                    "Only HTTP and HTTPS URLs are supported."
                )

            if not parsed.hostname:
                raise HTTPClientError("URL does not contain a hostname.")

            if parsed.username is not None or parsed.password is not None:
                raise HTTPClientError(
                    "Credentials embedded in URLs are not permitted."
                )

            # Force port validation.
            port = parsed.port

            if port is not None and not 1 <= port <= 65535:
                raise HTTPClientError("Invalid URL port.")

            if any(ord(character) < 32 for character in url):
                raise HTTPClientError(
                    "URL contains invalid control characters."
                )

            if not parsed.path:
                return url.rstrip("/") + "/"

            return url

        except ValueError as exc:
            raise HTTPClientError(
                f"Invalid URL: {exc}"
            ) from exc

    def _check_scope(self, url: str) -> None:
        """Reject destinations outside explicitly authorized scope."""

        if not self.scope.is_in_scope(url):
            raise HTTPClientError(
                f"Out-of-scope HTTP destination rejected: {url}"
            )

    # ---------------------------------------------------------
    # Request preparation
    # ---------------------------------------------------------

    def _prepare_headers(
        self,
        headers: dict[str, str] | None,
    ) -> dict[str, str]:

        prepared = {
            "User-Agent": self.config.user_agent,
            "Accept": "*/*",
            "Connection": "close",
        }

        if headers is not None:
            if not isinstance(headers, dict):
                raise HTTPClientError("Headers must be a dictionary.")

            for name, value in headers.items():

                if not isinstance(name, str) or not isinstance(value, str):
                    raise HTTPClientError(
                        "Header names and values must be strings."
                    )

                if not name or any(
                    character in name for character in "\r\n:"
                ):
                    raise HTTPClientError("Invalid HTTP header name.")

                if any(
                    character in value for character in "\r\n"
                ):
                    raise HTTPClientError("Invalid HTTP header value.")

                prepared[name] = value

        return prepared

    @staticmethod
    def _prepare_body(
        body: str | bytes | None,
    ) -> bytes | None:

        if body is None:
            return None

        if isinstance(body, bytes):
            return body

        if isinstance(body, str):
            return body.encode("utf-8")

        raise HTTPClientError(
            "Request body must be bytes, text, or None."
        )

    # ---------------------------------------------------------
    # Rate control
    # ---------------------------------------------------------

    def _wait_for_request_interval(self, context=None) -> None:
        """
        Enforce a minimum interval between request starts.

        The lock serializes request starts so concurrent callers
        cannot bypass the configured interval.
        """

        with self._request_lock:

            interval = self.config.request_interval_seconds

            elapsed = time.monotonic() - self._last_request_time

            wait_time = max(0.0, interval - elapsed)

            if wait_time > 0:

                if context is not None:
                    context.wait(wait_time)

                else:
                    time.sleep(wait_time)

            self._last_request_time = time.monotonic()

    # ---------------------------------------------------------
    # Single HTTP request
    # ---------------------------------------------------------

    def _send_once(
        self,
        method: str,
        url: str,
        headers: dict[str, str],
        body: bytes | None,
        timeout: float,
        context=None,
    ) -> HttpResponse:

        self._check_scope(url)

        if context is not None:
            context.check()

        request = Request(
            url=url,
            data=body,
            headers=headers,
            method=method,
        )

        started = time.monotonic()

        self._wait_for_request_interval(context)

        if context is not None:
            context.check()

        response = None

        try:
            try:
                response = self._opener.open(
                    request,
                    timeout=timeout,
                )

            except HTTPError as exc:
                # HTTP error responses are still valid HTTP responses.
                response = exc

            status_code = response.getcode()
            reason = getattr(response, "reason", "") or ""

            response_headers = self._normalize_headers(
                response.headers
            )

            body_bytes, truncated = self._read_limited(
                response,
                self.config.max_response_bytes,
            )

            return HttpResponse(
                status_code=status_code,
                reason=str(reason),
                url=response.geturl(),
                headers=response_headers,
                body=body_bytes,
                elapsed_seconds=round(
                    time.monotonic() - started,
                    4,
                ),
                truncated=truncated,
            )

        except HTTPClientError:
            raise

        except (TimeoutError, http.client.HTTPException) as exc:
            raise HTTPClientError(
                f"HTTP transport error for {url}: {exc}"
            ) from exc

        except URLError as exc:
            raise HTTPClientError(
                f"Could not connect to {url}: {exc.reason}"
            ) from exc

        except OSError as exc:
            raise HTTPClientError(
                f"Network or TLS error for {url}: {exc}"
            ) from exc

        finally:
            if response is not None:
                response.close()

    @staticmethod
    def _normalize_headers(headers: Message) -> dict[str, str]:
        """
        Convert response headers into a case-preserving dictionary.

        Repeated headers are combined rather than silently discarded.
        """

        normalized = {}

        for name in headers.keys():

            values = headers.get_all(name) or []

            normalized[name] = ", ".join(
                str(value) for value in values
            )

        return normalized

    @staticmethod
    def _read_limited(
        response,
        maximum_bytes: int,
    ) -> tuple[bytes, bool]:
        """
        Read at most maximum_bytes + 1 bytes.

        The extra byte determines whether truncation occurred.
        """

        body = response.read(maximum_bytes + 1)

        truncated = len(body) > maximum_bytes

        if truncated:
            body = body[:maximum_bytes]

        return body, truncated

    # ---------------------------------------------------------
    # Public request interface
    # ---------------------------------------------------------

    def request(
        self,
        method: str,
        url: str,
        headers: dict[str, str] | None = None,
        body: str | bytes | None = None,
        follow_redirects: bool | None = None,
        timeout: float | None = None,
        context=None,
    ) -> HttpResponse:
        """
        Send an HTTP request.

        Redirects are disabled unless explicitly enabled.

        Each redirect destination is validated against scope.

        HTTP 301/302/303 responses to POST requests are followed
        using GET semantics. 307/308 preserve method and body.

        HTTPS-to-HTTP redirects are rejected.
        """

        if not isinstance(method, str):
            raise HTTPClientError("HTTP method must be text.")

        method = method.upper()

        if not self.ALLOWED_METHOD_PATTERN.fullmatch(method):
            raise HTTPClientError("Invalid HTTP method.")

        current_url = self._validate_url(url)

        self._check_scope(current_url)

        request_headers = self._prepare_headers(headers)
        request_body = self._prepare_body(body)

        request_timeout = (
            self.config.request_timeout_seconds
            if timeout is None
            else timeout
        )

        if (
            isinstance(request_timeout, bool)
            or not isinstance(request_timeout, (int, float))
            or request_timeout <= 0
        ):
            raise HTTPClientError(
                "Request timeout must be a positive number."
            )

        redirects_enabled = (
            self.config.allow_redirects
            if follow_redirects is None
            else follow_redirects
        )

        if not isinstance(redirects_enabled, bool):
            raise HTTPClientError(
                "follow_redirects must be a boolean."
            )

        redirect_history = []

        current_method = method
        current_body = request_body
        current_headers = dict(request_headers)

        response = None

        for redirect_number in range(
            self.config.max_redirects + 1
        ):

            if context is not None:
                context.check()

            response = self._send_once(
                method=current_method,
                url=current_url,
                headers=current_headers,
                body=current_body,
                timeout=float(request_timeout),
                context=context,
            )

            response = HttpResponse(
                status_code=response.status_code,
                reason=response.reason,
                url=response.url,
                headers=response.headers,
                body=response.body,
                elapsed_seconds=response.elapsed_seconds,
                redirect_history=tuple(redirect_history),
                truncated=response.truncated,
            )

            if (
                not redirects_enabled
                or response.status_code not in self.REDIRECT_STATUSES
            ):
                return response

            location = response.header("Location")

            if not location:
                return response

            if redirect_number >= self.config.max_redirects:
                raise RedirectError(
                    "Maximum redirect count exceeded."
                )

            next_url = self._validate_url(
                urljoin(current_url, location)
            )

            previous_scheme = urlsplit(current_url).scheme.lower()
            next_scheme = urlsplit(next_url).scheme.lower()

            if previous_scheme == "https" and next_scheme == "http":
                raise RedirectError(
                    "HTTPS-to-HTTP downgrade redirect rejected."
                )

            # Every redirect destination must independently
            # be authorized.
            self._check_scope(next_url)

            redirect_history.append(current_url)

            # Follow standard browser-like method conversion.
            if response.status_code == 303:
                current_method = "GET"
                current_body = None

            elif response.status_code in {301, 302}:
                if current_method == "POST":
                    current_method = "GET"
                    current_body = None

            # 307 and 308 preserve method and body.

            if current_body is None:
                current_headers = {
                    name: value
                    for name, value in current_headers.items()
                    if name.lower() not in {
                        "content-length",
                        "content-type",
                        "transfer-encoding",
                    }
                }

            current_url = next_url

        raise RedirectError("Redirect processing terminated unexpectedly.")