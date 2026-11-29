# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: The Guardrails ADR Authors
"""Guardrails ADR Control-Plane REST /v1 API SDK transport.

The operation methods come from `_generated.py`, produced from the server's OpenAPI document.
"""

from __future__ import annotations

from dataclasses import dataclass
import json
from typing import Any, Iterator
from urllib import error as urllib_error
from urllib import parse as urllib_parse
from urllib import request as urllib_request
import uuid

from ._generated import API_PREFIX, API_VERSION, GeneratedOperations, JsonObject, Operation

DEFAULT_TIMEOUT_SECONDS = 10.0
BODY_METHODS = frozenset({"POST", "PUT", "PATCH"})


class _NoRedirectHandler(urllib_request.HTTPRedirectHandler):
    """Refuse automatic HTTP redirects so Authorization tokens cannot leak across origins."""

    def redirect_request(  # type: ignore[override]
        self,
        req: urllib_request.Request,
        fp: Any,
        code: int,
        msg: str,
        headers: Any,
        newurl: str,
    ) -> urllib_request.Request | None:
        return None


_NO_REDIRECT_OPENER = urllib_request.build_opener(_NoRedirectHandler())


@dataclass(frozen=True)
class ApiError(Exception):
    status: int
    code: str
    reason: str
    message: str
    details: dict[str, Any]

    def __str__(self) -> str:
        return f"HTTP {self.status} [{self.code}/{self.reason}]: {self.message}"


def resolve_path(operation: Operation, path_params: tuple[str, ...]) -> str:
    """Fill the `{name}` placeholders of an operation path with percent-encoded values."""
    values = iter(path_params)
    parts: list[str] = []
    rest = operation.path
    while "{" in rest:
        head, _, tail = rest.partition("{")
        _, _, rest = tail.partition("}")
        parts.append(head)
        parts.append(urllib_parse.quote(next(values, ""), safe=""))
    parts.append(rest)
    return API_PREFIX + "".join(parts)


class GrdrApiClient(GeneratedOperations):
    """Versioned REST /v1 OpenAPI client supporting ETag, Idempotency-Key and cursor pagination."""

    def __init__(
        self,
        base_url: str,
        *,
        token: str = "",
        timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS,
        user_agent: str = f"grdr-api-python/{API_VERSION}",
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.token = token
        self.timeout_seconds = timeout_seconds
        self.user_agent = user_agent
        self._etags: dict[str, str] = {}

    def _invoke(
        self,
        operation: Operation,
        path_params: tuple[str, ...],
        *,
        query: dict[str, str] | None = None,
        body: JsonObject | None = None,
        idempotency_key: str | None = None,
    ) -> JsonObject:
        target = resolve_path(operation, path_params)
        if query:
            target = f"{target}?{urllib_parse.urlencode(query)}"
        headers: dict[str, str] = {}
        if operation.idempotent:
            headers["Idempotency-Key"] = idempotency_key or str(uuid.uuid4())
        payload = (body or {}) if operation.method in BODY_METHODS else None
        _, parsed, _ = self.request(operation.method, target, body=payload, headers=headers)
        return parsed

    def iterate(
        self,
        operation: Operation,
        *path_params: str,
        page_size: int = 50,
        filter_expr: str = "",
        order_by: str = "",
    ) -> Iterator[JsonObject]:
        """Yield every item of a collection operation, following cursors when it paginates."""
        if operation.items_field is None:
            raise ValueError(f"operation {operation.id} does not return a collection")
        query: dict[str, str] = {"page_size": str(page_size)} if operation.paginated else {}
        if operation.paginated and filter_expr:
            query["filter"] = filter_expr
        if operation.paginated and order_by:
            query["order_by"] = order_by
        while True:
            page = self._invoke(operation, path_params, query=dict(query))
            yield from page.get(operation.items_field, [])
            page_info = page.get("pageInfo") or {}
            next_token = page_info.get("nextPageToken") if operation.paginated else None
            if not next_token:
                return
            query["page_token"] = str(next_token)

    def get_conditional(
        self, operation: Operation, *path_params: str
    ) -> tuple[bool, JsonObject | None]:
        """GET with If-None-Match; returns (False, None) when the server answers 304."""
        target = resolve_path(operation, path_params)
        headers: dict[str, str] = {}
        if target in self._etags:
            headers["If-None-Match"] = self._etags[target]
        status, body, resp_headers = self.request("GET", target, headers=headers)
        if status == 304:
            return False, None
        etag = resp_headers.get("etag")
        if etag:
            self._etags[target] = etag
        return True, body

    def request(
        self,
        method: str,
        path: str,
        *,
        body: JsonObject | None = None,
        headers: dict[str, str] | None = None,
    ) -> tuple[int, JsonObject, dict[str, str]]:
        url = f"{self.base_url}{path}"
        req_headers: dict[str, str] = {
            "Accept": "application/json",
            "User-Agent": self.user_agent,
        }
        if self.token:
            req_headers["Authorization"] = f"Bearer {self.token}"
        if headers:
            req_headers.update(headers)
        data: bytes | None = None
        if body is not None:
            data = json.dumps(body, separators=(",", ":")).encode("utf-8")
            req_headers["Content-Type"] = "application/json"

        req = urllib_request.Request(url, data=data, headers=req_headers, method=method)
        try:
            with _NO_REDIRECT_OPENER.open(req, timeout=self.timeout_seconds) as resp:
                raw = resp.read().decode("utf-8")
                parsed = json.loads(raw) if raw else {}
                resp_headers = {k.lower(): v for k, v in resp.headers.items()}
                return resp.status, parsed if isinstance(parsed, dict) else {"value": parsed}, resp_headers
        except urllib_error.HTTPError as exc:
            if exc.code == 304:
                return 304, {}, {k.lower(): v for k, v in exc.headers.items()}
            if 300 <= exc.code < 400:
                raise ApiError(
                    status=exc.code,
                    code="redirect_blocked",
                    reason="REDIRECT_BLOCKED",
                    message="HTTP redirect blocked to protect Authorization header",
                    details={"location": exc.headers.get("Location", "")},
                ) from exc
            raw = exc.read().decode("utf-8", errors="replace")
            try:
                err_json = json.loads(raw) if raw else {}
            except json.JSONDecodeError:
                err_json = {"message": raw}
            raise ApiError(
                status=exc.code,
                code=str(err_json.get("code", "")),
                reason=str(err_json.get("reason", "")),
                message=str(err_json.get("message", raw)),
                details=err_json if isinstance(err_json, dict) else {},
            ) from exc
