"""Dual-Token Pure DMN Policy Engine & KVBundleStore Governance HTTP Endpoint for brianhu/dmn_core 1.1.2."""

from __future__ import annotations

from collections.abc import Mapping
import hmac
import json
from typing import Any

from dify_plugin import Endpoint
from werkzeug import Request, Response

from dmn_client import deployment
from dmn_client.dmn_core_tools import (
    _ADMIN_WRITE_OPS,
    invoke_evaluate,
    invoke_evaluate_batch,
    invoke_pipeline,
    invoke_store_admin,
    invoke_validate_explain,
    invoke_xml_bridge,
)

MAX_STANDARD_BODY = 2 * 1024 * 1024  # 2 MiB for eval / pipeline / validate / xml
MAX_BULK_ADMIN_BODY = (
    12 * 1024 * 1024
)  # 12 MiB for batch drafts/put, publish, import_bundle

# 读口令可用的只读治理操作。整包导出（EXPORT_BUNDLE，含全部策略原文与 AGENT_ONLY 内部口径）、个人草稿与草稿差异、
# GC 预览属于治理面，一律要求写口令（write_api_token），未列入本集合的操作同样按写操作鉴权（默认拒绝）。
_READ_ONLY_ADMIN_OPS = frozenset(
    {
        "STATUS",
        "HISTORY",
        "GET_BUNDLE",
        "LIST_TABLES",
        "GET_TABLE",
    }
)


def _json_response(payload: dict[str, Any], status: int = 200) -> Response:
    body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    resp = Response(body, status=status, content_type="application/json; charset=utf-8")
    resp.headers["Cache-Control"] = "no-store"
    resp.headers["X-Content-Type-Options"] = "nosniff"
    return resp


def _extract_bearer(r: Request) -> str | None:
    auth = r.headers.get("Authorization") or ""
    if not auth.startswith("Bearer "):
        return None
    tok = auth[7:].strip()
    return tok or None


def _read_auth_ok(r: Request, settings: dict[str, Any]) -> bool:
    cfg = settings or {}
    read_tok = str(cfg.get("api_token") or "").strip()
    if not read_tok:
        return True
    provided = _extract_bearer(r)
    if not provided:
        return False
    if hmac.compare_digest(provided, read_tok):
        return True
    write_tok = str(cfg.get("write_api_token") or "").strip()
    return bool(write_tok and hmac.compare_digest(provided, write_tok))


def _unauthorized_read() -> Response:
    return _json_response(
        {
            "status": "FAILED",
            "status_code": 401,
            "error": {
                "code": "UNAUTHORIZED",
                "message": "Invalid or missing Bearer token.",
            },
        },
        401,
    )


def _write_auth_error(r: Request, settings: dict[str, Any]) -> Response | None:
    cfg = settings or {}
    write_tok = str(cfg.get("write_api_token") or "").strip()
    if not write_tok:
        return _json_response(
            {
                "status": "FAILED",
                "status_code": 403,
                "error": {
                    "code": "WRITE_TOKEN_NOT_CONFIGURED",
                    "message": "Configure write_api_token in Endpoint settings to enable HTTP write/publish/rollback operations.",
                },
            },
            403,
        )
    provided = _extract_bearer(r)
    if not provided or not hmac.compare_digest(provided, write_tok):
        return _json_response(
            {
                "status": "FAILED",
                "status_code": 401,
                "error": {
                    "code": "UNAUTHORIZED",
                    "message": "Invalid or missing write Bearer token.",
                },
            },
            401,
        )
    return None


def _touches_draft(
    mapping: Mapping[str, Any] | None, nested_payload: Any = None
) -> bool:
    if mapping is not None:
        if str(mapping.get("channel") or "").strip().upper() == "DRAFT":
            return True
        if str(mapping.get("author_id") or "").strip():
            return True
        if str(mapping.get("draft_author") or "").strip():
            return True
    if isinstance(nested_payload, dict):
        return _touches_draft(nested_payload)
    if isinstance(nested_payload, str) and nested_payload.strip():
        try:
            parsed = json.loads(nested_payload)
        except ValueError:
            low = nested_payload.lower()
            return "draft" in low or "author" in low
        if isinstance(parsed, dict):
            return _touches_draft(parsed)
    return False


def _parse_post_body(
    r: Request, max_bytes: int, *, allow_empty: bool = False
) -> tuple[dict[str, Any] | None, Response | None]:
    if r.content_length is not None and r.content_length > max_bytes:
        return None, _json_response(
            {
                "status": "FAILED",
                "status_code": 413,
                "error": {
                    "code": "PAYLOAD_TOO_LARGE",
                    "message": f"Request body exceeds {max_bytes} bytes.",
                },
            },
            413,
        )
    raw = r.get_data(cache=True)
    if len(raw) > max_bytes:
        return None, _json_response(
            {
                "status": "FAILED",
                "status_code": 413,
                "error": {
                    "code": "PAYLOAD_TOO_LARGE",
                    "message": f"Request body exceeds {max_bytes} bytes.",
                },
            },
            413,
        )
    if allow_empty and not raw.strip():
        return {}, None
    body = r.get_json(silent=True)
    if not isinstance(body, dict):
        return None, _json_response(
            {
                "status": "FAILED",
                "status_code": 400,
                "error": {
                    "code": "INVALID_JSON_BODY",
                    "message": "Expected a JSON object body.",
                },
            },
            400,
        )
    return body, None


def _dispatch_resp(res: dict[str, Any]) -> Response:
    st = str(res.get("status") or "")
    if (
        st in ("SUCCEEDED", "NO_MATCH", "BLOCKED", "NEED_MORE_INFO")
        or res.get("ok") is True
    ):
        return _json_response(res, 200)
    code = int(res.get("status_code", 400))
    return _json_response(res, code if 400 <= code <= 599 else 400)


class DmnCoreApiEndpoint(Endpoint):
    def _invoke(
        self, r: Request, values: dict[str, Any], settings: dict[str, Any]
    ) -> Response:
        tok = deployment.apply(settings)
        try:
            return self._handle(r, settings or {})
        finally:
            deployment.reset(tok)

    def _handle(self, r: Request, settings: dict[str, Any]) -> Response:
        path = (r.path or "").rstrip("/")
        storage = self.session.storage

        # 1. GET read routes (any DRAFT / author_id access requires write_api_token)
        if r.method == "GET" and path.endswith(
            (
                "/v1/status",
                "/v1/tables",
                "/v1/tables/get",
                "/v1/bundle",
                "/v1/history",
            )
        ):
            if _touches_draft(r.args):
                werr = _write_auth_error(r, settings)
                if werr is not None:
                    return werr
            elif not _read_auth_ok(r, settings):
                return _unauthorized_read()
            if path.endswith("/v1/status"):
                return _dispatch_resp(invoke_store_admin(storage, {"op": "STATUS"}))
            if path.endswith("/v1/tables"):
                return _dispatch_resp(
                    invoke_store_admin(
                        storage,
                        {
                            "op": "LIST_TABLES",
                            "channel": r.args.get("channel") or "STABLE",
                            "author_id": r.args.get("author_id"),
                            "payload_json": {
                                "bundle_id": r.args.get("bundle_id"),
                                "prefix": r.args.get("prefix"),
                            },
                        },
                    )
                )
            if path.endswith("/v1/tables/get"):
                return _dispatch_resp(
                    invoke_store_admin(
                        storage,
                        {
                            "op": "GET_TABLE",
                            "channel": r.args.get("channel") or "STABLE",
                            "author_id": r.args.get("author_id"),
                            "payload_json": {
                                "name": r.args.get("table") or r.args.get("name"),
                                "bundle_id": r.args.get("bundle_id"),
                                "compat": r.args.get("compat"),
                            },
                        },
                    )
                )
            if path.endswith("/v1/bundle"):
                return _dispatch_resp(
                    invoke_store_admin(
                        storage,
                        {
                            "op": "GET_BUNDLE",
                            "channel": r.args.get("channel") or "STABLE",
                            "payload_json": {"bundle_id": r.args.get("bundle_id")},
                        },
                    )
                )
            return _dispatch_resp(
                invoke_store_admin(
                    storage,
                    {
                        "op": "HISTORY",
                        "payload_json": {"limit": r.args.get("limit")},
                    },
                )
            )

        # 2. POST evaluation, validation & XML bridge routes
        if r.method == "POST" and path.endswith(
            (
                "/v1/evaluate",
                "/v1/pipeline",
                "/v1/evaluate-batch",
                "/v1/validate-explain",
                "/v1/xml-bridge",
            )
        ):
            if not _read_auth_ok(r, settings):
                return _unauthorized_read()
            body, err = _parse_post_body(r, MAX_STANDARD_BODY)
            if err is not None:
                return err
            assert body is not None
            if _touches_draft(body):
                werr = _write_auth_error(r, settings)
                if werr is not None:
                    return werr
            if path.endswith("/v1/evaluate"):
                return _dispatch_resp(invoke_evaluate(storage, body))
            if path.endswith("/v1/pipeline"):
                return _dispatch_resp(invoke_pipeline(storage, body))
            if path.endswith("/v1/evaluate-batch"):
                return _dispatch_resp(invoke_evaluate_batch(storage, body))
            if path.endswith("/v1/validate-explain"):
                return _dispatch_resp(invoke_validate_explain(storage, body))
            return _dispatch_resp(invoke_xml_bridge(storage, body))

        # 3. POST dedicated write, publish, canary & rollback routes (strictly require write_api_token)
        if r.method == "POST" and path.endswith(
            (
                "/v1/drafts/put",
                "/v1/drafts/delete",
                "/v1/drafts/discard",
                "/v1/publish",
                "/v1/canary",
                "/v1/rollback",
            )
        ):
            werr = _write_auth_error(r, settings)
            if werr is not None:
                return werr
            body, err = _parse_post_body(
                r,
                MAX_BULK_ADMIN_BODY,
                allow_empty=path.endswith("/v1/drafts/discard"),
            )
            if err is not None:
                return err
            assert body is not None
            maint_app = deployment.maintenance_app()
            if path.endswith("/v1/drafts/put"):
                return _dispatch_resp(
                    invoke_store_admin(
                        storage,
                        {
                            "op": "DRAFT_PUT",
                            "author_id": body.get("author_id"),
                            "payload_json": body,
                        },
                        app_id=maint_app,
                    )
                )
            if path.endswith("/v1/drafts/delete"):
                return _dispatch_resp(
                    invoke_store_admin(
                        storage,
                        {
                            "op": "DRAFT_DELETE",
                            "author_id": body.get("author_id"),
                            "payload_json": body,
                        },
                        app_id=maint_app,
                    )
                )
            if path.endswith("/v1/drafts/discard"):
                return _dispatch_resp(
                    invoke_store_admin(
                        storage,
                        {
                            "op": "DRAFT_DISCARD",
                            "author_id": body.get("author_id"),
                            "payload_json": body,
                        },
                        app_id=maint_app,
                    )
                )
            if path.endswith("/v1/publish"):
                return _dispatch_resp(
                    invoke_store_admin(
                        storage,
                        {
                            "op": "PUBLISH",
                            "author_id": body.get("author_id"),
                            "channel": body.get("channel") or "STABLE",
                            "expected_seq": body.get("expected_seq"),
                            "payload_json": body,
                        },
                        app_id=maint_app,
                    )
                )
            if path.endswith("/v1/canary"):
                return _dispatch_resp(
                    invoke_store_admin(
                        storage,
                        {
                            "op": "CANARY_SET",
                            "author_id": body.get("author_id"),
                            "payload_json": body,
                        },
                        app_id=maint_app,
                    )
                )
            return _dispatch_resp(
                invoke_store_admin(
                    storage,
                    {
                        "op": "ROLLBACK",
                        "author_id": body.get("author_id"),
                        "channel": body.get("channel") or "STABLE",
                        "expected_seq": body.get("expected_seq"),
                        "payload_json": body,
                    },
                    app_id=maint_app,
                )
            )

        # 4. POST /v1/admin (read-only ops on non-DRAFT channels use read auth; DRAFT/write/unknown ops strictly require write_api_token)
        if r.method == "POST" and path.endswith("/v1/admin"):
            body, err = _parse_post_body(r, MAX_BULK_ADMIN_BODY)
            if err is not None:
                return err
            assert body is not None
            op = str(body.get("op") or "STATUS").strip().upper()
            if (
                op in _READ_ONLY_ADMIN_OPS
                and op not in _ADMIN_WRITE_OPS
                and not _touches_draft(body, body.get("payload_json"))
            ):
                if not _read_auth_ok(r, settings):
                    return _unauthorized_read()
                return _dispatch_resp(invoke_store_admin(storage, body))
            werr = _write_auth_error(r, settings)
            if werr is not None:
                return werr
            return _dispatch_resp(
                invoke_store_admin(storage, body, app_id=deployment.maintenance_app())
            )

        return _json_response(
            {
                "status": "FAILED",
                "status_code": 404,
                "error": {
                    "code": "ROUTE_NOT_FOUND",
                    "message": f"Unsupported route: {r.method} {path}",
                },
            },
            404,
        )
