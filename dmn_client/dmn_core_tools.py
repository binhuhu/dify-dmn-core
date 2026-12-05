"""Unified dispatcher for the 6 S-Grade `dmn_core` 1.0.0 Dify tools — Pure Policy Engine, 100% Native DMN Structure.

All 6 tools operate natively on pure policy formats (`decision-table/v2`, `decision-table/v1`,
`decision-set/v1`, `route-table/v3`, `json-table-v1`). Pure data-relationship catalogs
(`scene-topic`, `capability-catalog`, `supplement`, `resource-targets`) are decoupled out of DMN 1.0.0.
"""

from __future__ import annotations

import json
import time
from typing import Any, Callable

from dmn_client import deployment, dmn_xml
from dmn_client.dmn_native_sgrade import (
    detect_format,
    evaluate_native_asset,
    validate_native_asset,
    validate_native_bundle,
)
from dmn_client.dmn_pipeline import run_pipeline
from dmn_client.route_table import StorageTables
from dmn_client.rule_store import DmnCoreError, KVBundleStore, _require, canonical_bytes

MAX_BATCH_ITEMS = 512

_ADMIN_WRITE_OPS = {
    "DRAFT_PUT",
    "DRAFT_DELETE",
    "DRAFT_DISCARD",
    "PUBLISH",
    "CANARY_SET",
    "ROLLBACK",
    "IMPORT_BUNDLE",
    "MIGRATE_LEGACY",
    "GC_APPLY",
}


def _parse_json_param(
    val: Any,
    name: str,
    *,
    allow_none: bool = True,
    expect: type | tuple[type, ...] | None = None,
) -> Any:
    if val is None or (isinstance(val, str) and val.strip() == ""):
        if allow_none:
            return None
        raise DmnCoreError("PARAM_REQUIRED", f"Parameter {name!r} is required.")
    if isinstance(val, str):
        try:
            parsed = json.loads(val)
        except ValueError as exc:
            raise DmnCoreError(
                "PARAM_JSON_INVALID", f"Parameter {name!r} is not valid JSON: {exc}"
            ) from exc
    else:
        parsed = val
    if expect is not None:
        _require(
            isinstance(parsed, expect),
            "PARAM_TYPE_INVALID",
            f"Parameter {name!r} has invalid type {type(parsed).__name__}.",
        )
    return parsed


def _parse_int(val: Any, name: str, *, default: int | None = None) -> int | None:
    if val is None or (isinstance(val, str) and val.strip() == ""):
        return default
    if isinstance(val, bool):
        raise DmnCoreError(
            "PARAM_TYPE_INVALID", f"Parameter {name!r} must be an integer, got bool."
        )
    try:
        return int(val)
    except (TypeError, ValueError) as exc:
        raise DmnCoreError(
            "PARAM_TYPE_INVALID", f"Parameter {name!r} must be an integer: {exc}"
        ) from exc


def _error_envelope(exc: DmnCoreError) -> dict[str, Any]:
    return {
        "status": "FAILED",
        "status_code": exc.status_code,
        "error": exc.to_dict(),
    }


def _default_legacy_loader(storage: Any) -> Callable[[str], dict[str, Any] | None]:
    """Optional fallback to legacy StorageTables when running alongside unmigrated storage keys."""
    tables = StorageTables(storage)

    def _load(tname: str) -> dict[str, Any] | None:
        try:
            return tables.load(tname)
        except Exception:
            return None

    return _load


def _make_store(
    storage: Any, legacy_loader: Callable[[str], dict[str, Any] | None] | None = None
) -> KVBundleStore:
    loader = legacy_loader if legacy_loader is not None else _default_legacy_loader(storage)
    return KVBundleStore(storage, legacy_loader=loader)


# ---------------------------------------------------------------------------
# 1. dmn_evaluate
# ---------------------------------------------------------------------------


def invoke_evaluate(
    storage: Any,
    params: dict[str, Any],
    *,
    legacy_loader: Callable[[str], dict[str, Any] | None] | None = None,
) -> dict[str, Any]:
    try:
        channel = str(params.get("channel") or "STABLE").strip().upper()
        target = str(params.get("target") or "").strip()
        fmt = str(params.get("format") or "AUTO").strip()
        bundle_id = str(params.get("bundle_id") or "").strip() or None
        draft_author = str(params.get("draft_author") or "").strip() or None
        split_key = str(params.get("split_key") or "").strip() or None
        scene_id = str(params.get("scene_id") or "").strip() or None
        missing_policy = str(params.get("missing_policy") or "UNKNOWN").strip().upper()
        trace_level = str(params.get("trace_level") or "COMPACT").strip().upper()
        inputs = (
            _parse_json_param(
                params.get("inputs_json"), "inputs_json", allow_none=True, expect=dict
            )
            or {}
        )

        if channel == "INLINE":
            doc = _parse_json_param(
                params.get("inline_model_json") or params.get("target"),
                "inline_model_json",
                allow_none=False,
                expect=dict,
            )
            tname = str(doc.get("table") or doc.get("name") or "inline")
            return evaluate_native_asset(
                doc,
                tname,
                inputs,
                fmt=fmt,
                missing_policy=missing_policy,
                trace_level=trace_level,
                source_meta=None,
            )

        _require(
            bool(target), "PARAM_REQUIRED", "target table name is required unless channel=INLINE."
        )
        store = _make_store(storage, legacy_loader)
        asset = store.load_asset(
            target,
            channel=channel,
            bundle_id=bundle_id,
            draft_author=draft_author,
            split_key=split_key,
            scene_id=scene_id,
        )
        return evaluate_native_asset(
            asset["doc"],
            asset["name"],
            inputs,
            fmt=fmt,
            missing_policy=missing_policy,
            trace_level=trace_level,
            source_meta=asset,
        )
    except DmnCoreError as exc:
        return _error_envelope(exc)


# ---------------------------------------------------------------------------
# 2. dmn_pipeline (Native v2 5-table & v1 chaining + NEED_MORE_INFO pause/resume)
# ---------------------------------------------------------------------------


def invoke_pipeline(
    storage: Any,
    params: dict[str, Any],
    *,
    legacy_loader: Callable[[str], dict[str, Any] | None] | None = None,
) -> dict[str, Any]:
    try:
        raw_steps = params.get("steps_json")
        if isinstance(raw_steps, str) and not raw_steps.strip().startswith("["):
            steps = [s.strip() for s in raw_steps.split(",") if s.strip()]
        else:
            steps = _parse_json_param(raw_steps, "steps_json", allow_none=False, expect=list)
        inputs = (
            _parse_json_param(
                params.get("inputs_json"), "inputs_json", allow_none=True, expect=dict
            )
            or {}
        )
        checkpoint = _parse_json_param(
            params.get("checkpoint_state_json"),
            "checkpoint_state_json",
            allow_none=True,
            expect=dict,
        )
        interactive_infos = _parse_json_param(
            params.get("interactive_infos_json"),
            "interactive_infos_json",
            allow_none=True,
            expect=list,
        )
        interactive_caps = _parse_json_param(
            params.get("interactive_capabilities_json"),
            "interactive_capabilities_json",
            allow_none=True,
            expect=list,
        )
        store = _make_store(storage, legacy_loader)
        return run_pipeline(
            store,
            [str(s) for s in steps],
            inputs,
            channel=str(params.get("channel") or "STABLE").strip().upper(),
            bundle_id=str(params.get("bundle_id") or "").strip() or None,
            draft_author=str(params.get("draft_author") or "").strip() or None,
            split_key=str(params.get("split_key") or "").strip() or None,
            scene_id=str(params.get("scene_id") or "").strip() or None,
            checkpoint_state=checkpoint,
            interactive_infos=interactive_infos,
            interactive_capabilities=interactive_caps,
            stop_on=str(params.get("stop_on") or "NEED_MORE_INFO").strip().upper(),
            missing_policy=str(params.get("missing_policy") or "UNKNOWN").strip().upper(),
            trace_level=str(params.get("trace_level") or "COMPACT").strip().upper(),
        )
    except DmnCoreError as exc:
        return _error_envelope(exc)


# ---------------------------------------------------------------------------
# 3. dmn_evaluate_batch
# ---------------------------------------------------------------------------


def invoke_evaluate_batch(
    storage: Any,
    params: dict[str, Any],
    *,
    legacy_loader: Callable[[str], dict[str, Any] | None] | None = None,
) -> dict[str, Any]:
    t0 = time.perf_counter()
    try:
        channel = str(params.get("channel") or "STABLE").strip().upper()
        target = str(params.get("target") or "").strip()
        fmt = str(params.get("format") or "AUTO").strip()
        _require(bool(target), "PARAM_REQUIRED", "target table name is required.")
        items = _parse_json_param(
            params.get("items_json"), "items_json", allow_none=False, expect=list
        )
        _require(
            1 <= len(items) <= MAX_BATCH_ITEMS,
            "BATCH_SIZE_INVALID",
            f"items_json must contain 1..{MAX_BATCH_ITEMS} items.",
        )
        missing_policy = str(params.get("missing_policy") or "UNKNOWN").strip().upper()
        trace_level = str(params.get("trace_level") or "COMPACT").strip().upper()
        bundle_id = str(params.get("bundle_id") or "").strip() or None
        draft_author = str(params.get("draft_author") or "").strip() or None

        store = _make_store(storage, legacy_loader)
        asset = store.load_asset(
            target, channel=channel, bundle_id=bundle_id, draft_author=draft_author
        )
        eff_fmt = detect_format(asset["doc"]) if fmt.upper() == "AUTO" else fmt

        results: list[dict[str, Any]] = []
        counts = {"total": len(items), "succeeded": 0, "no_match": 0, "blocked": 0, "failed": 0}
        for idx, item in enumerate(items):
            try:
                _require(
                    isinstance(item, dict),
                    "INVALID_INPUTS",
                    f"Batch item[{idx}] must be a JSON object.",
                )
                r = evaluate_native_asset(
                    asset["doc"],
                    asset["name"],
                    item,
                    fmt=eff_fmt,
                    missing_policy=missing_policy,
                    trace_level=trace_level,
                    source_meta=asset,
                )
                st = r["status"]
                if st == "SUCCEEDED":
                    counts["succeeded"] += 1
                elif st == "NO_MATCH":
                    counts["no_match"] += 1
                elif st == "BLOCKED":
                    counts["blocked"] += 1
                else:
                    counts["failed"] += 1
                results.append(r)
            except DmnCoreError as exc:
                counts["failed"] += 1
                results.append(_error_envelope(exc))

        counts["latency_ms"] = round((time.perf_counter() - t0) * 1000, 3)
        return {
            "status": "SUCCEEDED",
            "results": results,
            "summary": counts,
            "receipt": {
                "table": asset["name"],
                "format": eff_fmt,
                "channel": asset["channel"],
                "bundle_id": asset.get("bundle_id"),
                "obj_sha256": asset["sha256"],
            },
        }
    except DmnCoreError as exc:
        return _error_envelope(exc)


# ---------------------------------------------------------------------------
# 4. dmn_validate_explain (Native SAT + Sandbox Simulation + STABLE Flip Diff)
# ---------------------------------------------------------------------------


def invoke_validate_explain(
    storage: Any,
    params: dict[str, Any],
    *,
    legacy_loader: Callable[[str], dict[str, Any] | None] | None = None,
) -> dict[str, Any]:
    try:
        mode = str(params.get("mode") or "VALIDATE").strip().upper()
        _require(
            mode in ("VALIDATE", "SIMULATE", "DIFF_SIMULATE"),
            "INVALID_MODE",
            f"Unsupported mode {mode!r}.",
        )
        compare_channel = str(params.get("compare_channel") or "NONE").strip().upper()
        draft_author = str(params.get("draft_author") or "").strip() or None
        target = str(params.get("target") or "").strip() or None

        candidate_doc = _parse_json_param(
            params.get("candidate_json"), "candidate_json", allow_none=True, expect=dict
        )
        ref_snapshot = _parse_json_param(
            params.get("reference_snapshot_json"),
            "reference_snapshot_json",
            allow_none=True,
            expect=dict,
        )
        store = _make_store(storage, legacy_loader) if storage is not None else None

        if candidate_doc is None:
            _require(
                store is not None and bool(target),
                "PARAM_REQUIRED",
                "Provide candidate_json or target table name.",
            )
            ch = "DRAFT" if draft_author else "STABLE"
            candidate_doc = store.load_asset(target, channel=ch, draft_author=draft_author)["doc"]

        static_checks = validate_native_asset(
            candidate_doc, strict_sat=True, reference_snapshot=ref_snapshot
        )
        if mode == "VALIDATE":
            return {
                "status": "SUCCEEDED",
                "valid": static_checks["valid"],
                "static_checks": static_checks,
            }

        test_cases = _parse_json_param(
            params.get("test_cases_json"), "test_cases_json", allow_none=False, expect=list
        )
        _require(
            1 <= len(test_cases) <= MAX_BATCH_ITEMS,
            "BATCH_SIZE_INVALID",
            f"test_cases_json requires 1..{MAX_BATCH_ITEMS} cases.",
        )

        tname = target or str(candidate_doc.get("table") or candidate_doc.get("name") or "sandbox")
        baseline_doc = None
        if (mode == "DIFF_SIMULATE" or compare_channel == "STABLE") and store is not None and tname:
            try:
                baseline_doc = store.load_asset(tname, channel="STABLE")["doc"]
            except DmnCoreError:
                baseline_doc = None

        sim_results: list[dict[str, Any]] = []
        passed = 0
        flipped = 0
        for idx, tc in enumerate(test_cases):
            _require(
                isinstance(tc, dict), "INVALID_TEST_CASE", f"test_cases[{idx}] must be an object."
            )
            cid = str(tc.get("case_id") or f"case_{idx + 1}")
            case_inputs = tc.get("inputs") if isinstance(tc.get("inputs"), dict) else tc
            cand_res = evaluate_native_asset(
                candidate_doc, tname, case_inputs, trace_level="EXPLAIN"
            )

            case_ok = True
            if "expected_status" in tc and cand_res["status"] != tc["expected_status"]:
                case_ok = False
            if "expected_rule_id" in tc:
                sel = (cand_res.get("result") or {}).get("selected_rule_ids") or []
                if tc["expected_rule_id"] not in sel:
                    case_ok = False
            if case_ok:
                passed += 1

            entry: dict[str, Any] = {
                "case_id": cid,
                "passed": case_ok,
                "candidate": cand_res,
            }
            if baseline_doc is not None:
                base_res = evaluate_native_asset(
                    baseline_doc, tname, case_inputs, trace_level="COMPACT"
                )
                cand_dec = (cand_res.get("result") or {}).get("decision")
                base_dec = (base_res.get("result") or {}).get("decision")
                is_flip = (base_res["status"] != cand_res["status"]) or (
                    canonical_bytes(base_dec) != canonical_bytes(cand_dec)
                )
                if is_flip:
                    flipped += 1
                entry["baseline_status"] = base_res["status"]
                entry["baseline_decision"] = base_dec
                entry["flipped_vs_stable"] = is_flip
            sim_results.append(entry)

        return {
            "status": "SUCCEEDED",
            "valid": static_checks["valid"] and (passed == len(test_cases)),
            "static_checks": static_checks,
            "simulation_summary": {
                "total": len(test_cases),
                "passed": passed,
                "failed": len(test_cases) - passed,
                "flipped_vs_stable": flipped,
            },
            "simulation_results": sim_results,
        }
    except DmnCoreError as exc:
        return _error_envelope(exc)


# ---------------------------------------------------------------------------
# 5. dmn_xml_bridge (Direct bridge over native dmn_xml.convert + store table_name export)
# ---------------------------------------------------------------------------


def invoke_xml_bridge(
    storage: Any,
    params: dict[str, Any],
    *,
    legacy_loader: Callable[[str], dict[str, Any] | None] | None = None,
) -> dict[str, Any]:
    try:
        direction = str(params.get("direction") or "").strip().lower()
        _require(
            direction in ("import", "export"),
            "INVALID_DIRECTION",
            "direction must be import or export.",
        )
        req = dict(params, direction=direction)
        if direction == "export" and not req.get("model_json") and req.get("table_name"):
            _require(
                storage is not None,
                "STORE_UNAVAILABLE",
                "Storage required to export by table_name.",
                status_code=503,
            )
            store = _make_store(storage, legacy_loader)
            asset = store.load_asset(
                str(req["table_name"]).strip(),
                channel=str(params.get("channel") or "STABLE").strip().upper(),
                bundle_id=str(params.get("bundle_id") or "").strip() or None,
            )
            req["model_json"] = asset["doc"]
        res = dmn_xml.convert(req)
        return res
    except DmnCoreError as exc:
        return _error_envelope(exc)


# ---------------------------------------------------------------------------
# 6. dmn_store_admin (Controlled KVBundleStore Governance over Native Tables)
# ---------------------------------------------------------------------------


def invoke_store_admin(
    storage: Any,
    params: dict[str, Any],
    *,
    app_id: str | None = None,
    legacy_loader: Callable[[str], dict[str, Any] | None] | None = None,
) -> dict[str, Any]:
    try:
        op = str(params.get("op") or "STATUS").strip().upper()
        if op in _ADMIN_WRITE_OPS:
            maint = deployment.maintenance_app()
            if maint is not None:
                _require(
                    app_id == maint,
                    "ADMIN_APP_FORBIDDEN",
                    "Write governance ops are restricted to the configured maintenance_app_id.",
                    status_code=403,
                )

        store = _make_store(storage, legacy_loader)
        payload = (
            _parse_json_param(
                params.get("payload_json"), "payload_json", allow_none=True, expect=dict
            )
            or {}
        )
        author_id = str(params.get("author_id") or payload.get("author_id") or "operator").strip()
        channel = str(params.get("channel") or payload.get("channel") or "STABLE").strip().upper()

        if op == "STATUS":
            return {"status": "SUCCEEDED", "status_code": 200, "result": store.status()}
        if op == "HISTORY":
            limit = _parse_int(payload.get("limit"), "limit", default=50)
            return {
                "status": "SUCCEEDED",
                "status_code": 200,
                "result": {"history": store.history(limit if limit is not None else 50)},
            }
        if op == "GET_BUNDLE":
            bid = str(payload.get("bundle_id") or "").strip()
            if not bid:
                ptr = store.get_pointer(channel, fresh=True)
                _require(
                    ptr is not None,
                    "BUNDLE_NOT_FOUND",
                    f"Channel {channel} has no published bundle.",
                    status_code=404,
                )
                bid = ptr["bundle_id"]
            manifest = store.get_bundle(bid)
            _require(
                manifest is not None,
                "BUNDLE_NOT_FOUND",
                f"Bundle {bid} not found.",
                status_code=404,
            )
            return {"status": "SUCCEEDED", "status_code": 200, "result": manifest}
        if op == "LIST_TABLES":
            return {
                "status": "SUCCEEDED",
                "status_code": 200,
                "result": store.list_tables(
                    channel=channel,
                    bundle_id=str(payload.get("bundle_id") or "").strip() or None,
                    draft_author=author_id if channel == "DRAFT" else None,
                    prefix=str(payload.get("prefix") or "").strip(),
                ),
            }
        if op == "GET_TABLE":
            name = str(payload.get("name") or payload.get("table") or "").strip()
            _require(bool(name), "PARAM_REQUIRED", "payload_json.name is required for GET_TABLE.")
            asset = store.load_asset(
                name,
                channel=channel,
                bundle_id=str(payload.get("bundle_id") or "").strip() or None,
                draft_author=author_id if channel == "DRAFT" else None,
                fresh=True,
            )
            compat = str(payload.get("compat") or "").strip().lower()
            out: dict[str, Any] = {"status": "SUCCEEDED", "status_code": 200, "result": asset}
            if compat in ("dmn_json", "1", "true", "yes"):
                out.update(
                    {
                        "found": True,
                        "table": asset["name"],
                        "version": int(asset.get("version_seq") or 1),
                        "sha256": asset["sha256"],
                        "content_sha256": f"sha256:{asset['sha256']}",
                        "bundle_id": asset.get("bundle_id"),
                        "doc": asset["doc"],
                    }
                )
            return out
        if op == "DRAFT_GET":
            return {
                "status": "SUCCEEDED",
                "status_code": 200,
                "result": {"draft": store.draft_get(author_id)},
            }
        if op == "DRAFT_PUT":
            if isinstance(payload.get("tables"), list):
                res = store.draft_put_many(author_id, payload["tables"])
                return {"status": "SUCCEEDED", "status_code": 200, "result": res}
            name = str(payload.get("name") or payload.get("table") or "").strip()
            doc = payload.get("doc")
            kind = str(payload.get("kind") or "DECISION").strip().upper()
            _require(
                bool(name) and isinstance(doc, dict),
                "PARAM_REQUIRED",
                "DRAFT_PUT requires payload_json.{name, doc} or payload_json.tables[].",
            )
            res = store.draft_put(author_id, name, doc, kind=kind)
            return {"status": "SUCCEEDED", "status_code": 200, "result": res}
        if op == "DRAFT_DELETE":
            if isinstance(payload.get("tables"), list):
                return {
                    "status": "SUCCEEDED",
                    "status_code": 200,
                    "result": store.draft_delete_many(author_id, payload["tables"]),
                }
            name = str(payload.get("name") or payload.get("table") or "").strip()
            _require(
                bool(name),
                "PARAM_REQUIRED",
                "DRAFT_DELETE requires payload_json.name or payload_json.tables[].",
            )
            return {
                "status": "SUCCEEDED",
                "status_code": 200,
                "result": store.draft_delete(author_id, name),
            }
        if op == "DRAFT_DISCARD":
            return {
                "status": "SUCCEEDED",
                "status_code": 200,
                "result": store.draft_discard(author_id),
            }
        if op == "DIFF":
            if payload.get("from_bundle_id") or payload.get("to_bundle_id"):
                diff = store.diff_bundles(
                    payload.get("from_bundle_id"), payload.get("to_bundle_id")
                )
            else:
                diff = store.diff_draft(author_id)
            return {"status": "SUCCEEDED", "status_code": 200, "result": diff}
        if op == "PUBLISH":
            expected_seq = params.get("expected_seq")
            if expected_seq is None or expected_seq == "":
                expected_seq = payload.get("expected_seq")
            exp_int = _parse_int(expected_seq, "expected_seq", default=None)
            skip_sat = bool(payload.get("skip_validation", False))
            ref_snapshot = (
                payload.get("reference_snapshot")
                if isinstance(payload.get("reference_snapshot"), dict)
                else None
            )
            res = store.publish(
                author_id,
                channel=channel,
                summary=str(payload.get("summary") or ""),
                expected_seq=exp_int,
                auto_rebase=bool(payload.get("auto_rebase", True)),
                validator=None
                if skip_sat
                else (lambda e, d: validate_native_bundle(e, d, reference_snapshot=ref_snapshot)),
            )
            return {"status": "SUCCEEDED", "status_code": 200, "result": res}
        if op == "MIGRATE_LEGACY":
            # Bulk snapshot existing legacy KV tables into an atomic KVBundleStore release!
            names = payload.get("tables")
            _require(
                isinstance(names, list) and len(names) >= 1,
                "PARAM_REQUIRED",
                "MIGRATE_LEGACY requires payload_json.tables list.",
            )
            loader = legacy_loader if legacy_loader is not None else _default_legacy_loader(storage)
            migrated, missing = [], []
            for tname in names:
                doc = loader(str(tname))
                if doc is None:
                    missing.append(str(tname))
                    continue
                store.draft_put(author_id, str(tname), doc, kind="DECISION")
                migrated.append(str(tname))
            pub = None
            if migrated and bool(payload.get("publish", True)):
                pub = store.publish(
                    author_id,
                    channel=channel,
                    summary=str(
                        payload.get("summary") or f"Migrated {len(migrated)} legacy tables"
                    ),
                    validator=None
                    if bool(payload.get("skip_validation", False))
                    else validate_native_bundle,
                )
            return {
                "status": "SUCCEEDED",
                "status_code": 200,
                "result": {"migrated": migrated, "missing": missing, "publish": pub},
            }
        if op == "CANARY_SET":
            share_pct = _parse_int(payload.get("share_pct"), "share_pct", default=0)
            res = store.set_canary(
                payload.get("bundle_id"),
                share_pct=share_pct if share_pct is not None else 0,
                split_field=str(payload.get("split_field") or "session_id"),
                scene_whitelist=payload.get("scene_whitelist"),
                actor=author_id,
            )
            return {"status": "SUCCEEDED", "status_code": 200, "result": res}
        if op == "ROLLBACK":
            target_bid = str(payload.get("target_bundle_id") or "").strip()
            _require(
                bool(target_bid),
                "PARAM_REQUIRED",
                "ROLLBACK requires payload_json.target_bundle_id.",
            )
            expected_seq = params.get("expected_seq")
            if expected_seq is None or expected_seq == "":
                expected_seq = payload.get("expected_seq")
            exp_int = _parse_int(expected_seq, "expected_seq", default=None)
            rb_share = _parse_int(payload.get("share_pct"), "share_pct", default=None)
            res = store.rollback(
                target_bid,
                channel=channel,
                actor=author_id,
                reason=str(payload.get("reason") or ""),
                expected_seq=exp_int,
                share_pct=rb_share,
            )
            return {"status": "SUCCEEDED", "status_code": 200, "result": res}
        if op == "EXPORT_BUNDLE":
            res = store.export_bundle(channel=channel, bundle_id=payload.get("bundle_id"))
            return {"status": "SUCCEEDED", "status_code": 200, "result": res}
        if op == "IMPORT_BUNDLE":
            export_doc = (
                payload.get("export") if isinstance(payload.get("export"), dict) else payload
            )
            imp_share = _parse_int(payload.get("share_pct"), "share_pct", default=None)
            res = store.import_bundle(
                export_doc,
                channel=channel,
                actor=author_id,
                summary=str(payload.get("summary") or ""),
                share_pct=imp_share,
            )
            return {"status": "SUCCEEDED", "status_code": 200, "result": res}
        if op == "GC_PLAN":
            keep = _parse_int(payload.get("keep_bundles"), "keep_bundles", default=30)
            res = store.gc_plan(
                keep_bundles=keep if keep is not None else 30,
                active_authors=payload.get("active_authors"),
            )
            return {"status": "SUCCEEDED", "status_code": 200, "result": res}
        if op == "GC_APPLY":
            plan_sha = str(payload.get("plan_sha256") or "").strip()
            _require(
                bool(plan_sha), "PARAM_REQUIRED", "GC_APPLY requires payload_json.plan_sha256."
            )
            keep = _parse_int(payload.get("keep_bundles"), "keep_bundles", default=30)
            res = store.gc_apply(
                keep_bundles=keep if keep is not None else 30,
                plan_sha256=plan_sha,
                active_authors=payload.get("active_authors"),
            )
            return {"status": "SUCCEEDED", "status_code": 200, "result": res}

        raise DmnCoreError("INVALID_ADMIN_OP", f"Unsupported dmn_store_admin op: {op!r}.")
    except DmnCoreError as exc:
        return _error_envelope(exc)
