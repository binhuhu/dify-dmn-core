"""Native-Structure S-Grade Policy Engine Layer for DMN Core 1.0.0.

Strictly pure policy engine — 100% preserves your native DMN decision structures untouched:
  - dmn-json.decision-table/v2 (5-table solution pipeline: search.info / info.fact / fact.feature / feature.reality / reality.strategy)
  - dmn-json.decision-table/v1 & dmn-json.decision-set/v1
  - dispatch-route/v3 & dispatch-route/v2 (route tables)
  - json-table-v1 (lightweight JSON decision tables)

Pure data-relationship / master-data catalogs (scene-topic/v1, capability-catalog/v1,
supplement-requirements/v1|v2, resource-targets/v1) are PHYSICALLY DECOUPLED from DMN 1.0.0:
they belong in an independent Catalog plugin / external data source, and may optionally be passed
as read-only `reference_snapshot` during VALIDATE / PUBLISH for weak cross-reference verification.
"""

from __future__ import annotations

import re
import time
from copy import deepcopy
from decimal import Decimal
from typing import Any

from dmn_client import decision_executor, decision_v2, json_table, route_table, stored_tables
from dmn_client.rule_store import DmnCoreError, _require, canonical_bytes

PURE_POLICY_FORMATS: dict[str, str] = {
    stored_tables.SCHEMA_DECISION_V2: stored_tables.FORMAT_DECISION_V2,
    stored_tables.SCHEMA_DECISION: stored_tables.FORMAT_DECISION,
    stored_tables.SCHEMA_DECISION_SET: stored_tables.FORMAT_DECISION_SET,
    route_table.SCHEMA_V3: "route-table/v3",
    route_table.SCHEMA_V2: "route-table/v2",
}

DECOUPLED_CATALOG_SCHEMAS: dict[str, str] = {
    stored_tables.SCHEMA_SCENE_TOPIC: stored_tables.FORMAT_SCENE_TOPIC,
    stored_tables.SCHEMA_CAPABILITY: stored_tables.FORMAT_CAPABILITY,
    stored_tables.SCHEMA_SUPPLEMENT: stored_tables.FORMAT_SUPPLEMENT,
    stored_tables.SCHEMA_SUPPLEMENT_V2: stored_tables.FORMAT_SUPPLEMENT_V2,
    stored_tables.SCHEMA_RESOURCE: stored_tables.FORMAT_RESOURCE,
}

DECOUPLED_CATALOG_FORMATS: set[str] = set(DECOUPLED_CATALOG_SCHEMAS.values())

_LEGACY_PLACEHOLDER_RE = re.compile(r"【变量：[^】]+】|fitan_manager_[A-Za-z0-9_]+")
MAX_SAT_RULES = 512


def detect_format(doc: dict[str, Any]) -> str:
    """Infer pure policy DMN format directly from document schema; reject decoupled master-data catalogs."""
    _require(isinstance(doc, dict), "INVALID_MODEL", "Stored document must be a JSON object.")
    schema = doc.get("schema")
    if isinstance(schema, str) and schema in DECOUPLED_CATALOG_SCHEMAS:
        fmt_name = DECOUPLED_CATALOG_SCHEMAS[schema]
        raise DmnCoreError(
            "PURE_DATA_CATALOG_DECOUPLED",
            f"Format {fmt_name!r} ({schema}) is a pure data-relationship catalog decoupled from DMN 1.0.0 Policy Core. "
            "Store master data in an independent Catalog plugin / config source; pass read-only reference_snapshot for cross-check.",
            detail={"schema": schema, "catalog_format": fmt_name},
        )
    if isinstance(schema, str) and schema in PURE_POLICY_FORMATS:
        return PURE_POLICY_FORMATS[schema]
    if doc.get("format") == json_table.PROFILE or doc.get("profile") == json_table.PROFILE:
        return json_table.PROFILE
    if isinstance(doc.get("rules"), list) and "hit_policy" in doc and "schema" not in doc:
        return json_table.PROFILE
    raise DmnCoreError(
        "UNSUPPORTED_MODEL_SCHEMA",
        f"Cannot infer pure policy DMN format from schema={schema!r}.",
    )


def _check_requested_format(fmt: str | None) -> None:
    if not fmt or str(fmt).strip().upper() == "AUTO":
        return
    clean = str(fmt).strip()
    if clean in DECOUPLED_CATALOG_FORMATS:
        raise DmnCoreError(
            "PURE_DATA_CATALOG_DECOUPLED",
            f"Format {clean!r} is a pure data-relationship catalog decoupled from DMN 1.0.0 Policy Core.",
            detail={"catalog_format": clean},
        )


def _is_quality_record(v: Any) -> bool:
    return isinstance(v, dict) and "quality" in v and v["quality"] in stored_tables.QUALITIES


def _wrap_record(v: Any) -> dict[str, Any]:
    if _is_quality_record(v):
        return deepcopy(v)
    return {"quality": "KNOWN", "value": deepcopy(v), "source_refs": ["flat_input"]}


def coerce_native_inputs(
    doc: dict[str, Any],
    fmt: str,
    raw_inputs: dict[str, Any] | None,
    *,
    missing_policy: str = "UNKNOWN",
) -> dict[str, Any]:
    """Accept BOTH flat JSON and native envelopes; normalize cleanly to what native evaluators expect."""
    if not raw_inputs:
        raw_inputs = {}
    _require(isinstance(raw_inputs, dict), "INVALID_INPUTS", "inputs_json must be a JSON object.")

    if fmt in (json_table.PROFILE, "route-table/v3", "route-table/v2"):
        return deepcopy(raw_inputs)

    mp = "BLOCK" if str(missing_policy or "").upper() == "BLOCK" else "UNKNOWN"

    # Native decision-table/v2: positional groups (request / calc / info) + upstream envelopes (fact / feature / reality)
    if fmt == stored_tables.FORMAT_DECISION_V2:
        has_envelope = "parameters" in raw_inputs and isinstance(raw_inputs["parameters"], dict)
        params_in = deepcopy(raw_inputs["parameters"]) if has_envelope else deepcopy(raw_inputs)
        dec_params = (doc.get("decision") or {}).get("parameters") or {}
        norm_params: dict[str, Any] = {}
        for group_name, val in params_in.items():
            if group_name in ("missing", "undeclared"):
                continue
            if group_name in decision_v2.GROUPS and isinstance(val, dict):
                wrapped_group = {}
                for item_id, item_val in val.items():
                    wrapped_group[item_id] = _wrap_record(item_val)
                norm_params[group_name] = wrapped_group
            else:
                norm_params[group_name] = val
        if not has_envelope and dec_params:
            norm_params = {k: v for k, v in norm_params.items() if k in dec_params}
        return {
            "parameters": norm_params,
            "missing": raw_inputs.get("missing", mp) if has_envelope else mp,
            "undeclared": raw_inputs.get("undeclared", "IGNORE"),
        }

    # Native decision-table/v1 & decision-set/v1
    if fmt in (stored_tables.FORMAT_DECISION, stored_tables.FORMAT_DECISION_SET):
        has_envelope = "parameters" in raw_inputs and isinstance(raw_inputs["parameters"], dict)
        params_in = deepcopy(raw_inputs["parameters"]) if has_envelope else deepcopy(raw_inputs)
        model_params = (doc.get("model") or {}).get("parameters") or {}
        norm_params = {}
        for k, v in params_in.items():
            if k in ("missing", "undeclared", "models"):
                continue
            if isinstance(v, dict) and "from_table" in v:
                norm_params[k] = v
            elif isinstance(v, dict) and v.get("schema_version") == stored_tables.RESULT_SCHEMA:
                norm_params[k] = {"from_table": v}
            else:
                norm_params[k] = _wrap_record(v)
        if not has_envelope and fmt == stored_tables.FORMAT_DECISION and model_params:
            norm_params = {k: v for k, v in norm_params.items() if k in model_params}
        out: dict[str, Any] = {
            "parameters": norm_params,
            "missing": raw_inputs.get("missing", mp) if has_envelope else mp,
            "undeclared": raw_inputs.get("undeclared", "IGNORE"),
        }
        if has_envelope and "models" in raw_inputs:
            out["models"] = raw_inputs["models"]
        return out

    return deepcopy(raw_inputs)


# ---------------------------------------------------------------------------
# Per-Predicate EXPLAIN Trace Directly on Native v1 & v2 Structures
# ---------------------------------------------------------------------------


def _eval_v1_predicate(pred: dict[str, Any], params: dict[str, Any]) -> dict[str, Any]:
    path = pred.get("path") or []
    op = pred.get("op")
    expected = pred.get("value")
    pname = path[1] if isinstance(path, list) and len(path) >= 2 else ".".join(map(str, path))
    part = path[2] if isinstance(path, list) and len(path) >= 3 else "value"
    rec = params.get(pname)
    quality = rec.get("quality") if isinstance(rec, dict) else "MISSING"
    if isinstance(rec, dict) and quality == "KNOWN":
        if part == "result" and len(path) >= 4 and isinstance(rec.get("result"), dict):
            actual = rec["result"].get(path[3])
        elif part == "state":
            actual = rec.get("state")
        elif part == "quality":
            actual = quality
        else:
            actual = rec.get("value")
    elif part == "quality" and isinstance(rec, dict):
        actual = quality
    else:
        actual = None

    # Exact parity with stored_tables._combination_state
    if part in ("value", "state", "result") and (rec is None or quality != "KNOWN"):
        st = "UNKNOWN"
    elif rec is None:
        st = "UNKNOWN"
    elif part == "result" and (
        not isinstance(rec.get("result"), dict) or len(path) < 4 or path[3] not in rec["result"]
    ):
        st = "UNKNOWN"
    else:
        try:
            st = stored_tables.scene_state(pred, params)
        except Exception:
            st = "UNKNOWN"

    return {
        "input": pname if part == "value" else f"{pname}.{part}",
        "path": path,
        "op": op,
        "expected": expected,
        "actual": actual,
        "actual_quality": quality,
        "state": st,
    }


def _eval_v2_predicate(
    pred: dict[str, Any],
    reads_ctx: dict[str, dict[str, Any]],
    whole: dict[str, dict[str, Any]],
) -> dict[str, Any]:
    path = pred.get("path") or []
    op = pred.get("op")
    expected = pred.get("value")
    if len(path) == 3 and path[0] == decision_v2.CONTEXT:
        ctx_name, part = path[1], path[2]
        rec = (reads_ctx.get(decision_v2.CONTEXT) or {}).get(ctx_name)
        inp_label = f"context.{ctx_name}.{part}"
        actual = rec.get(part) if isinstance(rec, dict) else None
    elif len(path) == 5 and path[2] == decision_v2.KEY:
        group, ident, part = path[1], path[3], path[4]
        rec = (reads_ctx.get(group) or {}).get(ident)
        inp_label = f"{group}.{ident}.{part}"
        actual = rec.get(part) if isinstance(rec, dict) else None
    elif len(path) >= 3 and path[0] == "parameters":
        group, part = path[1], path[2]
        rec = whole.get(group)
        if part == "result" and len(path) >= 4:
            inp_label = f"{group}.result.{path[3]}"
            res = rec.get("result") if isinstance(rec, dict) else None
            actual = res.get(path[3]) if isinstance(res, dict) else None
        else:
            inp_label = f"{group}.{part}"
            actual = rec.get(part) if isinstance(rec, dict) else None
    else:
        rec = None
        actual = None
        inp_label = ".".join(map(str, path))

    quality = rec.get("quality") if isinstance(rec, dict) else "MISSING"
    try:
        st = decision_v2._cond_state(pred, reads_ctx, whole)
    except Exception:
        st = "UNKNOWN"
    return {
        "input": inp_label,
        "path": path,
        "op": op,
        "expected": expected,
        "actual": actual,
        "actual_quality": quality,
        "state": st,
    }


def build_native_explain(
    doc: dict[str, Any],
    fmt: str,
    coerced_inputs: dict[str, Any],
) -> dict[str, Any]:
    """Compute per-predicate EXPLAIN breakdown + counterfactual hints directly on native v1 / v2 / json-table."""
    rules_explain: list[dict[str, Any]] = []
    missing_inputs: set[str] = set()
    counterfactuals: list[dict[str, Any]] = []

    if fmt == json_table.PROFILE and isinstance(doc.get("rules"), list):
        for rule in doc["rules"]:
            rid = rule.get("id")
            preds = []
            for c in rule.get("when") or []:
                ck = json_table.condition(c, coerced_inputs)
                preds.append(
                    {
                        "input": ".".join(map(str, c.get("path") or [])),
                        "path": c.get("path"),
                        "op": c.get("op"),
                        "expected": c.get("value"),
                        "actual_quality": ck["input_state"],
                        "state": ck["state"],
                    }
                )
            failed = [p for p in preds if p["state"] == "FALSE"]
            unknowns = [p for p in preds if p["state"] == "UNKNOWN"]
            for u in unknowns:
                missing_inputs.add(u["input"])
            st = "FALSE" if failed else ("UNKNOWN" if unknowns else "TRUE")
            if st == "UNKNOWN" and unknowns:
                miss = sorted({u["input"] for u in unknowns})
                counterfactuals.append(
                    {
                        "rule_id": rid,
                        "row": 1,
                        "missing_inputs": miss,
                        "hint": f"补齐 {', '.join(miss)} 即可判定规则 {rid}",
                    }
                )
            rules_explain.append(
                {
                    "rule_id": rid,
                    "match": st,
                    "rows": [
                        {
                            "row": 1,
                            "state": st,
                            "failed_predicates": failed,
                            "unknown_predicates": unknowns,
                        }
                    ],
                }
            )

    elif fmt == stored_tables.FORMAT_DECISION and isinstance(doc.get("model"), dict):
        model = doc["model"]
        given = coerced_inputs.get("parameters") or {}
        try:
            params, _ = stored_tables._records(
                model,
                given,
                coerced_inputs.get("missing", "UNKNOWN"),
                "IGNORE",
                {},
                stored_tables.model_sources(model),
            )
        except Exception:
            params = given
        for rule in model.get("rules") or []:
            rid = rule.get("rule_id")
            combos = stored_tables.rule_combinations(rule)
            combo_explains = []
            best_state = "FALSE"
            for cidx, combo in enumerate(combos, 1):
                preds = [_eval_v1_predicate(c, params) for c in combo]
                failed = [p for p in preds if p["state"] == "FALSE"]
                unknowns = [p for p in preds if p["state"] == "UNKNOWN"]
                for u in unknowns:
                    missing_inputs.add(u["input"])
                c_state = "FALSE" if failed else ("UNKNOWN" if unknowns else "TRUE")
                if c_state == "TRUE":
                    best_state = "TRUE"
                elif c_state == "UNKNOWN" and best_state != "TRUE":
                    best_state = "UNKNOWN"
                combo_explains.append(
                    {
                        "row": cidx,
                        "state": c_state,
                        "failed_predicates": failed,
                        "unknown_predicates": unknowns,
                    }
                )
                if c_state == "UNKNOWN" and not failed and unknowns:
                    miss = sorted({u["input"] for u in unknowns})
                    counterfactuals.append(
                        {
                            "rule_id": rid,
                            "row": cidx,
                            "missing_inputs": miss,
                            "hint": f"补齐 {', '.join(miss)} 即可判定规则 {rid}",
                        }
                    )
            rules_explain.append({"rule_id": rid, "match": best_state, "rows": combo_explains})

    elif fmt == stored_tables.FORMAT_DECISION_V2 and isinstance(doc.get("decision"), dict):
        d = doc["decision"]
        role = decision_v2.role_of(doc.get("table", ""))
        given = coerced_inputs.get("parameters") or {}
        refs, whole_refs = decision_v2.referenced(d, role)
        keyed: dict[str, dict[str, Any]] = {}
        whole: dict[str, dict[str, Any]] = {}
        for p in decision_v2.INPUTS.get(role, ()):
            if p not in refs and p not in whole_refs:
                continue
            raw = given.get(p, decision_v2.MISSING)
            try:
                if p in decision_v2.GROUPS:
                    keyed[p] = decision_v2._group(raw, sorted(refs[p]), p)
                elif p in decision_v2.BY_ID_TABLES:
                    keyed[p], _ = decision_v2._by_id(
                        raw, d["parameters"][p]["from_table"], sorted(refs[p]), p
                    )
                else:
                    whole[p], _ = decision_v2._whole(raw, d["parameters"][p]["from_table"], p)
            except Exception:
                if p in decision_v2.GROUPS or p in decision_v2.BY_ID_TABLES:
                    keyed[p] = {
                        i: {"quality": "UNKNOWN", "value": None, "state": None}
                        for i in refs.get(p, ())
                    }
                else:
                    whole[p] = {"quality": "UNKNOWN", "state": None, "value": None}

        reads_ctx = dict(keyed)
        try:
            plan = decision_v2._plan(d, role, None)
            if plan:
                _, ctx_recs = decision_v2._context_values(plan, keyed)
                if ctx_recs:
                    reads_ctx[decision_v2.CONTEXT] = ctx_recs
        except Exception:
            pass

        for rule in d.get("rules") or []:
            rid = rule.get("rule_id")
            row_explains = []
            best_state = "FALSE"
            for ridx, row in enumerate(rule.get("rows") or [], 1):
                preds = [_eval_v2_predicate(c, reads_ctx, whole) for c in row]
                failed = [p for p in preds if p["state"] == "FALSE"]
                unknowns = [p for p in preds if p["state"] == "UNKNOWN"]
                for u in unknowns:
                    missing_inputs.add(u["input"])
                r_state = "FALSE" if failed else ("UNKNOWN" if unknowns else "TRUE")
                if r_state == "TRUE":
                    best_state = "TRUE"
                elif r_state == "UNKNOWN" and best_state != "TRUE":
                    best_state = "UNKNOWN"
                row_explains.append(
                    {
                        "row": ridx,
                        "state": r_state,
                        "failed_predicates": failed,
                        "unknown_predicates": unknowns,
                    }
                )
                if r_state == "UNKNOWN" and not failed and unknowns:
                    miss = sorted({u["input"] for u in unknowns})
                    counterfactuals.append(
                        {
                            "rule_id": rid,
                            "row": ridx,
                            "missing_inputs": miss,
                            "hint": f"补齐 {', '.join(miss)} 即可判定规则 {rid}",
                        }
                    )
            rules_explain.append({"rule_id": rid, "match": best_state, "rows": row_explains})

    return {
        "rules": rules_explain,
        "missing_inputs": sorted(missing_inputs),
        "counterfactuals": counterfactuals[:15],
    }


# ---------------------------------------------------------------------------
# Save-Time SAT Static Verifier & Optional External Reference Snapshot Check
# ---------------------------------------------------------------------------


def _is_num(v: Any) -> bool:
    return isinstance(v, (int, float, Decimal)) and not isinstance(v, bool)


def _to_dec(v: Any) -> Decimal:
    return v if isinstance(v, Decimal) else Decimal(str(v))


def _combo_may_overlap(c1: list[dict[str, Any]], c2: list[dict[str, Any]]) -> bool:
    """Bounded SAT check for two native conjunctions (list of {path, op, value})."""
    by_path: dict[str, list[dict[str, Any]]] = {}
    for p in c1 + c2:
        key = ".".join(map(str, p.get("path") or []))
        by_path.setdefault(key, []).append(p)
    for preds in by_path.values():
        allowed_str: set[str] | None = None
        forbidden_str: set[str] = set()
        want_null: bool | None = None
        lo: Decimal | None = None
        lo_inc = True
        hi: Decimal | None = None
        hi_inc = True
        allowed_num: set[Decimal] | None = None
        forbidden_num: set[Decimal] = set()
        for p in preds:
            op, v = p.get("op"), p.get("value")
            if op == "is_null":
                wn = bool(v)
                if want_null is not None and want_null != wn:
                    return False
                want_null = wn
            elif op == "eq":
                if _is_num(v):
                    d = _to_dec(v)
                    allowed_num = {d} if allowed_num is None else (allowed_num & {d})
                else:
                    s = canonical_bytes(v).decode("utf-8")
                    allowed_str = {s} if allowed_str is None else (allowed_str & {s})
            elif op == "ne":
                if _is_num(v):
                    forbidden_num.add(_to_dec(v))
                else:
                    forbidden_str.add(canonical_bytes(v).decode("utf-8"))
            elif op == "in" and isinstance(v, list):
                if v and all(_is_num(x) for x in v):
                    ns = {_to_dec(x) for x in v}
                    allowed_num = ns if allowed_num is None else (allowed_num & ns)
                else:
                    ss = {canonical_bytes(x).decode("utf-8") for x in v}
                    allowed_str = ss if allowed_str is None else (allowed_str & ss)
            elif op == "gt" and _is_num(v):
                d = _to_dec(v)
                if lo is None or d > lo or (d == lo and lo_inc):
                    lo, lo_inc = d, False
            elif op == "gte" and _is_num(v):
                d = _to_dec(v)
                if lo is None or d > lo:
                    lo, lo_inc = d, True
            elif op == "lt" and _is_num(v):
                d = _to_dec(v)
                if hi is None or d < hi or (d == hi and hi_inc):
                    hi, hi_inc = d, False
            elif op == "lte" and _is_num(v):
                d = _to_dec(v)
                if hi is None or d < hi:
                    hi, hi_inc = d, True

        if allowed_str is not None and len(allowed_str - forbidden_str) == 0:
            return False
        if want_null is True and allowed_str is not None and any(x != "null" for x in allowed_str):
            return False
        if allowed_num is not None:
            rem = {
                x
                for x in allowed_num
                if x not in forbidden_num
                and (lo is None or (x >= lo if lo_inc else x > lo))
                and (hi is None or (x <= hi if hi_inc else x < hi))
            }
            if not rem:
                return False
        if lo is not None and hi is not None:
            if lo > hi or (lo == hi and (not lo_inc or not hi_inc or lo in forbidden_num)):
                return False
    return True


def _pred_implies_native(strong: dict[str, Any], weak: dict[str, Any]) -> bool:
    if strong.get("path") != weak.get("path"):
        return False
    if canonical_bytes(strong) == canonical_bytes(weak):
        return True
    os_, vs = strong.get("op"), strong.get("value")
    ow, vw = weak.get("op"), weak.get("value")
    if os_ == "eq" and ow == "in" and isinstance(vw, list):
        return any(canonical_bytes(vs) == canonical_bytes(x) for x in vw)
    if os_ == "in" and ow == "in" and isinstance(vs, list) and isinstance(vw, list):
        wset = {canonical_bytes(x) for x in vw}
        return all(canonical_bytes(x) in wset for x in vs)
    if _is_num(vs) and _is_num(vw):
        ds, dw = _to_dec(vs), _to_dec(vw)
        if os_ == "eq" and ow == "gte":
            return ds >= dw
        if os_ == "eq" and ow == "gt":
            return ds > dw
        if os_ == "eq" and ow == "lte":
            return ds <= dw
        if os_ == "eq" and ow == "lt":
            return ds < dw
        if os_ == "gte" and ow == "gte":
            return ds >= dw
        if os_ == "gt" and ow in ("gt", "gte"):
            return ds >= dw
        if os_ == "lte" and ow == "lte":
            return ds <= dw
        if os_ == "lt" and ow in ("lt", "lte"):
            return ds <= dw
    return False


def _combo_subsumes(earlier: list[dict[str, Any]], later: list[dict[str, Any]]) -> bool:
    if not earlier:
        return True
    return all(any(_pred_implies_native(lp, ep) for lp in later) for ep in earlier)


def _walk_strings(obj: Any) -> list[str]:
    out: list[str] = []
    if isinstance(obj, str):
        out.append(obj)
    elif isinstance(obj, list):
        for x in obj:
            out.extend(_walk_strings(x))
    elif isinstance(obj, dict):
        for k, v in obj.items():
            if k not in ("expr", "why"):
                out.extend(_walk_strings(v))
    return out


def _check_reference_snapshot(
    doc: dict[str, Any],
    fmt: str,
    reference_snapshot: dict[str, Any] | None,
    errors: list[dict[str, Any]],
) -> None:
    """Weak cross-reference check against external read-only master data (no catalog storage inside DMN Core)."""
    if not isinstance(reference_snapshot, dict):
        return
    caps = reference_snapshot.get("capabilities")
    if (
        fmt == stored_tables.FORMAT_DECISION_V2
        and decision_v2.role_of(str(doc.get("table") or "")) == decision_v2.SEARCH_INFO
        and isinstance(caps, dict)
    ):
        templates = (doc.get("decision") or {}).get("result_templates") or {}
        for tid, tpl in templates.items():
            lit = (((tpl.get("data") or {}).get("result") or {}).get("literal")) or {}
            cap_id = lit.get("capability_id")
            if not cap_id:
                continue
            if cap_id not in caps:
                errors.append(
                    {
                        "code": "REFERENCE_CAPABILITY_UNKNOWN",
                        "template_id": tid,
                        "message": f"模板 {tid} 引用的能力 {cap_id!r} 不在外部 reference_snapshot.capabilities 中",
                    }
                )
                continue
            allowed_infos = caps[cap_id]
            if isinstance(allowed_infos, list):
                allowed_set = set(allowed_infos)
                missing_infos = [i for i in (lit.get("infos") or []) if i not in allowed_set]
                if missing_infos:
                    errors.append(
                        {
                            "code": "REFERENCE_INFO_UNKNOWN",
                            "template_id": tid,
                            "message": f"模板 {tid} 引用了能力 {cap_id!r} 未声明的原值号：{missing_infos}",
                        }
                    )


def validate_native_asset(
    doc: dict[str, Any],
    *,
    strict_sat: bool = True,
    reference_snapshot: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Run native policy validator PLUS SAT overlap/dead-rule checks & optional weak reference verification."""
    errors: list[dict[str, Any]] = []
    warnings: list[dict[str, Any]] = []
    try:
        fmt = detect_format(doc)
    except DmnCoreError as exc:
        return {"valid": False, "format": None, "errors": [exc.to_dict()], "warnings": []}

    # Step 1: Run the real native policy validator (zero format change!)
    try:
        if fmt in ("route-table/v3", "route-table/v2"):
            route_table.validate_doc(doc)
        elif fmt == json_table.PROFILE:
            json_table.validate(doc)
        else:
            stored_tables.validate(doc, validate_declaration=False)
    except Exception as exc:
        errors.append(
            {
                "code": getattr(exc, "code", "NATIVE_VALIDATION_FAILED"),
                "message": getattr(exc, "message", str(exc)),
                "path": getattr(exc, "path", ""),
            }
        )
        return {"valid": False, "format": fmt, "errors": errors, "warnings": warnings}

    # Step 2: SAT checks on native decision-table/v1, decision-table/v2, and json-table-v1
    hit_policy = None
    rule_combos: list[tuple[str, list[list[dict[str, Any]]]]] = []
    templates: dict[str, Any] = {}
    name = str(doc.get("table") or doc.get("id") or doc.get("name") or "")

    if fmt == stored_tables.FORMAT_DECISION and isinstance(doc.get("model"), dict):
        m = doc["model"]
        hit_policy = m.get("hit_policy")
        templates = m.get("result_templates") or {}
        for r in m.get("rules") or []:
            rule_combos.append((str(r.get("rule_id")), stored_tables.rule_combinations(r)))
    elif fmt == stored_tables.FORMAT_DECISION_V2 and isinstance(doc.get("decision"), dict):
        d = doc["decision"]
        hit_policy = d.get("hit_policy")
        templates = d.get("result_templates") or {}
        for r in d.get("rules") or []:
            rule_combos.append((str(r.get("rule_id")), list(r.get("rows") or [])))
    elif fmt == json_table.PROFILE:
        hit_policy = doc.get("hit_policy")
        for r in doc.get("rules") or []:
            rule_combos.append((str(r.get("id")), [list(r.get("when") or [])]))

    if rule_combos and len(rule_combos) <= MAX_SAT_RULES:
        for i in range(len(rule_combos)):
            rid_i, combos_i = rule_combos[i]
            for j in range(i + 1, len(rule_combos)):
                rid_j, combos_j = rule_combos[j]
                if hit_policy == "UNIQUE" and any(
                    _combo_may_overlap(ci, cj) for ci in combos_i for cj in combos_j
                ):
                    item = {
                        "code": "UNIQUE_OVERLAP_DETECTED",
                        "message": f"UNIQUE 表 {name!r} 存在规则重叠：{rid_i} 与 {rid_j}",
                        "rules": [rid_i, rid_j],
                    }
                    (errors if strict_sat else warnings).append(item)
                if (
                    hit_policy == "FIRST"
                    and combos_j
                    and all(any(_combo_subsumes(ci, cj) for ci in combos_i) for cj in combos_j)
                ):
                    item = {
                        "code": "DEAD_RULE_DETECTED",
                        "message": f"FIRST 表 {name!r} 存在死规则：{rid_j} 被前置规则 {rid_i} 完全覆盖",
                        "rules": [rid_i, rid_j],
                    }
                    (errors if strict_sat else warnings).append(item)

    # Step 3: Optional weak cross-reference check against external read-only catalog snapshot
    _check_reference_snapshot(doc, fmt, reference_snapshot, errors)

    # Step 4: Hygiene lint on templates (warnings only)
    for tid, tpl in templates.items():
        for s in _walk_strings(tpl):
            if _LEGACY_PLACEHOLDER_RE.search(s):
                warnings.append(
                    {
                        "code": "LEGACY_PLACEHOLDER_LEAK",
                        "template_id": tid,
                        "message": f"模板 {tid} 含未替换的历史变量或旧系统节点号",
                    }
                )
            elif len(s) >= 120:
                warnings.append(
                    {
                        "code": "CONCERN_MIXING_PROSE",
                        "template_id": tid,
                        "message": f"模板 {tid} 内嵌较长文案（{len(s)} 字），建议外置话术槽位",
                    }
                )

    return {"valid": len(errors) == 0, "format": fmt, "errors": errors, "warnings": warnings}


def validate_native_bundle(
    entries: dict[str, dict[str, Any]],
    all_docs: dict[str, dict[str, Any]],
    *,
    reference_snapshot: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Bundle-level native SAT gate wired into KVBundleStore.publish()."""
    errors: list[dict[str, Any]] = []
    warnings: list[dict[str, Any]] = []
    for name, doc in sorted(all_docs.items()):
        res = validate_native_asset(doc, strict_sat=True, reference_snapshot=reference_snapshot)
        for e in res["errors"]:
            errors.append({"table": name, **e})
        for w in res["warnings"]:
            warnings.append({"table": name, **w})
    return {"valid": len(errors) == 0, "errors": errors, "warnings": warnings}


# ---------------------------------------------------------------------------
# Native Pure-Policy Evaluator over KVBundleStore + Immutable LRU Cache
# ---------------------------------------------------------------------------


def _normalize_source_receipt(
    table_name: str, source_meta: dict[str, Any] | None
) -> dict[str, Any]:
    if not source_meta:
        return {
            "kind": stored_tables.SOURCE_INLINE,
            "table": table_name,
            "version": None,
            "saved_at": None,
            "content_sha256": None,
            "bundle_id": None,
            "channel": "INLINE",
            "obj_sha256": None,
        }
    return {
        "kind": stored_tables.SOURCE_STORAGE,
        "table": table_name,
        "version": source_meta.get("version_seq") or 1,
        "saved_at": source_meta.get("saved_at"),
        "content_sha256": source_meta.get("sha256"),
        "bundle_id": source_meta.get("bundle_id"),
        "channel": source_meta.get("channel"),
        "obj_sha256": source_meta.get("sha256"),
    }


def evaluate_native_asset(
    doc: dict[str, Any],
    table_name: str,
    raw_inputs: dict[str, Any] | None,
    *,
    fmt: str | None = None,
    missing_policy: str = "UNKNOWN",
    trace_level: str = "COMPACT",
    source_meta: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Evaluate ANY native pure-policy DMN table via the real native engines + optional EXPLAIN trace."""
    t0 = time.perf_counter()
    _check_requested_format(fmt)
    eff_fmt = detect_format(doc) if (not fmt or str(fmt).upper() == "AUTO") else str(fmt)
    coerced = coerce_native_inputs(doc, eff_fmt, raw_inputs, missing_policy=missing_policy)

    if eff_fmt == json_table.PROFILE:
        res = json_table.evaluate_table({"table_json": doc, "inputs_json": coerced})
        st_in = res.get("status")
        if st_in == "WAITING_INPUT":
            status = "BLOCKED"
        elif st_in == "SUCCEEDED" and res.get("outcome") == "NO_MATCH":
            status = "NO_MATCH"
        elif st_in == "SUCCEEDED":
            status = "SUCCEEDED"
        else:
            status = "FAILED"
        envelope: dict[str, Any] = {
            "schema_version": stored_tables.RESULT_SCHEMA,
            "status": status,
            "table": table_name,
            "format": eff_fmt,
            "source": _normalize_source_receipt(table_name, source_meta),
            "result": res,
            "error": res.get("error"),
        }
    elif eff_fmt in ("route-table/v3", "route-table/v2"):
        ver = int((source_meta or {}).get("version_seq") or doc.get("version") or 1)
        compiled = route_table.compile_model_v2(ver, doc)
        rparams = {
            "scene_id": _wrap_record(coerced.get("scene_id")),
            "issue_type": _wrap_record(coerced.get("issue_type")),
            "phase": _wrap_record(coerced.get("phase") or coerced.get("processing_stage")),
        }
        trace: dict[str, Any] = {"rules": []}
        try:
            templates = decision_executor._select(compiled, rparams, trace, scene_aware=True)
            data = (
                {
                    k: v["literal"] if isinstance(v, dict) and "literal" in v else deepcopy(v)
                    for k, v in (templates[0].get("data") or {}).items()
                }
                if templates
                else {}
            )
            if "split_key" in coerced and eff_fmt == "route-table/v3":
                data = route_table.settle_trial(
                    data, {**rparams, "split_key": _wrap_record(coerced["split_key"])}
                )
            matched_ids = [r["rule_id"] for r in trace["rules"] if r["match"] == "TRUE"]
            envelope = {
                "schema_version": stored_tables.RESULT_SCHEMA,
                "status": "SUCCEEDED",
                "table": table_name,
                "format": eff_fmt,
                "source": _normalize_source_receipt(table_name, source_meta),
                "result": {
                    "matched": bool(matched_ids),
                    "selected_rule_ids": matched_ids,
                    "decision": {
                        "state": templates[0].get("state") if templates else None,
                        "data": data,
                    },
                    "rules": trace["rules"],
                },
                "error": None,
            }
        except Exception as exc:
            envelope = {
                "schema_version": stored_tables.RESULT_SCHEMA,
                "status": "BLOCKED"
                if getattr(exc, "code", "") in decision_executor.BLOCKING
                else "FAILED",
                "table": table_name,
                "format": eff_fmt,
                "source": _normalize_source_receipt(table_name, source_meta),
                "result": None,
                "error": {"code": getattr(exc, "code", "ROUTE_EVAL_FAILED"), "message": str(exc)},
            }
    else:
        doc_with_meta = deepcopy(doc)
        if source_meta:
            doc_with_meta.setdefault("version", source_meta.get("version_seq") or 1)
            doc_with_meta.setdefault("saved_at", source_meta.get("saved_at") or "")
        envelope = stored_tables.evaluate_stored(
            table_name,
            eff_fmt,
            coerced,
            lambda _t: doc_with_meta,
            kind=stored_tables.SOURCE_STORAGE if source_meta else stored_tables.SOURCE_INLINE,
        )
        if source_meta and isinstance(envelope.get("source"), dict):
            envelope["source"]["bundle_id"] = source_meta.get("bundle_id")
            envelope["source"]["channel"] = source_meta.get("channel")
            envelope["source"]["obj_sha256"] = source_meta.get("sha256")

    envelope["latency_ms"] = round((time.perf_counter() - t0) * 1000, 3)

    if str(trace_level or "COMPACT").upper() in ("FULL", "EXPLAIN"):
        envelope["explain"] = build_native_explain(doc, eff_fmt, coerced)

    return envelope
