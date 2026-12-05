"""Native-Structure Composable DMN Pipeline Engine (Sub-DRD Chaining + NEED_MORE_INFO Checkpointing).

Directly chains your existing DMN structures WITHOUT altering any table format:
  - Native v2 5-table solution pipeline:
      search.info -> (optional pause for external query / interaction) -> info.fact -> fact.feature -> feature.reality -> reality.strategy
    Automatically binds upstream `dmn-json.stored-table-result/v1` envelopes into downstream positional
    inputs (`fact`, `feature`, `reality`), eliminating all intermediate Python `bind_*` glue nodes!
  - Native v1 tables (e.g., 6 non-support loop tables T1 -> A1 -> D1 -> S1 -> H1):
    Automatically binds `from_table` parameters AND merges upstream decision results into downstream inputs!
"""

from __future__ import annotations

import time
from copy import deepcopy
from typing import Any

from dmn_client import decision_v2, stored_tables
from dmn_client.dmn_native_sgrade import detect_format, evaluate_native_asset
from dmn_client.rule_store import KVBundleStore, _require

_INTERACTIVE_CAP_HINTS = (
    "user.confirm",
    "user_confirm",
    "interaction",
    "ask.",
    "manual.",
    "confirm.",
)


def _partition_search_info_needs(
    envelope: dict[str, Any],
    existing_info: dict[str, Any],
    interactive_infos: set[str],
    interactive_caps: set[str],
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[str]]:
    """Inspect real native `search.info` hits and split unresolved `infos` into `queries` vs `interactions`.

    Any `info_id` already present in `existing_info` (including an explicit `{"quality": "UNKNOWN", "value": None}`
    when the user skipped/declined) is treated as resolved so multi-turn pause/resume never deadlocks.
    """
    res = envelope.get("result") or {}
    decisions = res.get("decisions") or (
        [res["decision"]] if isinstance(res.get("decision"), dict) else []
    )
    queries: list[dict[str, Any]] = []
    interactions: list[dict[str, Any]] = []
    missing_all: list[str] = []
    seen_missing: set[str] = set()

    for item in decisions:
        data = item.get("data") if isinstance(item, dict) else None
        if not isinstance(data, dict):
            continue
        r = data.get("result")
        if not isinstance(r, dict):
            continue
        cap_id = str(r.get("capability_id") or "")
        infos = [str(x) for x in (r.get("infos") or []) if isinstance(x, str) and x]
        if not cap_id and not infos and not r.get("interaction") and not r.get("ask"):
            continue
        unresolved = [iid for iid in infos if iid not in existing_info]
        # If search.info declared a capability without listing individual infos, treat it as unresolved when info is empty
        if not infos and not existing_info and (cap_id or r.get("interaction") or r.get("ask")):
            unresolved_cap = True
        else:
            unresolved_cap = bool(unresolved)
        if not unresolved_cap:
            continue

        for iid in unresolved:
            if iid not in seen_missing:
                seen_missing.add(iid)
                missing_all.append(iid)

        cap_lower = cap_id.lower()
        is_interactive_cap = (
            bool(r.get("interaction") or r.get("ask") or r.get("confirm_required"))
            or str(r.get("mode") or "").upper() in ("USER_CONFIRM", "INTERACTION", "HUMAN_CONFIRM")
            or cap_id in interactive_caps
            or any(h in cap_lower for h in _INTERACTIVE_CAP_HINTS)
        )
        if is_interactive_cap:
            interactions.append(
                {
                    "capability_id": cap_id or None,
                    "infos": unresolved,
                    "bindings": r.get("bindings") or {},
                    "ask": r.get("ask") or r.get("interaction") or data.get("note") or "",
                }
            )
            continue

        # Even inside a normal capability, individual infos can be flagged as requiring user confirmation
        user_infos = [iid for iid in unresolved if iid in interactive_infos]
        auto_infos = [iid for iid in unresolved if iid not in interactive_infos]
        if auto_infos or (not infos and cap_id):
            queries.append(
                {
                    "capability_id": cap_id,
                    "bindings": r.get("bindings") or {},
                    "infos": auto_infos,
                }
            )
        if user_infos:
            interactions.append(
                {
                    "capability_id": cap_id or None,
                    "infos": user_infos,
                    "bindings": r.get("bindings") or {},
                    "ask": r.get("ask") or data.get("note") or "",
                }
            )

    return queries, interactions, missing_all


def _extract_decision_flat_fields(envelope: dict[str, Any]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    res = envelope.get("result") or {}
    dec = res.get("decision")
    if isinstance(dec, dict):
        if dec.get("state") is not None:
            out["state"] = dec["state"]
        data = dec.get("data")
        if isinstance(data, dict):
            for k, v in data.items():
                if k == "result" and isinstance(v, dict):
                    for rk, rv in v.items():
                        out[rk] = rv
                else:
                    out[k] = v
    return out


def run_pipeline(
    store: KVBundleStore,
    steps: list[str],
    raw_inputs: dict[str, Any] | None,
    *,
    channel: str = "STABLE",
    bundle_id: str | None = None,
    draft_author: str | None = None,
    split_key: str | None = None,
    scene_id: str | None = None,
    checkpoint_state: dict[str, Any] | None = None,
    interactive_infos: list[str] | None = None,
    interactive_capabilities: list[str] | None = None,
    stop_on: str = "NEED_MORE_INFO",
    missing_policy: str = "UNKNOWN",
    trace_level: str = "COMPACT",
) -> dict[str, Any]:
    """Execute an ordered chain of native DMN tables against a single atomic bundle snapshot."""
    t0 = time.perf_counter()
    _require(
        isinstance(steps, list) and 1 <= len(steps) <= 32,
        "INVALID_PIPELINE_STEPS",
        "steps must contain 1..32 table names.",
    )
    stop_mode = str(stop_on or "NEED_MORE_INFO").strip().upper()
    _require(
        stop_mode in ("NEED_MORE_INFO", "BLOCKED", "NEVER"),
        "INVALID_STOP_ON",
        f"Invalid stop_on={stop_on!r}.",
    )
    inter_info_set = {str(x) for x in (interactive_infos or []) if x}
    inter_cap_set = {str(x) for x in (interactive_capabilities or []) if x}

    completed_steps: list[str] = []
    stage_envelopes: dict[str, dict[str, Any]] = {}
    v2_groups: dict[str, Any] = {}  # request / calc / info / fact / feature / reality
    v1_flat: dict[str, Any] = {}
    pinned_bundle = bundle_id

    if isinstance(checkpoint_state, dict):
        if not pinned_bundle and checkpoint_state.get("bundle_id"):
            pinned_bundle = str(checkpoint_state["bundle_id"])
        completed_steps = list(checkpoint_state.get("completed_steps") or [])
        stage_envelopes = deepcopy(checkpoint_state.get("stage_envelopes") or {})
        v2_groups = deepcopy(checkpoint_state.get("v2_groups") or {})
        v1_flat = deepcopy(checkpoint_state.get("v1_flat") or {})
        inter_info_set |= {str(x) for x in (checkpoint_state.get("interactive_infos") or []) if x}
        inter_cap_set |= {
            str(x) for x in (checkpoint_state.get("interactive_capabilities") or []) if x
        }

    # Merge incoming inputs (works seamlessly for both native {parameters: {...}} and flat dicts)
    if isinstance(raw_inputs, dict):
        src = (
            raw_inputs["parameters"]
            if isinstance(raw_inputs.get("parameters"), dict)
            else raw_inputs
        )
        for k, v in src.items():
            if k in decision_v2.GROUPS and isinstance(v, dict):
                cur = v2_groups.get(k) if isinstance(v2_groups.get(k), dict) else {}
                v2_groups[k] = {**cur, **deepcopy(v)}
            elif k in (decision_v2.FACT, decision_v2.FEATURE, decision_v2.REALITY):
                v2_groups[k] = deepcopy(v)
            else:
                v1_flat[k] = deepcopy(v)

    resolved = store.resolve_bundle(
        channel=channel,
        bundle_id=pinned_bundle,
        draft_author=draft_author,
        split_key=split_key,
        scene_id=scene_id,
    )
    eff_bundle = resolved["bundle_id"]
    eff_channel = resolved["channel"]

    receipts: list[dict[str, Any]] = []
    explains: dict[str, Any] = {}
    final_status = "SUCCEEDED"
    final_envelope: dict[str, Any] | None = None
    paused_need_info: dict[str, Any] | None = None
    out_checkpoint: dict[str, Any] | None = None

    for idx, step_name in enumerate(steps):
        if step_name in completed_steps:
            final_envelope = stage_envelopes.get(step_name)
            # Re-check whether a completed search.info still has unresolved queries or user interactions!
            if (
                stop_mode == "NEED_MORE_INFO"
                and idx + 1 < len(steps)
                and isinstance(final_envelope, dict)
                and final_envelope.get("format") == stored_tables.FORMAT_DECISION_V2
                and decision_v2.role_of(step_name) == decision_v2.SEARCH_INFO
            ):
                existing_info = (
                    v2_groups.get(decision_v2.INFO)
                    if isinstance(v2_groups.get(decision_v2.INFO), dict)
                    else {}
                )
                queries, interactions, missing_all = _partition_search_info_needs(
                    final_envelope, existing_info, inter_info_set, inter_cap_set
                )
                if queries or interactions:
                    final_status = "NEED_MORE_INFO"
                    paused_need_info = {
                        "paused_at_step": step_name,
                        "next_step": steps[idx + 1],
                        "missing_inputs": missing_all,
                        "queries": queries,
                        "interactions": interactions,
                    }
                    out_checkpoint = {
                        "bundle_id": eff_bundle,
                        "channel": eff_channel,
                        "completed_steps": list(completed_steps),
                        "paused_at_step": steps[idx + 1],
                        "stage_envelopes": deepcopy(stage_envelopes),
                        "v2_groups": deepcopy(v2_groups),
                        "v1_flat": deepcopy(v1_flat),
                        "interactive_infos": sorted(inter_info_set),
                        "interactive_capabilities": sorted(inter_cap_set),
                    }
                    break
            continue

        asset = store.load_asset(
            step_name,
            channel=eff_channel if eff_channel in ("STABLE", "CANARY", "DRAFT") else "STABLE",
            bundle_id=eff_bundle if eff_channel != "DRAFT" else None,
            draft_author=draft_author if eff_channel == "DRAFT" else None,
        )
        doc = asset["doc"]
        fmt = detect_format(doc)

        # Build step inputs natively without changing table schema
        if fmt == stored_tables.FORMAT_DECISION_V2:
            role = decision_v2.role_of(doc.get("table") or step_name)
            step_inputs: dict[str, Any] = {}
            for gname in decision_v2.INPUTS.get(role, ()):
                if gname in v2_groups:
                    step_inputs[gname] = v2_groups[gname]
        elif fmt == stored_tables.FORMAT_DECISION:
            model_params = (doc.get("model") or {}).get("parameters") or {}
            step_inputs = dict(v1_flat)
            # Auto-wire native `from_table` references directly from completed upstream stage envelopes!
            for pname, pspec in model_params.items():
                ft = pspec.get("from_table") if isinstance(pspec, dict) else None
                if ft and ft in stage_envelopes:
                    step_inputs[pname] = {"from_table": stage_envelopes[ft]}
        else:
            step_inputs = dict(v1_flat)

        env = evaluate_native_asset(
            doc,
            step_name,
            step_inputs,
            fmt=fmt,
            missing_policy=missing_policy,
            trace_level=trace_level,
            source_meta=asset,
        )
        receipts.append(
            {
                "step": step_name,
                "format": fmt,
                "status": env["status"],
                "bundle_id": asset.get("bundle_id"),
                "channel": asset.get("channel"),
                "obj_sha256": asset.get("sha256"),
                "selected_rule_ids": (env.get("result") or {}).get("selected_rule_ids", []),
                "latency_ms": env.get("latency_ms"),
            }
        )
        if "explain" in env:
            explains[step_name] = env["explain"]

        # Handle BLOCKED / FAILED / INDETERMINATE pause
        if env["status"] in ("BLOCKED", "FAILED"):
            if stop_mode in ("NEED_MORE_INFO", "BLOCKED"):
                final_status = (
                    "NEED_MORE_INFO"
                    if (stop_mode == "NEED_MORE_INFO" and env["status"] == "BLOCKED")
                    else env["status"]
                )
                exp = env.get("explain") or {}
                paused_need_info = {
                    "paused_at_step": step_name,
                    "error": env.get("error"),
                    "missing_inputs": exp.get("missing_inputs", []),
                    "queries": [],
                    "interactions": [],
                }
                out_checkpoint = {
                    "bundle_id": eff_bundle,
                    "channel": eff_channel,
                    "completed_steps": list(completed_steps),
                    "paused_at_step": step_name,
                    "stage_envelopes": deepcopy(stage_envelopes),
                    "v2_groups": deepcopy(v2_groups),
                    "v1_flat": deepcopy(v1_flat),
                    "interactive_infos": sorted(inter_info_set),
                    "interactive_capabilities": sorted(inter_cap_set),
                }
                final_envelope = env
                break
            final_status = env["status"]
            final_envelope = env
            continue

        completed_steps.append(step_name)
        stage_envelopes[step_name] = env
        final_envelope = env

        # Native v2 auto-chaining into positional downstream inputs
        if fmt == stored_tables.FORMAT_DECISION_V2:
            role = decision_v2.role_of(doc.get("table") or step_name)
            if role == decision_v2.SEARCH_INFO:
                existing_info = (
                    v2_groups.get(decision_v2.INFO)
                    if isinstance(v2_groups.get(decision_v2.INFO), dict)
                    else {}
                )
                queries, interactions, missing_all = _partition_search_info_needs(
                    env, existing_info, inter_info_set, inter_cap_set
                )
                has_more_steps = idx + 1 < len(steps)
                if stop_mode == "NEED_MORE_INFO" and has_more_steps and (queries or interactions):
                    final_status = "NEED_MORE_INFO"
                    paused_need_info = {
                        "paused_at_step": step_name,
                        "next_step": steps[idx + 1],
                        "missing_inputs": missing_all,
                        "queries": queries,
                        "interactions": interactions,
                    }
                    out_checkpoint = {
                        "bundle_id": eff_bundle,
                        "channel": eff_channel,
                        "completed_steps": list(completed_steps),
                        "paused_at_step": steps[idx + 1],
                        "stage_envelopes": deepcopy(stage_envelopes),
                        "v2_groups": deepcopy(v2_groups),
                        "v1_flat": deepcopy(v1_flat),
                        "interactive_infos": sorted(inter_info_set),
                        "interactive_capabilities": sorted(inter_cap_set),
                    }
                    break
            elif role == decision_v2.INFO_FACT:
                v2_groups[decision_v2.FACT] = env
            elif role == decision_v2.FACT_FEATURE:
                v2_groups[decision_v2.FEATURE] = env
            elif role == decision_v2.FEATURE_REALITY:
                v2_groups[decision_v2.REALITY] = env
            # Propagate KNOWN FEEL context calculations into downstream `calc` group (without overwriting caller calc)
            ctx_items = (env.get("result") or {}).get("context") or []
            if isinstance(ctx_items, list) and ctx_items:
                calc_group = (
                    dict(v2_groups[decision_v2.CALC])
                    if isinstance(v2_groups.get(decision_v2.CALC), dict)
                    else {}
                )
                for citem in ctx_items:
                    if (
                        isinstance(citem, dict)
                        and isinstance(citem.get("name"), str)
                        and not citem["name"].startswith("result.")
                        and citem.get("quality") == "KNOWN"
                        and citem["name"] not in calc_group
                    ):
                        calc_group[citem["name"]] = {
                            "quality": "KNOWN",
                            "value": deepcopy(citem.get("value")),
                            "source_refs": [f"context:{step_name}.{citem['name']}"],
                        }
                if calc_group:
                    v2_groups[decision_v2.CALC] = calc_group
        else:
            # Native v1 auto-propagation of matched decision output fields into downstream steps
            for fk, fv in _extract_decision_flat_fields(env).items():
                v1_flat[fk] = fv

    out: dict[str, Any] = {
        "status": final_status,
        "final_result": final_envelope,
        "stage_results": stage_envelopes,
        "bundle_id": eff_bundle,
        "channel": eff_channel,
        "receipts": receipts,
        "total_latency_ms": round((time.perf_counter() - t0) * 1000, 3),
    }
    if paused_need_info is not None:
        out["need_info"] = paused_need_info
    if out_checkpoint is not None:
        out["checkpoint_state"] = out_checkpoint
    if explains:
        out["explain"] = explains
    return out
