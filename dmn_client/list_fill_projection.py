"""The locate chain's list-fill round (mode = LIST_FILL): fill the object lists a first card left pending.

A first card goes out before the prefetch has finished; the issues whose objects were still being read carry the entity
station note PREFETCH_NOT_READY. The caller then asks once more for those issues only. This round calls no model, reads
no table and runs no query: it reads back two runs and projects.

Three main-chain contracts are all this module knows (00_架构 交付主链路与跨站调用), none of them a graph's inner shape:

    trigger-end-receipt/v1   the first-card round's receipt, read back: issues, each with its entity station and the
                             scene-entity table cell that round read (entity.policy.kind / candidate_filter)
    locate-query/v2          the prefetch run's answer, read back: capabilities, one section of rows per capability
    main-chain-frame/v1      what goes out: one FIRST_CARD_FILL frame per filled issue

and the limits come from the contract's limit table (chain_limits). The candidate filter cell is the one the save check
of the scene-entity table already knows (candidate_filter): the cell is read from the previous receipt, never from the
table again, so both rounds apply the same table, the same version, the same cell.

This is the original. The locate graph still carries its own projection for the first card and the live read
(ee_candidates in its entity station) until those nodes move here too; its build gate compares the two on vectors.

A refusal raises ListFillRefused; str(exc) is the contract's code (or the limit sentence), with nothing of the input.
"""

import datetime
import json
import re

from dmn_client import candidate_filter, chain_limits
from dmn_client.core import RouteTableError, canon

FRAME = "main-chain-frame/v1"
RECEIPT = "trigger-end-receipt/v1"
MODE = "LIST_FILL"
PARAMS = (
    "confirm_ref_json",
    "open_read_ref_json",
    "prior_status",
    "prior_body",
    "pf_status",
    "pf_body",
    "request_json",
    "native_run_id",
    "run_started_at",
)
OUTPUTS = ("result_json", "result_parts", "issue_count", "confirmed_count", "frames_json")

# entity station notes and codes (main-chain code table)
STILL = "PREFETCH_NOT_READY"
REUSED = "PREFETCH_REUSED"
UNUSABLE = "PREFETCH_KIND_NOT_READ"
PENDING_TARGET = "TARGET_PENDING"
RUNNING = ("running", "pending", "waiting", "paused")

# locate-query/v2: which kinds are projected from a section of rows, and where a kind's rows come from
PROJECTED = ("COUPON", "ORDER")
ROWS_FROM = {"BILL": "ORDER"}  # DMN 2.0.95 §五: a bill's candidates are the order section's rows
SECTION_READS = ("OK", "PARTIAL", "EMPTY_COMPLETE")
PARTIAL_GAPS = ("PARTIAL_LIST", "KEY_MISSING")
OWNER_CHECKS = ("OWNED_BY_SUBJECT", "NOT_OWNED", "UNKNOWN")
ATTACHED_BY = {
    "HUNG_ORDER": ("CUSTOMER_CARD", "SESSION_ORDER", "WORKSHEET_ORDER"),
    "SESSION_ORDER": ("CUSTOMER_CARD", "SESSION_ORDER"),
    "WORKSHEET_ORDER": ("WORKSHEET_ORDER",),
}

# main-chain-frame/v1: what a frame keeps when its text does not fit
FILL_HEAD = (
    "schema",
    "kind",
    "task_id",
    "request_id",
    "scope_ref",
    "run_id",
    "locate_run_id",
    "emitted_at",
    "final",
    "card_row_key",
    "locate_issue_key",
    "fills",
)
PACK_CHUNK = 50000

UUID_RE = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
ISSUE_KEY_RE = re.compile(r"[a-f0-9]{24}")
TASK_RES = (
    re.compile(r"tsk(-[a-km-np-z2-9]{6}){4}"),
    re.compile(r"[a-f0-9]{8}(-[a-f0-9]{4}){3}-[a-f0-9]{12}"),
)
SCOPE_KEYS = ("source_system", "entity_type", "entity_id")
SCOPE_TEXT = re.compile(r"([a-z][a-z0-9_-]{0,63}):([a-z][a-z0-9_-]{0,63})/([^\s/]{1,128})")
SCOPE_ENTITY_TYPE = re.compile(r"^[a-z][a-z_]{0,31}$")
WALL_CLOCK = re.compile(r"([0-9]{4})-([0-9]{2})-([0-9]{2}) ([0-9]{2}):([0-9]{2}):([0-9]{2})")
BEIJING = datetime.timezone(datetime.timedelta(hours=8))


class ListFillRefused(ValueError):
    """The round is refused; str(exc) is the contract's code or the limit sentence."""


def _limit(key):
    return chain_limits.limit(key)


def _now():
    t = datetime.datetime.now(datetime.timezone.utc)
    return t.strftime("%Y-%m-%dT%H:%M:%S.") + "%03dZ" % (t.microsecond // 1000)


def _loads(text):
    try:
        return json.loads(text) if isinstance(text, str) and text else None
    except ValueError:
        return None


def _is_200(status):
    """A read's status, whether the node hands it over as a number or as text."""
    if isinstance(status, str):
        status = status.strip()
        return status.isdigit() and int(status) == 200
    return type(status) in (int, float) and status == 200


# ── packed results (result_json, or result_parts when the text is long) ────────────────────────────────────────────


def unpack(text, parts):
    if isinstance(text, str) and text:
        return json.loads(text)
    if not (
        isinstance(parts, dict)
        and type(parts.get("count")) is int
        and isinstance(parts.get("items"), dict)
    ):
        return None
    chunks = [parts["items"].get(str(i)) for i in range(parts["count"])]
    if not all(isinstance(c, str) for c in chunks):
        return None
    return json.loads("".join(chunks))


def pack(value):
    text = canon(value)
    chunks = [text[i : i + PACK_CHUNK] for i in range(0, len(text), PACK_CHUNK)]
    if len(chunks) > _limit("PLATFORM_RESULT_PARTS_MAX"):
        raise ListFillRefused("RESULT_CAPACITY")
    return {
        "result_json": text if len(chunks) <= 1 else "",
        "result_parts": {
            "_dify_chunks": 1,
            "count": len(chunks),
            "items": {str(i): c for i, c in enumerate(chunks)},
        },
    }


def _run_result(body):
    """The packed result of a run read back (its outputs, an object or its text); None when there is none."""
    run = _loads(body)
    outputs = run.get("outputs") if isinstance(run, dict) else None
    outputs = _loads(outputs) if isinstance(outputs, str) else outputs
    if not isinstance(outputs, dict):
        return None
    try:
        value = unpack(outputs.get("result_json"), outputs.get("result_parts"))
    except (ValueError, TypeError):
        return None
    return value if isinstance(value, dict) else None


# ── the two references ─────────────────────────────────────────────────────────────────────────────────────────────


def references(confirm_ref_json, open_read_ref_json):
    """(first-card round's run id, prefetch run id, issue keys). Not as the contract writes them: CONFIRM_REF_SHAPE."""
    c, o = _loads(confirm_ref_json), _loads(open_read_ref_json)
    c, o = (c if isinstance(c, dict) else None), (o if isinstance(o, dict) else None)
    fill = c.get("list_fill") if c else None
    keys = (
        fill.get("issue_keys") if isinstance(fill, dict) and set(fill) == {"issue_keys"} else None
    )
    ok = (
        c
        and set(c) <= {"run_id", "list_fill"}
        and isinstance(c.get("run_id"), str)
        and UUID_RE.fullmatch(c["run_id"])
        and o
        and isinstance(o.get("run_id"), str)
        and UUID_RE.fullmatch(o["run_id"])
        and isinstance(keys, list)
        and 1 <= len(keys) <= _limit("ISSUES_PER_ROUND_MAX")
        and len(set(keys)) == len(keys)
        and all(isinstance(k, str) and ISSUE_KEY_RE.fullmatch(k) for k in keys)
    )
    if not ok:
        raise ListFillRefused("CONFIRM_REF_SHAPE")
    return c["run_id"], o["run_id"], keys


# ── the request (task, scope) ──────────────────────────────────────────────────────────────────────────────────────


def _task(request):
    t = request.get("task_id")
    return t if isinstance(t, str) and any(r.fullmatch(t) for r in TASK_RES) else None


def _scope(scope_ref):
    """scope_ref as the contract's object of three non-empty strings; the old one-line text is split; else None."""
    if isinstance(scope_ref, str):
        m = SCOPE_TEXT.fullmatch(scope_ref)
        scope_ref = dict(zip(SCOPE_KEYS, m.groups(), strict=True)) if m else None
    if not isinstance(scope_ref, dict):
        return None
    out = {k: scope_ref.get(k) for k in SCOPE_KEYS}
    ok = (
        all(isinstance(v, str) and v for v in out.values())
        and len(out["source_system"]) <= 64
        and len(out["entity_id"]) <= 128
        and SCOPE_ENTITY_TYPE.search(out["entity_type"]) is not None
    )
    return out if ok else None


# ── locate-query/v2: sections and rows ─────────────────────────────────────────────────────────────────────────────


def _sections(answer, kind):
    """The read sections of a kind: entity equals it, state READ, not failed, rows a list. Sorted by section name."""
    caps = answer.get("capabilities") if isinstance(answer.get("capabilities"), dict) else {}
    return [
        (name, sec)
        for name, sec in sorted(caps.items())
        if isinstance(sec, dict)
        and sec.get("entity") == kind
        and sec.get("state") == "READ"
        and sec.get("status") not in ("FAILED", "TIMEOUT")
        and isinstance(sec.get("rows"), list)
    ]


def _whole_section(answer, kind):
    """The kind's one section when it was read whole and clean; else None."""
    secs = _sections(answer, kind)
    if len(secs) != 1:
        return None
    name, sec = secs[0]
    source = sec.get("source")
    reads = source.get("reads") if isinstance(source, dict) else None
    rows = sec["rows"]
    ok = (
        sec.get("status") == "OK"
        and isinstance(sec.get("read"), dict)
        and "rows_shed" not in sec
        and not sec.get("gaps")
        and isinstance(reads, list)
        and reads
        and len(rows) <= _limit("ROWS_PER_SECTION_MAX")
        and all(
            isinstance(x, dict)
            and x.get("status") in SECTION_READS
            and isinstance(x.get("read_id"), str)
            and type(x.get("rows")) is int
            for x in reads
        )
        and all(
            isinstance(r, dict)
            and isinstance(r.get("id_ref"), str)
            and r.get("owner_check") in OWNER_CHECKS
            and r.get("origin") != "KEY_ONLY"
            for r in rows
        )
    )
    if not ok:
        return None
    e = kind.lower()
    gaps = [
        g
        for g in answer.get("gaps") or []
        if isinstance(g, dict) and g.get("entity_type") == e and g.get("code") not in PARTIAL_GAPS
    ]
    if any(g.get("code") != "HISTORY_UNKNOWN" for g in gaps):
        return None
    for x in answer.get("conflicts") or []:
        if not (
            isinstance(x, dict)
            and isinstance(x.get("node_id"), str)
            and not x["node_id"].startswith(e + ":")
        ):
            return None
    return name, sec


def _complete(answer, kind, sec):
    e = kind.lower()
    carried = [
        g
        for g in answer.get("gaps") or []
        if isinstance(g, dict) and g.get("entity_type") == e and g.get("code") in PARTIAL_GAPS
    ]
    return (
        (sec.get("read") or {}).get("complete") is True
        and not carried
        and len(sec["rows"]) <= _limit("ROWS_PER_SECTION_MAX")
    )


def decode_id_ref(ref):
    """A row reference of the locate query ('<letter>-' + digits as a..j, or '<letter>-x' + an id with letters) → the
    id; None when it is not written that way."""
    m = re.fullmatch(r"[a-z]-(.{1,65})", ref) if isinstance(ref, str) else None
    if not m:
        return None
    body = m.group(1)
    if re.fullmatch(r"[a-j]{1,32}", body):
        return None if body[0] == "a" else "".join(str("abcdefghij".index(c)) for c in body)
    x = re.fullmatch(r"x([A-Za-z0-9_]{1,64})", body)
    return x.group(1) if x and not re.search(r"[0-9]{15}", x.group(1)) else None


def _label(row):
    v = row.get("label")
    if not (isinstance(v, str) and v):
        return {}
    n = _limit("CANDIDATE_LABEL_CHARS")
    return {"label": v if len(v) <= n else v[: n - 1] + "…"}


# ── the candidate filter cell, applied ─────────────────────────────────────────────────────────────────────────────


def _filter_ok(cell):
    try:
        candidate_filter.shape(cell, "candidate_filter")
    except RouteTableError:
        return False
    return True


def _instant(v):
    """A moment as seconds (UTC): a number is seconds (over 1e12, milliseconds); ISO with an offset as written; a wall
    clock 'Y-M-D h:m:s' without one is Beijing time (the upstream's writing). Unreadable → None."""
    if type(v) in (int, float):
        return v / 1000.0 if v > 1e12 else float(v)
    if not (isinstance(v, str) and v):
        return None
    m = WALL_CLOCK.fullmatch(v)
    try:
        if m:
            d = datetime.datetime(*(int(x) for x in m.groups()), tzinfo=BEIJING)
        else:
            d = datetime.datetime.fromisoformat(v.replace("Z", "+00:00"))
            if d.tzinfo is None:
                return None
    except ValueError:
        return None
    return d.timestamp()


def _known(facts, info):
    return info in facts and facts[info] is not None


def _order_key(v):
    return (0, v) if type(v) in (int, float) else (1, str(v))


def apply_filter(cands, cell, sec, intake):
    """(candidates, {source_rows, kept}) of a section's candidates under a filter cell: states, window, order, limit,
    recommend. A row the cell cannot judge (the fact is missing, or of another type than the cell writes) is kept, put
    last and tagged FILTER_UNKNOWN: nothing is converted here."""
    by_ref = {r.get("id_ref"): r for r in reversed(sec["rows"]) if isinstance(r, dict)}
    contact = _instant(intake.get("contact_at"))
    rows = []
    for c in cands:
        r = by_ref.get(c["row_ref"]["row_key"]) or {}
        facts = r.get("facts") if isinstance(r.get("facts"), dict) else {}
        keep, unknown = True, False
        st = cell.get("states")
        if st:
            v = facts.get(st["info_id"])
            same = [x for x in st["in"] if type(x) is type(v)]
            if _known(facts, st["info_id"]) and same:
                keep = v in same
            else:
                unknown = True
        w = cell.get("window")
        if w and keep:
            at = _instant(facts.get(w["info_id"]))
            if at is None or contact is None:
                unknown = True
            else:
                lo = None if w["from_days"] is None else contact + w["from_days"] * 86400
                hi = None if w["to_days"] is None else contact + w["to_days"] * 86400
                keep = (lo is None or at >= lo) and (hi is None or at <= hi)
        if keep:
            rows.append((c, facts, unknown))
    for o in reversed(cell.get("order") or []):  # stable, last key first; a missing fact sorts last
        info, desc = o["info_id"], o["dir"] == "DESC"
        known = [x for x in rows if _known(x[1], info)]
        rows = sorted(known, key=lambda x: _order_key(x[1][info]), reverse=desc) + [
            x for x in rows if not _known(x[1], info)
        ]
    rows = [x for x in rows if not x[2]] + [x for x in rows if x[2]]
    cap = min(cell.get("limit", _limit("FRAME_CANDIDATES_MAX")), _limit("FRAME_CANDIDATES_MAX"))
    rows = rows[:cap]
    out = [
        dict(
            c,
            tags=list(c["tags"])
            + (["FILTER_UNKNOWN"] if unknown and "FILTER_UNKNOWN" not in c["tags"] else []),
            recommended=False,
        )
        for c, _facts, unknown in rows
    ]
    attached = intake.get("attached_order")
    attached = attached if isinstance(attached, dict) else {}
    for rule in cell.get("recommend") or []:
        if rule in ATTACHED_BY:
            hit = [
                k
                for k, c in enumerate(out)
                if attached.get("attached_by") in ATTACHED_BY[rule]
                and c["row_ref"]["row_key"] == attached.get("id_ref")
            ]
        else:
            hit = [0] if out and (rule == "FIRST_IN_ORDER" or len(out) == 1) else []
        if hit:
            out[hit[0]]["recommended"] = True
            break
    return out, {"source_rows": max(len(sec["rows"]), len(cands)), "kept": len(out)}


def candidates(kind, answer, prefetch_run, cell, intake):
    """(candidates, list complete or not, filter count or None) of a kind from the prefetch answer; None when the kind
    cannot be projected from it (not a projected kind, no whole section, a filter cell that is not one)."""
    source = ROWS_FROM.get(kind, kind)
    if source not in PROJECTED:
        return None
    got = _whole_section(answer, source)
    if got is None:
        return None
    name, sec = got
    cands = []
    for r in sec["rows"]:
        object_id = decode_id_ref(r["id_ref"])
        if object_id is None:
            continue
        cands.append(
            dict(
                kind=kind,
                object_id=object_id,
                capability_id=name,
                row_ref={"prefetch_run_id": prefetch_run, "query_id": name, "row_key": r["id_ref"]},
                owner_check=r["owner_check"],
                recommended=False,
                tags=[],
                **_label(r),
            )
        )
    if cell is not None:
        if not _filter_ok(cell):
            return None
        cands, count = apply_filter(cands, cell, sec, intake)
        return cands, _complete(answer, source, sec), count
    return cands[: _limit("FRAME_CANDIDATES_MAX")], _complete(answer, source, sec), None


# ── main-chain-frame/v1 ────────────────────────────────────────────────────────────────────────────────────────────


def card_lists(cands):
    """A first card's lists: the receipt's candidates grouped by capability, each row only its key, label, recommended
    and tags. Returns (prefetch run id, groups)."""
    groups, run = {}, None
    for c in cands:
        ref = c["row_ref"]
        run = run or ref["prefetch_run_id"]
        row = {
            "row_key": ref["row_key"],
            **({"label": c["label"]} if c.get("label") else {}),
            **({"recommended": True} if c["recommended"] else {}),
            **({"tags": list(c["tags"])} if c["tags"] else {}),
        }
        groups.setdefault(ref["query_id"], []).append(row)
    return run, [{"capability_id": k, "rows": v} for k, v in groups.items()]


def frame_text(frame):
    text = canon(dict(frame, frame_code="FRAME_OK"))
    if len(text) <= _limit("FRAME_TEXT_LIMIT"):
        return text
    return canon(dict({k: frame[k] for k in FILL_HEAD if k in frame}, frame_code="FRAME_TOO_LARGE"))


# ── the round ──────────────────────────────────────────────────────────────────────────────────────────────────────


def _entity_station(issue):
    return next(
        (
            s
            for s in issue.get("stations") or []
            if isinstance(s, dict) and s.get("station") == "entity"
        ),
        None,
    )


def _own(stations, run_id):
    for s in stations or []:
        if isinstance(s, dict) and isinstance(s.get("owner"), dict):
            s["owner"] = dict(s["owner"], run_id=run_id)


def project(parameters, now=_now):
    """The round's five outputs for a tool call's parameters (missing ones are None)."""
    p = {k: parameters.get(k) for k in PARAMS}
    prior_run, prefetch_run, keys = references(p["confirm_ref_json"], p["open_read_ref_json"])
    prior = _run_result(p["prior_body"]) if _is_200(p["prior_status"]) else None
    if not (
        prior is not None
        and prior.get("schema") == RECEIPT
        and isinstance(prior.get("issues"), list)
    ):
        raise ListFillRefused("CONFIRM_REF_PRIOR_NOT_READY")
    if prior.get("prefetch_run_id") != prefetch_run:
        raise ListFillRefused(
            "CONFIRM_REF_PREFETCH_CHANGED"
        )  # not the prefetch the first card used
    request = _loads(p["request_json"])
    request = request if isinstance(request, dict) else {}
    intake = request.get("intake") if isinstance(request.get("intake"), dict) else {}
    run = _loads(p["pf_body"]) if _is_200(p["pf_status"]) else None
    done = (
        isinstance(run, dict)
        and isinstance(run.get("status"), str)
        and run["status"] not in RUNNING
    )
    answer = (_run_result(p["pf_body"]) or {}) if done else {}
    run_id, moment = p["native_run_id"], now()
    started = (
        p["run_started_at"]
        if isinstance(p["run_started_at"], str) and p["run_started_at"]
        else moment
    )
    head = {
        "schema": FRAME,
        "kind": "FIRST_CARD_FILL",
        "task_id": _task(request),
        "request_id": request.get("run_id"),
        "scope_ref": _scope(request.get("scope_ref")),
        "run_id": run_id,
        "locate_run_id": run_id,
        "final": False,
        "card_row_key": None,
        "fills": ["objects"],
    }
    frames, still = [], []
    for issue in prior["issues"]:
        _own(issue.get("stations"), run_id)
        key, station = issue.get("locate_issue_key"), _entity_station(issue)
        if key not in keys or station is None or station.get("note_code") != STILL:
            continue
        if not done:
            still.append(key)
            continue
        entity = issue.get("entity") if isinstance(issue.get("entity"), dict) else {}
        policy = entity.get("policy") if isinstance(entity.get("policy"), dict) else {}
        got = candidates(
            policy.get("kind"), answer, prefetch_run, policy.get("candidate_filter"), intake
        )
        cands, complete, count = got if got is not None else ([], None, None)
        issue["entity"] = dict(entity, candidates=cands, list_complete=complete)
        if count is not None:
            issue["entity"]["candidate_count"] = count
        else:
            issue["entity"].pop("candidate_count", None)
        station.update(
            status="NEED_INPUT",
            reason_code=PENDING_TARGET,
            note_code=REUSED if got is not None else UNUSABLE,
            gap_codes=["OBJECT_UNCONFIRMED"],
            gaps=[{"kind": "NOT_YET", "code": "OBJECT_UNCONFIRMED"}],
            ended_at=moment,
        )
        lists_run, lists = card_lists(cands)
        frames.append(
            frame_text(
                dict(
                    head,
                    emitted_at=now(),
                    locate_issue_key=key,
                    objects={
                        "kind": policy.get("kind"),
                        "list_complete": complete,
                        "prefetch_run_id": lists_run or prefetch_run,
                        "candidate_lists": lists,
                        "confirmed": entity.get("confirmed"),
                    },
                )
            )
        )
    _own(prior.get("stations"), run_id)
    for s in prior.get("stations") or []:
        if isinstance(s, dict) and s.get("station") == "entity":
            s["note_code"] = STILL if still else REUSED
    # a list-fill round is a run of its own: its own start, its stations' times its own; it points at the first-card
    # round only through previous_locate_run_id
    prior.update(
        locate_run_id=run_id,
        mode=MODE,
        previous_locate_run_id=prior_run,
        request_id=request.get("run_id"),
        task_id=_task(request),
        first_card=None,
        run_started_at=started,
    )
    for s in list(prior.get("stations") or []) + [
        s for i in prior["issues"] for s in i.get("stations") or []
    ]:
        if isinstance(s, dict) and s.get("reached"):
            s.update(started_at=started, ended_at=moment)
    cap = _limit("ISSUES_PER_ROUND_MAX")
    if len(frames) > cap:
        raise ListFillRefused(
            "补列表帧 %d 帧，超过每轮上限 %d（限额表每轮题数），照实拒、不截" % (len(frames), cap)
        )
    packed = pack(prior)
    confirmed = sum(
        1
        for i in prior["issues"]
        if isinstance(i.get("entity"), dict) and i["entity"].get("confirmed")
    )
    return {
        "result_json": packed["result_json"],
        "result_parts": packed["result_parts"],
        "issue_count": len(prior["issues"]),
        "confirmed_count": confirmed,
        "frames_json": frames,
    }
