"""S-Grade RuleStore protocol, Git-style content-addressed KVBundleStore, and two-tier immutable LRU cache.

100% self-contained inside Dify's native session.storage (1 GiB quota, 5 MiB hex-encoded stdio cap):
  - dmn:v2:obj:<sha256>     : strictly immutable RFC 8785 canonical JSON table / BKM / vocab object (<= 1 MiB)
  - dmn:v2:bundle:<id>      : strictly immutable release manifest indexing {name -> {kind, sha256, bytes, version_seq}}
  - dmn:v2:ptr:<channel>    : tiny (~300 B) active release pointer (STABLE / CANARY) for single-key atomic cutover & 1s rollback
  - dmn:v2:draft:<author>   : per-author isolated draft overlay (no cross-author overwrite)
  - dmn:v2:history          : 200-entry ring buffer of published / rolled-back bundles (solves KV lack of key listing)
"""

from __future__ import annotations

import hashlib
import itertools
import json
import re
import threading
import time
from collections import OrderedDict
from copy import deepcopy
from datetime import datetime, timezone
from typing import Any, Callable, Protocol

import rfc8785

SCHEMA_MANIFEST = "dmn-core.bundle-manifest/v1"
SCHEMA_EXPORT = "dmn-core.bundle-export/v1"

KEY_PREFIX = "dmn:v2:"
OBJ_PREFIX = KEY_PREFIX + "obj:"
BUNDLE_PREFIX = KEY_PREFIX + "bundle:"
PTR_PREFIX = KEY_PREFIX + "ptr:"
DRAFT_PREFIX = KEY_PREFIX + "draft:"
HISTORY_KEY = KEY_PREFIX + "history"

MAX_OBJECT_BYTES = 1024 * 1024  # 1 MiB raw -> 2 MiB hex (< 5 MiB Dify stdio buffer)
MAX_MANIFEST_BYTES = 1536 * 1024  # 1.5 MiB raw -> 3 MiB hex (< 5 MiB Dify stdio buffer)
MAX_HISTORY = 200
LRU_MAX_BYTES = 48 * 1024 * 1024  # 48 MiB inside 256 MiB plugin RAM
POINTER_TTL_SECONDS = 5.0
CANARY_SALT = "dmn-core.canary/v1"

CHANNELS = ("STABLE", "CANARY")
ASSET_KINDS = ("DECISION", "ROUTE", "BKM")
NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
AUTHOR_RE = re.compile(r"^[A-Za-z0-9._@-]{1,64}$")
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
BUNDLE_ID_RE = re.compile(r"^bnd_[0-9]{6}_[0-9a-f]{8}$")


class DmnCoreError(Exception):
    """Structured error raised by S-grade dmn-core modules (isolated from legacy refusal_codes registry)."""

    def __init__(
        self,
        code: str,
        message: str,
        *,
        status_code: int = 400,
        path: str = "",
        detail: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.status_code = status_code
        self.path = path
        self.detail = detail or {}

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "code": self.code,
            "message": self.message,
        }
        if self.path:
            out["path"] = self.path
        if self.detail:
            out["detail"] = self.detail
        return out


def _require(
    cond: bool,
    code: str,
    message: str,
    *,
    status_code: int = 400,
    path: str = "",
    detail: dict[str, Any] | None = None,
) -> None:
    if not cond:
        raise DmnCoreError(code, message, status_code=status_code, path=path, detail=detail)


def utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def canonical_bytes(doc: Any) -> bytes:
    """RFC 8785 canonical UTF-8 JSON bytes for deterministic hashing and content addressing."""
    try:
        raw = rfc8785.dumps(doc)
    except Exception as exc:
        raise DmnCoreError(
            "CANONICAL_JSON_INVALID", f"Document is not canonical JSON: {exc}"
        ) from exc
    return raw if isinstance(raw, bytes) else raw.encode("utf-8")


def sha256_bytes(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def sha256_doc(doc: Any) -> str:
    return sha256_bytes(canonical_bytes(doc))


def canary_bucket(split_key: str, bundle_id: str) -> int:
    """Deterministic 0..99 bucket for CANARY traffic routing."""
    h = hashlib.sha256(f"{CANARY_SALT}|{bundle_id}|{split_key}".encode("utf-8")).digest()
    return int.from_bytes(h[:8], "big") % 100


HISTORY_CHANGED_TABLES_CAP = 50


def _history_changed(diff: dict[str, Any]) -> dict[str, Any]:
    """History ring entries keep at most 50 changed table names (+ total count) so the single history key stays small
    even after bulk migrations; the full diff remains reconstructible from the two immutable bundle manifests."""
    names = [x["name"] for x in diff["added"] + diff["removed"] + diff["modified"]]
    out: dict[str, Any] = {
        "changed_tables": names[:HISTORY_CHANGED_TABLES_CAP],
        "changed_count": len(names),
    }
    if len(names) > HISTORY_CHANGED_TABLES_CAP:
        out["changed_tables_truncated"] = True
    return out


class RuleStore(Protocol):
    """Pluggable storage backend protocol (KVBundleStore by default; HttpRegistryStore drop-in ready)."""

    def put_object(self, doc: dict[str, Any]) -> dict[str, Any]: ...

    def get_object(self, sha256: str) -> dict[str, Any] | None: ...

    def get_pointer(self, channel: str, *, fresh: bool = False) -> dict[str, Any] | None: ...

    def get_bundle(self, bundle_id: str) -> dict[str, Any] | None: ...

    def draft_get(self, author_id: str) -> dict[str, Any] | None: ...

    def draft_put(
        self,
        author_id: str,
        name: str,
        doc: dict[str, Any],
        *,
        kind: str = "DECISION",
    ) -> dict[str, Any]: ...

    def publish(
        self,
        author_id: str,
        *,
        channel: str = "STABLE",
        summary: str = "",
        expected_seq: int | None = None,
        auto_rebase: bool = True,
        validator: Callable[[dict[str, dict[str, Any]], dict[str, dict[str, Any]]], dict[str, Any]]
        | None = None,
    ) -> dict[str, Any]: ...

    def rollback(
        self,
        target_bundle_id: str,
        *,
        channel: str = "STABLE",
        actor: str = "system",
        reason: str = "",
        expected_seq: int | None = None,
        share_pct: int | None = None,
    ) -> dict[str, Any]: ...


_ANON_SCOPE_SEQ = itertools.count(1)


def _storage_scope(storage: Any) -> str:
    """Derive a stable cache scope across per-request dify_plugin Storage wrappers while isolating mocks."""
    tid = getattr(storage, "tenant_id", None)
    if isinstance(tid, str) and tid.strip():
        return f"tenant:{tid.strip()}"
    session = getattr(storage, "session", None)
    if session is not None:
        stid = getattr(session, "tenant_id", None)
        if isinstance(stid, str) and stid.strip():
            return f"tenant:{stid.strip()}"
        ctx = getattr(session, "context", None)
        ctid = ctx.get("tenant_id") if isinstance(ctx, dict) else getattr(ctx, "tenant_id", None)
        if isinstance(ctid, str) and ctid.strip():
            return f"tenant:{ctid.strip()}"
        if type(storage).__module__.startswith("dify_plugin"):
            sid = str(getattr(session, "session_id", "") or "").strip()
            reader = getattr(session, "reader", None)
            if sid and reader is not None:
                return f"daemon:{id(reader)}"
            daemon_url = str(getattr(session, "dify_plugin_daemon_url", "") or "").strip()
            if sid and daemon_url:
                return f"daemon:{daemon_url}"
    tok = getattr(storage, "_kv_scope_token", None)
    if isinstance(tok, str) and tok:
        return tok
    tok = f"mem:{next(_ANON_SCOPE_SEQ)}"
    try:
        setattr(storage, "_kv_scope_token", tok)
        return tok
    except Exception:
        return f"mem:{id(storage)}"


class _TwoTierCache:
    """Process-local immutable object LRU cache (<=48 MiB) + bounded short-TTL pointer cache."""

    def __init__(
        self,
        max_bytes: int = LRU_MAX_BYTES,
        pointer_ttl: float = POINTER_TTL_SECONDS,
        *,
        max_pointers: int = 256,
        max_bundles_soft: int = 8,
    ) -> None:
        self._lock = threading.RLock()
        self._max_bytes = max_bytes
        self._pointer_ttl = pointer_ttl
        self._max_pointers = max_pointers
        self._max_bundles_soft = max_bundles_soft
        self._tick = 0
        self._objects: OrderedDict[str, tuple[dict[str, Any], int, int]] = OrderedDict()
        self._bundles: OrderedDict[tuple[str, str], tuple[dict[str, Any], int, int]] = OrderedDict()
        self._pointers: OrderedDict[tuple[str, str], tuple[dict[str, Any] | None, float]] = (
            OrderedDict()
        )
        self._bytes = 0
        self._bundle_bytes = 0
        self.object_hits = 0
        self.object_misses = 0
        self.bundle_hits = 0
        self.bundle_misses = 0
        self.pointer_hits = 0
        self.pointer_misses = 0

    def get_object(self, sha256: str) -> dict[str, Any] | None:
        with self._lock:
            hit = self._objects.get(sha256)
            if hit is None:
                self.object_misses += 1
                return None
            self._tick += 1
            self._objects[sha256] = (hit[0], hit[1], self._tick)
            self._objects.move_to_end(sha256)
            self.object_hits += 1
            return deepcopy(hit[0])

    def put_object(self, sha256: str, doc: dict[str, Any], size: int) -> None:
        if size > self._max_bytes:
            return
        with self._lock:
            prev = self._objects.pop(sha256, None)
            if prev is not None:
                self._bytes -= prev[1]
            self._tick += 1
            self._objects[sha256] = (deepcopy(doc), size, self._tick)
            self._bytes += size
            self._evict()

    def remove_object(self, sha256: str) -> None:
        with self._lock:
            prev = self._objects.pop(sha256, None)
            if prev is not None:
                self._bytes -= prev[1]

    def get_bundle(
        self,
        storage_key: str | int,
        bundle_id: str,
        *,
        manifest_sha256: str | None = None,
    ) -> dict[str, Any] | None:
        skey = (str(storage_key), bundle_id)
        with self._lock:
            hit = self._bundles.get(skey)
            if hit is None:
                self.bundle_misses += 1
                return None
            if manifest_sha256 and hit[0].get("bundle_sha256") != manifest_sha256:
                self._bundles.pop(skey, None)
                self._bytes -= hit[1]
                self._bundle_bytes -= hit[1]
                self.bundle_misses += 1
                return None
            self._tick += 1
            self._bundles[skey] = (hit[0], hit[1], self._tick)
            self._bundles.move_to_end(skey)
            self.bundle_hits += 1
            return deepcopy(hit[0])

    def put_bundle(
        self, storage_key: str | int, bundle_id: str, manifest: dict[str, Any], size: int
    ) -> None:
        if size > self._max_bytes:
            return
        skey = (str(storage_key), bundle_id)
        with self._lock:
            prev = self._bundles.pop(skey, None)
            if prev is not None:
                self._bytes -= prev[1]
                self._bundle_bytes -= prev[1]
            self._tick += 1
            self._bundles[skey] = (deepcopy(manifest), size, self._tick)
            self._bytes += size
            self._bundle_bytes += size
            self._evict()

    def remove_bundle(self, storage_key: str | int, bundle_id: str) -> None:
        skey = (str(storage_key), bundle_id)
        with self._lock:
            prev = self._bundles.pop(skey, None)
            if prev is not None:
                self._bytes -= prev[1]
                self._bundle_bytes -= prev[1]

    def _prune_pointers(self, now: float | None = None) -> None:
        ts = time.monotonic() if now is None else now
        expired = [k for k, (_, exp) in self._pointers.items() if ts >= exp]
        for k in expired:
            self._pointers.pop(k, None)
        while len(self._pointers) > self._max_pointers:
            self._pointers.popitem(last=False)

    def get_pointer(
        self, storage_key: str | int, channel: str
    ) -> tuple[bool, dict[str, Any] | None]:
        now = time.monotonic()
        pkey = (str(storage_key), channel)
        with self._lock:
            item = self._pointers.get(pkey)
            if item is None or now >= item[1]:
                if item is not None:
                    self._pointers.pop(pkey, None)
                self.pointer_misses += 1
                return False, None
            self._pointers.move_to_end(pkey)
            self.pointer_hits += 1
            return True, deepcopy(item[0])

    def set_pointer(self, storage_key: str | int, channel: str, ptr: dict[str, Any] | None) -> None:
        now = time.monotonic()
        pkey = (str(storage_key), channel)
        with self._lock:
            self._prune_pointers(now)
            self._pointers.pop(pkey, None)
            self._pointers[pkey] = (deepcopy(ptr), now + self._pointer_ttl)
            while len(self._pointers) > self._max_pointers:
                self._pointers.popitem(last=False)

    def invalidate_pointer(self, storage_key: str | int, channel: str | None = None) -> None:
        sscope = str(storage_key)
        with self._lock:
            if channel is None:
                for k in [k for k in self._pointers if k[0] == sscope]:
                    self._pointers.pop(k, None)
            else:
                self._pointers.pop((sscope, channel), None)

    def _evict(self) -> None:
        self._prune_pointers()
        while self._bytes > self._max_bytes and (self._objects or self._bundles):
            evict_bundle = False
            if not self._objects:
                evict_bundle = True
            elif self._bundles:
                if len(self._bundles) > self._max_bundles_soft or self._bundle_bytes > (
                    self._max_bytes // 4
                ):
                    evict_bundle = True
                else:
                    oldest_obj_tick = next(iter(self._objects.values()))[2]
                    oldest_bnd_tick = next(iter(self._bundles.values()))[2]
                    evict_bundle = oldest_bnd_tick < oldest_obj_tick
            if evict_bundle:
                _, (_, sz, _) = self._bundles.popitem(last=False)
                self._bytes -= sz
                self._bundle_bytes -= sz
            else:
                _, (_, sz, _) = self._objects.popitem(last=False)
                self._bytes -= sz

    def stats(self) -> dict[str, int]:
        with self._lock:
            self._prune_pointers()
            return {
                "object_hits": self.object_hits,
                "object_misses": self.object_misses,
                "bundle_hits": self.bundle_hits,
                "bundle_misses": self.bundle_misses,
                "pointer_hits": self.pointer_hits,
                "pointer_misses": self.pointer_misses,
                "cached_objects": len(self._objects),
                "cached_bundles": len(self._bundles),
                "cached_pointers": len(self._pointers),
                "cached_bytes": self._bytes,
            }

    def clear(self) -> None:
        with self._lock:
            self._objects.clear()
            self._bundles.clear()
            self._pointers.clear()
            self._bytes = 0
            self._bundle_bytes = 0
            self._tick = 0


_PROCESS_CACHE = _TwoTierCache()
_WRITE_LOCK = threading.RLock()


class KVBundleStore:
    """Git-style content-addressed RuleStore over Dify's native session.storage."""

    def __init__(
        self,
        storage: Any,
        *,
        cache: _TwoTierCache | None = None,
        legacy_loader: Callable[[str], dict[str, Any] | None] | None = None,
    ) -> None:
        _require(
            storage is not None,
            "STORE_UNAVAILABLE",
            "Plugin storage is not available.",
            status_code=503,
        )
        self.storage = storage
        self.cache = cache if cache is not None else _PROCESS_CACHE
        self._storage_id = _storage_scope(storage)
        self._legacy_loader = legacy_loader

    # ---- low-level KV helpers ----

    def _kv_get_bytes(self, key: str) -> bytes | None:
        try:
            if not self.storage.exist(key):
                return None
            raw = self.storage.get(key)
        except Exception as exc:
            raise DmnCoreError(
                "STORE_IO_ERROR", f"Storage read failed for {key}: {exc}", status_code=503
            ) from exc
        if raw is None:
            return None
        if isinstance(raw, str):
            return raw.encode("utf-8")
        return bytes(raw)

    def _kv_get_json(self, key: str) -> dict[str, Any] | list[Any] | None:
        raw = self._kv_get_bytes(key)
        if raw is None:
            return None
        try:
            return json.loads(raw.decode("utf-8"))
        except Exception as exc:
            raise DmnCoreError(
                "STORE_CORRUPT", f"Corrupt JSON at {key}: {exc}", status_code=500
            ) from exc

    def _kv_set_bytes(self, key: str, raw: bytes) -> None:
        try:
            self.storage.set(key, raw)
        except Exception as exc:
            msg = str(exc).lower()
            is_full = any(
                tok in msg
                for tok in (
                    "max storage size",
                    "storage quota",
                    "storage limit",
                    "insufficient storage",
                    "no space left",
                )
            )
            raise DmnCoreError(
                "STORE_FULL" if is_full else "STORE_IO_ERROR",
                f"Storage write failed for {key}: {exc}",
                status_code=507 if is_full else 503,
            ) from exc

    def _kv_delete(self, key: str) -> bool:
        try:
            if not self.storage.exist(key):
                return False
            self.storage.delete(key)
            return True
        except Exception as exc:
            raise DmnCoreError(
                "STORE_IO_ERROR", f"Storage delete failed for {key}: {exc}", status_code=503
            ) from exc

    # ---- validation helpers ----

    @staticmethod
    def _valid_channel(channel: str) -> str:
        ch = str(channel or "").strip().upper()
        _require(
            ch in CHANNELS,
            "INVALID_CHANNEL",
            f"Channel must be one of {CHANNELS}, got {channel!r}.",
        )
        return ch

    @staticmethod
    def _valid_name(name: str) -> str:
        _require(
            isinstance(name, str) and bool(NAME_RE.match(name)),
            "INVALID_ASSET_NAME",
            f"Invalid asset name {name!r}; expected 1..128 [A-Za-z0-9._-].",
        )
        return name

    @staticmethod
    def _valid_author(author_id: str) -> str:
        _require(
            isinstance(author_id, str) and bool(AUTHOR_RE.match(author_id)),
            "INVALID_AUTHOR_ID",
            f"Invalid author_id {author_id!r}; expected 1..64 [A-Za-z0-9._@-].",
        )
        return author_id

    @staticmethod
    def _valid_kind(kind: str) -> str:
        k = str(kind or "DECISION").strip().upper()
        _require(
            k in ASSET_KINDS,
            "INVALID_ASSET_KIND",
            f"Asset kind must be one of {ASSET_KINDS}, got {kind!r}.",
        )
        return k

    # ---- Layer 1: Content-Addressed Immutable Objects ----

    def put_object(self, doc: dict[str, Any]) -> dict[str, Any]:
        _require(isinstance(doc, dict), "INVALID_OBJECT", "Asset document must be a JSON object.")
        raw = canonical_bytes(doc)
        _require(
            len(raw) <= MAX_OBJECT_BYTES,
            "OBJECT_TOO_LARGE",
            f"Asset object is {len(raw)} bytes, exceeding {MAX_OBJECT_BYTES} bytes (1 MiB).",
            detail={"bytes": len(raw), "limit": MAX_OBJECT_BYTES},
        )
        digest = sha256_bytes(raw)
        key = OBJ_PREFIX + digest
        deduplicated = False
        if self.storage.exist(key):
            deduplicated = True
        else:
            self._kv_set_bytes(key, raw)
        self.cache.put_object(digest, doc, len(raw))
        return {"sha256": digest, "bytes": len(raw), "deduplicated": deduplicated}

    def get_object(self, sha256: str) -> dict[str, Any] | None:
        _require(
            isinstance(sha256, str) and bool(SHA256_RE.match(sha256)),
            "INVALID_SHA256",
            f"Invalid object sha256: {sha256!r}.",
        )
        cached = self.cache.get_object(sha256)
        if cached is not None:
            return cached
        raw = self._kv_get_bytes(OBJ_PREFIX + sha256)
        if raw is None:
            return None
        actual = sha256_bytes(raw)
        _require(
            actual == sha256,
            "OBJECT_DIGEST_MISMATCH",
            f"Object {sha256} digest mismatch (actual {actual}).",
            status_code=500,
        )
        doc = json.loads(raw.decode("utf-8"))
        self.cache.put_object(sha256, doc, len(raw))
        return deepcopy(doc)

    # ---- Layer 2: Immutable Release Bundle Manifests ----

    def get_bundle(
        self, bundle_id: str, *, expected_sha256: str | None = None
    ) -> dict[str, Any] | None:
        _require(
            isinstance(bundle_id, str) and bool(BUNDLE_ID_RE.match(bundle_id)),
            "INVALID_BUNDLE_ID",
            f"Invalid bundle_id: {bundle_id!r}.",
        )
        cached = self.cache.get_bundle(self._storage_id, bundle_id, manifest_sha256=expected_sha256)
        if cached is not None:
            return cached
        raw = self._kv_get_bytes(BUNDLE_PREFIX + bundle_id)
        if raw is None:
            return None
        manifest = json.loads(raw.decode("utf-8"))
        _require(
            isinstance(manifest, dict) and manifest.get("schema") == SCHEMA_MANIFEST,
            "BUNDLE_CORRUPT",
            f"Manifest {bundle_id} has unexpected schema.",
            status_code=500,
        )
        self.cache.put_bundle(self._storage_id, bundle_id, manifest, len(raw))
        return deepcopy(manifest)

    def _put_bundle(self, manifest: dict[str, Any]) -> dict[str, Any]:
        raw = canonical_bytes(manifest)
        _require(
            len(raw) <= MAX_MANIFEST_BYTES,
            "MANIFEST_TOO_LARGE",
            f"Bundle manifest is {len(raw)} bytes, exceeding {MAX_MANIFEST_BYTES} bytes.",
            detail={"bytes": len(raw), "limit": MAX_MANIFEST_BYTES},
        )
        bundle_id = manifest["bundle_id"]
        key = BUNDLE_PREFIX + bundle_id
        self._kv_set_bytes(key, raw)
        # Read-back verification before pointer flip
        readback = self._kv_get_bytes(key)
        _require(
            readback is not None and sha256_bytes(readback) == sha256_bytes(raw),
            "BUNDLE_READBACK_MISMATCH",
            f"Read-back verification failed for bundle {bundle_id}; pointer untouched.",
            status_code=503,
        )
        self.cache.put_bundle(self._storage_id, bundle_id, manifest, len(raw))
        return manifest

    # ---- Layer 3: Single-Key Channel Pointers & History Ring ----

    def get_pointer(self, channel: str = "STABLE", *, fresh: bool = False) -> dict[str, Any] | None:
        ch = self._valid_channel(channel)
        if not fresh:
            ok, hit = self.cache.get_pointer(self._storage_id, ch)
            if ok:
                return hit
        ptr = self._kv_get_json(PTR_PREFIX + ch)
        if ptr is not None:
            _require(
                isinstance(ptr, dict),
                "POINTER_CORRUPT",
                f"Corrupt pointer for {ch}.",
                status_code=500,
            )
        self.cache.set_pointer(self._storage_id, ch, ptr)
        return deepcopy(ptr) if ptr is not None else None

    def _set_pointer(self, channel: str, ptr: dict[str, Any]) -> None:
        ch = self._valid_channel(channel)
        raw = canonical_bytes(ptr)
        self._kv_set_bytes(PTR_PREFIX + ch, raw)
        self.cache.set_pointer(self._storage_id, ch, ptr)

    def history(self, limit: int = 50) -> list[dict[str, Any]]:
        data = self._kv_get_json(HISTORY_KEY)
        if not isinstance(data, list):
            return []
        n = max(1, min(int(limit), MAX_HISTORY))
        return list(reversed(data[-n:]))

    def _append_history(self, entry: dict[str, Any]) -> None:
        data = self._kv_get_json(HISTORY_KEY)
        hist = list(data) if isinstance(data, list) else []
        for h in hist:
            names = h.get("changed_tables") if isinstance(h, dict) else None
            if isinstance(names, list) and len(names) > HISTORY_CHANGED_TABLES_CAP:
                h["changed_count"] = h.get("changed_count", len(names))
                h["changed_tables"] = names[:HISTORY_CHANGED_TABLES_CAP]
                h["changed_tables_truncated"] = True
        hist.append(entry)
        if len(hist) > MAX_HISTORY:
            hist = hist[-MAX_HISTORY:]
        self._kv_set_bytes(HISTORY_KEY, canonical_bytes(hist))

    # ---- Layer 4: Per-Author Isolated Drafts ----

    def draft_get(self, author_id: str) -> dict[str, Any] | None:
        aid = self._valid_author(author_id)
        d = self._kv_get_json(DRAFT_PREFIX + aid)
        return deepcopy(d) if isinstance(d, dict) else None

    def draft_put(
        self,
        author_id: str,
        name: str,
        doc: dict[str, Any],
        *,
        kind: str = "DECISION",
    ) -> dict[str, Any]:
        aid = self._valid_author(author_id)
        tname = self._valid_name(name)
        eff_kind = kind
        if isinstance(doc, dict) and str(doc.get("schema") or "").startswith(
            "dmn-json.route-table/"
        ):
            if str(kind or "").strip().upper() in ("", "AUTO", "DECISION"):
                eff_kind = "ROUTE"
        akind = self._valid_kind(eff_kind)
        obj_info = self.put_object(doc)
        with _WRITE_LOCK:
            draft = self.draft_get(aid)
            if draft is None:
                ptr = self.get_pointer("STABLE", fresh=True)
                draft = {
                    "author_id": aid,
                    "base_bundle_id": ptr["bundle_id"] if ptr else None,
                    "base_seq": ptr["seq"] if ptr else 0,
                    "puts": {},
                    "deletes": [],
                    "updated_at": utc_now(),
                }
            draft["puts"][tname] = {
                "kind": akind,
                "sha256": obj_info["sha256"],
                "bytes": obj_info["bytes"],
            }
            draft["deletes"] = [x for x in draft.get("deletes", []) if x != tname]
            draft["updated_at"] = utc_now()
            self._kv_set_bytes(DRAFT_PREFIX + aid, canonical_bytes(draft))
            return {
                "draft": draft,
                "object": obj_info,
            }

    def draft_put_many(
        self,
        author_id: str,
        items: list[dict[str, Any]],
    ) -> dict[str, Any]:
        aid = self._valid_author(author_id)
        _require(
            isinstance(items, list) and 1 <= len(items) <= 500,
            "BATCH_SIZE_INVALID",
            "draft_put_many requires 1..500 table items per batch.",
        )
        prepared: list[tuple[str, str, dict[str, Any]]] = []
        written = 0
        dedup = 0
        for idx, raw_item in enumerate(items):
            _require(
                isinstance(raw_item, dict),
                "INVALID_OBJECT",
                f"tables[{idx}] must be an object with {{name, doc}}.",
            )
            tname = self._valid_name(
                str(raw_item.get("name") or raw_item.get("table") or "").strip()
            )
            doc = raw_item.get("doc")
            _require(
                isinstance(doc, dict),
                "INVALID_OBJECT",
                f"tables[{idx}].doc must be a JSON object.",
            )
            raw_kind = str(raw_item.get("kind") or "").strip().upper()
            if str(doc.get("schema") or "").startswith("dmn-json.route-table/") and raw_kind in (
                "",
                "AUTO",
                "DECISION",
            ):
                raw_kind = "ROUTE"
            akind = self._valid_kind(raw_kind or "DECISION")
            obj_info = self.put_object(doc)
            if obj_info["deduplicated"]:
                dedup += 1
            else:
                written += 1
            prepared.append((tname, akind, obj_info))

        with _WRITE_LOCK:
            draft = self.draft_get(aid)
            if draft is None:
                ptr = self.get_pointer("STABLE", fresh=True)
                draft = {
                    "author_id": aid,
                    "base_bundle_id": ptr["bundle_id"] if ptr else None,
                    "base_seq": ptr["seq"] if ptr else 0,
                    "puts": {},
                    "deletes": [],
                    "updated_at": utc_now(),
                }
            touched = set()
            for tname, akind, obj_info in prepared:
                draft["puts"][tname] = {
                    "kind": akind,
                    "sha256": obj_info["sha256"],
                    "bytes": obj_info["bytes"],
                }
                touched.add(tname)
            if draft.get("deletes"):
                draft["deletes"] = [x for x in draft["deletes"] if x not in touched]
            draft["updated_at"] = utc_now()
            self._kv_set_bytes(DRAFT_PREFIX + aid, canonical_bytes(draft))
            return {
                "staged_count": len(prepared),
                "objects_written": written,
                "objects_deduplicated": dedup,
                "draft_summary": {
                    "author_id": aid,
                    "base_bundle_id": draft["base_bundle_id"],
                    "base_seq": draft["base_seq"],
                    "puts_count": len(draft["puts"]),
                    "deletes_count": len(draft["deletes"]),
                    "updated_at": draft["updated_at"],
                },
            }

    def draft_delete_many(self, author_id: str, names: list[str]) -> dict[str, Any]:
        aid = self._valid_author(author_id)
        _require(
            isinstance(names, list) and 1 <= len(names) <= 500,
            "BATCH_SIZE_INVALID",
            "draft_delete_many requires 1..500 table names.",
        )
        tnames = [self._valid_name(str(n).strip()) for n in names]
        with _WRITE_LOCK:
            draft = self.draft_get(aid)
            if draft is None:
                ptr = self.get_pointer("STABLE", fresh=True)
                draft = {
                    "author_id": aid,
                    "base_bundle_id": ptr["bundle_id"] if ptr else None,
                    "base_seq": ptr["seq"] if ptr else 0,
                    "puts": {},
                    "deletes": [],
                    "updated_at": utc_now(),
                }
            for tname in tnames:
                draft["puts"].pop(tname, None)
                if tname not in draft["deletes"]:
                    draft["deletes"].append(tname)
            draft["updated_at"] = utc_now()
            self._kv_set_bytes(DRAFT_PREFIX + aid, canonical_bytes(draft))
            return {
                "deleted_in_draft": len(tnames),
                "draft_summary": {
                    "author_id": aid,
                    "puts_count": len(draft["puts"]),
                    "deletes_count": len(draft["deletes"]),
                    "updated_at": draft["updated_at"],
                },
            }

    def draft_delete(self, author_id: str, name: str) -> dict[str, Any]:
        aid = self._valid_author(author_id)
        tname = self._valid_name(name)
        with _WRITE_LOCK:
            draft = self.draft_get(aid)
            if draft is None:
                ptr = self.get_pointer("STABLE", fresh=True)
                draft = {
                    "author_id": aid,
                    "base_bundle_id": ptr["bundle_id"] if ptr else None,
                    "base_seq": ptr["seq"] if ptr else 0,
                    "puts": {},
                    "deletes": [],
                    "updated_at": utc_now(),
                }
            draft["puts"].pop(tname, None)
            if tname not in draft["deletes"]:
                draft["deletes"].append(tname)
            draft["updated_at"] = utc_now()
            self._kv_set_bytes(DRAFT_PREFIX + aid, canonical_bytes(draft))
            return {"draft": draft}

    def draft_discard(self, author_id: str) -> dict[str, Any]:
        aid = self._valid_author(author_id)
        with _WRITE_LOCK:
            existed = self._kv_delete(DRAFT_PREFIX + aid)
            return {"author_id": aid, "discarded": existed}

    # ---- Layer 5: Diff, Publish (4-Step Atomic Cutover), Canary & 1-Second Rollback ----

    @staticmethod
    def _entries_diff(
        base_entries: dict[str, Any], target_entries: dict[str, Any]
    ) -> dict[str, Any]:
        added, removed, modified = [], [], []
        all_names = sorted(set(base_entries) | set(target_entries))
        for name in all_names:
            b, t = base_entries.get(name), target_entries.get(name)
            if b is None and t is not None:
                added.append(
                    {"name": name, "kind": t["kind"], "sha256": t["sha256"], "bytes": t["bytes"]}
                )
            elif b is not None and t is None:
                removed.append({"name": name, "kind": b["kind"], "sha256": b["sha256"]})
            elif (
                b is not None
                and t is not None
                and (b["sha256"] != t["sha256"] or b["kind"] != t["kind"])
            ):
                modified.append(
                    {
                        "name": name,
                        "kind": t["kind"],
                        "from_sha256": b["sha256"],
                        "to_sha256": t["sha256"],
                        "bytes": t["bytes"],
                    }
                )
        return {
            "added": added,
            "removed": removed,
            "modified": modified,
            "changed_count": len(added) + len(removed) + len(modified),
        }

    def diff_bundles(self, from_bundle_id: str | None, to_bundle_id: str | None) -> dict[str, Any]:
        b1 = self.get_bundle(from_bundle_id) if from_bundle_id else None
        b2 = self.get_bundle(to_bundle_id) if to_bundle_id else None
        e1 = b1["entries"] if b1 else {}
        e2 = b2["entries"] if b2 else {}
        diff = self._entries_diff(e1, e2)
        return {"from_bundle_id": from_bundle_id, "to_bundle_id": to_bundle_id, **diff}

    def diff_draft(self, author_id: str) -> dict[str, Any]:
        draft = self.draft_get(author_id)
        _require(
            draft is not None,
            "DRAFT_NOT_FOUND",
            f"No draft found for author {author_id!r}.",
            status_code=404,
        )
        ptr = self.get_pointer("STABLE", fresh=True)
        head = self.get_bundle(ptr["bundle_id"]) if ptr else None
        head_entries = deepcopy(head["entries"]) if head else {}
        merged = deepcopy(head_entries)
        for name, meta in draft.get("puts", {}).items():
            prev_ver = head_entries.get(name, {}).get("version_seq", 0)
            merged[name] = {**meta, "version_seq": prev_ver + 1}
        for name in draft.get("deletes", []):
            merged.pop(name, None)
        diff = self._entries_diff(head_entries, merged)
        return {
            "author_id": author_id,
            "base_bundle_id": draft.get("base_bundle_id"),
            "head_bundle_id": ptr["bundle_id"] if ptr else None,
            **diff,
        }

    def publish(
        self,
        author_id: str,
        *,
        channel: str = "STABLE",
        summary: str = "",
        expected_seq: int | None = None,
        auto_rebase: bool = True,
        validator: Callable[[dict[str, dict[str, Any]], dict[str, dict[str, Any]]], dict[str, Any]]
        | None = None,
    ) -> dict[str, Any]:
        aid = self._valid_author(author_id)
        ch = self._valid_channel(channel)
        with _WRITE_LOCK:
            draft = self.draft_get(aid)
            _require(
                draft is not None,
                "DRAFT_NOT_FOUND",
                f"No draft found for author {aid!r}.",
                status_code=404,
            )
            puts = draft.get("puts") or {}
            deletes = draft.get("deletes") or []
            _require(bool(puts or deletes), "DRAFT_EMPTY", "Draft has no changes to publish.")

            ptr = self.get_pointer(ch, fresh=True)
            # CANARY 候选永远基于当前 STABLE 全量清单叠加草稿（否则灰度包只含草稿那几张表，其余表在灰度流量上读不到）
            base_ptr = self.get_pointer("STABLE", fresh=True) if ch == "CANARY" else ptr
            cur_seq = int(base_ptr["seq"]) if base_ptr else 0
            cur_bundle_id = base_ptr["bundle_id"] if base_ptr else None
            seq_floor = max(cur_seq, int(ptr["seq"]) if (ch == "CANARY" and ptr) else 0)
            if expected_seq is not None:
                _require(
                    cur_seq == expected_seq,
                    "BUNDLE_SEQ_STALE",
                    f"Channel {ch} is at seq {cur_seq}, expected {expected_seq}.",
                    status_code=409,
                    detail={
                        "current_seq": cur_seq,
                        "expected_seq": expected_seq,
                        "current_bundle_id": cur_bundle_id,
                    },
                )

            cur_manifest = self.get_bundle(cur_bundle_id) if cur_bundle_id else None
            cur_entries = deepcopy(cur_manifest["entries"]) if cur_manifest else {}
            base_bundle_id = draft.get("base_bundle_id")
            rebased_from_seq = None

            # Logical optimistic concurrency check when base != head
            if base_bundle_id != cur_bundle_id:
                base_manifest = self.get_bundle(base_bundle_id) if base_bundle_id else None
                base_entries = base_manifest["entries"] if base_manifest else {}
                upstream_diff = self._entries_diff(base_entries, cur_entries)
                upstream_touched = {
                    x["name"]
                    for x in upstream_diff["added"]
                    + upstream_diff["removed"]
                    + upstream_diff["modified"]
                }
                draft_touched = set(puts) | set(deletes)
                overlap = sorted(upstream_touched & draft_touched)
                _require(
                    auto_rebase and not overlap,
                    "BUNDLE_CONFLICT",
                    f"Draft conflicts with newer bundle {cur_bundle_id} on tables: {overlap or sorted(draft_touched)}.",
                    status_code=409,
                    detail={
                        "base_bundle_id": base_bundle_id,
                        "current_bundle_id": cur_bundle_id,
                        "conflicting_tables": overlap,
                    },
                )
                rebased_from_seq = draft.get("base_seq", 0)

            # Merge candidate entries
            next_entries = deepcopy(cur_entries)
            for name, meta in puts.items():
                obj = self.get_object(meta["sha256"])
                _require(
                    obj is not None,
                    "OBJECT_MISSING",
                    f"Draft object {meta['sha256']} for {name} is missing.",
                    status_code=500,
                )
                prev = cur_entries.get(name)
                if prev and prev["sha256"] == meta["sha256"] and prev["kind"] == meta["kind"]:
                    next_entries[name] = prev
                else:
                    next_entries[name] = {
                        "kind": meta["kind"],
                        "sha256": meta["sha256"],
                        "bytes": meta["bytes"],
                        "version_seq": (prev["version_seq"] if prev else 0) + 1,
                    }
            for name in deletes:
                next_entries.pop(name, None)

            # Optional full-bundle static validation BEFORE writing manifest or flipping pointer
            validation_report: dict[str, Any] = {"valid": True, "errors": [], "warnings": []}
            if validator is not None:
                all_docs: dict[str, dict[str, Any]] = {}
                for name, meta in next_entries.items():
                    loaded = self.get_object(meta["sha256"])
                    _require(
                        loaded is not None,
                        "OBJECT_MISSING",
                        f"Referenced object {meta['sha256']} for {name} is missing.",
                        status_code=500,
                    )
                    all_docs[name] = loaded
                validation_report = validator(next_entries, all_docs)
                _require(
                    bool(validation_report.get("valid")),
                    "BUNDLE_VALIDATION_FAILED",
                    "Candidate bundle failed static validation; live pointer untouched.",
                    status_code=400,
                    detail={"validation": validation_report},
                )

            next_seq = seq_floor + 1
            now = utc_now()
            core_manifest = {
                "schema": SCHEMA_MANIFEST,
                "seq": next_seq,
                "parent_bundle_id": cur_bundle_id,
                "created_at": now,
                "actor": aid,
                "summary": str(summary or "")[:200],
                "entries": dict(sorted(next_entries.items())),
                "validation_sha256": sha256_doc(validation_report),
            }
            bsha = sha256_doc(core_manifest)
            bundle_id = f"bnd_{next_seq:06d}_{bsha[:8]}"
            manifest = {
                **core_manifest,
                "bundle_id": bundle_id,
                "bundle_sha256": bsha,
            }
            # Step 3: Write immutable manifest + read-back verify
            self._put_bundle(manifest)

            # Step 4: Single-key atomic pointer cutover
            diff = self._entries_diff(cur_entries, next_entries)
            next_ptr = {
                "channel": ch,
                "seq": next_seq,
                "bundle_id": bundle_id,
                "bundle_sha256": bsha,
                "parent_bundle_id": cur_bundle_id,
                "updated_at": now,
                "actor": aid,
                "summary": manifest["summary"],
            }
            if ch == "CANARY" and ptr:
                next_ptr["share_pct"] = int(ptr.get("share_pct", 0))
                next_ptr["split_field"] = str(ptr.get("split_field", "session_id"))
                next_ptr["scene_whitelist"] = list(ptr.get("scene_whitelist") or [])
            self._set_pointer(ch, next_ptr)
            self._append_history(
                {
                    "action": "PUBLISH",
                    "channel": ch,
                    "seq": next_seq,
                    "bundle_id": bundle_id,
                    "parent_bundle_id": cur_bundle_id,
                    "bundle_sha256": bsha,
                    "actor": aid,
                    "at": now,
                    "summary": manifest["summary"],
                    **_history_changed(diff),
                }
            )
            self._kv_delete(DRAFT_PREFIX + aid)
            return {
                "published": True,
                "channel": ch,
                "seq": next_seq,
                "bundle_id": bundle_id,
                "bundle_sha256": bsha,
                "parent_bundle_id": cur_bundle_id,
                "rebased_from_seq": rebased_from_seq,
                "diff": diff,
                "validation": validation_report,
            }

    def set_canary(
        self,
        bundle_id: str | None,
        *,
        share_pct: int = 0,
        split_field: str = "session_id",
        scene_whitelist: list[str] | None = None,
        actor: str = "system",
    ) -> dict[str, Any]:
        aid = self._valid_author(actor)
        _require(
            isinstance(share_pct, int)
            and not isinstance(share_pct, bool)
            and 0 <= share_pct <= 100,
            "INVALID_CANARY_SHARE",
            "share_pct must be an integer 0..100.",
        )
        with _WRITE_LOCK:
            if bundle_id is None or share_pct == 0:
                prev = self.get_pointer("CANARY", fresh=True)
                self._kv_delete(PTR_PREFIX + "CANARY")
                self.cache.invalidate_pointer(self._storage_id, "CANARY")
                return {
                    "channel": "CANARY",
                    "enabled": False,
                    "previous_bundle_id": prev["bundle_id"] if prev else None,
                }
            manifest = self.get_bundle(bundle_id)
            _require(
                manifest is not None,
                "BUNDLE_NOT_FOUND",
                f"Canary bundle {bundle_id} not found.",
                status_code=404,
            )
            prev = self.get_pointer("CANARY", fresh=True)
            seq = (int(prev["seq"]) if prev else 0) + 1
            now = utc_now()
            ptr = {
                "channel": "CANARY",
                "seq": seq,
                "bundle_id": bundle_id,
                "bundle_sha256": manifest["bundle_sha256"],
                "parent_bundle_id": prev["bundle_id"] if prev else None,
                "share_pct": share_pct,
                "split_field": str(split_field or "session_id")[:64],
                "scene_whitelist": [str(s) for s in (scene_whitelist or [])][:256],
                "updated_at": now,
                "actor": aid,
            }
            self._set_pointer("CANARY", ptr)
            return {"channel": "CANARY", "enabled": True, "pointer": ptr}

    def rollback(
        self,
        target_bundle_id: str,
        *,
        channel: str = "STABLE",
        actor: str = "system",
        reason: str = "",
        expected_seq: int | None = None,
        share_pct: int | None = None,
    ) -> dict[str, Any]:
        ch = self._valid_channel(channel)
        aid = self._valid_author(actor)
        if share_pct is not None:
            _require(
                isinstance(share_pct, int)
                and not isinstance(share_pct, bool)
                and 0 <= share_pct <= 100,
                "INVALID_CANARY_SHARE",
                "share_pct must be an integer 0..100.",
            )
        with _WRITE_LOCK:
            target = self.get_bundle(target_bundle_id)
            _require(
                target is not None,
                "BUNDLE_NOT_FOUND",
                f"Target bundle {target_bundle_id} not found.",
                status_code=404,
            )
            # Integrity verification of all objects referenced by target bundle
            missing = [
                name
                for name, meta in target["entries"].items()
                if self.get_object(meta["sha256"]) is None
            ]
            _require(
                not missing,
                "BUNDLE_INCOMPLETE",
                f"Cannot rollback to {target_bundle_id}: missing objects for {missing[:10]}.",
                status_code=409,
                detail={"missing_tables": missing},
            )
            cur = self.get_pointer(ch, fresh=True)
            cur_seq = int(cur["seq"]) if cur else 0
            prev_bundle_id = cur["bundle_id"] if cur else None
            if expected_seq is not None:
                _require(
                    cur_seq == expected_seq,
                    "BUNDLE_SEQ_STALE",
                    f"Channel {ch} is at seq {cur_seq}, expected {expected_seq}.",
                    status_code=409,
                    detail={
                        "current_seq": cur_seq,
                        "expected_seq": expected_seq,
                        "current_bundle_id": prev_bundle_id,
                    },
                )
            next_seq = cur_seq + 1
            now = utc_now()
            ptr: dict[str, Any] = {
                "channel": ch,
                "seq": next_seq,
                "bundle_id": target_bundle_id,
                "bundle_sha256": target["bundle_sha256"],
                "parent_bundle_id": prev_bundle_id,
                "updated_at": now,
                "actor": aid,
                "summary": f"ROLLBACK -> {target_bundle_id}: {str(reason or '')[:140]}",
            }
            if ch == "CANARY":
                if share_pct is not None:
                    ptr["share_pct"] = share_pct
                    ptr["split_field"] = str((cur or {}).get("split_field", "session_id"))
                    ptr["scene_whitelist"] = list((cur or {}).get("scene_whitelist") or [])
                elif cur is not None:
                    ptr["share_pct"] = int(cur.get("share_pct", 0))
                    ptr["split_field"] = str(cur.get("split_field", "session_id"))
                    ptr["scene_whitelist"] = list(cur.get("scene_whitelist") or [])
            self._set_pointer(ch, ptr)
            self._append_history(
                {
                    "action": "ROLLBACK",
                    "channel": ch,
                    "seq": next_seq,
                    "bundle_id": target_bundle_id,
                    "parent_bundle_id": prev_bundle_id,
                    "bundle_sha256": target["bundle_sha256"],
                    "actor": aid,
                    "at": now,
                    "summary": ptr["summary"],
                }
            )
            return {
                "rolled_back": True,
                "channel": ch,
                "seq": next_seq,
                "from_bundle_id": prev_bundle_id,
                "to_bundle_id": target_bundle_id,
                "bundle_sha256": target["bundle_sha256"],
            }

    # ---- Runtime Resolution (Hot Path with Immutable LRU Cache) ----

    def resolve_bundle(
        self,
        *,
        channel: str = "STABLE",
        bundle_id: str | None = None,
        draft_author: str | None = None,
        split_key: str | None = None,
        scene_id: str | None = None,
        fresh: bool = False,
    ) -> dict[str, Any]:
        """Resolve the effective bundle manifest & optional draft overlay for evaluation."""
        ch_in = str(channel or "STABLE").strip().upper()
        if bundle_id:
            manifest = self.get_bundle(bundle_id)
            _require(
                manifest is not None,
                "BUNDLE_NOT_FOUND",
                f"Pinned bundle {bundle_id} not found.",
                status_code=404,
            )
            return {
                "channel": "PINNED",
                "bundle_id": bundle_id,
                "manifest": manifest,
                "draft": None,
            }

        if ch_in == "DRAFT":
            _require(
                bool(draft_author), "DRAFT_AUTHOR_REQUIRED", "channel=DRAFT requires draft_author."
            )
            draft = self.draft_get(draft_author)
            _require(
                draft is not None,
                "DRAFT_NOT_FOUND",
                f"Draft for {draft_author!r} not found.",
                status_code=404,
            )
            ptr = self.get_pointer("STABLE", fresh=fresh)
            manifest = (
                self.get_bundle(ptr["bundle_id"], expected_sha256=ptr.get("bundle_sha256"))
                if ptr
                else None
            )
            return {
                "channel": "DRAFT",
                "bundle_id": manifest["bundle_id"] if manifest else None,
                "manifest": manifest,
                "draft": draft,
            }

        # Check CANARY traffic split when channel is STABLE/AUTO and split_key is provided, or explicitly CANARY
        if ch_in == "CANARY":
            cptr = self.get_pointer("CANARY", fresh=fresh)
            _require(
                cptr is not None, "CANARY_NOT_SET", "CANARY pointer is not active.", status_code=404
            )
            manifest = self.get_bundle(cptr["bundle_id"], expected_sha256=cptr.get("bundle_sha256"))
            _require(
                manifest is not None,
                "BUNDLE_NOT_FOUND",
                f"Canary bundle {cptr['bundle_id']} missing.",
                status_code=500,
            )
            return {
                "channel": "CANARY",
                "bundle_id": cptr["bundle_id"],
                "manifest": manifest,
                "draft": None,
            }

        if split_key:
            cptr = self.get_pointer("CANARY", fresh=fresh)
            if cptr and int(cptr.get("share_pct", 0)) > 0:
                wl = cptr.get("scene_whitelist") or []
                if (not wl or (scene_id and scene_id in wl)) and canary_bucket(
                    str(split_key), cptr["bundle_id"]
                ) < int(cptr["share_pct"]):
                    manifest = self.get_bundle(
                        cptr["bundle_id"], expected_sha256=cptr.get("bundle_sha256")
                    )
                    if manifest is not None:
                        return {
                            "channel": "CANARY",
                            "bundle_id": cptr["bundle_id"],
                            "manifest": manifest,
                            "draft": None,
                        }

        ptr = self.get_pointer("STABLE", fresh=fresh)
        if ptr is None:
            return {"channel": "STABLE", "bundle_id": None, "manifest": None, "draft": None}
        manifest = self.get_bundle(ptr["bundle_id"], expected_sha256=ptr.get("bundle_sha256"))
        _require(
            manifest is not None,
            "BUNDLE_NOT_FOUND",
            f"STABLE bundle {ptr['bundle_id']} missing.",
            status_code=500,
        )
        return {
            "channel": "STABLE",
            "bundle_id": ptr["bundle_id"],
            "manifest": manifest,
            "draft": None,
        }

    def load_asset(
        self,
        name: str,
        *,
        channel: str = "STABLE",
        bundle_id: str | None = None,
        draft_author: str | None = None,
        split_key: str | None = None,
        scene_id: str | None = None,
        fresh: bool = False,
    ) -> dict[str, Any]:
        """Load one table/BKM with zero-downtime fallback to LegacyReadAdapter if not yet in BundleStore."""
        tname = self._valid_name(name)
        resolved = self.resolve_bundle(
            channel=channel,
            bundle_id=bundle_id,
            draft_author=draft_author,
            split_key=split_key,
            scene_id=scene_id,
            fresh=fresh,
        )
        draft = resolved["draft"]
        if draft is not None:
            if tname in draft.get("deletes", []):
                raise DmnCoreError(
                    "ASSET_NOT_FOUND", f"Asset {tname!r} was deleted in draft.", status_code=404
                )
            if tname in draft.get("puts", {}):
                meta = draft["puts"][tname]
                doc = self.get_object(meta["sha256"])
                _require(
                    doc is not None,
                    "OBJECT_MISSING",
                    f"Draft object missing for {tname!r}.",
                    status_code=500,
                )
                return {
                    "name": tname,
                    "kind": meta["kind"],
                    "sha256": meta["sha256"],
                    "channel": "DRAFT",
                    "bundle_id": resolved["bundle_id"],
                    "source": "KV_BUNDLE_DRAFT",
                    "doc": doc,
                }

        manifest = resolved["manifest"]
        if manifest is not None and tname in manifest.get("entries", {}):
            meta = manifest["entries"][tname]
            doc = self.get_object(meta["sha256"])
            _require(
                doc is not None,
                "OBJECT_MISSING",
                f"Bundle object missing for {tname!r}.",
                status_code=500,
            )
            return {
                "name": tname,
                "kind": meta["kind"],
                "sha256": meta["sha256"],
                "version_seq": meta.get("version_seq"),
                "channel": resolved["channel"],
                "bundle_id": resolved["bundle_id"],
                "source": "KV_BUNDLE",
                "doc": doc,
            }

        # Zero-downtime legacy read bridge
        if self._legacy_loader is not None and resolved["channel"] == "STABLE" and not bundle_id:
            legacy = self._legacy_loader(tname)
            if legacy is not None:
                return {
                    "name": tname,
                    "kind": "DECISION",
                    "sha256": sha256_doc(legacy),
                    "channel": "LEGACY_FALLBACK",
                    "bundle_id": None,
                    "source": "LEGACY_KV",
                    "doc": legacy,
                }

        raise DmnCoreError(
            "ASSET_NOT_FOUND",
            f"Asset {tname!r} not found in channel={resolved['channel']} bundle={resolved['bundle_id']}.",
            status_code=404,
        )

    def list_tables(
        self,
        *,
        channel: str = "STABLE",
        bundle_id: str | None = None,
        draft_author: str | None = None,
        prefix: str = "",
    ) -> dict[str, Any]:
        resolved = self.resolve_bundle(
            channel=channel,
            bundle_id=bundle_id,
            draft_author=draft_author,
            fresh=True,
        )
        manifest = resolved["manifest"]
        entries: dict[str, dict[str, Any]] = (
            deepcopy(manifest.get("entries", {})) if isinstance(manifest, dict) else {}
        )
        draft = resolved["draft"]
        if isinstance(draft, dict):
            for tname, meta in (draft.get("puts") or {}).items():
                prev_ver = entries.get(tname, {}).get("version_seq", 0)
                entries[tname] = {**meta, "version_seq": prev_ver + 1, "in_draft": True}
            for tname in draft.get("deletes") or []:
                entries.pop(tname, None)
        pfx = str(prefix or "").strip()
        rows = []
        for tname in sorted(entries):
            if pfx and not tname.startswith(pfx):
                continue
            meta = entries[tname]
            rows.append(
                {
                    "name": tname,
                    "kind": meta.get("kind", "DECISION"),
                    "sha256": meta.get("sha256"),
                    "bytes": meta.get("bytes"),
                    "version_seq": meta.get("version_seq", 1),
                    **({"in_draft": True} if meta.get("in_draft") else {}),
                }
            )
        return {
            "channel": resolved["channel"],
            "bundle_id": resolved["bundle_id"],
            "seq": int(manifest.get("seq", 0)) if isinstance(manifest, dict) else 0,
            "count": len(rows),
            "tables": rows,
        }

    # ---- Backup Export / Restore Import & GC ----

    def export_bundle(
        self, *, channel: str = "STABLE", bundle_id: str | None = None
    ) -> dict[str, Any]:
        resolved = self.resolve_bundle(channel=channel, bundle_id=bundle_id, fresh=True)
        manifest = resolved["manifest"]
        _require(
            manifest is not None,
            "BUNDLE_NOT_FOUND",
            f"No bundle available for channel={channel}.",
            status_code=404,
        )
        objects: dict[str, dict[str, Any]] = {}
        for meta in manifest["entries"].values():
            sha = meta["sha256"]
            if sha not in objects:
                doc = self.get_object(sha)
                _require(
                    doc is not None,
                    "OBJECT_MISSING",
                    f"Missing object {sha} during export.",
                    status_code=500,
                )
                objects[sha] = doc
        return {
            "schema": SCHEMA_EXPORT,
            "exported_at": utc_now(),
            "channel": resolved["channel"],
            "manifest": manifest,
            "objects": objects,
        }

    def import_bundle(
        self,
        export_doc: dict[str, Any],
        *,
        channel: str = "STABLE",
        actor: str = "backup-restore",
        summary: str = "",
        share_pct: int | None = None,
    ) -> dict[str, Any]:
        _require(
            isinstance(export_doc, dict) and export_doc.get("schema") == SCHEMA_EXPORT,
            "INVALID_EXPORT",
            "Expected dmn-core.bundle-export/v1 document.",
        )
        manifest = export_doc.get("manifest")
        objects = export_doc.get("objects")
        _require(
            isinstance(manifest, dict)
            and manifest.get("schema") == SCHEMA_MANIFEST
            and isinstance(objects, dict),
            "INVALID_EXPORT",
            "Export must contain manifest and objects.",
        )
        if share_pct is not None:
            _require(
                isinstance(share_pct, int)
                and not isinstance(share_pct, bool)
                and 0 <= share_pct <= 100,
                "INVALID_CANARY_SHARE",
                "share_pct must be an integer 0..100.",
            )
        aid = self._valid_author(actor)
        ch = self._valid_channel(channel)
        with _WRITE_LOCK:
            # Verify & store all objects first
            written = 0
            for name, meta in manifest["entries"].items():
                sha = meta["sha256"]
                doc = objects.get(sha)
                _require(
                    doc is not None, "EXPORT_OBJECT_MISSING", f"Missing object {sha} for {name}."
                )
                info = self.put_object(doc)
                _require(
                    info["sha256"] == sha,
                    "EXPORT_DIGEST_MISMATCH",
                    f"Object digest mismatch for {name}: expected {sha}, got {info['sha256']}.",
                )
                if not info["deduplicated"]:
                    written += 1

            cur = self.get_pointer(ch, fresh=True)
            next_seq = (int(cur["seq"]) if cur else 0) + 1
            now = utc_now()
            core_manifest = {
                "schema": SCHEMA_MANIFEST,
                "seq": next_seq,
                "parent_bundle_id": cur["bundle_id"] if cur else None,
                "created_at": now,
                "actor": aid,
                "summary": str(summary or f"Imported from {manifest.get('bundle_id', 'backup')}")[
                    :200
                ],
                "entries": dict(sorted(manifest["entries"].items())),
                "validation_sha256": manifest.get("validation_sha256", ""),
            }
            bsha = sha256_doc(core_manifest)
            new_id = f"bnd_{next_seq:06d}_{bsha[:8]}"
            new_manifest = {**core_manifest, "bundle_id": new_id, "bundle_sha256": bsha}
            self._put_bundle(new_manifest)
            next_ptr: dict[str, Any] = {
                "channel": ch,
                "seq": next_seq,
                "bundle_id": new_id,
                "bundle_sha256": bsha,
                "parent_bundle_id": cur["bundle_id"] if cur else None,
                "updated_at": now,
                "actor": aid,
                "summary": new_manifest["summary"],
            }
            if ch == "CANARY":
                if share_pct is not None:
                    next_ptr["share_pct"] = share_pct
                    next_ptr["split_field"] = str((cur or {}).get("split_field", "session_id"))
                    next_ptr["scene_whitelist"] = list((cur or {}).get("scene_whitelist") or [])
                elif cur is not None:
                    next_ptr["share_pct"] = int(cur.get("share_pct", 0))
                    next_ptr["split_field"] = str(cur.get("split_field", "session_id"))
                    next_ptr["scene_whitelist"] = list(cur.get("scene_whitelist") or [])
            self._set_pointer(ch, next_ptr)
            self._append_history(
                {
                    "action": "IMPORT",
                    "channel": ch,
                    "seq": next_seq,
                    "bundle_id": new_id,
                    "parent_bundle_id": cur["bundle_id"] if cur else None,
                    "bundle_sha256": bsha,
                    "actor": aid,
                    "at": now,
                    "summary": new_manifest["summary"],
                }
            )
            return {
                "imported": True,
                "channel": ch,
                "bundle_id": new_id,
                "seq": next_seq,
                "objects_total": len(objects),
                "objects_written": written,
            }

    def gc_plan(
        self, *, keep_bundles: int = 30, active_authors: list[str] | None = None
    ) -> dict[str, Any]:
        _require(
            isinstance(keep_bundles, int)
            and not isinstance(keep_bundles, bool)
            and 1 <= keep_bundles <= MAX_HISTORY,
            "INVALID_GC_KEEP",
            f"keep_bundles must be 1..{MAX_HISTORY}.",
        )
        hist = self.history(MAX_HISTORY)
        keep_ids: set[str] = set()
        for ch in CHANNELS:
            p = self.get_pointer(ch, fresh=True)
            if p and p.get("bundle_id"):
                keep_ids.add(p["bundle_id"])
        for h in hist[:keep_bundles]:
            if h.get("bundle_id"):
                keep_ids.add(h["bundle_id"])

        keep_objects: set[str] = set()
        total_live_bytes = 0
        for bid in sorted(keep_ids):
            b = self.get_bundle(bid)
            if b:
                for meta in b["entries"].values():
                    if meta["sha256"] not in keep_objects:
                        keep_objects.add(meta["sha256"])
                        total_live_bytes += int(meta.get("bytes", 0))

        for aid in active_authors or []:
            d = self.draft_get(aid)
            if d:
                if d.get("base_bundle_id"):
                    keep_ids.add(d["base_bundle_id"])
                for meta in d.get("puts", {}).values():
                    keep_objects.add(meta["sha256"])

        all_hist_ids = {h["bundle_id"] for h in hist if h.get("bundle_id")}
        reclaim_bundles = sorted(all_hist_ids - keep_ids)
        reclaim_objects: set[str] = set()
        reclaim_bytes = 0
        for bid in reclaim_bundles:
            b = self.get_bundle(bid)
            if not b:
                continue
            for meta in b["entries"].values():
                sha = meta["sha256"]
                if sha not in keep_objects and sha not in reclaim_objects:
                    reclaim_objects.add(sha)
                    reclaim_bytes += int(meta.get("bytes", 0))

        plan = {
            "keep_bundles": sorted(keep_ids),
            "reclaim_bundles": reclaim_bundles,
            "reclaim_objects": sorted(reclaim_objects),
            "live_object_count": len(keep_objects),
            "live_object_bytes": total_live_bytes,
            "reclaim_object_bytes": reclaim_bytes,
        }
        plan["plan_sha256"] = sha256_doc(plan)
        return plan

    def gc_apply(
        self,
        *,
        keep_bundles: int = 30,
        plan_sha256: str,
        active_authors: list[str] | None = None,
    ) -> dict[str, Any]:
        with _WRITE_LOCK:
            plan = self.gc_plan(keep_bundles=keep_bundles, active_authors=active_authors)
            _require(
                plan["plan_sha256"] == plan_sha256,
                "GC_PLAN_CHANGED",
                "GC plan changed since preview; re-run gc_plan before applying.",
                status_code=409,
            )
            deleted_bundles = 0
            for bid in plan["reclaim_bundles"]:
                if self._kv_delete(BUNDLE_PREFIX + bid):
                    deleted_bundles += 1
                self.cache.remove_bundle(self._storage_id, bid)
            deleted_objects = 0
            for sha in plan["reclaim_objects"]:
                if self._kv_delete(OBJ_PREFIX + sha):
                    deleted_objects += 1
                self.cache.remove_object(sha)
            return {
                "applied": True,
                "deleted_bundles": deleted_bundles,
                "deleted_objects": deleted_objects,
                "reclaimed_bytes": plan["reclaim_object_bytes"],
                "plan_sha256": plan_sha256,
            }

    def status(self) -> dict[str, Any]:
        stable = self.get_pointer("STABLE", fresh=True)
        canary = self.get_pointer("CANARY", fresh=True)
        stable_bundle = self.get_bundle(stable["bundle_id"]) if stable else None
        return {
            "backend": "KVBundleStore",
            "stable": stable,
            "canary": canary,
            "stable_asset_count": len(stable_bundle["entries"]) if stable_bundle else 0,
            "history_count": len(self.history(MAX_HISTORY)),
            "cache": self.cache.stats(),
        }
