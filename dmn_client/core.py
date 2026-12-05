"""The plugin's shared base: the refusal every check raises, the canonical JSON every digest is taken over, and the time
stamp every stored record carries. A leaf module: it imports nothing from dmn_client, and every other module may import
it (tests/test_module_layers.py holds both).

Moved here from route_table.py without change; route_table re-exports the same objects (``route_table.RouteTableError is
core.RouteTableError``), so old imports answer as before."""

import hashlib
import json

# the stored records' time stamp (UTC, seconds)
STAMP = "%Y-%m-%dT%H:%M:%SZ"


class RouteTableError(Exception):
    """User-facing validation error; message is shown in the editor as is."""

    def __init__(self, code, message, path=""):
        super().__init__(message)
        self.code, self.message, self.path = code, message, path


def canon(value):
    """Same canonical JSON as the admission builder (scene_data.canon), so template refs match the published model."""
    return json.dumps(
        value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False
    )


def digest(value):
    return hashlib.sha256(canon(value).encode()).hexdigest()


def _need(ok, code, message, path=""):
    if not ok:
        raise RouteTableError(code, message, path)


# 2026-11-28 (外部评审 0.5.47 D2, 清单第 9 件): the one rule of a write that names the head version it read
# (expected_version): it is an int and it is the head read now; otherwise ROUTE_TABLE_STALE (409). The caller reads the
# head and writes inside this process's write lock (two_state._MUTATION_LOCK), so the read, this check and the write are
# one step against every other write in the process. Each caller says its own sentence.
STALE = "ROUTE_TABLE_STALE"


def need_head(expected, have, message, path="expected_version"):
    _need(type(expected) is int and expected == have, STALE, message, path)
