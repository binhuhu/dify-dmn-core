"""The route_table_store tool's ops, in one place: which ops the tool takes (ENTRY_OPS) and the list its refusal of any other
op names (OP_INVALID_LISTED).

Before 2026-11-28 the tool's _invoke spelled the accepted set as a chain of sixteen tests and built the refusal's list
from a second, shorter set of names; the tool's llm_description is a third list. tests/test_store_ops.py now holds all
three against this module.

OP_INVALID_LISTED is 0.5.38's list, word for word (coordination ruling 152: an old call answers as it did). The ops added
since (capability_vocabulary, scene_catalog, v2_vocabulary, setting, alias_reads, cases / cases_check / cases_save,
deactivate / reactivate / lifecycle) are named in the op parameter's description, not in this refusal. Widening the
refusal's text is a change of an answer, for Brian to decide (see docs/reviews, 外部评审 0.5.47 逐条核)."""

from dmn_client.alias_reads import OP as ALIAS_READS
from dmn_client.catalog import OP as CATALOG
from dmn_client.catalog import SCENE_OP as SCENE_CATALOG
from dmn_client.route_store import CHECK, OPS, UNDO
from dmn_client.save_gate import CASES_SAVE
from dmn_client.save_gate import OPS as GATE_OPS
from dmn_client.scene_bundle import OPS as BUNDLE_OPS
from dmn_client.settings import OP as SETTING
from dmn_client.storage_care import CARE_OPS, PRUNE
from dmn_client.table_lifecycle import DEACTIVATE
from dmn_client.table_lifecycle import OPS as LIFECYCLE_OPS
from dmn_client.two_state import (
    CAPABILITY_VOCABULARY,
    DRAFT_OPS,
    LEDGER,
    VOCABULARY,
    WRITERS_OPS,
)
from dmn_client.vocabulary import V2_VOCABULARY

ENTRY_OPS = frozenset(
    (
        *OPS,
        UNDO,
        CHECK,
        *DRAFT_OPS,
        VOCABULARY,
        *WRITERS_OPS,
        *CARE_OPS,
        *BUNDLE_OPS,
        LEDGER,
        CATALOG,
        CAPABILITY_VOCABULARY,
        SCENE_CATALOG,
        V2_VOCABULARY,
        SETTING,
        ALIAS_READS,
        *GATE_OPS,
        *LIFECYCLE_OPS,
    )
)

OP_INVALID_LISTED = (
    *OPS,
    UNDO,
    CHECK,
    *DRAFT_OPS,
    VOCABULARY,
    *WRITERS_OPS,
    *CARE_OPS,
    LEDGER,
    CATALOG,
    *BUNDLE_OPS,
)

# 2026-11-28 (外部评审 0.5.47 清单第 9 件): the writes whose body names the head version the caller read, expected_version.
# Each is checked by core.need_head against the head read inside the write lock (two_state._MUTATION_LOCK) and refused
# with ROUTE_TABLE_STALE (409) when it is not the head. REQUIRED: as before 2026-11-28 (deactivate: on each table of the
# group). OPTIONAL: left out, the op answers exactly as before. The tool's body_json description names both lists
# (tests/test_store_ops.py holds it against these two).
EXPECTED_VERSION_REQUIRED = ("save", PRUNE, DEACTIVATE)
EXPECTED_VERSION_OPTIONAL = (CASES_SAVE,)
