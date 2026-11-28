"""RFC 7583 minimum rollover timelines, emitted as plans.

Zone re-signing is assumed to be instantaneous (RFC 7583's Dsgn and Dreg terms are zero), so every
wait is a propagation delay plus a TTL:

* ZSK pre-publish: publish the new key, wait ``Dprp + TTL(DNSKEY)``, switch signing to the new key,
  wait ``Dprp + TTL(data)``, remove the old key.
* ZSK double-signature: publish the new key and sign with both at once, wait
  ``Dprp + max(TTL(DNSKEY), TTL(data))``, then stop signing with and remove the old key.
* KSK double-DS: add the new DS at the parent, wait ``DprpP + TTL(DS)``, swap the DNSKEY (new
  KSK in, old KSK out), wait ``Dprp + TTL(DNSKEY)``, remove the old DS.
"""

from __future__ import annotations

from dataclasses import dataclass

from .plan import Event, KeySpec, Plan, validate_plan
from .sign import ALG_ED25519
from .timeutil import format_iso, parse_iso
from .wire import normalize_name

PREPUBLISH_ZSK = "prepublish-zsk"
DOUBLE_SIGNATURE_ZSK = "double-signature-zsk"
DOUBLE_DS = "double-ds"
METHODS = (PREPUBLISH_ZSK, DOUBLE_SIGNATURE_ZSK, DOUBLE_DS)

DEFAULT_START = "2027-01-01T00:00:00Z"
ZONE = "example.test."
QUERY = "www.example.test."


@dataclass(frozen=True)
class Params:
    dnskey_ttl: int
    data_ttl: int
    ds_ttl: int
    dprp: int
    dprp_parent: int


@dataclass(frozen=True)
class Timeline:
    plan: Plan
    constrained: tuple[int, ...]  # times of the steps whose timing the RFC bounds from below


def _make_plan(
    method: str, params: Params, keys: list[KeySpec], events: list[Event], start: str
) -> Plan:
    plan = Plan(
        name=method,
        zone=normalize_name(ZONE),
        start=parse_iso(start),
        dnskey_ttl=params.dnskey_ttl,
        data_ttl=params.data_ttl,
        ds_ttl=params.ds_ttl,
        dprp=params.dprp,
        dprp_parent=params.dprp_parent,
        keys=tuple(keys),
        events=tuple(events),
        query=QUERY,
        description=f"RFC 7583 minimum timeline for {method}",
    )
    validate_plan(plan)
    return plan


def build(
    method: str, params: Params, algorithm: int = ALG_ED25519, start: str = DEFAULT_START
) -> Timeline:
    """The earliest schedule RFC 7583 allows for ``method`` with the given TTLs and delays."""
    live = frozenset({"published", "signing"})
    if method == PREPUBLISH_ZSK:
        t1 = params.dprp + params.dnskey_ttl
        t2 = t1 + params.dprp + params.data_ttl
        keys = [
            KeySpec("ksk", "ksk", algorithm, 11, live | {"ds"}),
            KeySpec("old-zsk", "zsk", algorithm, 21, live),
            KeySpec("new-zsk", "zsk", algorithm, 22),
        ]
        events = [
            Event(0, "publish-key", "new-zsk"),
            Event(t1, "start-signing", "new-zsk"),
            Event(t1, "stop-signing", "old-zsk"),
            Event(t2, "remove-key", "old-zsk"),
        ]
        return Timeline(_make_plan(method, params, keys, events, start), (t1, t2))
    if method == DOUBLE_SIGNATURE_ZSK:
        t1 = params.dprp + max(params.dnskey_ttl, params.data_ttl)
        keys = [
            KeySpec("ksk", "ksk", algorithm, 11, live | {"ds"}),
            KeySpec("old-zsk", "zsk", algorithm, 21, live),
            KeySpec("new-zsk", "zsk", algorithm, 22),
        ]
        events = [
            Event(0, "publish-key", "new-zsk"),
            Event(0, "start-signing", "new-zsk"),
            Event(t1, "stop-signing", "old-zsk"),
            Event(t1, "remove-key", "old-zsk"),
        ]
        return Timeline(_make_plan(method, params, keys, events, start), (t1,))
    if method == DOUBLE_DS:
        t1 = params.dprp_parent + params.ds_ttl
        t2 = t1 + params.dprp + params.dnskey_ttl
        keys = [
            KeySpec("old-ksk", "ksk", algorithm, 11, live | {"ds"}),
            KeySpec("new-ksk", "ksk", algorithm, 12),
            KeySpec("zsk", "zsk", algorithm, 21, live),
        ]
        events = [
            Event(0, "add-ds", "new-ksk"),
            Event(t1, "publish-key", "new-ksk"),
            Event(t1, "start-signing", "new-ksk"),
            Event(t1, "stop-signing", "old-ksk"),
            Event(t1, "remove-key", "old-ksk"),
            Event(t2, "remove-ds", "old-ksk"),
        ]
        return Timeline(_make_plan(method, params, keys, events, start), (t1, t2))
    raise ValueError(f"unknown method {method!r}; choose one of {', '.join(METHODS)}")


def format_table(plan: Plan) -> str:
    """Fixed-width table of the plan's events: seconds, UTC time, action, key."""
    rows = [("t (s)", "UTC", "action", "key")]
    rows += [
        (str(e.at), format_iso(plan.start + e.at), e.action, e.key)
        for e in sorted(plan.events, key=lambda e: e.at)
    ]
    widths = [max(len(row[col]) for row in rows) for col in range(4)]
    lines = []
    for number, row in enumerate(rows):
        cells = [
            row[0].rjust(widths[0]),
            row[1].ljust(widths[1]),
            row[2].ljust(widths[2]),
            row[3],
        ]
        lines.append("  ".join(cells).rstrip())
        if number == 0:
            lines.append("  ".join("-" * w for w in widths))
    return "\n".join(lines)
