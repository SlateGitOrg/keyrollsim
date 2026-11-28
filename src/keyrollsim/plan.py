"""YAML rollover plans: keys, TTLs, propagation delays and timed events.

A plan is a schedule of actions on a zone's keys, in integer seconds from ``start``:

* ``publish-key`` / ``remove-key``: add or remove a DNSKEY in the zone's DNSKEY RRset.
* ``start-signing`` / ``stop-signing``: a ZSK signs (or stops signing) the data RRsets; a KSK signs
  (or stops signing) the DNSKEY RRset.
* ``add-ds`` / ``remove-ds``: the parent publishes or withdraws the DS record for a KSK.

Events that share a timestamp are applied together, in the order they are written.
"""

from __future__ import annotations

import json
from collections.abc import Iterable
from dataclasses import dataclass, field, replace
from datetime import datetime
from pathlib import Path
from typing import Any

import yaml

from .sign import ALG_ECDSAP256SHA256, ALG_ED25519
from .timeutil import format_iso, parse_iso
from .wire import normalize_name

ACTIONS = (
    "publish-key",
    "start-signing",
    "stop-signing",
    "remove-key",
    "add-ds",
    "remove-ds",
)
ROLES = ("ksk", "zsk")
INITIAL_FLAGS = ("published", "signing", "ds")
DEFAULT_START = "2027-01-01T00:00:00Z"


class PlanError(ValueError):
    """The plan is malformed or schedules an impossible action."""


@dataclass(frozen=True)
class KeySpec:
    name: str
    role: str
    algorithm: int
    seed: int
    initial: frozenset[str] = frozenset()


@dataclass(frozen=True)
class Event:
    at: int
    action: str
    key: str

    def describe(self) -> str:
        return f"t={self.at} {self.action} {self.key}"


@dataclass(frozen=True)
class Plan:
    name: str
    zone: str
    start: int
    dnskey_ttl: int
    data_ttl: int
    ds_ttl: int
    dprp: int
    dprp_parent: int
    keys: tuple[KeySpec, ...]
    events: tuple[Event, ...]
    query: str = "www.example.test."
    description: str = ""
    index: dict[str, KeySpec] = field(init=False, repr=False, compare=False, hash=False)

    def __post_init__(self) -> None:
        object.__setattr__(self, "index", {k.name: k for k in self.keys})

    def key(self, name: str) -> KeySpec:
        return self.index[name]

    def with_events(self, events: Iterable[Event]) -> Plan:
        return replace(self, events=tuple(events))


@dataclass(frozen=True)
class State:
    """Which keys are in the DNSKEY RRset, which are signing, which have a DS at the parent."""

    at: int
    published: frozenset[str]
    signing: frozenset[str]
    ds: frozenset[str]


# --- state replay and validation ---------------------------------------------------------------


def ordered_events(plan: Plan) -> list[tuple[int, Event]]:
    """Events by time; ties keep the order they were written. Returns (written index, event)."""
    return sorted(enumerate(plan.events), key=lambda pair: (pair[1].at, pair[0]))


def initial_state(plan: Plan) -> State:
    def having(flag: str) -> frozenset[str]:
        return frozenset(k.name for k in plan.keys if flag in k.initial)

    return State(0, having("published"), having("signing"), having("ds"))


def _apply(plan: Plan, state: State, index: int, event: Event) -> State:
    where = f"events[{index}] ({event.describe()})"
    spec = plan.index.get(event.key)
    if spec is None:
        raise PlanError(f"{where}: unknown key {event.key!r}")
    published, signing, ds = set(state.published), set(state.signing), set(state.ds)
    name = event.key
    if event.action == "publish-key":
        if name in published:
            raise PlanError(f"{where}: key {name!r} is already published")
        published.add(name)
    elif event.action == "start-signing":
        if name not in published:
            raise PlanError(f"{where}: cannot sign with {name!r}, it is not published")
        if name in signing:
            raise PlanError(f"{where}: key {name!r} is already signing")
        signing.add(name)
    elif event.action == "stop-signing":
        if name not in signing:
            raise PlanError(f"{where}: key {name!r} is not signing")
        signing.discard(name)
    elif event.action == "remove-key":
        if name not in published:
            raise PlanError(f"{where}: key {name!r} is not published")
        if name in signing:
            raise PlanError(f"{where}: cannot remove {name!r} while it is still signing")
        published.discard(name)
    elif event.action == "add-ds":
        if spec.role != "ksk":
            raise PlanError(f"{where}: only a ksk can have a DS record, {name!r} is a zsk")
        if name in ds:
            raise PlanError(f"{where}: DS for {name!r} is already published")
        ds.add(name)
    elif event.action == "remove-ds":
        if name not in ds:
            raise PlanError(f"{where}: no DS for {name!r} to remove")
        ds.discard(name)
    return State(event.at, frozenset(published), frozenset(signing), frozenset(ds))


def replay(plan: Plan) -> list[State]:
    """The state after each distinct event time (plus the initial state at index 0).

    Raises PlanError at the first impossible event, naming it.
    """
    state = initial_state(plan)
    _check_state(plan, state, "initial state")
    states = [state]
    ordered = ordered_events(plan)
    pos = 0
    while pos < len(ordered):
        at = ordered[pos][1].at
        while pos < len(ordered) and ordered[pos][1].at == at:
            index, event = ordered[pos]
            state = _apply(plan, state, index, event)
            pos += 1
        _check_state(plan, state, f"state at t={at}")
        states.append(state)
    return states


def _check_state(plan: Plan, state: State, label: str) -> None:
    for name in state.signing - state.published:
        raise PlanError(f"{label}: {name!r} signs but is not published")
    if not any(plan.index[n].role == "ksk" for n in state.published):
        raise PlanError(f"{label}: no KSK is published")


def validate_plan(plan: Plan) -> None:
    """Structural checks, then a full replay so impossible events are reported by name."""
    if not plan.keys:
        raise PlanError("plan defines no keys")
    for value, label in (
        (plan.dnskey_ttl, "ttl.dnskey"),
        (plan.data_ttl, "ttl.data"),
        (plan.ds_ttl, "ttl.ds"),
    ):
        if value <= 0:
            raise PlanError(f"{label} must be positive")
    if plan.dprp < 0 or plan.dprp_parent < 0:
        raise PlanError("propagation delays must not be negative")
    for event in plan.events:
        if event.at < 0:
            raise PlanError(f"{event.describe()}: time must not be negative")
    replay(plan)


# --- YAML --------------------------------------------------------------------------------------


def _int(value: Any, label: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise PlanError(f"{label} must be an integer, got {value!r}")
    return value


def _timestamp(value: Any) -> int:
    if isinstance(value, datetime):
        return parse_iso(value.isoformat())
    return parse_iso(str(value))


def parse_plan(text: str) -> Plan:
    try:
        raw = yaml.safe_load(text)
    except yaml.YAMLError as exc:
        raise PlanError(f"invalid YAML: {exc}") from exc
    if not isinstance(raw, dict):
        raise PlanError("a plan is a YAML mapping")
    try:
        ttl = raw["ttl"]
        keys = []
        for name, spec in raw["keys"].items():
            role = spec["role"]
            if role not in ROLES:
                raise PlanError(f"key {name!r}: role must be ksk or zsk")
            algorithm = _int(spec.get("algorithm", ALG_ED25519), f"key {name!r} algorithm")
            if algorithm not in (ALG_ED25519, ALG_ECDSAP256SHA256):
                raise PlanError(f"key {name!r}: unsupported algorithm {algorithm}")
            initial = frozenset(spec.get("initial", []))
            if not initial <= set(INITIAL_FLAGS):
                raise PlanError(f"key {name!r}: initial must be a subset of {INITIAL_FLAGS}")
            keys.append(
                KeySpec(
                    str(name), role, algorithm, _int(spec["seed"], f"key {name!r} seed"), initial
                )
            )
        events = []
        for number, item in enumerate(raw.get("events", [])):
            action = item["action"]
            if action not in ACTIONS:
                raise PlanError(f"events[{number}]: unknown action {action!r}")
            events.append(Event(_int(item["at"], f"events[{number}].at"), action, str(item["key"])))
        plan = Plan(
            name=str(raw.get("name", "plan")),
            zone=normalize_name(str(raw.get("zone", "example.test."))),
            start=_timestamp(raw.get("start", DEFAULT_START)),
            dnskey_ttl=_int(ttl["dnskey"], "ttl.dnskey"),
            data_ttl=_int(ttl["data"], "ttl.data"),
            ds_ttl=_int(ttl["ds"], "ttl.ds"),
            dprp=_int(raw["dprp"], "dprp"),
            dprp_parent=_int(raw["dprp_parent"], "dprp_parent"),
            keys=tuple(keys),
            events=tuple(events),
            query=normalize_name(str(raw.get("query", "www.example.test."))),
            description=str(raw.get("description", "")).strip(),
        )
    except KeyError as exc:
        raise PlanError(f"missing field {exc.args[0]!r}") from exc
    except (AttributeError, TypeError) as exc:
        raise PlanError(f"malformed plan: {exc}") from exc
    validate_plan(plan)
    return plan


def load_plan(path: str | Path) -> Plan:
    return parse_plan(Path(path).read_text(encoding="utf-8"))


def dump_plan(plan: Plan) -> str:
    """Serialise to the YAML shape ``parse_plan`` reads."""
    lines = [f"name: {plan.name}"]
    if plan.description:
        lines.append("description: " + json.dumps(plan.description))
    lines += [
        f"zone: {plan.zone}",
        f'start: "{format_iso(plan.start)}"',
        f"query: {plan.query}",
        f"ttl: {{dnskey: {plan.dnskey_ttl}, data: {plan.data_ttl}, ds: {plan.ds_ttl}}}",
        f"dprp: {plan.dprp}",
        f"dprp_parent: {plan.dprp_parent}",
        "keys:",
    ]
    for key in plan.keys:
        initial = ", ".join(f for f in INITIAL_FLAGS if f in key.initial)
        lines.append(
            f"  {key.name}: {{role: {key.role}, algorithm: {key.algorithm}, seed: {key.seed}, "
            f"initial: [{initial}]}}"
        )
    lines.append("events:")
    for event in plan.events:
        lines.append(f"  - {{at: {event.at}, action: {event.action}, key: {event.key}}}")
    return "\n".join(lines) + "\n"
