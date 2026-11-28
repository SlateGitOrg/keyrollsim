"""Resolver cache model and exhaustive rollover check, in integer seconds.

Three RRsets matter to a validating resolver: the parent's DS RRset, the zone's DNSKEY RRset and a
data RRset (with their signatures). Each change of one of them creates a new *version*. Version
``v`` may sit in some resolver's cache at time ``t`` if and only if::

    publish(v) <= t < superseded(v) + Dprp + TTL

(``DprpP`` and the DS TTL for DS versions; the first version has no publish time). At each critical
instant the simulator enumerates every combination of possibly cached versions, builds the zone
records for it with the real signer and validates them with the real validator.
"""

from __future__ import annotations

import itertools
from dataclasses import dataclass, replace

from . import wire
from .parent import build_parent, trust_anchor
from .plan import Event, Plan, State, replay
from .sign import KSK_FLAGS, ZSK_FLAGS, SigningKey, sign_rrset
from .validate import Verdict, establish_trust, validate_answer
from .wire import RR
from .zonefile import Zone

KINDS = ("DS", "DNSKEY", "data")
A_RECORD = bytes([192, 0, 2, 10])
SIGNATURE_MARGIN = 10 * 365 * 86400


@dataclass(frozen=True)
class Version:
    """One state of an RRset (and its signatures) between two zone changes."""

    kind: str
    index: int
    start: int | None  # None for the version that exists before the plan begins
    end: int | None  # when it was superseded; None while current
    members: tuple[str, ...]  # keys in the set (DS, DNSKEY) or keys signing it (data)
    signers: tuple[str, ...] = ()  # DNSKEY version only: KSKs signing the DNSKEY RRset

    def label(self) -> str:
        names = ", ".join(self.members)
        if self.kind == "DNSKEY":
            return f"DNSKEY v{self.index} [{names}] signed by [{', '.join(self.signers)}]"
        if self.kind == "data":
            return f"data v{self.index} signed by [{names}]"
        return f"DS v{self.index} [{names}]"

    def window_end(self, delay: int, ttl: int) -> int | None:
        return None if self.end is None else self.end + delay + ttl


@dataclass(frozen=True)
class Combination:
    ds: Version
    dnskey: Version
    data: Version
    verdict: Verdict


@dataclass(frozen=True)
class Instant:
    t: int
    live: tuple[tuple[Version, ...], tuple[Version, ...], tuple[Version, ...]]
    combinations: int
    bogus: tuple[Combination, ...]


@dataclass(frozen=True)
class Report:
    plan: Plan
    versions: tuple[tuple[Version, ...], tuple[Version, ...], tuple[Version, ...]]
    instants: tuple[Instant, ...]

    @property
    def safe(self) -> bool:
        return self.first_bogus is None

    @property
    def first_bogus(self) -> Instant | None:
        return next((i for i in self.instants if i.bogus), None)

    @property
    def combinations(self) -> int:
        return sum(i.combinations for i in self.instants)


def cache_delays(plan: Plan) -> dict[str, tuple[int, int]]:
    """(propagation delay, TTL) per RRset kind."""
    return {
        "DS": (plan.dprp_parent, plan.ds_ttl),
        "DNSKEY": (plan.dprp, plan.dnskey_ttl),
        "data": (plan.dprp, plan.data_ttl),
    }


def may_be_cached(version: Version, t: int, delay: int, ttl: int) -> bool:
    """The rule from the module docstring."""
    if version.start is not None and t < version.start:
        return False
    end = version.window_end(delay, ttl)
    return end is None or t < end


def build_versions(plan: Plan) -> tuple[tuple[Version, ...], ...]:
    """Version lists for DS, DNSKEY and data, derived by replaying the plan."""
    states = replay(plan)

    def project(state: State) -> tuple[tuple, tuple, tuple]:
        ksk_signers = tuple(sorted(k for k in state.signing if plan.index[k].role == "ksk"))
        zsk_signers = tuple(sorted(k for k in state.signing if plan.index[k].role == "zsk"))
        return (
            tuple(sorted(state.ds)),
            (tuple(sorted(state.published)), ksk_signers),
            zsk_signers,
        )

    lists: list[list[Version]] = [[], [], []]
    for state in states:
        proj = project(state)
        for slot, kind in enumerate(KINDS):
            current = lists[slot][-1] if lists[slot] else None
            value = proj[slot]
            members, signers = value if kind == "DNSKEY" else (value, ())
            if current is not None and (current.members, current.signers) == (members, signers):
                continue
            start = None if current is None else state.at
            if current is not None:
                lists[slot][-1] = replace(current, end=state.at)
            lists[slot].append(Version(kind, len(lists[slot]), start, None, members, signers))
    return tuple(tuple(v) for v in lists)


class Materialiser:
    """Builds the records for a combination of versions and validates them (memoised)."""

    def __init__(self, plan: Plan) -> None:
        self.plan = plan
        flags = {"ksk": KSK_FLAGS, "zsk": ZSK_FLAGS}
        self.keys = {
            k.name: SigningKey.from_seed(k.algorithm, k.seed, flags[k.role]) for k in plan.keys
        }
        self.inception = plan.start - SIGNATURE_MARGIN
        self.expiration = plan.start + SIGNATURE_MARGIN
        self._dnskey_cache: dict[tuple, list[RR]] = {}
        self._data_cache: dict[tuple, list[RR]] = {}
        self._verdicts: dict[tuple, Verdict] = {}

    def parent(self, ds: Version) -> Zone:
        rdatas = [wire.ds_rdata(self.plan.zone, self.keys[n].dnskey) for n in ds.members]
        return build_parent(self.plan.zone, rdatas, self.plan.ds_ttl)

    def dnskey_records(self, version: Version) -> list[RR]:
        key = (version.members, version.signers)
        if key not in self._dnskey_cache:
            zone = self.plan.zone
            rrset = [
                RR(zone, wire.DNSKEY, self.plan.dnskey_ttl, self.keys[n].dnskey)
                for n in version.members
            ]
            sigs = [
                sign_rrset(rrset, self.keys[n], zone, self.inception, self.expiration)
                for n in version.signers
            ]
            self._dnskey_cache[key] = rrset + sigs
        return self._dnskey_cache[key]

    def data_records(self, version: Version) -> list[RR]:
        key = version.members
        if key not in self._data_cache:
            rrset = [RR(self.plan.query, wire.A, self.plan.data_ttl, A_RECORD)]
            sigs = [
                sign_rrset(rrset, self.keys[n], self.plan.zone, self.inception, self.expiration)
                for n in version.members
            ]
            self._data_cache[key] = rrset + sigs
        return self._data_cache[key]

    def child(self, dnskey: Version, data: Version) -> Zone:
        return Zone(self.plan.zone, self.dnskey_records(dnskey) + self.data_records(data))

    def validate(self, ds: Version, dnskey: Version, data: Version, now: int) -> Verdict:
        # The key leaves out `now` on purpose: it is sound only because every plan signature is
        # valid for SIGNATURE_MARGIN (ten years) either side of the plan start, so no verdict here
        # depends on expiry. Rethink this memo before changing SIGNATURE_MARGIN.
        memo = (ds.members, dnskey.members, dnskey.signers, data.members)
        if memo not in self._verdicts:
            parent, child = self.parent(ds), self.child(dnskey, data)
            trust = establish_trust(parent, child, [trust_anchor()], now)
            self._verdicts[memo] = validate_answer(trust, child, self.plan.query, wire.A, now)
        return self._verdicts[memo]


def critical_instants(plan: Plan, versions: tuple[tuple[Version, ...], ...]) -> list[int]:
    """Start of every interval in which the set of possibly cached versions is constant."""
    delays = cache_delays(plan)
    times = {0} | {event.at for event in plan.events}
    for kind, chain in zip(KINDS, versions, strict=True):
        for version in chain:
            end = version.window_end(*delays[kind])
            if end is not None:
                times.add(end)
    return sorted(times)


def simulate(plan: Plan, materialiser: Materialiser | None = None) -> Report:
    """Validate every combination of possibly cached versions at every critical instant."""
    mat = materialiser or Materialiser(plan)
    versions = build_versions(plan)
    delays = cache_delays(plan)
    instants = []
    for t in critical_instants(plan, versions):
        live = tuple(
            tuple(v for v in chain if may_be_cached(v, t, *delays[kind]))
            for kind, chain in zip(KINDS, versions, strict=True)
        )
        bad = []
        count = 0
        for ds, dnskey, data in itertools.product(*live):
            count += 1
            verdict = mat.validate(ds, dnskey, data, plan.start + t)
            if not verdict.is_secure:
                bad.append(Combination(ds, dnskey, data, verdict))
        instants.append(Instant(t, live, count, tuple(bad)))
    return Report(plan, versions, tuple(instants))


# --- repair ------------------------------------------------------------------------------------


def shift_from(plan: Plan, t0: int, delta: int) -> Plan:
    """Delay every event at or after ``t0`` by ``delta`` seconds."""
    return plan.with_events(
        Event(e.at + delta if e.at >= t0 else e.at, e.action, e.key) for e in plan.events
    )


def shift_step(plan: Plan, t: int, delta: int) -> Plan:
    """Move only the events scheduled at ``t`` by ``delta`` seconds (negative = earlier)."""
    return plan.with_events(
        Event(e.at + delta if e.at == t else e.at, e.action, e.key) for e in plan.events
    )


@dataclass(frozen=True)
class RepairStep:
    old_at: int
    new_at: int
    events: tuple[Event, ...]  # the events at old_at, as originally scheduled

    @property
    def delay(self) -> int:
        return self.new_at - self.old_at


@dataclass(frozen=True)
class Repair:
    steps: tuple[RepairStep, ...]
    plan: Plan


class CannotRepair(RuntimeError):
    """Delaying events cannot make this plan safe."""


def repair(plan: Plan, max_rounds: int = 32, limit: int = 4 * 365 * 86400) -> Repair:
    """Delay the first unsafe step (and what follows it) by the least number of seconds that
    makes that step safe; repeat until the whole plan is safe."""
    mat = Materialiser(plan)
    current = plan
    steps: list[RepairStep] = []
    for _ in range(max_rounds):
        report = simulate(current, mat)
        first = report.first_bogus
        if first is None:
            return Repair(tuple(steps), current)
        t0 = first.t

        def step_is_safe(delta: int, base: Plan = current, at: int = t0) -> bool:
            result = simulate(shift_from(base, at, delta), mat).first_bogus
            return result is None or result.t > at + delta

        hi = 1
        while not step_is_safe(hi):
            hi *= 2
            if hi > limit:
                raise CannotRepair(f"no delay of the step at t={t0} makes the plan safe")
        lo = hi // 2  # not safe (or 0)
        while hi - lo > 1:
            mid = (lo + hi) // 2
            if step_is_safe(mid):
                hi = mid
            else:
                lo = mid
        group = tuple(e for e in current.events if e.at == t0)
        steps.append(RepairStep(t0, t0 + hi, group))
        current = shift_from(current, t0, hi)
    raise CannotRepair("repair did not converge")
