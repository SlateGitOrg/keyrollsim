"""DNSSEC chain-of-trust validation with real signature verification.

The chain runs from a trust anchor DS for ``test.`` through a (synthetic) ``test.`` zone to a child
zone such as ``example.test.``. A zone is treated as the pool of records an authoritative server
could hand to a resolver; the validator picks what it needs from the pool.
"""

from __future__ import annotations

from dataclasses import dataclass

from . import wire
from .sign import verify_rrsig
from .wire import RR
from .zonefile import Zone

SECURE = "secure"
INSECURE = "insecure"
BOGUS = "bogus"

R_NO_DS = "no matching DS"
R_NO_RRSIG = "no RRSIG by a key in the DNSKEY set"
R_EXPIRED = "signature expired"
R_NOT_YET = "signature not yet valid"
R_BAD_SIG = "signature does not verify"
R_NSEC = "NSEC does not cover"


@dataclass(frozen=True)
class Verdict:
    status: str
    reason: str = ""

    @property
    def is_secure(self) -> bool:
        return self.status == SECURE

    @property
    def is_bogus(self) -> bool:
        return self.status == BOGUS

    def __str__(self) -> str:
        return f"{self.status} ({self.reason})" if self.reason else self.status


def secure(reason: str = "") -> Verdict:
    return Verdict(SECURE, reason)


def bogus(reason: str) -> Verdict:
    return Verdict(BOGUS, reason)


# --- RRset signatures --------------------------------------------------------------------------


def validate_rrset(
    rrset: list[RR], rrsigs: list[RR], dnskeys: list[RR], now: int, signer: str | None = None
) -> Verdict:
    """Secure when at least one RRSIG by a key in ``dnskeys`` is in its time window and verifies."""
    if not rrset:
        return bogus("empty RRset")
    keys = []
    for rr in dnskeys:
        try:
            keys.append(wire.parse_dnskey(rr.rdata))
        except wire.WireError:
            continue
    failures: list[tuple[int, str]] = []  # (priority, reason); lower priority wins
    for sig_rr in sorted(rrsigs, key=lambda r: r.rdata):
        try:
            sig = wire.parse_rrsig(sig_rr.rdata)
        except wire.WireError:
            continue
        if sig.covered != rrset[0].rtype or (signer and sig.signer != signer):
            continue
        candidates = [
            k
            for k in keys
            if k.is_zone_key
            and k.algorithm == sig.algorithm
            and wire.key_tag(wire.dnskey_rdata(k.flags, k.algorithm, k.public_key)) == sig.tag
        ]
        if not candidates:
            continue
        if now < sig.inception:
            failures.append((0, R_NOT_YET))
        elif now > sig.expiration:
            failures.append((0, R_EXPIRED))
        elif any(verify_rrsig(sig, rrset, k) for k in candidates):
            return secure()
        else:
            failures.append((1, R_BAD_SIG))
    if failures:
        return bogus(min(failures)[1])
    return bogus(R_NO_RRSIG)


# --- chain of trust ----------------------------------------------------------------------------


@dataclass(frozen=True)
class Trust:
    """What validation established about a zone's DNSKEY RRset."""

    verdict: Verdict
    keys: tuple[RR, ...] = ()


def _match_ds(ds_rrs: list[RR], owner: str, dnskeys: list[RR]) -> tuple[list[RR], str | None]:
    """DNSKEYs matched by a DS record; second value names a digest mismatch, if one was seen."""
    matched: list[RR] = []
    mismatch = None
    for ds_rr in ds_rrs:
        try:
            ds = wire.parse_ds(ds_rr.rdata)
        except wire.WireError:
            continue
        for key_rr in dnskeys:
            key = wire.parse_dnskey(key_rr.rdata)
            if wire.key_tag(key_rr.rdata) != ds.tag or key.algorithm != ds.algorithm:
                continue
            if ds.digest_type != wire.DS_SHA256:
                continue
            if wire.ds_digest(owner, key_rr.rdata) == ds.digest:
                if key_rr not in matched:
                    matched.append(key_rr)
            else:
                mismatch = f"digest mismatch for key tag {ds.tag}"
    return matched, mismatch


def _keys_from_ds(zone: Zone, ds_rrs: list[RR], now: int) -> Trust:
    dnskeys = zone.rrset(zone.origin, wire.DNSKEY)
    matched, mismatch = _match_ds(ds_rrs, zone.origin, dnskeys)
    if not matched:
        return Trust(bogus(f"{R_NO_DS} ({mismatch})" if mismatch else R_NO_DS))
    verdict = validate_rrset(
        dnskeys, zone.rrsigs(zone.origin, wire.DNSKEY), matched, now, zone.origin
    )
    if not verdict.is_secure:
        return Trust(Verdict(verdict.status, f"DNSKEY RRset: {verdict.reason}"))
    return Trust(secure("DS matches a signing key"), tuple(dnskeys))


def establish_parent_trust(parent: Zone, anchors: list[RR], now: int) -> Trust:
    """Trust the parent's DNSKEY RRset through the trust anchor DS records."""
    trust = _keys_from_ds(parent, anchors, now)
    if not trust.verdict.is_secure:
        return Trust(Verdict(trust.verdict.status, f"trust anchor: {trust.verdict.reason}"))
    return trust


def establish_child_trust(parent_trust: Trust, parent: Zone, child: Zone, now: int) -> Trust:
    """Follow the delegation: parent DS RRset to the child's DNSKEY RRset."""
    if not parent_trust.verdict.is_secure:
        return parent_trust
    origin = child.origin
    ds_rrs = parent.rrset(origin, wire.DS)
    keys = list(parent_trust.keys)
    if ds_rrs:
        sigs = parent.rrsigs(origin, wire.DS)
        verdict = validate_rrset(ds_rrs, sigs, keys, now, parent.origin)
        if not verdict.is_secure:
            return Trust(Verdict(verdict.status, f"DS RRset: {verdict.reason}"))
        return _keys_from_ds(child, ds_rrs, now)
    return Trust(_insecure_delegation(parent, origin, keys, now))


def _insecure_delegation(zone: Zone, cut: str, keys: list[RR], now: int) -> Verdict:
    """Signed NSEC at the cut that lists NS but not DS proves the delegation is unsigned."""
    nsec_rrs = zone.rrset(cut, wire.NSEC)
    if not nsec_rrs:
        return bogus(f"no DS and no NSEC proving its absence at {cut}")
    verdict = validate_rrset(nsec_rrs, zone.rrsigs(cut, wire.NSEC), keys, now, zone.origin)
    if not verdict.is_secure:
        return Verdict(verdict.status, f"NSEC: {verdict.reason}")
    _, types = wire.parse_nsec(nsec_rrs[0].rdata)
    if wire.DS in types or wire.NS not in types:
        return bogus(R_NSEC)
    return Verdict(INSECURE, "no DS at the delegation (signed NSEC proves it)")


def establish_trust(parent: Zone, child: Zone, anchors: list[RR], now: int) -> Trust:
    return establish_child_trust(establish_parent_trust(parent, anchors, now), parent, child, now)


# --- answers -----------------------------------------------------------------------------------


def _covers(owner: str, nxt: str, name: str) -> bool:
    """Strict NSEC coverage: ``owner < name < nxt`` in canonical order, with wrap-around."""
    key, lo, hi = wire.canonical_key(name), wire.canonical_key(owner), wire.canonical_key(nxt)
    if lo < hi:
        return lo < key < hi
    return key > lo or key < hi


def _common_ancestor(a: str, b: str) -> str:
    left, right = wire.labels(a), wire.labels(b)
    shared: list[str] = []
    for x, y in zip(reversed(left), reversed(right), strict=False):
        if x != y:
            break
        shared.append(x)
    return ".".join(reversed(shared)) + "." if shared else "."


def _signed_nsecs(zone: Zone, keys: list[RR], now: int) -> list[tuple[str, str, set[int]]]:
    """Every NSEC in the pool whose RRset validates: (owner, next, types)."""
    good = []
    for name, rtype in zone.rrset_keys():
        if rtype != wire.NSEC:
            continue
        rrset = zone.rrset(name, rtype)
        if validate_rrset(rrset, zone.rrsigs(name, rtype), keys, now).is_secure:
            nxt, types = wire.parse_nsec(rrset[0].rdata)
            good.append((name, nxt, types))
    return good


def _name_exists(zone: Zone, name: str) -> bool:
    return any(wire.is_subdomain(owner, name) for owner in zone.names())


def validate_answer(trust: Trust, zone: Zone, qname: str, qtype: int, now: int) -> Verdict:
    """Validate the response a server would give for ``qname``/``qtype``.

    Covers positive answers, referrals (secure or insecure), NODATA and NXDOMAIN with NSEC proofs.
    """
    if not trust.verdict.is_secure:
        return trust.verdict
    qname = wire.normalize_name(qname)
    keys = list(trust.keys)
    cut = zone.cut_above(qname)
    if cut is not None and not (qname == cut and qtype == wire.DS):
        return _delegation(zone, cut, keys, now)
    rrset = zone.rrset(qname, qtype)
    if rrset:
        return validate_rrset(rrset, zone.rrsigs(qname, qtype), keys, now, zone.origin)
    nsecs = _signed_nsecs(zone, keys, now)
    if zone.types_at(qname):
        for owner, _, types in nsecs:
            if owner == qname and qtype not in types and wire.CNAME not in types:
                return secure("NODATA proven by NSEC")
        return bogus(R_NSEC)
    return _nxdomain(zone, nsecs, qname)


def _delegation(zone: Zone, cut: str, keys: list[RR], now: int) -> Verdict:
    ds_rrs = zone.rrset(cut, wire.DS)
    if ds_rrs:
        verdict = validate_rrset(ds_rrs, zone.rrsigs(cut, wire.DS), keys, now, zone.origin)
        return secure("secure delegation") if verdict.is_secure else verdict
    return _insecure_delegation(zone, cut, keys, now)


def _nxdomain(zone: Zone, nsecs: list[tuple[str, str, set[int]]], qname: str) -> Verdict:
    cover = next((n for n in nsecs if _covers(n[0], n[1], qname)), None)
    if cover is None:
        return bogus(R_NSEC)
    encloser = max(_common_ancestor(cover[0], qname), _common_ancestor(cover[1], qname), key=len)
    wildcard = "*." + encloser if encloser != "." else "*."
    if any(owner == wildcard for owner, _, _ in nsecs) or _name_exists(zone, wildcard):
        return bogus(R_NSEC)
    if any(_covers(owner, nxt, wildcard) for owner, nxt, _ in nsecs):
        return secure("NXDOMAIN proven by NSEC")
    return bogus(R_NSEC)


@dataclass(frozen=True)
class RrsetResult:
    name: str
    rtype: int
    verdict: Verdict


def validate_zone(trust: Trust, zone: Zone, now: int) -> list[RrsetResult]:
    """Validate every authoritative RRset in the zone (delegation NS sets by their delegation)."""
    results = []
    keys = list(trust.keys)
    for name, rtype in zone.rrset_keys():
        if rtype == wire.RRSIG:
            continue
        cut = zone.cut_above(name)
        if cut is not None and name != cut:
            continue  # glue below a delegation is not authoritative data
        if not trust.verdict.is_secure:
            verdict = trust.verdict
        elif cut == name and rtype == wire.NS:
            verdict = _delegation(zone, cut, keys, now)
        else:
            verdict = validate_rrset(
                zone.rrset(name, rtype), zone.rrsigs(name, rtype), keys, now, zone.origin
            )
        results.append(RrsetResult(name, rtype, verdict))
    return results
