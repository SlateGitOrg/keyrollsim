"""The synthetic ``test.`` parent zone and its trust anchor.

The parent is rebuilt on demand from fixed seeded keys, so a child zone only has to say which DS
records the parent publishes for it. Parent signatures are valid for two decades around any
instant the tools look at, which keeps parent expiry out of every rollover question.
"""

from __future__ import annotations

import struct
from collections.abc import Sequence
from functools import lru_cache

from . import wire
from .sign import ALG_ED25519, KSK_FLAGS, ZSK_FLAGS, SigningKey, sign_zone
from .timeutil import parse_iso
from .wire import RR
from .zonefile import Zone

PARENT = "test."
PARENT_KSK_SEED = 901
PARENT_ZSK_SEED = 902
INCEPTION = parse_iso("2020-01-01T00:00:00Z")
EXPIRATION = parse_iso("2040-01-01T00:00:00Z")
TTL = 3600


@lru_cache(maxsize=1)
def parent_keys() -> tuple[SigningKey, SigningKey]:
    return (
        SigningKey.from_seed(ALG_ED25519, PARENT_KSK_SEED, KSK_FLAGS),
        SigningKey.from_seed(ALG_ED25519, PARENT_ZSK_SEED, ZSK_FLAGS),
    )


def trust_anchor() -> RR:
    """The DS record a resolver is configured with for ``test.``."""
    ksk, _ = parent_keys()
    return RR(PARENT, wire.DS, TTL, wire.ds_rdata(PARENT, ksk.dnskey))


def _soa() -> bytes:
    return (
        wire.name_to_wire("ns1.test.")
        + wire.name_to_wire("hostmaster.test.")
        + struct.pack("!IIIII", 2026010101, 7200, 900, 1209600, TTL)
    )


@lru_cache(maxsize=256)
def _build(child: str, child_ds: tuple[bytes, ...], ds_ttl: int) -> Zone:
    records = [
        RR(PARENT, wire.SOA, TTL, _soa()),
        RR(PARENT, wire.NS, TTL, wire.name_to_wire("ns1.test.")),
        RR("ns1.test.", wire.A, TTL, bytes([192, 0, 2, 53])),
        RR(child, wire.NS, TTL, wire.name_to_wire(f"ns1.{child}")),
    ]
    records += [RR(child, wire.DS, ds_ttl, rd) for rd in child_ds]
    ksk, zsk = parent_keys()
    return sign_zone(Zone(PARENT, records), [ksk], [zsk], INCEPTION, EXPIRATION)


def build_parent(child: str, child_ds: Sequence[bytes], ds_ttl: int = TTL) -> Zone:
    """Signed ``test.`` zone delegating ``child`` with the given DS RDATA (none = unsigned)."""
    child = wire.normalize_name(child)
    if wire.parent_name(child) != PARENT:
        raise ValueError(f"{child} is not a direct child of {PARENT}")
    return _build(child, tuple(sorted(child_ds)), ds_ttl)
