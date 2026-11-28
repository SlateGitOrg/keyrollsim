"""Own validator versus dnspython's dns.dnssec.validate on generated, tampered zones."""

from __future__ import annotations

import random
from dataclasses import replace

import pytest
from dnshelpers import dnspython_validates

from keyrollsim import wire
from keyrollsim.sign import (
    ALG_ECDSAP256SHA256,
    ALG_ED25519,
    KSK_FLAGS,
    SigningKey,
    sign_zone,
)
from keyrollsim.timeutil import parse_iso
from keyrollsim.validate import validate_rrset
from keyrollsim.wire import RR
from keyrollsim.zonefile import Zone

INCEPTION = parse_iso("2026-12-01T00:00:00Z")
EXPIRATION = parse_iso("2027-02-01T00:00:00Z")
NOW = parse_iso("2027-01-01T00:00:00Z")
TAMPERINGS = ("none", "flip-byte", "wrong-key-tag", "expired", "not-yet-valid")


def random_zone(seed: int) -> Zone:
    rnd = random.Random(seed)
    algorithm = (ALG_ED25519, ALG_ECDSAP256SHA256)[seed % 2]
    records = [
        RR(
            "example.test.",
            wire.SOA,
            300,
            wire.name_to_wire("ns.example.test.")
            + wire.name_to_wire("h.example.test.")
            + bytes(range(20)),
        ),
        RR("example.test.", wire.NS, 300, wire.name_to_wire("ns.example.test.")),
        RR("ns.example.test.", wire.A, 300, bytes([192, 0, 2, 1])),
    ]
    for index in range(rnd.randint(4, 9)):
        name = f"h{index}.example.test."
        for _ in range(rnd.randint(1, 3)):
            records.append(RR(name, wire.A, rnd.choice([60, 300]), bytes(rnd.randbytes(4))))
        if rnd.random() < 0.5:
            records.append(RR(name, wire.AAAA, 300, bytes(rnd.randbytes(16))))
        if rnd.random() < 0.4:
            records.append(RR(name, wire.TXT, 300, b"\x05" + bytes(rnd.randbytes(5))))
        if rnd.random() < 0.3:
            records.append(
                RR(
                    name,
                    wire.MX,
                    300,
                    bytes([0, rnd.randint(1, 50)]) + wire.name_to_wire("ns.example.test."),
                )
            )
    ksk = SigningKey.from_seed(algorithm, seed, KSK_FLAGS)
    zsk = SigningKey.from_seed(algorithm, seed + 1000)
    return sign_zone(Zone("example.test.", records), [ksk], [zsk], INCEPTION, EXPIRATION)


def tamper(zone: Zone, kind: str, rnd: random.Random) -> tuple[Zone, int]:
    now = NOW
    if kind == "flip-byte":
        victims = [r for r in zone.records if r.rtype in (wire.A, wire.AAAA, wire.TXT)]
        victim = rnd.choice(victims)
        data = bytearray(victim.rdata)
        data[-1] ^= 1 << rnd.randrange(8)
        zone = Zone(
            zone.origin, [*zone.without([victim]).records, replace(victim, rdata=bytes(data))]
        )
    elif kind == "wrong-key-tag":
        victim = rnd.choice([r for r in zone.records if r.rtype == wire.RRSIG])
        sig = wire.parse_rrsig(victim.rdata)
        zone = Zone(
            zone.origin,
            [
                *zone.without([victim]).records,
                replace(victim, rdata=replace(sig, tag=(sig.tag + 1) & 0xFFFF).to_rdata()),
            ],
        )
    elif kind == "expired":
        now = EXPIRATION + 1 + rnd.randrange(1000)
    elif kind == "not-yet-valid":
        now = INCEPTION - 1 - rnd.randrange(1000)
    return zone, now


@pytest.mark.parametrize("seed", range(60))
def test_validator_agrees_with_dnspython_on_generated_zones(seed):
    kind = TAMPERINGS[seed % len(TAMPERINGS)]
    zone, now = tamper(random_zone(seed), kind, random.Random(seed))
    dnskeys = zone.rrset(zone.origin, wire.DNSKEY)
    secure = bogus = 0
    for name, rtype in zone.rrset_keys():
        if rtype == wire.RRSIG:
            continue
        rrset, sigs = zone.rrset(name, rtype), zone.rrsigs(name, rtype)
        ours = validate_rrset(rrset, sigs, dnskeys, now).is_secure
        theirs = dnspython_validates(rrset, sigs, dnskeys, now)
        assert ours == theirs, (kind, name, wire.type_name(rtype))
        secure += ours
        bogus += not ours
    if kind == "none":
        # The generated zone has no delegations, so every RRset in it is signed.
        assert bogus == 0 and secure > 10
    else:
        assert bogus >= 1
