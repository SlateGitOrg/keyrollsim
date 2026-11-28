from __future__ import annotations

from dataclasses import replace

import pytest
from conftest import NOW

from keyrollsim import example, wire
from keyrollsim.parent import build_parent, trust_anchor
from keyrollsim.sign import ALG_ECDSAP256SHA256, KSK_FLAGS, SigningKey, resign, sign_zone
from keyrollsim.timeutil import parse_iso
from keyrollsim.validate import (
    BOGUS,
    INSECURE,
    R_BAD_SIG,
    R_EXPIRED,
    R_NO_DS,
    R_NO_RRSIG,
    R_NOT_YET,
    R_NSEC,
    SECURE,
    establish_trust,
    validate_answer,
    validate_zone,
)
from keyrollsim.wire import RR
from keyrollsim.zonefile import Zone

WWW, NOPE = "www.example.test.", "nope.example.test."


def trust_for(parent, zone, anchors, now=NOW):
    return establish_trust(parent, zone, anchors, now)


def test_example_zone_is_secure_except_the_unsigned_delegation(zone, parent, anchors):
    trust = trust_for(parent, zone, anchors)
    assert trust.verdict.status == SECURE
    results = validate_zone(trust, zone, NOW)
    statuses = {(r.name, wire.type_name(r.rtype)): r.verdict.status for r in results}
    assert statuses[("lab.example.test.", "NS")] == INSECURE
    assert [k for k, v in statuses.items() if v != SECURE] == [("lab.example.test.", "NS")]
    assert len(results) > 50


def test_nxdomain_is_secure_through_its_covering_nsec(zone, parent, anchors):
    trust = trust_for(parent, zone, anchors)
    assert validate_answer(trust, zone, NOPE, wire.A, NOW).status == SECURE


def test_nxdomain_without_the_covering_nsec_is_bogus(zone, parent, anchors):
    # nope sorts between ns2 and status... find the NSEC that covers it and drop it.
    chain = [rr for rr in zone.records if rr.rtype == wire.NSEC]
    covering = next(
        rr
        for rr in chain
        if wire.canonical_key(rr.name)
        < wire.canonical_key(NOPE)
        < wire.canonical_key(wire.parse_nsec(rr.rdata)[0])
    )
    broken = zone.without([covering, *zone.rrsigs(covering.name, wire.NSEC)])
    verdict = validate_answer(trust_for(parent, broken, anchors), broken, NOPE, wire.A, NOW)
    assert (verdict.status, verdict.reason) == (BOGUS, R_NSEC)


def test_nsec_with_a_gap_that_does_not_reach_the_name_is_bogus(zone, parent, anchors):
    # Re-sign an NSEC so it stops short of the names it should cover: valid signature, broken chain.
    _, zsk = example.keys()
    covering = next(
        rr
        for rr in zone.records
        if rr.rtype == wire.NSEC
        and wire.canonical_key(rr.name)
        < wire.canonical_key(NOPE)
        < wire.canonical_key(wire.parse_nsec(rr.rdata)[0])
    )
    types = wire.parse_nsec(covering.rdata)[1]
    short = RR(covering.name, wire.NSEC, covering.ttl, wire.nsec_rdata("nopa.example.test.", types))
    swapped = Zone(zone.origin, [*zone.without([covering]).records, short])
    swapped = resign(
        swapped, covering.name, wire.NSEC, [zsk], example.INCEPTION, example.EXPIRATION
    )
    verdict = validate_answer(trust_for(parent, swapped, anchors), swapped, NOPE, wire.A, NOW)
    assert (verdict.status, verdict.reason) == (BOGUS, R_NSEC)


def test_nodata_is_proven_by_the_matching_nsec_and_a_present_type_is_not_nodata(
    zone, parent, anchors
):
    trust = trust_for(parent, zone, anchors)
    assert validate_answer(trust, zone, WWW, wire.TXT, NOW).status == SECURE
    assert validate_answer(trust, zone, WWW, wire.A, NOW).reason == ""
    stripped = zone.without(zone.rrset(WWW, wire.NSEC) + zone.rrsigs(WWW, wire.NSEC))
    bad = validate_answer(trust_for(parent, stripped, anchors), stripped, WWW, wire.TXT, NOW)
    assert (bad.status, bad.reason) == (BOGUS, R_NSEC)


def test_names_below_the_delegation_are_insecure(zone, parent, anchors):
    trust = trust_for(parent, zone, anchors)
    verdict = validate_answer(trust, zone, "host.lab.example.test.", wire.A, NOW)
    assert verdict.status == INSECURE


def test_rrsig_expired_at_validation_time(zone, parent, anchors):
    late = example.EXPIRATION + 1
    trust = trust_for(parent, zone, anchors, late)
    assert (trust.verdict.status, trust.verdict.reason) == (BOGUS, f"DNSKEY RRset: {R_EXPIRED}")
    # With the chain pinned to a valid instant the data signatures alone are expired.
    good_trust = trust_for(parent, zone, anchors, NOW)
    verdict = validate_answer(good_trust, zone, WWW, wire.A, late)
    assert (verdict.status, verdict.reason) == (BOGUS, R_EXPIRED)


def test_rrsig_not_yet_valid(zone, parent, anchors):
    early = example.INCEPTION - 1
    verdict = validate_answer(trust_for(parent, zone, anchors), zone, WWW, wire.A, early)
    assert (verdict.status, verdict.reason) == (BOGUS, R_NOT_YET)


def test_ds_digest_mismatch_is_bogus(zone, anchors):
    ksk, _ = example.keys()
    good = wire.ds_rdata(zone.origin, ksk.dnskey)
    forged = good[:-1] + bytes([good[-1] ^ 1])
    parent = build_parent(zone.origin, [forged])
    verdict = establish_trust(parent, zone, anchors, NOW).verdict
    assert verdict.status == BOGUS
    assert verdict.reason.startswith(R_NO_DS) and "digest mismatch" in verdict.reason


def test_ds_for_a_different_key_is_bogus(zone, anchors):
    other = SigningKey.from_seed(15, 999, KSK_FLAGS)
    parent = build_parent(zone.origin, [wire.ds_rdata(zone.origin, other.dnskey)])
    verdict = establish_trust(parent, zone, anchors, NOW).verdict
    assert (verdict.status, verdict.reason) == (BOGUS, R_NO_DS)


def test_zone_without_a_ds_at_the_parent_is_insecure(zone, anchors):
    parent = build_parent(zone.origin, [])
    verdict = establish_trust(parent, zone, anchors, NOW).verdict
    assert verdict.status == INSECURE


def test_wrong_trust_anchor_is_bogus(zone, parent):
    stray = SigningKey.from_seed(15, 4242, KSK_FLAGS)
    anchor = RR("test.", wire.DS, 3600, wire.ds_rdata("test.", stray.dnskey))
    verdict = establish_trust(parent, zone, [anchor], NOW).verdict
    assert verdict.status == BOGUS and verdict.reason.startswith("trust anchor: " + R_NO_DS)


def test_rrsig_with_the_wrong_key_tag_has_no_key_in_the_dnskey_set(zone, parent, anchors):
    sig = zone.rrsigs(WWW, wire.A)[0]
    parsed = wire.parse_rrsig(sig.rdata)
    moved = RR(sig.name, wire.RRSIG, sig.ttl, replace(parsed, tag=parsed.tag ^ 0xFF).to_rdata())
    tampered = Zone(zone.origin, [*zone.without([sig]).records, moved])
    verdict = validate_answer(trust_for(parent, tampered, anchors), tampered, WWW, wire.A, NOW)
    assert (verdict.status, verdict.reason) == (BOGUS, R_NO_RRSIG)


def test_flipped_record_byte_breaks_the_signature(zone, parent, anchors):
    rr = zone.rrset(WWW, wire.A)[0]
    flipped = RR(rr.name, rr.rtype, rr.ttl, bytes([192, 0, 2, rr.rdata[3] ^ 1]))
    tampered = Zone(zone.origin, [*zone.without([rr]).records, flipped])
    verdict = validate_answer(trust_for(parent, tampered, anchors), tampered, WWW, wire.A, NOW)
    assert (verdict.status, verdict.reason) == (BOGUS, R_BAD_SIG)


def test_a_signature_by_a_key_outside_the_dnskey_set_does_not_count(zone, parent, anchors):
    stranger = SigningKey.from_seed(15, 31337)
    forged = resign(zone, WWW, wire.A, [stranger], example.INCEPTION, example.EXPIRATION)
    verdict = validate_answer(trust_for(parent, forged, anchors), forged, WWW, wire.A, NOW)
    assert (verdict.status, verdict.reason) == (BOGUS, R_NO_RRSIG)


def test_missing_signature_is_bogus(zone, parent, anchors):
    stripped = zone.without(zone.rrsigs(WWW, wire.AAAA))
    verdict = validate_answer(trust_for(parent, stripped, anchors), stripped, WWW, wire.AAAA, NOW)
    assert (verdict.status, verdict.reason) == (BOGUS, R_NO_RRSIG)


def test_one_good_signature_is_enough_when_another_is_expired():
    ksk = SigningKey.from_seed(15, 1, KSK_FLAGS)
    zsk = SigningKey.from_seed(15, 2)
    text = (
        "$ORIGIN example.test.\n$TTL 60\n@ IN SOA ns h 1 2 3 4 60\n@ IN NS ns\nns IN A 192.0.2.1\n"
    )
    from keyrollsim.zonefile import parse_zone

    inception, expiration = parse_iso("2026-12-01T00:00:00Z"), parse_iso("2027-02-01T00:00:00Z")
    zone = sign_zone(parse_zone(text), [ksk], [zsk], inception, expiration)
    expired = resign(zone, "ns.example.test.", wire.A, [zsk], inception, NOW - 5)
    extra = resign(zone, "ns.example.test.", wire.A, [zsk], inception, expiration)
    both = Zone(zone.origin, [*expired.records, *extra.rrsigs("ns.example.test.", wire.A)])
    parent = build_parent("example.test.", [wire.ds_rdata("example.test.", ksk.dnskey)])
    trust = establish_trust(parent, both, [trust_anchor()], NOW)
    assert validate_answer(trust, both, "ns.example.test.", wire.A, NOW).status == SECURE


def test_p256_zone_validates_through_an_ed25519_parent():
    ksk = SigningKey.from_seed(ALG_ECDSAP256SHA256, 1, KSK_FLAGS)
    zsk = SigningKey.from_seed(ALG_ECDSAP256SHA256, 2)
    from keyrollsim.zonefile import parse_zone

    text = (
        "$ORIGIN example.test.\n$TTL 60\n@ IN SOA ns h 1 2 3 4 60\n@ IN NS ns\nns IN A 192.0.2.1\n"
    )
    zone = sign_zone(parse_zone(text), [ksk], [zsk], example.INCEPTION, example.EXPIRATION)
    parent = build_parent("example.test.", [wire.ds_rdata("example.test.", ksk.dnskey)])
    trust = establish_trust(parent, zone, [trust_anchor()], NOW)
    assert trust.verdict.status == SECURE
    assert all(r.verdict.status == SECURE for r in validate_zone(trust, zone, NOW))


def test_parent_must_be_a_direct_child_of_test():
    with pytest.raises(ValueError, match="direct child"):
        build_parent("a.example.test.", [])
